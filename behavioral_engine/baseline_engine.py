"""Phase 1 : Moteur comportemental de base par entité (utilisateur & machine).

Conception :
- Un modèle `EntityBaseline` **strictement indépendant** par entité (`user:<id>`, `host:<id>`).
- Hiérarchie bayésienne (shrinkage vers le prior d'organisation/pairs) pour résoudre le
  démarrage à froid (< 5 à 15 jours) et converger vers un profil 100 % personnel.
- Découverte automatique des champs catégoriels/numériques/IDs ignorés.
- Corrélation inter-champs (paires conditionnelles `host@tranche_horaire`, `process@host`, etc.)
  et transitions séquentielles de Markov d'ordre 1.
- Quarantaine + plafond ancré (anti-empoisonnement) + boucle de retour analyste.
- Persistance atomique complète en JSON (0600, sans pickle).
- Fusion optionnelle avec les alertes Sigma (`bt-knife` `SigmaEngine`).
"""
from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import numpy as np

IGNORED_FIELDS = {
    "ts", "format", "session_id", "pid", "port",
    "recordnumber", "processid", "threadid", "executionprocessid",
    "keywords", "opcodevalue", "command_line",
}
LINK_FIELDS = {"user", "host", "src_ip", "src_host", "dst_ip", "dst_host", "process", "url", "cible"}
PAIR_SPECS = {
    "user": [("host", "bucket"), ("process", "bucket"), ("host", "process"), ("auth_type", "host"), ("src_ip", "host")],
    "host": [("user", "bucket"), ("process", "bucket"), ("user", "process"), ("src_ip", "user")],
}
MAX_NUM_HISTORY = 1500
MAX_DAY_HISTORY = 120
MAX_PAIR_KEYS = 4000
MAX_TRANS_KEYS = 4000


def _to_float(v) -> float | None:
    try:
        x = float(v)
        return x if math.isfinite(x) else None
    except (TypeError, ValueError):
        return None


def _soft_hour_buckets(hour: int) -> list[tuple[str, float]]:
    """Tranches horaires adoucies aux frontières (±1h) pour éviter les sauts brusques à 6h/12h/18h/0h."""
    weights: dict[str, float] = {}
    for d, w in ((-1, 0.2), (0, 0.6), (1, 0.2)):
        hh = (hour + d) % 24
        if 0 <= hh < 6:
            b = "nuit"
        elif 6 <= hh < 12:
            b = "matin"
        elif 12 <= hh < 18:
            b = "aprem"
        else:
            b = "soir"
        weights[b] = weights.get(b, 0.0) + w
    return list(weights.items())


def _maturity_label(n_days: int) -> tuple[str, float]:
    if n_days < 5:
        return "cold_start", round(n_days / 5.0 * 0.4, 2)
    if n_days < 15:
        return "warming", round(0.4 + (n_days - 5) / 10.0 * 0.35, 2)
    return "mature", round(min(1.0, 0.75 + (n_days - 15) / 45.0 * 0.25), 2)


def discover_fields(evs: list[dict]) -> tuple[list[str], list[str], list[str]]:
    """Découvre automatiquement champs catégoriels, numériques et IDs haute cardinalité."""
    vals: dict[str, list] = defaultdict(list)
    for e in evs:
        for k, v in e.items():
            if k not in IGNORED_FIELDS and isinstance(v, (str, int, float)):
                vals[k].append(v)
    cat, num, ignored = [], [], []
    for k, v in vals.items():
        sample = v[:3000]
        distinct = len(set(map(str, sample)))
        if sample and all(_to_float(x) is not None for x in sample) and (distinct > 20 or k in ("duration", "bytes")):
            num.append(k)
        elif k not in LINK_FIELDS and len(sample) > 50 and distinct > 0.5 * len(sample):
            ignored.append(k)
        else:
            cat.append(k)
    return sorted(cat), sorted(num), sorted(ignored)


def summarize_day(evs: list[dict], entity_type: str, cat_fields: list[str], num_fields: list[str]) -> dict:
    """Résume les événements d'une entité sur une journée (ou fenêtre)."""
    ordered = sorted(evs, key=lambda e: e["ts"])
    cat_counts: dict[str, dict[str, float]] = {k: Counter() for k in cat_fields}
    hour_hist: Counter = Counter()
    pair_counts: dict[str, Counter] = defaultdict(Counter)
    trans_counts: Counter = Counter()
    num_vals: dict[str, list[float]] = {k: [] for k in num_fields}

    prev_tok: str | None = None
    pair_specs = PAIR_SPECS.get(entity_type, [])
    hours_list: list[int] = []
    n_fail = 0
    for e in ordered:
        h = int((e["ts"] % 86400) // 3600)
        hours_list.append(h)
        soft_bkts = _soft_hour_buckets(h)
        for d, w in ((-1, 0.25), (0, 0.5), (1, 0.25)):
            hour_hist[str((h + d) % 24)] += w
        for k in cat_fields:
            if k in e and e[k] is not None:
                cat_counts[k][str(e[k])] += 1.0
        for k in num_fields:
            if k in e:
                fv = _to_float(e[k])
                if fv is not None:
                    num_vals[k].append(math.log1p(max(fv, 0.0)))
        if e.get("outcome") == 0:
            n_fail += 1
        # Paires inter-champs (avec lissage doux sur `bucket`)
        for f1, f2 in pair_specs:
            if f2 == "bucket":
                v1 = e.get(f1)
                if v1 is not None:
                    pk = f"{f1}×bucket"
                    for bkt, bw in soft_bkts:
                        if f"{v1}|{bkt}" in pair_counts[pk] or len(pair_counts[pk]) < MAX_PAIR_KEYS:
                            pair_counts[pk][f"{v1}|{bkt}"] += bw
            else:
                v1, v2 = e.get(f1), e.get(f2)
                if v1 is not None and v2 is not None:
                    pk = f"{f1}×{f2}"
                    if f"{v1}|{v2}" in pair_counts[pk] or len(pair_counts[pk]) < MAX_PAIR_KEYS:
                        pair_counts[pk][f"{v1}|{v2}"] += 1.0
        # Transition séquentielle (Markov d'ordre 1) uniquement par utilisateur
        # (sur une machine multi-utilisateurs, les processus de différents comptes s'entremêlent)
        if entity_type == "user":
            tok = str(e.get("process") or e.get("action") or e.get("host") or "")
            if tok:
                if prev_tok is not None and (f"{prev_tok}->{tok}" in trans_counts or len(trans_counts) < MAX_TRANS_KEYS):
                    trans_counts[f"{prev_tok}->{tok}"] += 1.0
                prev_tok = tok

    # Caractéristiques cycliques d'heure (pour ML & statistiques)
    if hours_list:
        ang = np.array(hours_list) * (2.0 * math.pi / 24.0)
        sin_mean = float(np.mean(np.sin(ang)))
        cos_mean = float(np.mean(np.cos(ang)))
    else:
        sin_mean, cos_mean = 0.0, 0.0

    # Entropie horaire
    raw_h = Counter(hours_list)
    tot_h = max(sum(raw_h.values()), 1)
    hour_entropy = float(-sum((c / tot_h) * math.log(c / tot_h) for c in raw_h.values() if c > 0))

    # Rafales (burstiness : écart-type des intervalles inter-événements)
    if len(ordered) >= 3:
        dts = np.diff([e["ts"] for e in ordered])
        dts = np.maximum(dts, 0.0)
        mean_dt = float(np.mean(dts))
        burstiness = float((np.std(dts) - mean_dt) / (np.std(dts) + mean_dt + 1e-6))
    else:
        burstiness = 0.0

    cat_out = {k: dict(v) for k, v in cat_counts.items() if v}
    cat_out["heure"] = dict(hour_hist)
    return {
        "c": cat_out,
        "p": {k: dict(v) for k, v in pair_counts.items() if v},
        "tr": dict(trans_counts),
        "n": {k: v for k, v in num_vals.items() if v},
        "vol": math.log1p(len(ordered)),
        "echecs": math.log1p(n_fail),
        "fail_rate": float(n_fail / max(len(ordered), 1)),
        "hour_sin": sin_mean,
        "hour_cos": cos_mean,
        "hour_entropy": hour_entropy,
        "burstiness": burstiness,
        "n_events": len(ordered),
    }


@dataclass
class EntityBaseline:
    """Modèle comportemental strictement personnel d'UNE entité (utilisateur ou machine)."""

    entity_type: str
    entity_id: str
    forget: float = 1.0  # 1.0 = mémoire égale ; <1.0 = oubli exponentiel doux
    shrinkage_k: float = 5.0
    max_vol_drift: float = 1.5  # plafond ancré (échelle log)

    days_observed: int = 0
    cat_counts: dict[str, dict[str, float]] = field(default_factory=dict)
    pair_counts: dict[str, dict[str, float]] = field(default_factory=dict)
    trans_counts: dict[str, float] = field(default_factory=dict)
    num_hist: dict[str, list[float]] = field(default_factory=dict)
    vol_hist: list[float] = field(default_factory=list)
    fail_hist: list[float] = field(default_factory=list)

    # Ancre figée après calibrage initial (empêche la dérive lente « grenouille ébouillantée »)
    anchor_vol_med: float | None = None
    anchor_fail_med: float | None = None
    anchor_num_med: dict[str, float] = field(default_factory=dict)

    # Paramètres de calibrage leave-one-out propres à CETTE entité
    cal_fields: list[str] = field(default_factory=list)
    cal_mu: list[float] = field(default_factory=list)
    cal_sd: list[float] = field(default_factory=list)
    cal_score_mu: float = 0.0
    cal_score_sd: float = 1.0
    cal_nov_p95: float = 1.0
    # Détecteur séquentiel de dérive lente (CUSUM de Page, 1954)
    cusum_state: float = 0.0
    cusum_k: float = 0.75

    # Quarantaine (jours suspects mis de côté jusqu'à confirmation analyste)
    quarantine: dict[str, dict] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.entity_id}"

    @property
    def maturity(self) -> tuple[str, float]:
        return _maturity_label(self.days_observed)

    def _apply_decay(self) -> None:
        if self.forget >= 1.0:
            return
        f = self.forget
        for d in self.cat_counts.values():
            for x in list(d):
                d[x] *= f
                if d[x] < 1e-4:
                    del d[x]
        for d in self.pair_counts.values():
            for x in list(d):
                d[x] *= f
                if d[x] < 1e-4:
                    del d[x]
        for x in list(self.trans_counts):
            self.trans_counts[x] *= f
            if self.trans_counts[x] < 1e-4:
                del self.trans_counts[x]

    def add_day(
        self,
        day_sum: dict,
        update_anchor: bool = False,
        apply_cap: bool = False,
        apply_decay: bool = True,
    ) -> None:
        """Ajoute un résumé journalier au profil personnel (avec plafond ancré optionnel)."""
        if apply_decay:
            self._apply_decay()
        for k, counts in day_sum["c"].items():
            dst = self.cat_counts.setdefault(k, {})
            for x, w in counts.items():
                dst[x] = dst.get(x, 0.0) + float(w)
        for pk, counts in day_sum.get("p", {}).items():
            dst = self.pair_counts.setdefault(pk, {})
            for x, w in counts.items():
                if x in dst or len(dst) < MAX_PAIR_KEYS:
                    dst[x] = dst.get(x, 0.0) + float(w)
        for trk, w in day_sum.get("tr", {}).items():
            if trk in self.trans_counts or len(self.trans_counts) < MAX_TRANS_KEYS:
                self.trans_counts[trk] = self.trans_counts.get(trk, 0.0) + float(w)

        vol = float(day_sum["vol"])
        ech = float(day_sum["echecs"])
        if apply_cap and self.anchor_vol_med is not None:
            vol = min(vol, self.anchor_vol_med + self.max_vol_drift)
            vol = max(vol, self.anchor_vol_med - self.max_vol_drift)
        if apply_cap and self.anchor_fail_med is not None:
            ech = min(ech, self.anchor_fail_med + self.max_vol_drift)
        self.vol_hist = (self.vol_hist + [vol])[-MAX_DAY_HISTORY:]
        self.fail_hist = (self.fail_hist + [ech])[-MAX_DAY_HISTORY:]

        for k, vals in day_sum["n"].items():
            if apply_cap and k in self.anchor_num_med:
                med = self.anchor_num_med[k]
                vals = [min(max(v, med - 2.0), med + 2.0) for v in vals]
            self.num_hist[k] = (self.num_hist.get(k, []) + vals)[-MAX_NUM_HISTORY:]

        self.days_observed += 1
        if update_anchor:
            self.anchor_vol_med = float(np.median(self.vol_hist))
            self.anchor_fail_med = float(np.median(self.fail_hist))
            self.anchor_num_med = {k: float(np.median(v)) for k, v in self.num_hist.items() if v}

    def measure(
        self,
        day_sum: dict,
        org_prior: dict[str, dict[str, float]],
        org_pair_prior: dict[str, dict[str, float]],
        fields: list[str],
    ) -> tuple[np.ndarray, float, dict[str, str]]:
        """Calcule les écarts bruts (par champ), la nouveauté de liens et les explications."""
        out = np.zeros(len(fields), dtype=float)
        novelty = 0.0
        detail: dict[str, str] = {}

        # Poids de shrinkage bayésien : fort en démarrage à froid, faible une fois mature
        prior_strength = max(2.0, self.shrinkage_k * (self.shrinkage_k / (self.days_observed + self.shrinkage_k)))

        vol_med = float(np.median(self.vol_hist)) if self.vol_hist else float(day_sum["vol"])
        fail_med = float(np.median(self.fail_hist)) if self.fail_hist else 0.0

        for i, k in enumerate(fields):
            if k == "volume":
                out[i] = abs(day_sum["vol"] - vol_med)
                detail[k] = f"{math.expm1(day_sum['vol']):.0f} événements (habituel {math.expm1(vol_med):.0f})"
            elif k == "échecs":
                out[i] = max(0.0, day_sum["echecs"] - fail_med)
                detail[k] = f"{math.expm1(day_sum['echecs']):.0f} échecs (habituel {math.expm1(fail_med):.1f})"
            elif k == "transitions":
                tr_day = day_sum.get("tr", {})
                if tr_day:
                    seen = self.trans_counts
                    tot = sum(seen.values())
                    m = sum(tr_day.values())
                    if tot > 0:
                        out[i] = sum(w * -math.log((seen.get(x, 0.0) + 0.2) / (tot + 2.0)) for x, w in tr_day.items()) / m
                        new_tr = [x for x in tr_day if seen.get(x, 0.0) <= 1e-9]
                        if new_tr:
                            detail[k] = f"enchaînement inédit : {', '.join(new_tr[:2])}"
                        else:
                            rare = min(tr_day, key=lambda x: seen.get(x, 0.0))
                            detail[k] = f"enchaînement rare : {rare}"
            elif k.startswith("pair:"):
                pk = k[5:]
                p_day = day_sum.get("p", {}).get(pk, {})
                if p_day:
                    seen = self.pair_counts.get(pk, {})
                    tot = sum(seen.values())
                    p0 = org_pair_prior.get(pk, {})
                    m = sum(p_day.values())
                    if tot > 0:
                        surp = sum(
                            w * -math.log((seen.get(x, 0.0) + prior_strength * p0.get(x, 1e-4)) / (tot + prior_strength))
                            for x, w in p_day.items()
                        ) / m
                        out[i] = surp
                        new_p = [x for x in p_day if seen.get(x, 0.0) <= 1e-9]
                        if new_p:
                            detail[k] = f"corrélation inédite ({pk}) : {', '.join(new_p[:2])}"
                        else:
                            rare = min(p_day, key=lambda x: seen.get(x, 0.0))
                            detail[k] = f"corrélation rare ({pk}) : {rare}"
            elif k in day_sum["n"]:
                vals = day_sum["n"][k]
                hist = self.num_hist.get(k)
                if vals and hist:
                    arr = np.array(hist, dtype=float)
                    med = float(np.median(arr))
                    mad = max(1.48 * float(np.median(np.abs(arr - med))), 0.3)
                    out[i] = max(abs(x - med) for x in vals) / mad
                    worst = max(vals, key=lambda x: abs(x - med))
                    detail[k] = f"{k}={math.expm1(worst):.0f} (habituel {math.expm1(med):.0f})"
            elif k in day_sum["c"] and day_sum["c"][k]:
                seen = self.cat_counts.get(k, {})
                tot = sum(seen.values())
                p0 = org_prior.get(k, {})
                jour = day_sum["c"][k]
                m = sum(jour.values())
                out[i] = sum(
                    w * -math.log((seen.get(x, 0.0) + prior_strength * p0.get(x, 1e-4)) / (tot + prior_strength))
                    for x, w in jour.items()
                ) / m
                nouveaux = [x for x in jour if seen.get(x, 0.0) <= 1e-9]
                if k in LINK_FIELDS:
                    novelty += sum(-math.log(max(p0.get(x, 1e-4), 1e-6)) for x in nouveaux)
                if nouveaux and k != "heure":
                    detail[k] = f"{k} nouveau : {', '.join(nouveaux[:3])}"
                else:
                    rare = min(jour, key=lambda x: seen.get(x, 0.0))
                    detail[k] = f"{k} inhabituel : {rare}{' h' if k == 'heure' else ''}"
        return out, float(novelty), detail

    def fit_calibration(
        self,
        day_sums: list[dict],
        org_prior: dict[str, dict[str, float]],
        org_pair_prior: dict[str, dict[str, float]],
        fields: list[str],
    ) -> None:
        """Calibre les z-scores par validation 'un jour retiré à la fois' sur l'entité."""
        self.cal_fields = list(fields)
        n = len(day_sums)
        if n < 3:
            self.cal_mu = [0.0] * len(fields)
            self.cal_sd = [1.0] * len(fields)
            self.cal_score_mu = 0.0
            self.cal_score_sd = 1.0
            self.cal_nov_p95 = 5.0
            return

        # Pré-construction incrémentale : éviter de copier tout à l'infini pour de grands historiques
        cal_mat = []
        novs = []
        # Pour les entités avec beaucoup de jours, échantillonner jusqu'à 45 jours répartis
        idxs = list(range(n))
        if n > 45:
            idxs = [int(i) for i in np.linspace(0, n - 1, 45)]
        for idx in idxs:
            loo = EntityBaseline(self.entity_type, self.entity_id, forget=1.0, shrinkage_k=self.shrinkage_k)
            for j, ds in enumerate(day_sums):
                if j != idx:
                    loo.add_day(ds)
            m, nv, _ = loo.measure(day_sums[idx], org_prior, org_pair_prior, fields)
            cal_mat.append(m)
            novs.append(nv)

        V = np.array(cal_mat, dtype=float)
        mu = V.mean(axis=0)
        sd = np.maximum(V.std(axis=0), 0.35)
        Z = np.clip((V - mu) / sd, 0.0, 12.0)
        # Combinaison équilibre intensité + étendue :
        # 0.50 * moyenne(top_4) + 0.50 * max(z) afin qu'une attaque très marquée sur 1 seul champ
        # (ex. sessions ×25 ou corrélation heure×machine) ne soit plus noyée par les attaques larges.
        top_k = min(4, Z.shape[1])
        top_mean = np.sort(Z, axis=1)[:, -top_k:].mean(axis=1)
        peak = Z.max(axis=1)
        brut = 0.50 * top_mean + 0.50 * peak
        self.cal_mu = [float(x) for x in mu]
        self.cal_sd = [float(x) for x in sd]
        self.cal_score_mu = float(brut.mean())
        self.cal_score_sd = max(float(brut.std()), 0.5)
        self.cal_nov_p95 = max(float(np.quantile(novs, 0.95)), 1.0)

    def score_day(
        self,
        day_sum: dict,
        org_prior: dict[str, dict[str, float]],
        org_pair_prior: dict[str, dict[str, float]],
        update_cusum: bool = False,
    ) -> dict:
        fields = self.cal_fields
        raw, nov, detail = self.measure(day_sum, org_prior, org_pair_prior, fields)
        mu = np.array(self.cal_mu, dtype=float)
        sd = np.array(self.cal_sd, dtype=float)
        z = np.clip((raw - mu) / sd, 0.0, 12.0)
        top_k = min(4, len(z))
        if len(z):
            brut = float(0.50 * np.sort(z)[-top_k:].mean() + 0.50 * np.max(z))
        else:
            brut = 0.0
        zs = (brut - self.cal_score_mu) / self.cal_score_sd
        if update_cusum:
            self.cusum_state = max(0.0, min(30.0, self.cusum_state + (zs - self.cusum_k)))
        cusum_val = float(self.cusum_state)

        reasons = [detail.get(fields[i], fields[i]) for i in np.argsort(z)[::-1][:3] if z[i] > 2.0]
        if not reasons:
            reasons = [v for v in detail.values() if "nouveau" in v or "inédite" in v or "inédit" in v][:3]

        mat_label, conf = self.maturity
        # Priorité interne (combinaison z-score + nouveauté normalisée)
        field_scores = {fields[i]: round(float(z[i]), 3) for i in range(len(fields))}
        return {
            "type": self.entity_type,
            "entite": self.entity_id,
            "score": float(zs),
            "nouveaute": float(nov),
            "priorite_brute": float(max(zs / 3.0, nov / max(self.cal_nov_p95, 1.0))),
            "maturite": mat_label,
            "confiance": conf,
            "cusum": round(cusum_val, 3),
            "raisons": reasons,
            "signaux": field_scores,
        }

    def health_metrics(self) -> np.ndarray:
        """Métriques pour l'audit d'empoisonnement initial du profil."""
        oc = self.cat_counts.get("outcome", {})
        h = self.cat_counts.get("heure", {})
        link_k = "host" if self.entity_type == "user" else "user"
        links = self.cat_counts.get(link_k, {})
        sh = max(sum(h.values()), 1e-9)
        sl = max(sum(links.values()), 1e-9)
        fail_rate = oc.get("0", 0.0) / max(sum(oc.values()), 1e-9)
        night_share = sum(h.get(str(x), 0.0) for x in (22, 23, 0, 1, 2, 3, 4, 5)) / sh
        n_peers = sum(1 for v in links.values() if v / sl > 0.03)
        med_vol = math.expm1(float(np.median(self.vol_hist))) if self.vol_hist else 0.0
        return np.array([fail_rate, night_share, n_peers, med_vol], dtype=float)

    def to_dict(self) -> dict:
        return {
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "forget": self.forget,
            "shrinkage_k": self.shrinkage_k,
            "max_vol_drift": self.max_vol_drift,
            "days_observed": self.days_observed,
            "cat_counts": self.cat_counts,
            "pair_counts": self.pair_counts,
            "trans_counts": self.trans_counts,
            "num_hist": self.num_hist,
            "vol_hist": self.vol_hist,
            "fail_hist": self.fail_hist,
            "anchor_vol_med": self.anchor_vol_med,
            "anchor_fail_med": self.anchor_fail_med,
            "anchor_num_med": self.anchor_num_med,
            "cal_fields": self.cal_fields,
            "cal_mu": self.cal_mu,
            "cal_sd": self.cal_sd,
            "cal_score_mu": self.cal_score_mu,
            "cal_score_sd": self.cal_score_sd,
            "cal_nov_p95": self.cal_nov_p95,
            "cusum_state": self.cusum_state,
            "quarantine": self.quarantine,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EntityBaseline":
        obj = cls(
            entity_type=str(d["entity_type"]),
            entity_id=str(d["entity_id"]),
            forget=float(d.get("forget", 1.0)),
            shrinkage_k=float(d.get("shrinkage_k", 5.0)),
            max_vol_drift=float(d.get("max_vol_drift", 1.5)),
        )
        obj.days_observed = int(d.get("days_observed", 0))
        obj.cat_counts = {k: {x: float(w) for x, w in v.items()} for k, v in d.get("cat_counts", {}).items()}
        obj.pair_counts = {k: {x: float(w) for x, w in v.items()} for k, v in d.get("pair_counts", {}).items()}
        obj.trans_counts = {x: float(w) for x, w in d.get("trans_counts", {}).items()}
        obj.num_hist = {k: [float(x) for x in v] for k, v in d.get("num_hist", {}).items()}
        obj.vol_hist = [float(x) for x in d.get("vol_hist", [])]
        obj.fail_hist = [float(x) for x in d.get("fail_hist", [])]
        obj.anchor_vol_med = d.get("anchor_vol_med")
        obj.anchor_fail_med = d.get("anchor_fail_med")
        obj.anchor_num_med = {k: float(v) for k, v in d.get("anchor_num_med", {}).items()}
        obj.cal_fields = list(d.get("cal_fields", []))
        obj.cal_mu = [float(x) for x in d.get("cal_mu", [])]
        obj.cal_sd = [float(x) for x in d.get("cal_sd", [])]
        obj.cal_score_mu = float(d.get("cal_score_mu", 0.0))
        obj.cal_score_sd = max(float(d.get("cal_score_sd", 1.0)), 1e-6)
        obj.cal_nov_p95 = float(d.get("cal_nov_p95", 1.0))
        obj.cusum_state = float(d.get("cusum_state", 0.0))
        obj.quarantine = dict(d.get("quarantine", {}))
        return obj


class BehavioralBaselineEngine:
    """Orchestre un ensemble de modèles strictement individuels (1 par utilisateur, 1 par machine)."""

    def __init__(
        self,
        forget: float = 0.98,
        quarantine_z: float = 2.5,
        min_days_no_shrink: int = 5,
        include_pairs: bool = True,
        include_transitions: bool = True,
    ):
        self.forget = forget
        self.quarantine_z = quarantine_z
        self.min_days_no_shrink = min_days_no_shrink
        self.include_pairs = include_pairs
        self.include_transitions = include_transitions

        self.cat_fields: list[str] = []
        self.num_fields: list[str] = []
        self.ignored_fields: list[str] = []
        self.org_prior: dict[str, dict[str, float]] = {}
        self.org_pair_prior: dict[str, dict[str, dict[str, float]]] = {"user": {}, "host": {}}
        self.entities: dict[str, EntityBaseline] = {}
        self.flagged_profiles: dict[str, list[str]] = {}
        self.t0: int = 0

    def _day_index(self, ev: dict) -> int:
        return int((ev["ts"] - self.t0) // 86400)

    def _build_org_prior(self, app_evs: list[dict]) -> None:
        self.org_prior = {}
        for k in self.cat_fields:
            c = Counter(str(e[k]) for e in app_evs if k in e and e[k] is not None)
            s = sum(c.values())
            if s > 0:
                self.org_prior[k] = {x: v / s for x, v in c.items()}
        for etype in ("user", "host"):
            p_map: dict[str, Counter] = defaultdict(Counter)
            for e in app_evs:
                if not e.get(etype):
                    continue
                soft_bkts = _soft_hour_buckets(int((e["ts"] % 86400) // 3600))
                for f1, f2 in PAIR_SPECS.get(etype, []):
                    if f2 == "bucket":
                        v1 = e.get(f1)
                        if v1 is not None:
                            for bkt, bw in soft_bkts:
                                p_map[f"{f1}×bucket"][f"{v1}|{bkt}"] += bw
                    else:
                        v1, v2 = e.get(f1), e.get(f2)
                        if v1 is not None and v2 is not None:
                            p_map[f"{f1}×{f2}"][f"{v1}|{v2}"] += 1.0
            self.org_pair_prior[etype] = {
                pk: {x: v / sum(c.values()) for x, v in c.most_common(500)}
                for pk, c in p_map.items()
                if sum(c.values()) > 0
            }

    def _fields_for(self, entity_type: str) -> list[str]:
        cat_e = [k for k in self.cat_fields if k != entity_type]
        fields = ["heure", "volume", "échecs"] + cat_e + self.num_fields
        if self.include_transitions and entity_type == "user":
            fields.append("transitions")
        if self.include_pairs:
            for f1, f2 in PAIR_SPECS.get(entity_type, []):
                if (f1 in cat_e or f1 == "bucket") and (f2 in cat_e or f2 == "bucket"):
                    fields.append(f"pair:{f1}×{f2}")
        return fields

    def _audit_profiles(self) -> None:
        self.flagged_profiles = {}
        names_m = ["taux d'échecs", "part de nuit", "nombre de correspondants", "volume"]
        floors = np.array([0.03, 0.05, 0.7, 1.0])
        for etype in ("user", "host"):
            group = [p for p in self.entities.values() if p.entity_type == etype and p.days_observed >= 5]
            if len(group) < 20:
                continue
            M = np.array([p.health_metrics() for p in group], dtype=float)
            med = np.median(M, axis=0)
            scale = np.maximum(1.48 * np.median(np.abs(M - med), axis=0), floors)
            for p, v in zip(group, M):
                zz = (v - med) / scale
                strong = [f"{names_m[i]} {v[i]:.2f} (pop {med[i]:.2f})" for i in range(4) if zz[i] > 3.0]
                if len(strong) >= 2:
                    self.flagged_profiles[p.key] = strong

    def fit_and_score(
        self,
        events: list[dict],
        train_days: int = 30,
        confirmed: frozenset[tuple[str, str, int]] = frozenset(),
        allow_cold_start: bool = True,
    ) -> dict:
        """Entraîne 1 profil par entité sur `[0, train_days)` puis score `[train_days, ...)`."""
        if not events:
            return {"scores": [], "profiles": {}, "flagged": {}, "fields": {}, "liens": {}}
        evs = sorted(events, key=lambda e: e["ts"])
        self.t0 = int(evs[0]["ts"] // 86400 * 86400)
        app_evs = [e for e in evs if self._day_index(e) < train_days]
        self.cat_fields, self.num_fields, self.ignored_fields = discover_fields(app_evs)
        self._build_org_prior(app_evs)

        self.entities = {}
        scores: list[dict] = []
        liens_jour: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        for e in evs:
            d = self._day_index(e)
            if e.get("user") and e.get("host"):
                liens_jour[("user", e["user"], d)].add(e["host"])
                liens_jour[("host", e["host"], d)].add(e["user"])

        for etype in ("user", "host"):
            ent_days: dict[str, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
            for e in evs:
                if e.get(etype):
                    ent_days[e[etype]][self._day_index(e)].append(e)
            cat_e = [k for k in self.cat_fields if k != etype]
            fields = self._fields_for(etype)
            pair_prior = self.org_pair_prior[etype]

            for eid, day_map in ent_days.items():
                train_idx = sorted(d for d in day_map if d < train_days)
                if not allow_cold_start and len(train_idx) < self.min_days_no_shrink:
                    continue
                if len(train_idx) < 1 and not allow_cold_start:
                    continue
                profile = EntityBaseline(etype, eid, forget=self.forget)
                train_sums = [summarize_day(day_map[d], etype, cat_e, self.num_fields) for d in train_idx]
                for ds in train_sums:
                    profile.add_day(ds, update_anchor=False, apply_cap=False, apply_decay=False)
                if train_sums:
                    profile.anchor_vol_med = float(np.median(profile.vol_hist))
                    profile.anchor_fail_med = float(np.median(profile.fail_hist))
                    profile.anchor_num_med = {k: float(np.median(v)) for k, v in profile.num_hist.items() if v}
                profile.fit_calibration(train_sums, self.org_prior, pair_prior, fields)
                self.entities[profile.key] = profile

                # Scoring incrémental avec quarantaine + plafond ancré + CUSUM
                for d in sorted(k for k in day_map if k >= train_days):
                    ds = summarize_day(day_map[d], etype, cat_e, self.num_fields)
                    res = profile.score_day(ds, self.org_prior, pair_prior, update_cusum=True)
                    res["jour"] = d
                    scores.append(res)
                    if (etype, eid, d) in confirmed or res["score"] <= self.quarantine_z:
                        profile.add_day(ds, update_anchor=False, apply_cap=True)
                    else:
                        profile.quarantine[str(d)] = {"score": round(res["score"], 3), "vol": round(ds["vol"], 3)}

        self._audit_profiles()

        # Normalisation SÉPARÉE par type d'entité (`user` vs `host`) :
        # évite que les machines partagées bruyantes n'écrasent le budget d'alertes des utilisateurs !
        for etype in ("user", "host"):
            grp = [s for s in scores if s["type"] == etype]
            if not grp:
                continue
            qs = max(float(np.quantile([s["score"] for s in grp], 0.99)), 1e-6)
            qn = max(float(np.quantile([s["nouveaute"] for s in grp], 0.99)), 1e-6)
            for s in grp:
                s["priorite"] = float(max(s["score"] / qs, s["nouveaute"] / qn))

        return {
            "scores": scores,
            "flagged": dict(self.flagged_profiles),
            "fields": {
                "catégoriels": self.cat_fields,
                "numériques": self.num_fields,
                "ignorés": self.ignored_fields,
                "profils douteux": sorted(self.flagged_profiles),
            },
            "liens": dict(liens_jour),
        }

    def confirm_day(self, entity_type: str, entity_id: str, day: int, day_summary: dict | None = None, benign: bool = True) -> bool:
        """Retourne l'avis d'analyste sur un jour mis en quarantaine."""
        prof = self.entities.get(f"{entity_type}:{entity_id}")
        if prof is None:
            return False
        prof.quarantine.pop(str(day), None)
        if benign and day_summary is not None:
            prof.add_day(day_summary, update_anchor=True, apply_cap=False)
        return True

    def save(self, path: str | os.PathLike) -> Path:
        """Sauvegarde atomique complète en JSON (permissions 0600, sans pickle)."""
        dest = Path(path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "t0": self.t0,
            "forget": self.forget,
            "quarantine_z": self.quarantine_z,
            "min_days_no_shrink": self.min_days_no_shrink,
            "include_pairs": self.include_pairs,
            "include_transitions": self.include_transitions,
            "cat_fields": self.cat_fields,
            "num_fields": self.num_fields,
            "ignored_fields": self.ignored_fields,
            "org_prior": self.org_prior,
            "org_pair_prior": self.org_pair_prior,
            "flagged_profiles": self.flagged_profiles,
            "entities": {k: v.to_dict() for k, v in self.entities.items()},
        }
        fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=".baseline_", suffix=".tmp")
        try:
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
            os.replace(tmp_name, dest)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        return dest

    @classmethod
    def load(cls, path: str | os.PathLike) -> "BehavioralBaselineEngine":
        src = Path(path).resolve()
        if src.stat().st_size > 250 * 1024 * 1024:
            raise ValueError("Fichier d'état trop volumineux (> 250 Mo)")
        data = json.loads(src.read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError(f"Version de profil non supportée : {data.get('version')}")
        eng = cls(
            forget=float(data.get("forget", 0.98)),
            quarantine_z=float(data.get("quarantine_z", 2.5)),
            min_days_no_shrink=int(data.get("min_days_no_shrink", 5)),
            include_pairs=bool(data.get("include_pairs", True)),
            include_transitions=bool(data.get("include_transitions", True)),
        )
        eng.t0 = int(data.get("t0", 0))
        eng.cat_fields = list(data.get("cat_fields", []))
        eng.num_fields = list(data.get("num_fields", []))
        eng.ignored_fields = list(data.get("ignored_fields", []))
        eng.org_prior = dict(data.get("org_prior", {}))
        eng.org_pair_prior = dict(data.get("org_pair_prior", {"user": {}, "host": {}}))
        eng.flagged_profiles = dict(data.get("flagged_profiles", {}))
        eng.entities = {k: EntityBaseline.from_dict(v) for k, v in data.get("entities", {}).items()}
        return eng


def correlate_incidents(
    alerts: list[dict],
    liens_jour: dict[tuple[str, str, int], set[str]],
    sigma_hits: Iterable[dict] = (),
    t0: int = 0,
) -> list[dict]:
    """Corrèle alertes comportementales (user/host) et détections Sigma connues.

    Catégories :
    - `corroborated` : alerte Sigma + anomalie comportementale (priorité maximale)
    - `unknown_only` : anomalie comportementale seule (menace inconnue / insider / vol de compte)
    - `known_only`   : règle Sigma seule (comportement habituel)
    """
    users = {(a["entite"], a["jour"]): a for a in alerts if a["type"] == "user"}
    inc: dict[tuple[str, int], dict] = {
        k: {
            "jour": k[1],
            "user": k[0],
            "machines": [],
            "priorite": float(a.get("priorite", a.get("score", 0.0))),
            "raisons": list(a.get("raisons", [])),
            "sigma_rules": [],
            "maturite": a.get("maturite", "mature"),
        }
        for k, a in users.items()
    }
    standalone: list[dict] = []
    for a in alerts:
        if a["type"] != "host":
            continue
        parents = [u for u in liens_jour.get(("host", a["entite"], a["jour"]), ()) if (u, a["jour"]) in inc]
        if parents:
            it = inc[(parents[0], a["jour"])]
            if a["entite"] not in it["machines"]:
                it["machines"].append(a["entite"])
            it["priorite"] = max(it["priorite"], float(a.get("priorite", a.get("score", 0.0))))
            it["raisons"].extend(a.get("raisons", [])[:1])
        else:
            standalone.append({
                "jour": a["jour"],
                "user": "",
                "machines": [a["entite"]],
                "priorite": float(a.get("priorite", a.get("score", 0.0))),
                "raisons": list(a.get("raisons", [])),
                "sigma_rules": [],
                "maturite": a.get("maturite", "mature"),
            })

    all_inc = list(inc.values()) + standalone
    by_user_day = {(i["user"], i["jour"]): i for i in all_inc if i["user"]}
    by_host_day: dict[tuple[str, int], dict] = {}
    for i in all_inc:
        for m in i["machines"]:
            by_host_day[(m, i["jour"])] = i

    for hit in sigma_hits:
        u = str(hit.get("user", "")).lower()
        h = str(hit.get("host", "")).lower()
        d = int(hit["jour"]) if "jour" in hit else int((float(hit.get("ts", t0)) - t0) // 86400)
        rule = str(hit.get("rule_title") or hit.get("title") or "sigma_rule")
        target = by_user_day.get((u, d)) or by_host_day.get((h, d))
        if target is not None:
            if rule not in target["sigma_rules"]:
                target["sigma_rules"].append(rule)
            # Boost de priorité quand Sigma ET comportement s'accordent
            target["priorite"] = round(target["priorite"] * 1.35 + 0.25, 3)
        else:
            all_inc.append({
                "jour": d,
                "user": u,
                "machines": [h] if h else [],
                "priorite": 0.8 if str(hit.get("level", "")).lower() in ("high", "critical") else 0.5,
                "raisons": [f"Règle Sigma : {rule}"],
                "sigma_rules": [rule],
                "maturite": "sigma",
            })

    for i in all_inc:
        has_sig = bool(i["sigma_rules"])
        has_beh = i["maturite"] != "sigma"
        i["source"] = "corroborated" if (has_sig and has_beh) else ("known_only" if has_sig else "unknown_only")
        i["raisons"] = list(dict.fromkeys(i["raisons"]))
    all_inc.sort(key=lambda x: -x["priorite"])
    return all_inc
