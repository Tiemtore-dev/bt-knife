"""Phase 2 : Évolution ML par entité (1 modèle ML indépendant par utilisateur / machine).

Architecture :
- Chaque entité (`user:<id>`, `host:<id>`) possède son propre modèle ML entraîné
  UNIQUEMENT sur son historique propre (aucun modèle global partagé).
- En démarrage à froid (`days < min_ml_days`), bascule automatiquement et proprement
  sur le profil bayésien individuel (`EntityBaseline`).
- Représentation journalière enrichie (`extract_feature_vector`) combinant :
  1. Signaux intrinsèques : volume, échecs, taux d'échec, heure cyclique (sin/cos),
     entropie horaire, rafales (`burstiness`), cardinalités distinctes (correspondants,
     processus, IPs), statistiques numériques (médiane/max en log1p).
  2. Résidus du profil de base (surprise catégorielle, surprise des paires
     inter-champs, surprise de transition Markov, nouveauté).
- Familles ML comparables par entité :
  * `mahalanobis` : covariance régularisée `LedoitWolf` (capte les corrélations multivariées
    même avec seulement 20–35 jours par utilisateur).
  * `iforest`     : `IsolationForest` par entité.
  * `lof`         : `LocalOutlierFactor(novelty=True)` par entité.
  * `ocsvm`       : `OneClassSVM(kernel='rbf')` par entité.
  * `hybrid`      : fusion calibrée `Baseline + Mahalanobis + IsolationForest` (recommandé).
- Sécurité : aucune sérialisation `pickle` ; l'état persistant stocke les matrices de
  caractéristiques bornées en JSON (0600) et ré-entraîne les estimateurs légers en mémoire.
"""
from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler
from sklearn.svm import OneClassSVM

from baseline_engine import (
    BehavioralBaselineEngine,
    EntityBaseline,
    discover_fields,
    summarize_day,
)

MLMethod = Literal["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"]

BASE_FEATURE_NAMES = [
    "vol",
    "echecs",
    "fail_rate",
    "hour_sin",
    "hour_cos",
    "hour_entropy",
    "burstiness",
    "n_hosts_or_users",
    "n_procs",
    "n_ips",
    "n_pairs_active",
    "dur_med",
    "dur_max",
    "baseline_score",
    "baseline_novelty",
]


def extract_feature_vector(
    day_sum: dict,
    entity_type: str,
    baseline_res: dict | None = None,
) -> tuple[np.ndarray, list[str]]:
    """Construit le vecteur numérique journalier d'une entité (inclut résidus de baseline)."""
    link_k = "host" if entity_type == "user" else "user"
    n_peers = float(len(day_sum["c"].get(link_k, {})))
    n_procs = float(len(day_sum["c"].get("process", {})))
    n_ips = float(len(day_sum["c"].get("src_ip", {})))
    n_pairs = float(sum(len(v) for v in day_sum.get("p", {}).values()))
    durs = day_sum.get("n", {}).get("duration", [])
    dur_med = float(np.median(durs)) if durs else 0.0
    dur_max = float(np.max(durs)) if durs else 0.0

    vec = [
        float(day_sum["vol"]),
        float(day_sum["echecs"]),
        float(day_sum.get("fail_rate", 0.0)),
        float(day_sum.get("hour_sin", 0.0)),
        float(day_sum.get("hour_cos", 0.0)),
        float(day_sum.get("hour_entropy", 0.0)),
        float(day_sum.get("burstiness", 0.0)),
        math.log1p(n_peers),
        math.log1p(n_procs),
        math.log1p(n_ips),
        math.log1p(n_pairs),
        dur_med,
        dur_max,
        float(baseline_res["score"]) if baseline_res else 0.0,
        math.log1p(max(0.0, float(baseline_res["nouveaute"]))) if baseline_res else 0.0,
    ]
    names = list(BASE_FEATURE_NAMES)
    if baseline_res and "signaux" in baseline_res:
        for sk in sorted(baseline_res["signaux"]):
            vec.append(float(baseline_res["signaux"][sk]))
            names.append(f"z:{sk}")
    return np.array(vec, dtype=float), names


def _robust_z_calibrate(scores: np.ndarray) -> tuple[float, float]:
    """Calibre moyenne/écart-type robustes (médiane & MAD) sur les scores d'entraînement."""
    if len(scores) == 0:
        return 0.0, 1.0
    med = float(np.median(scores))
    mad = 1.4826 * float(np.median(np.abs(scores - med)))
    std = float(np.std(scores))
    scale = max(mad, std, 1e-3)
    return med, scale


@dataclass
class EntityMLModel:
    """Modèle ML strictement individuel pour UNE entité (`user:<id>` ou `host:<id>`)."""

    entity_type: str
    entity_id: str
    method: MLMethod = "hybrid"
    min_ml_days: int = 12
    random_state: int = 42
    max_history_rows: int = 120

    feature_names: list[str] = field(default_factory=list)
    train_matrix: list[list[float]] = field(default_factory=list)
    is_ml_active: bool = False
    cal_stats: dict[str, tuple[float, float]] = field(default_factory=dict)

    # Estimateurs en mémoire (jamais picklés)
    _scaler: RobustScaler | None = field(default=None, repr=False)
    _active_cols: np.ndarray | None = field(default=None, repr=False)
    _maha: LedoitWolf | None = field(default=None, repr=False)
    _iforest: IsolationForest | None = field(default=None, repr=False)
    _lof: LocalOutlierFactor | None = field(default=None, repr=False)
    _ocsvm: OneClassSVM | None = field(default=None, repr=False)

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.entity_id}"

    def _fit_estimators(self, X: np.ndarray) -> bool:
        """Entraîne les estimateurs de CETTE entité sur sa propre matrice `X`."""
        n, d = X.shape
        if n < self.min_ml_days or d == 0:
            self.is_ml_active = False
            return False

        # Garder uniquement les colonnes réellement variables pour cette entité
        # (évite l'amplification de micro-bruit par RobustScaler)
        stds = X.std(axis=0)
        thresholds = np.array(
            [1e-2 if (i < len(self.feature_names) and self.feature_names[i].startswith("z:")) else 1e-4 for i in range(d)],
            dtype=float,
        )
        active = np.where(stds > thresholds)[0]
        if len(active) == 0:
            # Repli doux sur colonnes ayant au moins un petit écart si rien ne dépasse le seuil strict
            active = np.where(stds > 1e-5)[0]
        if len(active) == 0:
            self.is_ml_active = False
            return False
        self._active_cols = active
        Xa = X[:, active]

        self._scaler = RobustScaler(quantile_range=(20.0, 80.0))
        self._scaler.fit(Xa)
        # Plancher d'échelle : empêche une colonne quasi-constante (IQR minuscule) d'exploser à ±12
        min_scales = np.array(
            [0.25 if (int(col) < len(self.feature_names) and self.feature_names[int(col)].startswith("z:")) else 0.05 for col in active],
            dtype=float,
        )
        self._scaler.scale_ = np.maximum(self._scaler.scale_, np.maximum(Xa.std(axis=0), min_scales))
        Xs = np.clip(self._scaler.transform(Xa), -12.0, 12.0)

        self.cal_stats = {}
        need_maha = self.method in ("mahalanobis", "hybrid")
        need_if = self.method == "iforest"
        need_lof = self.method in ("lof", "hybrid")
        need_svm = self.method == "ocsvm"

        if need_maha:
            self._maha = LedoitWolf(store_precision=True, assume_centered=False)
            self._maha.fit(Xs)
            raw = np.sqrt(np.maximum(self._maha.mahalanobis(Xs), 0.0))
            self.cal_stats["mahalanobis"] = _robust_z_calibrate(raw)

        if need_if:
            self._iforest = IsolationForest(
                n_estimators=120,
                max_samples=min(len(Xs), 64),
                contamination="auto",
                random_state=self.random_state,
            )
            self._iforest.fit(Xs)
            raw = -self._iforest.score_samples(Xs)
            self.cal_stats["iforest"] = _robust_z_calibrate(raw)

        if need_lof:
            n_nb = max(2, min(10, len(Xs) - 1))
            self._lof = LocalOutlierFactor(n_neighbors=n_nb, novelty=True)
            self._lof.fit(Xs)
            # Conforme à la doc scikit-learn : utiliser negative_outlier_factor_ - offset_
            # pour l'étalonnage sur les données d'entraînement (évite le biais in-sample).
            raw = -(self._lof.negative_outlier_factor_ - self._lof.offset_)
            self.cal_stats["lof"] = _robust_z_calibrate(raw)

        if need_svm:
            self._ocsvm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")
            self._ocsvm.fit(Xs)
            raw = -self._ocsvm.decision_function(Xs)
            self.cal_stats["ocsvm"] = _robust_z_calibrate(raw)

        self.is_ml_active = True
        return True

    def fit(self, X: np.ndarray, feature_names: list[str]) -> bool:
        X = np.asarray(X, dtype=float)
        if X.ndim != 2 or len(X) == 0:
            self.is_ml_active = False
            return False
        self.feature_names = list(feature_names)
        self.train_matrix = X[-self.max_history_rows :].tolist()
        return self._fit_estimators(np.asarray(self.train_matrix, dtype=float))

    def _transform(self, x: np.ndarray) -> np.ndarray | None:
        if not self.is_ml_active or self._scaler is None or self._active_cols is None:
            return None
        if len(x) != len(self.feature_names):
            return None
        xa = x[self._active_cols].reshape(1, -1)
        return np.clip(self._scaler.transform(xa), -12.0, 12.0)

    def _z(self, name: str, val: float) -> float:
        med, scale = self.cal_stats.get(name, (0.0, 1.0))
        return float((val - med) / scale)

    def score_vector(self, x: np.ndarray, baseline_score: float = 0.0, cusum_score: float = 0.0) -> dict:
        """Score un vecteur journalier avec le modèle ML propre à cette entité."""
        Xs = self._transform(np.asarray(x, dtype=float))
        if Xs is None:
            return {
                "ml_active": False,
                "ml_score": float(baseline_score),
                "components": {"baseline_fallback": round(float(baseline_score), 3)},
                "top_features": [],
            }

        comps: dict[str, float] = {}
        if self._maha is not None:
            raw_m = float(np.sqrt(max(self._maha.mahalanobis(Xs)[0], 0.0)))
            comps["mahalanobis"] = round(self._z("mahalanobis", raw_m), 3)
        if self._iforest is not None:
            raw_i = float(-self._iforest.score_samples(Xs)[0])
            comps["iforest"] = round(self._z("iforest", raw_i), 3)
        if self._lof is not None:
            raw_l = float(-self._lof.decision_function(Xs)[0])
            comps["lof"] = round(self._z("lof", raw_l), 3)
        if self._ocsvm is not None:
            raw_o = float(-self._ocsvm.decision_function(Xs)[0])
            comps["ocsvm"] = round(self._z("ocsvm", raw_o), 3)

        # Attribution de caractéristiques (écarts standardisés par colonne active)
        top_feats: list[str] = []
        if self._active_cols is not None:
            abs_z = np.abs(Xs[0])
            for pos in np.argsort(abs_z)[::-1][:3]:
                if abs_z[pos] > 2.0:
                    fname = self.feature_names[int(self._active_cols[pos])]
                    top_feats.append(f"{fname} (z={Xs[0, pos]:+.1f})")

        if self.method == "hybrid":
            # Fusion par consensus anti-saturation (`log1p`) validée par ablation sur CERT r4.2 :
            # combine excès de baseline + corrélations multivariées (Mahalanobis LedoitWolf)
            # + densité locale (LOF) + dérive séquentielle (CUSUM), sans IForest bruité.
            b_pos = max(0.0, float(baseline_score))
            m_pos = max(0.0, float(comps.get("mahalanobis", 0.0)))
            l_pos = max(0.0, float(comps.get("lof", 0.0)))
            c_pos = max(0.0, float(cusum_score))
            final = (
                0.30 * math.log1p(b_pos / 2.0)
                + 0.30 * math.log1p(m_pos / 2.0)
                + 0.25 * math.log1p(l_pos / 2.0)
                + 0.15 * math.log1p(c_pos / 4.0)
            )
            comps["baseline"] = round(b_pos, 3)
            comps["cusum"] = round(c_pos, 3)
        else:
            final = float(comps.get(self.method, baseline_score))

        return {
            "ml_active": True,
            "ml_score": float(final),
            "components": comps,
            "top_features": top_feats,
        }

    def update_if_clean(self, x: np.ndarray, refit: bool = False) -> None:
        """Mise à jour quarantaine : ajoute uniquement un jour jugé normal."""
        if len(x) != len(self.feature_names):
            return
        self.train_matrix = (self.train_matrix + [np.asarray(x, dtype=float).tolist()])[-self.max_history_rows :]
        if refit:
            self._fit_estimators(np.asarray(self.train_matrix, dtype=float))

    def to_dict(self) -> dict:
        return {
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "method": self.method,
            "min_ml_days": self.min_ml_days,
            "random_state": self.random_state,
            "feature_names": self.feature_names,
            "train_matrix": self.train_matrix,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EntityMLModel":
        m = cls(
            entity_type=str(d["entity_type"]),
            entity_id=str(d["entity_id"]),
            method=d.get("method", "hybrid"),
            min_ml_days=int(d.get("min_ml_days", 12)),
            random_state=int(d.get("random_state", 42)),
        )
        m.feature_names = list(d.get("feature_names", []))
        m.train_matrix = [[float(v) for v in row] for row in d.get("train_matrix", [])]
        if m.train_matrix:
            m._fit_estimators(np.asarray(m.train_matrix, dtype=float))
        return m


class PerEntityMLEngine:
    """Moteur d'évolution ML complet : 1 baseline + 1 modèle ML dédié par entité."""

    def __init__(
        self,
        method: MLMethod = "hybrid",
        min_ml_days: int = 12,
        quarantine_z: float = 2.5,
        forget: float = 0.98,
        include_pairs: bool = True,
        include_transitions: bool = True,
    ):
        self.method: MLMethod = method
        self.min_ml_days = min_ml_days
        self.quarantine_z = quarantine_z
        self.baseline = BehavioralBaselineEngine(
            forget=forget,
            quarantine_z=quarantine_z,
            include_pairs=include_pairs,
            include_transitions=include_transitions,
        )
        self.ml_models: dict[str, EntityMLModel] = {}

    def fit_and_score(
        self,
        events: list[dict],
        train_days: int = 30,
        confirmed: frozenset[tuple[str, str, int]] = frozenset(),
        refit_every: int = 10,
    ) -> dict:
        """Entraîne 1 baseline + 1 modèle ML par entité sur `[0, train_days)`, puis score `[train_days, ...)`."""
        if not events:
            return {"scores": [], "ml_active_count": 0, "total_entities": 0, "flagged": {}, "liens": {}}

        evs = sorted(events, key=lambda e: e["ts"])
        t0 = int(evs[0]["ts"] // 86400 * 86400)
        self.baseline.t0 = t0
        day_of = lambda e: int((e["ts"] - t0) // 86400)

        app_evs = [e for e in evs if day_of(e) < train_days]
        cat_fields, num_fields, ignored_fields = discover_fields(app_evs)
        self.baseline.cat_fields = cat_fields
        self.baseline.num_fields = num_fields
        self.baseline.ignored_fields = ignored_fields
        self.baseline._build_org_prior(app_evs)

        self.baseline.entities = {}
        self.ml_models = {}
        scores: list[dict] = []
        liens_jour: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        for e in evs:
            d = day_of(e)
            if e.get("user") and e.get("host"):
                liens_jour[("user", e["user"], d)].add(e["host"])
                liens_jour[("host", e["host"], d)].add(e["user"])

        ml_active_count = 0
        for etype in ("user", "host"):
            ent_days: dict[str, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
            for e in evs:
                if e.get(etype):
                    ent_days[e[etype]][day_of(e)].append(e)
            cat_e = [k for k in cat_fields if k != etype]
            fields = self.baseline._fields_for(etype)
            pair_prior = self.baseline.org_pair_prior[etype]

            for eid, day_map in ent_days.items():
                train_idx = sorted(d for d in day_map if d < train_days)
                if len(train_idx) < 5:
                    continue

                # 1) Baseline individuelle
                prof = EntityBaseline(etype, eid, forget=self.baseline.forget)
                train_sums = [summarize_day(day_map[d], etype, cat_e, num_fields) for d in train_idx]
                for ds in train_sums:
                    prof.add_day(ds, update_anchor=False, apply_cap=False, apply_decay=False)
                prof.anchor_vol_med = float(np.median(prof.vol_hist))
                prof.anchor_fail_med = float(np.median(prof.fail_hist))
                prof.anchor_num_med = {k: float(np.median(v)) for k, v in prof.num_hist.items() if v}
                prof.fit_calibration(train_sums, self.baseline.org_prior, pair_prior, fields)
                self.baseline.entities[prof.key] = prof

                # 2) Matrice d'entraînement ML propre à CETTE entité (résidus LOO si possible, sinon in-sample)
                X_rows: list[np.ndarray] = []
                fnames: list[str] = []
                for pos, ds in enumerate(train_sums):
                    # Construire une mini-baseline "leave-one-out" pour ne pas sous-estimer les surprises d'entraînement
                    if len(train_sums) >= 8:
                        loo = EntityBaseline(etype, eid, forget=1.0, shrinkage_k=prof.shrinkage_k)
                        for j, ods in enumerate(train_sums):
                            if j != pos:
                                loo.add_day(ods)
                        loo.cal_fields = prof.cal_fields
                        loo.cal_mu = prof.cal_mu
                        loo.cal_sd = prof.cal_sd
                        loo.cal_score_mu = prof.cal_score_mu
                        loo.cal_score_sd = prof.cal_score_sd
                        loo.cal_nov_p95 = prof.cal_nov_p95
                        b_res = loo.score_day(ds, self.baseline.org_prior, pair_prior)
                    else:
                        b_res = prof.score_day(ds, self.baseline.org_prior, pair_prior)
                    vec, fnames = extract_feature_vector(ds, etype, b_res)
                    X_rows.append(vec)

                # Aligner la dimension sur toutes les lignes
                ml_model = EntityMLModel(
                    entity_type=etype,
                    entity_id=eid,
                    method=self.method,
                    min_ml_days=self.min_ml_days,
                )
                if X_rows:
                    X_mat = np.vstack(X_rows)
                    if ml_model.fit(X_mat, fnames):
                        ml_active_count += 1
                self.ml_models[ml_model.key] = ml_model

                # 3) Scoring incrémental + quarantaine
                clean_since_refit = 0
                for d in sorted(k for k in day_map if k >= train_days):
                    ds = summarize_day(day_map[d], etype, cat_e, num_fields)
                    b_res = prof.score_day(ds, self.baseline.org_prior, pair_prior, update_cusum=True)
                    vec, _ = extract_feature_vector(ds, etype, b_res)
                    m_res = ml_model.score_vector(
                        vec,
                        baseline_score=b_res["score"],
                        cusum_score=float(b_res.get("cusum", 0.0)),
                    )

                    reasons = list(b_res["raisons"])
                    for tf in m_res["top_features"]:
                        if tf not in reasons and len(reasons) < 4:
                            reasons.append(f"ML: {tf}")

                    scores.append({
                        "type": etype,
                        "entite": eid,
                        "jour": d,
                        "score": float(m_res["ml_score"]),
                        "baseline_score": float(b_res["score"]),
                        "cusum": float(b_res.get("cusum", 0.0)),
                        "nouveaute": float(b_res["nouveaute"]),
                        "ml_active": m_res["ml_active"],
                        "ml_components": m_res["components"],
                        "maturite": b_res["maturite"],
                        "confiance": b_res["confiance"],
                        "raisons": reasons,
                    })

                    is_clean = (etype, eid, d) in confirmed or m_res["ml_score"] <= self.quarantine_z
                    if is_clean:
                        prof.add_day(ds, update_anchor=False, apply_cap=True)
                        clean_since_refit += 1
                        ml_model.update_if_clean(vec, refit=(clean_since_refit >= refit_every))
                        if clean_since_refit >= refit_every:
                            clean_since_refit = 0
                    else:
                        prof.quarantine[str(d)] = {"score": round(m_res["ml_score"], 3), "vol": round(ds["vol"], 3)}

        self.baseline._audit_profiles()

        # Normalisation SÉPARÉE par type d'entité (`user` vs `host`) :
        # empêche les machines partagées bruyantes d'écraser le budget d'alertes des utilisateurs.
        for etype in ("user", "host"):
            grp = [s for s in scores if s["type"] == etype]
            if not grp:
                continue
            qs = max(float(np.quantile([s["score"] for s in grp], 0.99)), 1e-6)
            qn = max(float(np.quantile([s["nouveaute"] for s in grp], 0.99)), 1e-6)
            for s in grp:
                if self.method == "hybrid":
                    s["priorite"] = float(0.80 * (s["score"] / qs) + 0.20 * (s["nouveaute"] / qn))
                else:
                    s["priorite"] = float(s["score"] / qs)

        return {
            "scores": scores,
            "ml_active_count": ml_active_count,
            "total_entities": len(self.ml_models),
            "flagged": dict(self.baseline.flagged_profiles),
            "fields": {
                "catégoriels": cat_fields,
                "numériques": num_fields,
                "ignorés": ignored_fields,
                "profils douteux": sorted(self.baseline.flagged_profiles),
            },
            "liens": dict(liens_jour),
        }

    def save(self, path: str | os.PathLike) -> Path:
        """Sauvegarde atomique complète sans pickle (JSON 0600)."""
        dest = Path(path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "method": self.method,
            "min_ml_days": self.min_ml_days,
            "quarantine_z": self.quarantine_z,
            "ml_models": {k: v.to_dict() for k, v in self.ml_models.items()},
        }
        fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=".ml_engine_", suffix=".tmp")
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
    def load(cls, path: str | os.PathLike) -> "PerEntityMLEngine":
        src = Path(path).resolve()
        if src.stat().st_size > 250 * 1024 * 1024:
            raise ValueError("Fichier d'état ML trop volumineux (> 250 Mo)")
        data = json.loads(src.read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError(f"Version d'état ML non supportée : {data.get('version')}")
        eng = cls(
            method=data.get("method", "hybrid"),
            min_ml_days=int(data.get("min_ml_days", 12)),
            quarantine_z=float(data.get("quarantine_z", 2.5)),
        )
        eng.ml_models = {k: EntityMLModel.from_dict(v) for k, v in data.get("ml_models", {}).items()}
        return eng
