"""Calibration Conforme (Conformal Prediction) & Risk-Based Alerting (RBA) par entité.

Pourquoi ce module :
1. **Conformal Anomaly Prediction** (Vovk et al., Laxhammar & Falkman) :
   Convertit les scores bruts (baseline, Mahalanobis, LOF, multi-canaux) en
   **p-values conformes** distribuées uniformément sur `[0, 1]` pour CHAQUE entité :
       p_i = (1 + #{j ∈ cal : s_j >= s_i}) / (1 + |cal|)
   → Un utilisateur hyperactif et un utilisateur très calme ont **le même taux de
   fausses alertes garanti** au seuil α (ex. α = 0,01 → ~1 % FP théorique par entité).
   → Sur plusieurs canaux (A = endpoint, B = email, C = graphe…), la combinaison par
   **Fisher** ou **Simes** ou **min(p)** reste mathématiquement comparable sans réglage ad hoc.

2. **Risk-Based Alerting (RBA)** :
   Au lieu d'alerter sur chaque journée isolée, accumule un **score de risque décroissant**
   par entité :
       R_t = γ · R_{t-1} + r_conformal(p_t) + r_sigma(t) + bonus_criticite
   → Une journée isolée moyenne n'alarme pas.
   → Deux signaux faibles rapprochés, ou un signal fort, ou un couple *Comportement + Sigma*
   franchissent proprement le seuil d'incident.

3. **Métriques opérationnelles SOC (`soc_metrics`)** :
   - `precision_at_k_per_day` / `recall_at_k_per_day` / `insider_recall_at_k_per_day`
   - `mttd_days` : délai moyen/médian (en jours) avant la 1re détection d'un insider
   - `pr_auc` (Average Precision), bien plus honnête que `ROC-AUC` sur classe rare (`0,2 %`).
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def conformal_pvalues(cal_scores: np.ndarray, test_scores: np.ndarray) -> np.ndarray:
    """Calcule les p-values conformes unilatérales (grand score = plus anormal).

    Utilise la formule finie non biaisée : `(1 + count(cal >= s)) / (1 + n_cal)`.
     Complexité `O((n_cal + n_test) log n_cal)` via tri + `searchsorted`.
    """
    cal = np.sort(np.asarray(cal_scores, dtype=float))
    test = np.asarray(test_scores, dtype=float)
    n = len(cal)
    if n == 0:
        return np.ones(len(test), dtype=float)
    # Nombre de valeurs dans `cal` strictement < s -> donc `n - idx` sont >= s
    idx = np.searchsorted(cal, test, side="left")
    ge_count = n - idx
    return (1.0 + ge_count) / (1.0 + n)


def combine_conformal_pvalues(pvals_list: list[np.ndarray], mode: str = "fisher") -> np.ndarray:
    """Combine les p-values conformes de plusieurs canaux indépendants (`A`, `B`, `C`…).

    - `fisher` : `-2 * sum(log(p))` (excellent quand plusieurs canaux réagissent faiblement)
    - `min`    : `1 - min(p)` (excellent quand un seul canal est très fort — équivalent Šidák)
    - `bonf`   : score de risque `-log10(min(1, K * min(p)))`
    """
    P = np.vstack([np.clip(np.asarray(p, dtype=float), 1e-6, 1.0) for p in pvals_list])
    k = P.shape[0]
    if mode == "fisher":
        return -2.0 * np.sum(np.log(P), axis=0)
    if mode == "min":
        return -np.log10(np.min(P, axis=0))
    if mode == "bonf":
        return -np.log10(np.minimum(1.0, k * np.min(P, axis=0)))
    raise ValueError(f"Mode inconnu : {mode}")


def soft_conformal_score(raw_scores: np.ndarray, cal_scores: np.ndarray) -> np.ndarray:
    """Pondération conforme douce qui **préserve l'ordre de la queue extrême**.

    Contrairement à une p-value brute discrète (plafonnée à `1 / (1 + n_cal)` et qui
    crée des ex-æquo destructeurs dans le Top-K/jour quand `n_cal ≈ 30–40`), multiplier
    le score continu par `(1 - p_conf)` pénalise les jours bénins tout en conservant
    la séparation fine des attaques extrêmes.
    """
    p = conformal_pvalues(cal_scores, raw_scores)
    return np.maximum(0.0, np.asarray(raw_scores, dtype=float)) * (1.0 - p)


def conformal_risk_points(pvals: np.ndarray, alpha_floor: float = 0.05) -> np.ndarray:
    """Convertit une p-value conforme en points de risque RBA (`0` si bénigne > alpha_floor).

    - `p >= 0.05` → 0 point (réduit massivement la fatigue d'alerte)
    - `p = 0.02`  → ~10 points
    - `p = 0.01`  → ~20 points
    - `p = 0.002` → ~42 points
    """
    p = np.clip(np.asarray(pvals, dtype=float), 1e-6, 1.0)
    raw = np.maximum(0.0, -np.log10(p) - (-math.log10(alpha_floor)))
    return 30.0 * raw


@dataclass
class RBAConfig:
    decay: float = 0.75                 # γ par jour : demi-vie ≈ 2,4 jours
    alpha_floor: float = 0.05           # sous 5 % seulement -> points de risque > 0
    sigma_high_points: float = 45.0     # règle Sigma high/critical
    sigma_med_points: float = 20.0      # règle Sigma medium/low
    asset_criticality_mult: float = 1.0 # ex. 1.5 sur DC / serveur admin
    max_risk: float = 250.0


def accumulate_rba_series(
    days: Iterable[int],
    beh_risk_points: np.ndarray,
    sigma_points: np.ndarray | None = None,
    cfg: RBAConfig | None = None,
) -> np.ndarray:
    """Calcule la série cumulée RBA `R_t` pour UNE entité en tenant compte des jours manquants."""
    cfg = cfg or RBAConfig()
    days_list = list(days)
    n = len(days_list)
    if n == 0:
        return np.zeros(0, dtype=float)
    sig = np.zeros(n, dtype=float) if sigma_points is None else np.asarray(sigma_points, dtype=float)
    out = np.zeros(n, dtype=float)
    r = 0.0
    prev_d = days_list[0]
    for i, d in enumerate(days_list):
        gap = max(1, d - prev_d) if i > 0 else 0
        if gap > 0:
            r *= cfg.decay ** gap
        r = min(cfg.max_risk, r + (float(beh_risk_points[i]) + float(sig[i])) * cfg.asset_criticality_mult)
        out[i] = r
        prev_d = d
    return out


def soc_metrics(
    user_ids: np.ndarray,
    days: np.ndarray,
    y_obs: np.ndarray,
    scores: np.ndarray,
    entity_scen: dict[str, str] | None = None,
    k_list: tuple[int, ...] = (5, 10, 20),
) -> dict:
    """Calcule les vraies métriques SOC (sans biais de fenêtre longue ni seuil magique).

    Pour chaque budget `K` alertes/jour (ex. Top-5, Top-10, Top-20 parmi les 1 000 users) :
    - `precision@K/j` : fraction des alertes quotidiennes qui sont réellement malveillantes
    - `day_recall@K/j` : fraction des jours malveillants exacts captés
    - `insider_recall@K/j` : fraction des insiders uniques détectés au moins 1 fois
    - `mttd_median_days` : délai médian (jours) entre le 1er jour malveillant de l'insider
      et sa 1re détection dans le Top-K/jour.
    """
    rng = np.random.default_rng(7)
    s_j = np.asarray(scores, dtype=float) + rng.random(len(scores)) * 1e-9
    y = np.asarray(y_obs, dtype=int)
    u = np.asarray(user_ids)
    d = np.asarray(days, dtype=int)

    neg = s_j[y == 0]
    pos = s_j[y == 1]
    t1 = float(np.quantile(neg, 0.99)) if len(neg) else 0.0
    t5 = float(np.quantile(neg, 0.95)) if len(neg) else 0.0

    out: dict = {
        "roc_auc": round(float(roc_auc_score(y, s_j)), 4) if len(set(y.tolist())) == 2 else 0.0,
        "pr_auc": round(float(average_precision_score(y, s_j)), 4) if len(set(y.tolist())) == 2 else 0.0,
        "tpr@1%fpr": round(float(np.mean(pos > t1)), 4) if len(pos) else 0.0,
        "tpr@5%fpr": round(float(np.mean(pos > t5)), 4) if len(pos) else 0.0,
    }

    # Indexation par jour pour calculer Top-K quotidien exact
    by_day: dict[int, list[int]] = defaultdict(list)
    for idx, day_v in enumerate(d.tolist()):
        by_day[day_v].append(idx)

    # 1er jour malveillant de chaque insider présent dans `y == 1`
    first_mal_day: dict[str, int] = {}
    for idx in np.where(y == 1)[0]:
        uid = str(u[idx])
        dv = int(d[idx])
        if uid not in first_mal_day or dv < first_mal_day[uid]:
            first_mal_day[uid] = dv
    all_insiders = sorted(first_mal_day)

    for k in k_list:
        tp_total = 0
        alerts_total = 0
        first_det_day: dict[str, int] = {}
        for dv, idxs in by_day.items():
            # Top-K entités de la journée `dv`
            top_idxs = sorted(idxs, key=lambda i: s_j[i], reverse=True)[:k]
            alerts_total += len(top_idxs)
            for i in top_idxs:
                if y[i] == 1:
                    tp_total += 1
                    uid = str(u[i])
                    if uid not in first_det_day or dv < first_det_day[uid]:
                        first_det_day[uid] = dv
        prec_k = tp_total / max(alerts_total, 1)
        day_rec_k = tp_total / max(int(y.sum()), 1)
        ins_rec_k = len(first_det_day) / max(len(all_insiders), 1)
        delays = [first_det_day[uid] - first_mal_day[uid] for uid in first_det_day]
        out[f"prec@{k}/j"] = round(prec_k, 4)
        out[f"day_rec@{k}/j"] = round(day_rec_k, 4)
        out[f"ins_rec@{k}/j"] = round(ins_rec_k, 4)
        out[f"mttd_med@{k}/j"] = round(float(np.median(delays)), 1) if delays else None
        if entity_scen is not None:
            for sc in ("1", "2", "3"):
                sc_users = [uid for uid in all_insiders if entity_scen.get(uid) == sc]
                if sc_users:
                    out[f"S{sc}_ins@{k}/j"] = round(sum(1 for uid in sc_users if uid in first_det_day) / len(sc_users), 3)
    return out
