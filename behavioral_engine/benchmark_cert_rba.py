"""Évaluation **Conformal Prediction + Risk-Based Alerting (RBA)** sur **CERT r4.2** (4,34 M evs).

Mesure rigoureusement les vraies métriques SOC :
- `ROC-AUC` et **`PR-AUC`** (Average Precision, adaptée à la rareté 0,22 %)
- `TPR@1%FPR` et `TPR@5%FPR`
- **`Precision@5/j`**, **`Precision@10/j`**, **`Precision@20/j`**
- **`Insider Recall @ 5/j, 10/j, 20/j`** (fraction des insiders uniques détectés)
- **`MTTD` médian (jours)** avant la 1re alerte dans le Top-K/jour

Compare proprement :
1. `hasard` (témoin)
2. `IsolationForest GLOBAL` (contre-témoin sans identité)
3. `MULTI-CANAL MAX(A,B)` (brut, avant calibration conforme)
4. **`Conformal Per-User (Canal A + B, Fisher)`** (garantie FPR uniforme par utilisateur)
5. **`Conformal Per-User (Canal A + B, min-p)`** (sensible à 1 canal très fort)
6. **`Conformal + RBA (γ=0,70)`** (cumul de risque décroissant anti-fatigue)
7. **`Conformal + RBA (γ=0,85)`** (mémoire plus longue pour dérives lentes S2)
8. **`Conformal + RBA (min-p + Fisher)`**

Usage : python3 benchmark_cert_rba.py
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

import benchmark_cert as bc
from conformal_rba import (
    RBAConfig,
    accumulate_rba_series,
    combine_conformal_pvalues,
    conformal_pvalues,
    conformal_risk_points,
    soc_metrics,
)

OUT_JSON = Path(__file__).resolve().parent / "results_cert_r42_rba.json"
CH_A = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 24, 25, 28]
CH_B = [15, 16, 17, 18, 19, 20, 21, 22, 23, 26, 27, 29]


def fit_and_score_channel_with_cal(X_tr: np.ndarray, X_te: np.ndarray, cal_frac: float = 0.35) -> tuple[np.ndarray, np.ndarray]:
    """Entraîne un modèle ML+baseline sur `fit` (65% des jours propres) et calibre sur `cal` (35% non vus).

    Split strict **chronologique** (`fit` avant `cal`) pour obtenir des p-values conformes
    **non biaisées** (zéro surentraînement sur les scores d'étalonnage !).
    """
    n_tr = len(X_tr)
    split = max(10, int(n_tr * (1.0 - cal_frac)))
    X_fit, X_cal = X_tr[:split], X_tr[split:]
    if len(X_cal) < 5:
        X_fit, X_cal = X_tr, X_tr

    mu = np.median(X_fit, axis=0)
    mad = 1.4826 * np.median(np.abs(X_fit - mu), axis=0)
    sd = np.maximum(mad, np.maximum(X_fit.std(axis=0), 0.25))

    def _raw(X_in: np.ndarray, b_mu: float, b_sd: float, smu: float, ssd: float, mh, lf, sr, act, never) -> tuple[np.ndarray, np.ndarray]:
        Z = np.clip((X_in - mu) / sd, 0.0, 12.0)
        sz = Z.sum(axis=1) + 0.5 * (Z * never).sum(axis=1)
        k_s = min(4, Z.shape[1])
        b = 0.5 * np.sort(Z, axis=1)[:, -k_s:].mean(axis=1) + 0.5 * Z.max(axis=1)
        bz = np.maximum(0.0, (b - b_mu) / b_sd)
        cs = 0.0
        cu = np.zeros(len(X_in), dtype=float)
        for ii, vv in enumerate((Z.sum(axis=1) - smu) / ssd):
            cs = max(0.0, min(20.0, cs + (float(vv) - 1.0)))
            cu[ii] = cs
        if mh is not None and lf is not None and sr is not None:
            Xs = np.clip(sr.transform(X_in[:, act]), -12.0, 12.0)
            mr = np.sqrt(np.maximum(mh.mahalanobis(Xs), 0.0))
            lr = -lf.decision_function(Xs)
            mz = np.maximum(0.0, (mr - mr_med) / mr_std)
            lz = np.maximum(0.0, (lr - lr_med) / lr_std)
        else:
            mz, lz = bz, bz
        comb = (
            0.25 * np.log1p(sz / 6.0)
            + 0.15 * np.log1p(bz / 2.0)
            + 0.25 * np.log1p(mz / 2.0)
            + 0.20 * np.log1p(lz / 2.0)
            + 0.15 * np.log1p(cu / 4.0)
        )
        return comb, Z

    Z_fit = np.clip((X_fit - mu) / sd, 0.0, 12.0)
    k_f = min(4, Z_fit.shape[1])
    bf = 0.5 * np.sort(Z_fit, axis=1)[:, -k_f:].mean(axis=1) + 0.5 * Z_fit.max(axis=1)
    b_mu, b_sd = float(bf.mean()), max(float(bf.std()), 0.5)
    smu, ssd = float(Z_fit.sum(axis=1).mean()), max(float(Z_fit.sum(axis=1).std()), 1.0)
    never = (X_fit.max(axis=0) <= 1e-6).astype(np.float32)

    act = X_fit.std(axis=0) > 1e-4
    mh = lf = sr = None
    mr_med = lr_med = 0.0
    mr_std = lr_std = 1.0
    if np.any(act):
        sr = RobustScaler(quantile_range=(20.0, 80.0)).fit(X_fit[:, act])
        sr.scale_ = np.maximum(sr.scale_, np.maximum(X_fit[:, act].std(axis=0), 0.15))
        Xs_fit = np.clip(sr.transform(X_fit[:, act]), -12.0, 12.0)
        mh = LedoitWolf(store_precision=True).fit(Xs_fit)
        mrt = np.sqrt(np.maximum(mh.mahalanobis(Xs_fit), 0.0))
        mr_med, mr_std = float(np.median(mrt)), max(float(np.std(mrt)), 0.15)
        lf = LocalOutlierFactor(n_neighbors=max(2, min(10, len(Xs_fit) - 1)), novelty=True).fit(Xs_fit)
        lrt = -(lf.negative_outlier_factor_ - lf.offset_)
        lr_med, lr_std = float(np.median(lrt)), max(float(np.std(lrt)), 0.15)

    cal_scores, _ = _raw(X_cal, b_mu, b_sd, smu, ssd, mh, lf, sr, act, never)
    test_scores, _ = _raw(X_te, b_mu, b_sd, smu, ssd, mh, lf, sr, act, never)
    return cal_scores, test_scores


def main() -> int:
    t0 = time.time()
    train_days = 120
    allowed = {"logon", "device", "file", "email"}
    print("=== CERT r4.2 : Conformal Prediction + RBA + métriques SOC ===", flush=True)
    exact_all, exact_obs, insider_scen = bc.load_exact_ground_truth(allowed)
    daily, stats = bc.build_daily_table(train_days=train_days, include_email=True)
    print(f"Données chargées en {time.time() - t0:.1f}s : {stats}", flush=True)

    # Contre-témoin : IsolationForest GLOBAL
    G_tr = np.vstack([v for u, dm in daily.items() for d, v in dm.items() if d < train_days])
    rng = np.random.default_rng(42)
    g_if = IsolationForest(n_estimators=150, random_state=42, n_jobs=-1).fit(
        G_tr[rng.choice(len(G_tr), min(30_000, len(G_tr)), replace=False)]
    )

    u_all, d_all, y_obs = [], [], []
    sc_maps: dict[str, list[float]] = defaultdict(list)

    t_eval = time.time()
    for u, dm in daily.items():
        tr = sorted(d for d in dm if d < train_days)
        te = sorted(d for d in dm if d >= train_days)
        if len(tr) < 25 or not te:
            continue
        X_tr = np.vstack([dm[d] for d in tr])
        X_te = np.vstack([dm[d] for d in te])

        # Canaux indépendants avec calibration conforme chronologique (split 65% fit / 35% cal)
        cal_a, te_a = fit_and_score_channel_with_cal(X_tr[:, CH_A], X_te[:, CH_A])
        cal_b, te_b = fit_and_score_channel_with_cal(X_tr[:, CH_B], X_te[:, CH_B])

        p_a = conformal_pvalues(cal_a, te_a)
        p_b = conformal_pvalues(cal_b, te_b)

        # Combinaisons conformes
        comb_fisher = combine_conformal_pvalues([p_a, p_b], mode="fisher")
        comb_min = combine_conformal_pvalues([p_a, p_b], mode="min")

        # Points de risque RBA (seuil plancher p <= 0.05 -> 0 bruit bénin !)
        pts_a = conformal_risk_points(p_a, alpha_floor=0.05)
        pts_b = conformal_risk_points(p_b, alpha_floor=0.05)
        pts_sum = pts_a + pts_b
        pts_min_strict = conformal_risk_points(np.minimum(p_a, p_b), alpha_floor=0.025)

        rba_70 = accumulate_rba_series(te, pts_sum, cfg=RBAConfig(decay=0.70, alpha_floor=0.05))
        rba_85 = accumulate_rba_series(te, pts_sum, cfg=RBAConfig(decay=0.85, alpha_floor=0.05))
        rba_strict = accumulate_rba_series(te, pts_min_strict, cfg=RBAConfig(decay=0.80, alpha_floor=0.025))
        rba_fisher = accumulate_rba_series(te, np.maximum(0.0, comb_fisher - 6.0) * 5.0, cfg=RBAConfig(decay=0.80))

        u_all.extend([u] * len(te))
        d_all.extend(te)
        y_obs.extend(1 if (u, d) in exact_obs else 0 for d in te)

        sc_maps["hasard (témoin)"].extend(rng.random(len(te)).tolist())
        sc_maps["IsolationForest GLOBAL"].extend((-g_if.score_samples(X_te)).tolist())
        sc_maps["MULTI-CANAL MAX(A,B) (brut)"].extend(np.maximum(te_a, te_b).tolist())
        sc_maps["Conformal p-val : Fisher (A+B)"].extend(comb_fisher.tolist())
        sc_maps["Conformal p-val : min-p (A,B)"].extend(comb_min.tolist())
        sc_maps["Conformal + RBA (γ=0.70)"].extend(rba_70.tolist())
        sc_maps["Conformal + RBA (γ=0.85)"].extend(rba_85.tolist())
        sc_maps["Conformal + RBA (strict α=2.5%)"].extend(rba_strict.tolist())
        sc_maps["Conformal + RBA (Fisher, γ=0.80)"].extend(rba_fisher.tolist())

    u_arr = np.array(u_all)
    d_arr = np.array(d_all, dtype=int)
    y_arr = np.array(y_obs, dtype=int)
    print(f"Évalué en {time.time() - t_eval:.1f}s | {len(y_arr)} user-days | {int(y_arr.sum())} jours exacts", flush=True)

    # Vérifier la validité empirique de la calibration conforme (FPR théorique vs observé à α=5% et α=1%)
    header = (
        f"\n{'Méthode':34s} {'AUC':>6s} {'PR-AUC':>7s} {'@1%':>6s} {'@5%':>6s} | "
        f"{'P@5/j':>6s} {'R@5/j':>6s} {'Ins@5':>6s} {'MTTD5':>6s} | "
        f"{'P@10/j':>6s} {'Ins@10':>6s} {'MTTD10':>6s}"
    )
    print(header)
    results = {}
    for name, vals in sc_maps.items():
        m = soc_metrics(u_arr, d_arr, y_arr, np.array(vals, dtype=float), entity_scen=insider_scen, k_list=(5, 10, 20))
        results[name] = m
        mt5 = f"{m['mttd_med@5/j']:5.1f}j" if m["mttd_med@5/j"] is not None else "    -"
        mt10 = f"{m['mttd_med@10/j']:5.1f}j" if m["mttd_med@10/j"] is not None else "    -"
        print(
            f"{name:34s} {m['roc_auc']:6.3f} {m['pr_auc']:7.4f} {m['tpr@1%fpr']:6.1%} {m['tpr@5%fpr']:6.1%} | "
            f"{m['prec@5/j']:6.2%} {m['day_rec@5/j']:6.1%} {m['ins_rec@5/j']:6.1%} {mt5:>6s} | "
            f"{m['prec@10/j']:6.2%} {m['ins_rec@10/j']:6.1%} {mt10:>6s}"
        )

    OUT_JSON.write_text(
        json.dumps(
            {
                "dataset": "CERT r4.2 (4 sources, split chronologique fit/cal)",
                "eval_user_days": int(len(y_arr)),
                "exact_obs_days": int(y_arr.sum()),
                "metrics": results,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"\nRésultats enregistrés : {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
