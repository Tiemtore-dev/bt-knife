"""Bancs d'essai rigoureux multi-jeux de données (données RÉELLES + simulées).

Règles méthodologiques appliquées (héritées de `README.md`) :
1. Un témoin au hasard est toujours affiché.
2. Comparaison à **fausses alertes égales** (FPR fixé ou nombre de fausses alertes/jour fixé).
3. Une base simple est toujours testée (règle naïve / compteurs / lien jamais vu).
4. **Chaque modèle est STRICTEMENT par utilisateur / par machine** (comparé aussi à un modèle global
   IsolationForest pour démontrer l'écart concret).

Benchmarks exécutés :
- **B1 (réel étiqueté) — SEA / Schonlau** : 50 utilisateurs Unix, 231 blocs d'intrus.
  Compare : Unigramme (baseline naïve) vs Unigramme + quarantaine vs Bigrammes Markov vs
  Naive Bayes soi/non-soi (Maxion & Townsend) vs IsolationForest par utilisateur vs Hasard.
- **B2 (réel étiqueté) — ADFA-LD** : séquences d'appels système Linux, 6 familles d'attaques.
  Compare : Fréquence/rare-syscall (baseline) vs Bigrammes Markov vs IsolationForest vs Mahalanobis (LedoitWolf).
- **B3 (réel non étiqueté + validation parseur) — OTRF Windows/Sysmon & Loghub** :
  Détection d'écarts sur `psremoting` vs `sharpwmi` (mouvement latéral) et `Linux_2k` (brute-force root).
- **B4 (entreprise simulée enrichie, graines 100–102) — `monde_v2`** :
  Inclut corrélation inter-champs (`heure×machine`, `user×process`), dérive lente, sessions longues,
  rafale d'échecs, attaque discrète, compte volé, comptes déjà compromis.
  Compare : Règle « lien jamais vu » vs IsolationForest **global** vs `moteur.py` (v0) vs
  `baseline_engine.py` (v1) vs `ml_engine.py` (`mahalanobis`, `iforest`, `lof`, `ocsvm`, `hybrid`) vs Hasard.

Usage : python3 benchmark.py [--output results_benchmark.json]
"""
from __future__ import annotations

import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import RobustScaler

from baseline_engine import BehavioralBaselineEngine, correlate_incidents
from ml_engine import PerEntityMLEngine
import moteur
from parseur import Parseur
from test_profils_machines import monde_v2

DATA = Path(__file__).resolve().parent / "data"


def _tpr_at_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float = 0.01) -> tuple[float, float]:
    """Calcule le TPR exact lorsque le seuil est fixé à `target_fpr` sur les négatifs."""
    neg = scores[y_true == 0]
    pos = scores[y_true == 1]
    if len(neg) == 0 or len(pos) == 0:
        return 0.0, 0.0
    rng = np.random.default_rng(7)
    neg_j = neg + rng.random(len(neg)) * 1e-9
    pos_j = pos + rng.random(len(pos)) * 1e-9
    tau = float(np.quantile(neg_j, 1.0 - target_fpr))
    tpr = float(np.mean(pos_j > tau))
    auc = float(roc_auc_score(y_true, scores + rng.random(len(scores)) * 1e-9))
    return round(tpr, 4), round(auc, 4)


def bench_sea() -> dict:
    """Benchmark 1 : SEA / Schonlau (50 utilisateurs Unix réels, 231 blocs d'intrus)."""
    t0 = time.time()
    cmds = (DATA / "sea" / "mask.dat").read_text(encoding="utf-8", errors="replace").splitlines()
    summ_lines = [l.strip() for l in (DATA / "sea" / "summary.dat").read_text(encoding="utf-8").splitlines() if l.strip()]
    summary = np.array([list(map(int, l.split())) for l in summ_lines], dtype=int)  # 100 x 50
    n_users = 50
    block_size = 100
    n_train_blocks = 50
    n_test_blocks = 100

    # Découpage : 50 users * 15000 commandes
    users_blocks: list[list[list[str]]] = []
    for u in range(n_users):
        u_cmds = cmds[u * 15000 : (u + 1) * 15000]
        blocks = [u_cmds[b * block_size : (b + 1) * block_size] for b in range(n_train_blocks + n_test_blocks)]
        users_blocks.append(blocks)

    y_all = summary.T.reshape(-1)  # (50 * 100,)
    # Prior de population sur les blocs d'entraînement de tous les utilisateurs (pour Bayes soi/non-soi)
    user_train_counts = [Counter(c for blk in users_blocks[u][:n_train_blocks] for c in blk) for u in range(n_users)]
    global_train_counts = Counter()
    for c in user_train_counts:
        global_train_counts.update(c)

    scores: dict[str, list[float]] = defaultdict(list)
    rng = np.random.default_rng(42)

    for u in range(n_users):
        blocks = users_blocks[u]
        tr_blocks = blocks[:n_train_blocks]
        te_blocks = blocks[n_train_blocks:]

        # Baseline 1 : Unigramme sans mise à jour (surprise -log p)
        c_static = Counter(user_train_counts[u])
        tot_static = sum(c_static.values())
        # Baseline 2 : Unigramme avec quarantaine (mise à jour seulement si bloc sous seuil)
        c_quar = Counter(user_train_counts[u])
        tot_quar = sum(c_quar.values())
        # Baseline 3 : Bigrammes Markov ordre 1 avec quarantaine
        bg_quar = Counter()
        for blk in tr_blocks:
            for a, b in zip(blk, blk[1:]):
                bg_quar[(a, b)] += 1
        bg_tot = sum(bg_quar.values())
        # Baseline 4 : Naive Bayes soi/non-soi (Maxion & Townsend 2002, pseudo=0.01)
        others = global_train_counts - user_train_counts[u]
        tot_self = max(sum(user_train_counts[u].values()), 1)
        tot_other = max(sum(others.values()), 1)
        # Seuil de quarantaine calibré sur l'entraînement de cet utilisateur
        tr_surps = []
        for blk in tr_blocks:
            tr_surps.append(sum(-math.log((c_static.get(c, 0) + 0.01) / (tot_static + 1.0)) for c in blk) / block_size)
        q_thresh = float(np.mean(tr_surps) + 2.5 * max(np.std(tr_surps), 0.1))

        # ML par utilisateur : IsolationForest sur vecteur TF des commandes fréquentes de CET utilisateur
        vocab_u = [w for w, _ in c_static.most_common(60)]
        vmap = {w: i for i, w in enumerate(vocab_u)}

        def blk_vec(blk: list[str]) -> np.ndarray:
            v = np.zeros(len(vocab_u) + 3, dtype=float)
            oov = 0
            for w in blk:
                if w in vmap:
                    v[vmap[w]] += 1.0
                else:
                    oov += 1
            v /= max(len(blk), 1)
            cnt = Counter(blk)
            ent = -sum((k / len(blk)) * math.log(k / len(blk)) for k in cnt.values() if k > 0)
            v[-3] = oov / max(len(blk), 1)
            v[-2] = len(cnt) / max(len(blk), 1)
            v[-1] = ent
            return v

        X_tr = np.vstack([blk_vec(b) for b in tr_blocks])
        sc_u = RobustScaler()
        X_tr_s = np.clip(sc_u.fit_transform(X_tr), -10, 10)
        if_u = IsolationForest(n_estimators=100, max_samples=min(50, len(X_tr_s)), random_state=42 + u)
        if_u.fit(X_tr_s)

        # Calibrage z-score par utilisateur (leçon documentée dans README §3.5)
        tr_if = -if_u.score_samples(X_tr_s)
        if_mu, if_sd = float(np.mean(tr_if)), max(float(np.std(tr_if)), 1e-3)

        tr_nb = []
        for blk in tr_blocks:
            llr = sum(
                math.log(((user_train_counts[u].get(c, 0) + 0.01) / tot_self) / ((others.get(c, 0) + 0.01) / tot_other))
                for c in blk
            ) / block_size
            tr_nb.append(-llr)
        nb_mu, nb_sd = float(np.mean(tr_nb)), max(float(np.std(tr_nb)), 0.05)

        tr_bg = []
        for blk in tr_blocks:
            tr_bg.append(sum(-math.log((bg_quar.get((a, b), 0) + 0.01) / (bg_tot + 1.0)) for a, b in zip(blk, blk[1:])) / max(len(blk) - 1, 1))
        bg_mu, bg_sd = float(np.mean(tr_bg)), max(float(np.std(tr_bg)), 0.1)

        # Parcours des 100 blocs de test
        for blk in te_blocks:
            # 1. Static unigram
            s_st = sum(-math.log((c_static.get(c, 0) + 0.01) / (tot_static + 1.0)) for c in blk) / block_size
            s_st_z = (s_st - float(np.mean(tr_surps))) / max(float(np.std(tr_surps)), 0.1)
            scores["unigramme figé (z-score)"].append(s_st_z)

            # 2. Quarantine unigram
            s_q = sum(-math.log((c_quar.get(c, 0) + 0.01) / (tot_quar + 1.0)) for c in blk) / block_size
            s_q_z = (s_q - float(np.mean(tr_surps))) / max(float(np.std(tr_surps)), 0.1)
            scores["unigramme + quarantaine"].append(s_q_z)
            if s_q <= q_thresh:
                c_quar.update(blk)
                tot_quar += block_size

            # 3. Bigramme Markov + quarantaine
            s_bg = sum(-math.log((bg_quar.get((a, b), 0) + 0.01) / (bg_tot + 1.0)) for a, b in zip(blk, blk[1:])) / max(len(blk) - 1, 1)
            s_bg_z = (s_bg - bg_mu) / bg_sd
            scores["bigrammes Markov + quarantaine"].append(s_bg_z)
            if s_bg_z <= 2.5:
                for a, b in zip(blk, blk[1:]):
                    bg_quar[(a, b)] += 1
                bg_tot += max(len(blk) - 1, 0)

            # 4. Naive Bayes soi/non-soi (Maxion & Townsend)
            llr = sum(
                math.log(((user_train_counts[u].get(c, 0) + 0.01) / tot_self) / ((others.get(c, 0) + 0.01) / tot_other))
                for c in blk
            ) / block_size
            s_nb_z = (-llr - nb_mu) / nb_sd
            scores["Naive Bayes soi/non-soi"].append(s_nb_z)

            # 5. IsolationForest par utilisateur
            xv = np.clip(sc_u.transform(blk_vec(blk).reshape(1, -1)), -10, 10)
            s_if_z = float((-if_u.score_samples(xv)[0] - if_mu) / if_sd)
            scores["IsolationForest par user"].append(s_if_z)

            # 6. Hybride par utilisateur (NB + Unigram quarantaine + IForest)
            scores["hybride (Q-Uni + NB + IF)"].append(0.40 * s_nb_z + 0.35 * s_q_z + 0.25 * s_if_z)

            # 7. Hasard
            scores["hasard"].append(float(rng.random()))

    results = {}
    for name, vals in scores.items():
        arr = np.array(vals, dtype=float)
        tpr1, auc = _tpr_at_fpr(y_all, arr, target_fpr=0.01)
        tpr5, _ = _tpr_at_fpr(y_all, arr, target_fpr=0.05)
        results[name] = {"tpr_at_1pct_fpr": tpr1, "tpr_at_5pct_fpr": tpr5, "roc_auc": auc}

    return {
        "dataset": "SEA / Schonlau (réel, 50 users, 5000 blocs test, 231 intrusions)",
        "duration_s": round(time.time() - t0, 2),
        "metrics": results,
    }


def _read_adfa(path: Path) -> list[list[str]]:
    seqs = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "," in line:
            _, rest = line.split(",", 1)
            toks = rest.strip().split()
            if toks:
                seqs.append(toks)
    return seqs


def bench_adfa() -> dict:
    """Benchmark 2 : ADFA-LD (séquences système Linux réelles, 6 familles d'attaques)."""
    t0 = time.time()
    train = _read_adfa(DATA / "adfa" / "adfa_train")
    test_norm = _read_adfa(DATA / "adfa" / "adfa_test_normal")
    test_abn = _read_adfa(DATA / "adfa" / "adfa_test_abnormal")

    # Baseline 1 : syscall jamais vu / rare
    uni = Counter(t for s in train for t in s)
    tot_uni = sum(uni.values())
    # Baseline 2 : bigrammes Markov d'ordre 1
    bi = Counter((a, b) for s in train for a, b in zip(s, s[1:]))
    tot_bi = sum(bi.values())

    # ML : CountVectorizer (unigram + bigram) -> LedoitWolf Mahalanobis & IsolationForest
    vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), max_features=250)
    X_tr = vec.fit_transform([" ".join(s) for s in train]).toarray().astype(float)
    X_tr = np.log1p(X_tr)
    scaler = RobustScaler()
    X_tr_s = np.clip(scaler.fit_transform(X_tr), -10, 10)
    # Garder colonnes non constantes
    keep = X_tr_s.std(axis=0) > 1e-6
    X_tr_k = X_tr_s[:, keep]

    maha = LedoitWolf().fit(X_tr_k)
    iforest = IsolationForest(n_estimators=150, random_state=42).fit(X_tr_k)

    # Évaluer sur échantillon équilibré/complet (test_norm limité à 1500 pour rapidité + tout test_abn)
    norm_eval = test_norm[:1500]
    all_eval = norm_eval + test_abn
    y_true = np.array([0] * len(norm_eval) + [1] * len(test_abn), dtype=int)

    def score_seqs(seqs: list[list[str]]) -> dict[str, np.ndarray]:
        rng = np.random.default_rng(11)
        s_oov = np.array([sum(1 for t in s if uni[t] == 0) / max(len(s), 1) for s in seqs])
        s_uni = np.array([sum(-math.log((uni[t] + 0.1) / (tot_uni + 10.0)) for t in s) / max(len(s), 1) for s in seqs])
        s_bi = np.array([
            sum(-math.log((bi[(a, b)] + 0.1) / (tot_bi + 10.0)) for a, b in zip(s, s[1:])) / max(len(s) - 1, 1)
            for s in seqs
        ])
        X = np.clip(scaler.transform(np.log1p(vec.transform([" ".join(s) for s in seqs]).toarray().astype(float))), -10, 10)[:, keep]
        s_maha = np.sqrt(np.maximum(maha.mahalanobis(X), 0.0))
        s_if = -iforest.score_samples(X)
        return {
            "syscall jamais vu (baseline)": s_oov,
            "unigramme surprise": s_uni,
            "bigrammes Markov": s_bi,
            "Mahalanobis (LedoitWolf)": s_maha,
            "IsolationForest": s_if,
            "hybride (Markov + IF + Maha)": (
                (s_bi - s_bi.mean()) / max(s_bi.std(), 1e-6) * 0.45
                + (s_if - s_if.mean()) / max(s_if.std(), 1e-6) * 0.35
                + (s_maha - s_maha.mean()) / max(s_maha.std(), 1e-6) * 0.20
            ),
            "hasard": rng.random(len(seqs)),
        }

    sc = score_seqs(all_eval)
    metrics = {}
    for k, arr in sc.items():
        tpr1, auc = _tpr_at_fpr(y_true, arr, 0.01)
        tpr5, _ = _tpr_at_fpr(y_true, arr, 0.05)
        metrics[k] = {"tpr_at_1pct_fpr": tpr1, "tpr_at_5pct_fpr": tpr5, "roc_auc": auc}

    # Détail par famille d'attaque (à 5% FPR)
    by_family = {}
    for fam in ("Adduser", "Hydra_FTP", "Hydra_SSH", "Java_Meterpreter", "Meterpreter", "Web_Shell"):
        fseqs = _read_adfa(DATA / "adfa" / f"adfa_test_abnormal_{fam}")
        fsc = score_seqs(fseqs)
        fam_res = {}
        for k in ("bigrammes Markov", "IsolationForest", "Mahalanobis (LedoitWolf)"):
            tau5 = float(np.quantile(sc[k][: len(norm_eval)], 0.95))
            fam_res[k] = round(float(np.mean(fsc[k] > tau5)), 3)
        by_family[fam] = fam_res

    return {
        "dataset": f"ADFA-LD (réel, {len(train)} train, {len(norm_eval)} norm eval, {len(test_abn)} abn)",
        "duration_s": round(time.time() - t0, 2),
        "metrics": metrics,
        "by_family_tpr_at_5pct_fpr": by_family,
    }


def bench_real_logs() -> dict:
    """Benchmark 3 : Parseur + moteur sur vrais journaux non étiquetés (Loghub + OTRF)."""
    out = {}
    for name, rel, yr in [
        ("OpenSSH_2k", "loghub/OpenSSH_2k.log", 2025),
        ("Linux_2k", "loghub/Linux_2k.log", 2025),
        ("Apache_2k", "loghub/Apache_2k.log", 2005),
        ("OTRF_psremoting", "otrf/psremoting/covenant_psremoting_command_2020-08-06115603.json", 2020),
        ("OTRF_sharpwmi", "otrf/sharpwmi/covenant_sharpwmi_create_dcerpc_wmi_2020-08-06035621.json", 2020),
    ]:
        p = Parseur(annee=yr)
        evs = p.fichier(DATA / rel)
        out[name] = {
            "events": len(evs),
            "rejected": int(p.stats["rejets"]),
            "formats": {k: v for k, v in p.stats.items() if k != "rejets"},
            "users": len({e["user"] for e in evs if "user" in e}),
            "hosts": len({e["host"] for e in evs if "host" in e}),
            "failures": sum(1 for e in evs if e.get("outcome") == 0),
        }
    return out


def bench_enterprise_v2(seeds: tuple[int, ...] = (100, 101, 102)) -> dict:
    """Benchmark 4 : Entreprise simulée enrichie (baseline vs ML par entité vs ML global)."""
    t0 = time.time()
    app_days, tot_days = 35, 70
    eval_days = tot_days - app_days
    target_fp_per_day = 2.0

    method_names = [
        "règle : lien jamais vu",
        "IsolationForest GLOBAL (contre-témoin)",
        "moteur.py (v0 baseline)",
        "baseline_engine (v1 + paires)",
        "ML per-entity : mahalanobis",
        "ML per-entity : iforest",
        "ML per-entity : lof",
        "ML per-entity : ocsvm",
        "ML per-entity : hybrid",
        "hasard",
    ]
    kinds_order = [
        "compte volé",
        "attaque discrète",
        "rafale d'échecs",
        "dérive lente",
        "sessions longues",
        "corrélation heure×machine",
        "corrélation user×process",
    ]
    agg: dict[str, dict[str, list[float]]] = {m: {k: [] for k in kinds_order} for m in method_names}
    auc_agg: dict[str, list[float]] = {m: [] for m in method_names}
    role_fp_agg: dict[str, list[float]] = {m: [] for m in method_names}
    flag_rates: list[float] = []
    flag_fp: list[float] = []

    for seed in seeds:
        evs, tag, victimes, role_changes, compromised = monde_v2(seed=seed, app_days=app_days, tot_days=tot_days)
        base_ts = int(evs[0]["ts"] // 86400 * 86400)
        day_of = lambda e: int((e["ts"] - base_ts) // 86400)

        # Tags pour changement de rôle légitime (pour mesurer le bruit métier)
        role_tags = {("user", f"u{u}", d) for u, d0 in role_changes.items() for d in range(d0, min(d0 + 5, tot_days))}

        scores_by_method: dict[str, dict[tuple[str, str, int], float]] = {}

        # 1. Règle naïve : lien jamais vu
        seen_links: dict[tuple[str, str], set[str]] = defaultdict(set)
        day_links: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        for e in evs:
            d = day_of(e)
            if e.get("user") and e.get("host"):
                if d < app_days:
                    seen_links[("user", e["user"])].add(e["host"])
                    seen_links[("host", e["host"])].add(e["user"])
                else:
                    day_links[("user", e["user"], d)].add(e["host"])
                    day_links[("host", e["host"], d)].add(e["user"])
        scores_by_method["règle : lien jamais vu"] = {k: float(len(v - seen_links.get(k[:2], set()))) for k, v in day_links.items()}

        # 2. Contre-témoin : IsolationForest GLOBAL (sans identité d'utilisateur !)
        # Construit une ligne par (user, jour) : volume, fail_rate, hour_mean, dur_med
        ud_ev: dict[tuple[str, int], list[dict]] = defaultdict(list)
        for e in evs:
            ud_ev[(e["user"], day_of(e))].append(e)
        g_keys_tr, g_X_tr, g_keys_te, g_X_te = [], [], [], []
        for (u, d), arr in ud_ev.items():
            hrs = [(e["ts"] % 86400) / 3600.0 for e in arr]
            durs = [math.log1p(e.get("duration", 0)) for e in arr]
            fv = [
                math.log1p(len(arr)),
                sum(1 for e in arr if e.get("outcome") == 0) / max(len(arr), 1),
                float(np.mean(hrs)),
                float(np.median(durs)),
                len({e["host"] for e in arr}),
                len({e.get("process", "") for e in arr}),
            ]
            if d < app_days:
                g_keys_tr.append(("user", u, d)); g_X_tr.append(fv)
            else:
                g_keys_te.append(("user", u, d)); g_X_te.append(fv)
        g_if = IsolationForest(n_estimators=150, random_state=seed).fit(np.array(g_X_tr))
        g_sc = -g_if.score_samples(np.array(g_X_te))
        scores_by_method["IsolationForest GLOBAL (contre-témoin)"] = {k: float(v) for k, v in zip(g_keys_te, g_sc)}

        # 3. moteur.py v0
        _, sc_v0, _, _ = moteur.analyser(evs, jours_app=app_days, pairs=False)
        scores_by_method["moteur.py (v0 baseline)"] = {(s["type"], s["entite"], s["jour"]): float(s["priorite"]) for s in sc_v0}

        # 4. baseline_engine v1 (paires inter-champs + Markov + Bayesian shrinkage)
        eng_v1 = BehavioralBaselineEngine(include_pairs=True, include_transitions=True)
        res_v1 = eng_v1.fit_and_score(evs, train_days=app_days, allow_cold_start=False)
        scores_by_method["baseline_engine (v1 + paires)"] = {(s["type"], s["entite"], s["jour"]): float(s["priorite"]) for s in res_v1["scores"]}

        # Audit profils déjà compromis
        flagged = set(res_v1["flagged"])
        flag_rates.append(float(np.mean([f"user:u{u}" in flagged for u in compromised])))
        flag_fp.append(float(np.mean([f"user:u{u}" in flagged for u in range(150) if u not in compromised])))

        # 5–9. Évolution ML par entité (calcule la baseline LOO une seule fois,
        # puis entraîne 1 modèle indépendant par entité pour chaque famille ML)
        from baseline_engine import EntityBaseline, discover_fields, summarize_day
        from ml_engine import EntityMLModel, extract_feature_vector

        cat_f, num_f, _ = discover_fields([e for e in evs if day_of(e) < app_days])
        # Réutiliser les priors/entités construits par eng_v1 (même découpage exact)
        ml_scores_map: dict[str, dict[tuple[str, str, int], float]] = {
            m: {} for m in ("mahalanobis", "iforest", "lof", "ocsvm", "hybrid")
        }
        ml_raw_lists: dict[str, list[tuple[tuple[str, str, int], float, float]]] = {
            m: [] for m in ("mahalanobis", "iforest", "lof", "ocsvm", "hybrid")
        }
        for etype in ("user", "host"):
            ent_days: dict[str, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
            for e in evs:
                if e.get(etype):
                    ent_days[e[etype]][day_of(e)].append(e)
            cat_e = [k for k in cat_f if k != etype]
            fields = eng_v1._fields_for(etype)
            pair_prior = eng_v1.org_pair_prior[etype]
            for eid, day_map in ent_days.items():
                train_idx = sorted(d for d in day_map if d < app_days)
                if len(train_idx) < 5:
                    continue
                prof = EntityBaseline(etype, eid, forget=eng_v1.forget)
                train_sums = [summarize_day(day_map[d], etype, cat_e, num_f) for d in train_idx]
                for ds in train_sums:
                    prof.add_day(ds, update_anchor=False, apply_cap=False, apply_decay=False)
                prof.fit_calibration(train_sums, eng_v1.org_prior, pair_prior, fields)
                X_rows, fnames = [], []
                for pos, ds in enumerate(train_sums):
                    b_res = prof.score_day(ds, eng_v1.org_prior, pair_prior)
                    vec, fnames = extract_feature_vector(ds, etype, b_res)
                    X_rows.append(vec)
                X_tr = np.vstack(X_rows)
                models = {}
                for ml_m in ("mahalanobis", "iforest", "lof", "ocsvm", "hybrid"):
                    mod = EntityMLModel(etype, eid, method=ml_m, min_ml_days=12)
                    mod.fit(X_tr, fnames)
                    models[ml_m] = mod
                for d in sorted(k for k in day_map if k >= app_days):
                    ds = summarize_day(day_map[d], etype, cat_e, num_f)
                    b_res = prof.score_day(ds, eng_v1.org_prior, pair_prior)
                    vec, _ = extract_feature_vector(ds, etype, b_res)
                    for ml_m, mod in models.items():
                        mres = mod.score_vector(vec, baseline_score=b_res["score"])
                        ml_raw_lists[ml_m].append(((etype, eid, d), float(mres["ml_score"]), float(b_res["nouveaute"])))
                    if b_res["score"] <= eng_v1.quarantine_z:
                        prof.add_day(ds, update_anchor=False, apply_cap=True)
        for ml_m, rows in ml_raw_lists.items():
            # Normalisation SÉPARÉE par type d'entité (`user` vs `host`)
            for etype in ("user", "host"):
                grp = [r for r in rows if r[0][0] == etype]
                if not grp:
                    continue
                qs = max(float(np.quantile([r[1] for r in grp], 0.99)), 1e-6)
                qn = max(float(np.quantile([r[2] for r in grp], 0.99)), 1e-6)
                for key, sc_v, nv_v in grp:
                    ml_scores_map[ml_m][key] = (0.80 * (sc_v / qs) + 0.20 * (nv_v / qn)) if ml_m == "hybrid" else (sc_v / qs)
            scores_by_method[f"ML per-entity : {ml_m}"] = ml_scores_map[ml_m]

        # 10. Hasard
        rng = np.random.default_rng(seed + 55)
        scores_by_method["hasard"] = {k: float(rng.random()) for k in scores_by_method["baseline_engine (v1 + paires)"]}

        # Notation stricte à fausses alertes égales (2/jour) + ROC-AUC global (indépendant du seuil)
        for mname in method_names:
            sc_map = scores_by_method[mname]
            r = np.random.default_rng(seed + 1)
            sc_j = {k: v + float(r.random()) * 1e-9 for k, v in sc_map.items()}
            neg_vals = sorted(v for k, v in sc_j.items() if k not in tag and k not in role_tags)
            fp_budget = int(target_fp_per_day * eval_days)
            tau = neg_vals[-fp_budget] if len(neg_vals) > fp_budget else neg_vals[0]
            hit_pairs = {tag[k] for k, v in sc_j.items() if k in tag and v > tau}
            for k in kinds_order:
                agg[mname][k].append(float(np.mean([(u, k) in hit_pairs for u in victimes[k]])))
            role_hits = sum(1 for k, v in sc_j.items() if k in role_tags and v > tau)
            role_fp_agg[mname].append(role_hits / max(len(role_tags), 1))
            # ROC-AUC global sur jours d'attaques actives (hors déjà compromis)
            y_bin = [1 if (k in tag and tag[k][1] != "déjà compromis") else 0 for k in sc_j if k not in role_tags and (k not in tag or tag[k][1] != "déjà compromis")]
            s_bin = [sc_j[k] for k in sc_j if k not in role_tags and (k not in tag or tag[k][1] != "déjà compromis")]
            if len(set(y_bin)) == 2:
                auc_agg[mname].append(float(roc_auc_score(y_bin, s_bin)))

    summary = {}
    for mname in method_names:
        row = {k: round(float(np.mean(agg[mname][k])), 3) for k in kinds_order}
        row["MOYENNE"] = round(float(np.mean([row[k] for k in kinds_order])), 3)
        row["ROC_AUC"] = round(float(np.mean(auc_agg[mname])), 3) if auc_agg[mname] else 0.0
        row["chgt_role_alerte"] = round(float(np.mean(role_fp_agg[mname])), 3)
        summary[mname] = row

    return {
        "dataset": f"monde_v2 (simulé, {len(seeds)} graines, 150 users, 60 hosts, 2 fausses alertes/jour)",
        "duration_s": round(time.time() - t0, 2),
        "metrics": summary,
        "audit_compromised_caught": round(float(np.mean(flag_rates)), 3),
        "audit_users_fp": round(float(np.mean(flag_fp)), 4),
    }


def main() -> int:
    print("=== [1/4] Validation parseur sur vrais journaux (Loghub + OTRF) ===", flush=True)
    b_real = bench_real_logs()
    for name, st in b_real.items():
        print(f"  {name:18s} : {st['events']:5d} evs | rejets={st['rejected']} | users={st['users']:2d} | hosts={st['hosts']:2d} | fails={st['failures']}")

    print("\n=== [2/4] Benchmark RÉEL étiqueté : SEA / Schonlau ===", flush=True)
    b_sea = bench_sea()
    print(f"  ({b_sea['duration_s']}s)")
    print(f"  {'Méthode':34s} {'TPR@1%FPR':>10s} {'TPR@5%FPR':>10s} {'ROC-AUC':>10s}")
    for m, v in b_sea["metrics"].items():
        print(f"  {m:34s} {v['tpr_at_1pct_fpr']:10.1%} {v['tpr_at_5pct_fpr']:10.1%} {v['roc_auc']:10.3f}")

    print("\n=== [3/4] Benchmark RÉEL étiqueté : ADFA-LD ===", flush=True)
    b_adfa = bench_adfa()
    print(f"  ({b_adfa['duration_s']}s)")
    print(f"  {'Méthode':34s} {'TPR@1%FPR':>10s} {'TPR@5%FPR':>10s} {'ROC-AUC':>10s}")
    for m, v in b_adfa["metrics"].items():
        print(f"  {m:34s} {v['tpr_at_1pct_fpr']:10.1%} {v['tpr_at_5pct_fpr']:10.1%} {v['roc_auc']:10.3f}")

    print("\n=== [4/4] Benchmark Entreprise v2 (baseline vs ML par entité vs global) ===", flush=True)
    b_ent = bench_enterprise_v2(seeds=(100, 101, 102))
    print(f"  ({b_ent['duration_s']}s) — Audit profils déjà compromis : {b_ent['audit_compromised_caught']:.1%} (FP users : {b_ent['audit_users_fp']:.2%})")
    cols = ["compte volé", "attaque discrète", "rafale d'échecs", "dérive lente", "sessions longues", "corrélation heure×machine", "corrélation user×process", "MOYENNE", "ROC_AUC"]
    short = ["volé", "discrète", "échecs", "dérive", "durée", "h×mach", "u×proc", "MOY", "AUC"]
    print(f"  {'Méthode':38s}" + "".join(f"{s:>9s}" for s in short))
    for m, row in b_ent["metrics"].items():
        vals_str = "".join(f"{row[c]:9.0%}" for c in cols[:-1]) + f"{row['ROC_AUC']:9.3f}"
        print(f"  {m:38s}" + vals_str)

    out_path = Path(__file__).resolve().parent / "results_benchmark.json"
    out_path.write_text(
        json.dumps({"real_logs": b_real, "sea": b_sea, "adfa": b_adfa, "enterprise_v2": b_ent}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"\nRésultats enregistrés : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
