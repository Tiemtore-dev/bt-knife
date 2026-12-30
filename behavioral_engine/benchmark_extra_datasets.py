"""Benchmark multi-jeux de données RÉELS supplémentaires (100 % isolés, aucun mélange).

Jeux évalués :
1. **Hadoop** (`hadoop_loghub`) : pannes réelles (`disk_full`, `machine_down`, `network_disconnection`).
2. **OpenStack** (`openstack_parisakalaki`) : anomalies cloud/VM réelles.
3. **BGL** (`bgl_loghub`) : pannes supercalculateur Blue Gene/L.
4. **AWSCTD** (`awsctd_djpasco`) : séquences d'appels API Windows/CloudTrail malware vs sain.

Pour CHAQUE jeu (aucun mélange entre eux) :
- Témoin au hasard
- Baseline 1 : événement jamais vu (OOV)
- Baseline 2 : surprise unigramme (`-log p`)
- Baseline 3 : bigrammes Markov d'ordre 1
- ML : `Mahalanobis (LedoitWolf)`
- ML : `LOF (novelty=True)`
- ML : `IsolationForest`
- **Hybride (`log1p` consensus : Markov + Mahalanobis + LOF)**

Usage : python3 benchmark_extra_datasets.py
"""
from __future__ import annotations

import json
import math
import time
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

DATA = Path(__file__).resolve().parent / "data"
OUT_JSON = Path(__file__).resolve().parent / "results_extra_datasets.json"


def _read_seq_file(path: Path, max_rows: int | None = None) -> list[list[str]]:
    seqs: list[list[str]] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if max_rows is not None and len(seqs) >= max_rows:
                break
            line = line.strip()
            if not line:
                continue
            if "," in line:
                _, rest = line.split(",", 1)
                toks = rest.strip().split()
            else:
                toks = line.split()
            if toks:
                # Limiter longueur extrême par séquence (mémoire/CPU prévisible)
                seqs.append(toks[:500])
    return seqs


def _eval_seq_dataset(name: str, train: list[list[str]], test_norm: list[list[str]], test_abn: list[list[str]]) -> dict:
    t0 = time.time()
    rng = np.random.default_rng(42)

    # Échantillonner si énorme (en gardant tout ce qui est raisonnable pour rapidité et équilibre honnête)
    if len(train) > 4000:
        idx = rng.choice(len(train), 4000, replace=False)
        train = [train[i] for i in idx]
    if len(test_norm) > 3000:
        idx = rng.choice(len(test_norm), 3000, replace=False)
        test_norm = [test_norm[i] for i in idx]
    if len(test_abn) > 3000:
        idx = rng.choice(len(test_abn), 3000, replace=False)
        test_abn = [test_abn[i] for i in idx]

    # Baselines statistiques
    uni = Counter(t for s in train for t in s)
    tot_uni = max(sum(uni.values()), 1)
    bi = Counter((a, b) for s in train for a, b in zip(s, s[1:]))
    tot_bi = max(sum(bi.values()), 1)

    eval_seqs = test_norm + test_abn
    y_true = np.array([0] * len(test_norm) + [1] * len(test_abn), dtype=int)

    def _uni_surp(seqs):
        return np.array([sum(-math.log((uni[t] + 0.1) / (tot_uni + 10.0)) for t in s) / max(len(s), 1) for s in seqs])

    def _bi_surp(seqs):
        return np.array([
            sum(-math.log((bi[(a, b)] + 0.1) / (tot_bi + 10.0)) for a, b in zip(s, s[1:])) / max(len(s) - 1, 1)
            if len(s) >= 2 else sum(-math.log((uni[t] + 0.1) / (tot_uni + 10.0)) for t in s) / max(len(s), 1)
            for s in seqs
        ])

    s_oov = np.array([sum(1 for t in s if uni[t] == 0) / max(len(s), 1) for s in eval_seqs])
    tr_uni, te_uni = _uni_surp(train), _uni_surp(eval_seqs)
    tr_bi, te_bi = _bi_surp(train), _bi_surp(eval_seqs)

    # Vectorisation unigram + bigram (fit UNIQUEMENT sur `train` de ce dataset !)
    vec = CountVectorizer(token_pattern=r"\S+", ngram_range=(1, 2), max_features=200)
    X_tr = np.log1p(vec.fit_transform([" ".join(s) for s in train]).toarray().astype(float))
    X_te = np.log1p(vec.transform([" ".join(s) for s in eval_seqs]).toarray().astype(float))

    keep = X_tr.std(axis=0) > 1e-4
    if np.any(keep):
        scaler = RobustScaler(quantile_range=(20.0, 80.0)).fit(X_tr[:, keep])
        scaler.scale_ = np.maximum(scaler.scale_, np.maximum(X_tr[:, keep].std(axis=0), 0.1))
        Xs_tr = np.clip(scaler.transform(X_tr[:, keep]), -12.0, 12.0)
        Xs_te = np.clip(scaler.transform(X_te[:, keep]), -12.0, 12.0)

        maha = LedoitWolf(store_precision=True).fit(Xs_tr)
        mr_tr = np.sqrt(np.maximum(maha.mahalanobis(Xs_tr), 0.0))
        mr_te = np.sqrt(np.maximum(maha.mahalanobis(Xs_te), 0.0))
        m_z = np.maximum(0.0, (mr_te - float(np.median(mr_tr))) / max(float(np.std(mr_tr)), 0.1))

        n_nb = max(2, min(10, len(Xs_tr) - 1))
        lof = LocalOutlierFactor(n_neighbors=n_nb, novelty=True).fit(Xs_tr)
        lr_tr = -(lof.negative_outlier_factor_ - lof.offset_)
        lr_te = -lof.decision_function(Xs_te)
        l_z = np.maximum(0.0, (lr_te - float(np.median(lr_tr))) / max(float(np.std(lr_tr)), 0.1))

        ifo = IsolationForest(n_estimators=120, max_samples=min(256, len(Xs_tr)), random_state=42).fit(Xs_tr)
        ir_tr = -ifo.score_samples(Xs_tr)
        ir_te = -ifo.score_samples(Xs_te)
        i_z = np.maximum(0.0, (ir_te - float(np.median(ir_tr))) / max(float(np.std(ir_tr)), 0.02))
    else:
        m_z = np.zeros(len(eval_seqs))
        l_z = np.zeros(len(eval_seqs))
        i_z = np.zeros(len(eval_seqs))

    bi_z = np.maximum(0.0, (te_bi - float(np.median(tr_bi))) / max(float(np.std(tr_bi)), 0.1))
    # Consensus `log1p` (exactement le même principe validé sur CERT r4.2 !)
    hyb = 0.40 * np.log1p(bi_z / 2.0) + 0.35 * np.log1p(m_z / 2.0) + 0.25 * np.log1p(l_z / 2.0)

    candidates = {
        "hasard (témoin)": rng.random(len(eval_seqs)),
        "jamais vu (OOV)": s_oov,
        "unigramme surprise": te_uni,
        "bigrammes Markov": te_bi,
        "Mahalanobis (LedoitWolf)": m_z,
        "LOF (novelty=True)": l_z,
        "IsolationForest": i_z,
        "HYBRIDE log1p (Markov+Maha+LOF)": hyb,
    }

    metrics = {}
    print(f"\n=== {name} (train={len(train)}, norm={len(test_norm)}, abn={len(test_abn)}) — {time.time() - t0:.1f}s ===")
    print(f"  {'Méthode':34s} {'AUC':>6s} {'PR-AUC':>7s} {'TPR@1%':>7s} {'TPR@5%':>7s}")
    for mname, arr in candidates.items():
        s_j = arr + rng.random(len(arr)) * 1e-9
        neg, pos = s_j[y_true == 0], s_j[y_true == 1]
        t1, t5 = float(np.quantile(neg, 0.99)), float(np.quantile(neg, 0.95))
        row = {
            "roc_auc": round(float(roc_auc_score(y_true, s_j)), 4),
            "pr_auc": round(float(average_precision_score(y_true, s_j)), 4),
            "tpr@1%fpr": round(float(np.mean(pos > t1)), 4),
            "tpr@5%fpr": round(float(np.mean(pos > t5)), 4),
        }
        metrics[mname] = row
        print(f"  {mname:34s} {row['roc_auc']:6.3f} {row['pr_auc']:7.4f} {row['tpr@1%fpr']:7.1%} {row['tpr@5%fpr']:7.1%}")
    return {
        "n_train": len(train),
        "n_test_norm": len(test_norm),
        "n_test_abn": len(test_abn),
        "metrics": metrics,
    }


def _find_awsctd_files(sub: str) -> list[Path]:
    d = DATA / "awsctd"
    hits = sorted(p for p in d.rglob("*") if p.is_file() and sub in p.name and not p.name.endswith(".tar.gz"))
    return hits


def main() -> int:
    results = {}

    # 1. Hadoop
    results["Hadoop"] = _eval_seq_dataset(
        "Hadoop (pannes réelles : disk/machine/network)",
        _read_seq_file(DATA / "hadoop" / "hadoop_train"),
        _read_seq_file(DATA / "hadoop" / "hadoop_test_normal"),
        _read_seq_file(DATA / "hadoop" / "hadoop_test_abnormal"),
    )

    # 2. OpenStack
    results["OpenStack"] = _eval_seq_dataset(
        "OpenStack (anomalies cloud/VM)",
        _read_seq_file(DATA / "openstack" / "openstack_train"),
        _read_seq_file(DATA / "openstack" / "openstack_test_normal"),
        _read_seq_file(DATA / "openstack" / "openstack_test_abnormal"),
    )

    # 3. BGL
    results["BGL"] = _eval_seq_dataset(
        "BGL (supercalculateur Blue Gene/L)",
        _read_seq_file(DATA / "bgl" / "bgl_train"),
        _read_seq_file(DATA / "bgl" / "bgl_test_normal"),
        _read_seq_file(DATA / "bgl" / "bgl_test_abnormal"),
    )

    # 4. AWSCTD
    aws_norm = _find_awsctd_files("awsctd_test_normal")
    aws_abn = _find_awsctd_files("awsctd_test_abnormal")
    if aws_norm and aws_abn:
        results["AWSCTD"] = _eval_seq_dataset(
            "AWSCTD (traces API malware vs sain)",
            _read_seq_file(DATA / "awsctd" / "awsctd_train"),
            _read_seq_file(aws_norm[0], max_rows=3000),
            _read_seq_file(aws_abn[0], max_rows=3000),
        )

    OUT_JSON.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nRésultats enregistrés : {OUT_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
