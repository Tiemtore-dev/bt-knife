"""CLI opérationnelle unifiée pour le moteur comportemental (bt-knife).

Exemples :
  # Baseline par utilisateur/machine (Phase 1)
  python3 cli.py data/loghub/Linux_2k.log --mode baseline --jours 15 --annee 2025 --out out_linux

  # Évolution ML par utilisateur/machine (Phase 2)
  python3 cli.py data/loghub/Linux_2k.log --mode ml --ml-method mahalanobis --jours 15 --annee 2025 --out out_ml

  # Corrélation avec des alertes Sigma (JSONL) et pseudonymisation HMAC
  BTK_PSEUDO_KEY="cle-locale" python3 cli.py auth.log --mode ml --sigma-hits sigma.jsonl --out out_prod
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path

from baseline_engine import BehavioralBaselineEngine, correlate_incidents
from ml_engine import PerEntityMLEngine
from parseur import Parseur


def _csv_cell(val) -> str:
    """Protège contre l'injection de formule CSV (CWE-1236) lors de l'ouverture dans un tableur."""
    s = str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _load_sigma_hits(path: str | None) -> list[dict]:
    if not path:
        return []
    hits = []
    with Path(path).open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    hits.append(obj)
            except json.JSONDecodeError:
                continue
    return hits


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Moteur comportemental par utilisateur/machine (bt-knife)")
    ap.add_argument("logs", nargs="+", help="Fichiers de journaux (syslog, SSH, Apache, Windows JSON, LANL, CSV, KV)")
    ap.add_argument("--mode", choices=("baseline", "ml"), default="baseline", help="Phase 1 (baseline) ou Phase 2 (ML par entité)")
    ap.add_argument("--ml-method", choices=("mahalanobis", "iforest", "lof", "ocsvm", "hybrid"), default="mahalanobis")
    ap.add_argument("--jours", type=int, default=30, help="Nombre de jours d'apprentissage initial")
    ap.add_argument("--min-ml-days", type=int, default=12, help="Jours minimums par entité avant activation du ML")
    ap.add_argument("--annee", type=int, default=None, help="Année de référence pour les logs syslog sans année")
    ap.add_argument("--sigma-hits", default=None, help="Fichier JSONL d'alertes Sigma à corréler")
    ap.add_argument("--out", default="out_comportemental", help="Dossier de sortie")
    ap.add_argument("--pseudo-env", default="BTK_PSEUDO_KEY", help="Variable d'environnement contenant la clé HMAC de pseudonymisation")
    args = ap.parse_args(argv)

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    pseudo_raw = os.environ.get(args.pseudo_env)
    pseudo_key = pseudo_raw.encode("utf-8") if pseudo_raw else None

    parser = Parseur(annee=args.annee, pseudo_key=pseudo_key)
    rejets_path = out_dir / "rejets.log"
    evs: list[dict] = []
    with rejets_path.open("w", encoding="utf-8") as rej:
        for lp in args.logs:
            evs.extend(parser.fichier(lp, rej))
    if not evs:
        print(f"Aucun événement reconnu (voir {rejets_path})", file=sys.stderr)
        return 1
    evs.sort(key=lambda e: e["ts"])

    if args.mode == "baseline":
        eng = BehavioralBaselineEngine(include_pairs=True, include_transitions=True)
        res = eng.fit_and_score(evs, train_days=args.jours)
        eng.save(out_dir / "baseline_state.json")
        t0 = eng.t0
        summary_meta = {
            "mode": "baseline",
            "entities": len(eng.entities),
            "events": len(evs),
            "rejected": int(parser.stats["rejets"]),
            "fields": res["fields"],
        }
    else:
        eng = PerEntityMLEngine(method=args.ml_method, min_ml_days=args.min_ml_days)
        res = eng.fit_and_score(evs, train_days=args.jours)
        eng.baseline.save(out_dir / "baseline_state.json")
        eng.save(out_dir / "ml_state.json")
        t0 = eng.baseline.t0
        summary_meta = {
            "mode": f"ml:{args.ml_method}",
            "entities": res["total_entities"],
            "ml_active_entities": res["ml_active_count"],
            "events": len(evs),
            "rejected": int(parser.stats["rejets"]),
            "fields": res["fields"],
        }

    scores = sorted(res["scores"], key=lambda s: -s.get("priorite", 0.0))
    (out_dir / "summary.json").write_text(json.dumps(summary_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    with (out_dir / "alertes.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["type", "entite", "jour", "priorite", "score", "nouveaute", "maturite", "ml_active", "raisons"])
        for s in scores[:500]:
            w.writerow([
                _csv_cell(s["type"]),
                _csv_cell(s["entite"]),
                s["jour"],
                round(float(s.get("priorite", 0.0)), 3),
                round(float(s.get("score", 0.0)), 3),
                round(float(s.get("nouveaute", 0.0)), 3),
                _csv_cell(s.get("maturite", "")),
                bool(s.get("ml_active", False)),
                _csv_cell(" | ".join(s.get("raisons", []))),
            ])

    top = scores[: max(20, 3 * len({s["jour"] for s in scores}))] if scores else []
    sigma_hits = _load_sigma_hits(args.sigma_hits)
    incidents = correlate_incidents(top, res["liens"], sigma_hits=sigma_hits, t0=t0)
    with (out_dir / "incidents.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source", "jour", "utilisateur", "machines", "priorite", "sigma_rules", "raisons"])
        for inc in incidents:
            w.writerow([
                _csv_cell(inc["source"]),
                inc["jour"],
                _csv_cell(inc["user"]),
                _csv_cell(" ".join(inc["machines"])),
                round(float(inc["priorite"]), 3),
                _csv_cell(" | ".join(inc["sigma_rules"])),
                _csv_cell(" | ".join(inc["raisons"])),
            ])

    print(
        f"OK [{summary_meta['mode']}] : {len(evs)} événements, {parser.stats['rejets']} rejets, "
        f"{summary_meta['entities']} entités, {len(scores)} scores, {len(incidents)} incidents → {out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
