"""
modules/behavioral_analyzer.py — Analyse comportementale par entité (UEBA) + RBA couplée à Sigma.
═══════════════════════════════════════════════════════════════════════════════════════════════
Intègre `moteur comportementale/` (`Parseur`, `BehavioralBaselineEngine`, `PerEntityMLEngine`,
`correlate_incidents`, `accumulate_rba_series`) avec le moteur Rust `sigma_rs` (filtré par
`logsource`) pour détecter et corroborer menaces connues (Sigma) et inconnues (comportement).
"""

from __future__ import annotations

import os
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import numpy as np

from config import BASE_DIR
from core.logger import log

_BEHAVIORAL_DIR = BASE_DIR.parent / "moteur comportementale"


def _ensure_behavioral_imports():
    path_str = str(_BEHAVIORAL_DIR.resolve())
    if path_str not in sys.path:
        sys.path.insert(0, path_str)
    from baseline_engine import BehavioralBaselineEngine, correlate_incidents
    from conformal_rba import RBAConfig, accumulate_rba_series
    from ml_engine import PerEntityMLEngine
    from parseur import Parseur

    return Parseur, BehavioralBaselineEngine, PerEntityMLEngine, correlate_incidents, RBAConfig, accumulate_rba_series


def _risk_level_from_priority(top_priority: float, corroborated_count: int) -> tuple[str, float]:
    """Convertit la priorité d'incident maximale en niveau de risque bt-knife standard."""
    if corroborated_count > 0 and top_priority >= 1.0:
        return "CRITICAL", round(min(1.0, 0.85 + 0.15 * min(top_priority, 3.0) / 3.0), 3)
    if top_priority >= 1.5 or corroborated_count > 0:
        return "HIGH", round(min(0.89, 0.65 + 0.24 * min(top_priority, 3.0) / 3.0), 3)
    if top_priority >= 1.0:
        return "MEDIUM", round(min(0.64, 0.35 + 0.29 * min(top_priority, 2.0) / 2.0), 3)
    if top_priority >= 0.5:
        return "LOW", round(min(0.34, 0.15 + 0.19 * top_priority), 3)
    return "CLEAN", round(max(0.0, min(0.14, top_priority * 0.25)), 3)


def analyze_behavioral_log(
    filepath: str,
    mode: Literal["baseline", "ml"] = "ml",
    ml_method: Literal["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"] = "hybrid",
    train_days: int = 30,
    year: Optional[int] = None,
    run_sigma: bool = True,
    max_lines: int = 200_000,
    max_sigma_lines: int = 20_000,
    rba_decay: float = 0.55,
    sigma_engine: Any = None,
    display_name: Optional[str] = None,
    pseudonymize: bool = False,
) -> dict[str, Any]:
    """
    Analyse un fichier de log avec un modèle **strictement personnel par utilisateur/machine**,
    couplé aux détections Sigma (`sigma_rs` filtré par `logsource`) et au scoring cumulatif RBA.
    """
    start_time = time.time()
    path = Path(filepath)
    if not path.is_file():
        return {"error": f"Fichier introuvable : {filepath}"}

    if not _BEHAVIORAL_DIR.is_dir():
        return {"error": f"Module comportemental introuvable : {_BEHAVIORAL_DIR}"}

    (
        Parseur,
        BehavioralBaselineEngine,
        PerEntityMLEngine,
        correlate_incidents,
        RBAConfig,
        accumulate_rba_series,
    ) = _ensure_behavioral_imports()

    pseudo_key: Optional[bytes] = None
    if pseudonymize:
        env_key = os.getenv("BTK_PSEUDO_KEY", "")
        if env_key:
            pseudo_key = env_key.encode("utf-8")

    parser = Parseur(annee=year, pseudo_key=pseudo_key)
    events: list[dict[str, Any]] = []
    sigma_hits: list[dict[str, Any]] = []
    lines_read = 0
    sigma_lines_scanned = 0
    rejected_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if lines_read >= max_lines:
                break
            if not line.strip():
                continue
            lines_read += 1
            ev = parser.ligne(line)
            if ev is not None:
                events.append(ev)
            else:
                rejected_lines += 1

            # Couplage direct ligne à ligne avec sigma_rs (filtrage logsource actif)
            if run_sigma and sigma_engine is not None and sigma_lines_scanned < max_sigma_lines and getattr(sigma_engine, "rules", None):
                sigma_lines_scanned += 1
                matches = sigma_engine.scan_line(line)
                if matches:
                    ts_val = ev["ts"] if ev is not None else None
                    user_val = ev.get("user", "") if ev is not None else ""
                    host_val = ev.get("host", "") if ev is not None else ""
                    for m in matches[:5]:
                        sigma_hits.append(
                            {
                                "ts": ts_val,
                                "user": user_val,
                                "host": host_val,
                                "rule_title": str(m.get("rule", "sigma_rule")),
                                "level": str(m.get("level", "medium")).lower(),
                                "id": str(m.get("id", "")),
                            }
                        )

    if not events:
        return {
            "error": "Aucun événement reconnu par le parseur comportemental",
            "lines_read": lines_read,
            "rejected_lines": rejected_lines,
            "sigma_hits_total": len(sigma_hits),
        }

    events.sort(key=lambda e: e["ts"])
    t0 = int(events[0]["ts"] // 86400 * 86400)
    span_days = int((events[-1]["ts"] - t0) // 86400) + 1

    # Ajustement automatique si le log est plus court que `train_days` (pour ne pas produire 0 score)
    effective_train_days = train_days
    auto_adjusted_train_days = False
    if span_days <= train_days and span_days >= 2:
        effective_train_days = max(1, span_days // 2)
        auto_adjusted_train_days = True

    if mode == "baseline":
        eng = BehavioralBaselineEngine(include_pairs=True, include_transitions=True)
        res = eng.fit_and_score(events, train_days=effective_train_days, allow_cold_start=True)
        total_entities = len(eng.entities)
        ml_active_entities = 0
    else:
        eng = PerEntityMLEngine(method=ml_method, min_ml_days=12)
        res = eng.fit_and_score(events, train_days=effective_train_days)
        total_entities = int(res.get("total_entities", 0))
        ml_active_entities = int(res.get("ml_active_count", 0))

    scores: list[dict[str, Any]] = list(res.get("scores", []))

    # Normaliser les hits Sigma avec leur index `jour`
    normalized_sigma_hits: list[dict[str, Any]] = []
    sigma_pts_by_entity_day: dict[tuple[str, str, int], float] = defaultdict(float)
    for h in sigma_hits:
        ts_v = h["ts"] if h["ts"] is not None else events[0]["ts"]
        d = int((float(ts_v) - t0) // 86400)
        pts = 45.0 if h["level"] in ("high", "critical") else 20.0
        item = {
            "jour": d,
            "user": str(h["user"]).lower(),
            "host": str(h["host"]).lower(),
            "rule_title": h["rule_title"],
            "level": h["level"],
            "id": h["id"],
        }
        normalized_sigma_hits.append(item)
        if item["user"]:
            sigma_pts_by_entity_day[("user", item["user"], d)] = max(
                sigma_pts_by_entity_day[("user", item["user"], d)], pts
            )
        if item["host"]:
            sigma_pts_by_entity_day[("host", item["host"], d)] = max(
                sigma_pts_by_entity_day[("host", item["host"], d)], pts
            )

    # Accumulation RBA décroissante par entité (comportement + Sigma + bonus de corroboration)
    by_entity: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for s in scores:
        by_entity[(s["type"], s["entite"])].append(s)

    cfg = RBAConfig(decay=rba_decay)
    for (etype, eid), items in by_entity.items():
        items.sort(key=lambda x: x["jour"])
        days_arr = [int(x["jour"]) for x in items]
        beh_pts = np.array([max(0.0, float(x.get("score", 0.0)) - 1.0) * 35.0 for x in items], dtype=float)
        sig_pts = np.zeros(len(items), dtype=float)
        for i, it in enumerate(items):
            raw_sig = sigma_pts_by_entity_day.get((etype, eid, int(it["jour"])), 0.0)
            corrob = 55.0 if (raw_sig > 0.0 and float(it.get("score", 0.0)) > 1.35) else 0.0
            sig_pts[i] = raw_sig + corrob
        rba_vals = accumulate_rba_series(days_arr, beh_pts, sigma_points=sig_pts, cfg=cfg)
        for it, rv in zip(items, rba_vals):
            it["rba_score"] = round(float(rv), 2)

    scores.sort(key=lambda s: (-(s.get("rba_score", 0.0)), -(s.get("priorite", 0.0))))
    top_alerts = scores[:50]
    top_for_inc = scores[: max(20, 3 * max(1, len({s["jour"] for s in scores})))] if scores else []
    incidents = correlate_incidents(top_for_inc, res.get("liens", {}), sigma_hits=normalized_sigma_hits, t0=t0)

    source_counts = {"corroborated": 0, "unknown_only": 0, "known_only": 0}
    for inc in incidents:
        src = inc.get("source", "unknown_only")
        if src in source_counts:
            source_counts[src] += 1

    top_prio = float(incidents[0]["priorite"]) if incidents else (float(top_alerts[0].get("priorite", 0.0)) if top_alerts else 0.0)
    risk_level, risk_score = _risk_level_from_priority(top_prio, source_counts["corroborated"])

    duration_ms = int((time.time() - start_time) * 1000)
    log.info(
        "UEBA+Sigma : %d evs, %d entités, %d hits Sigma, %d incidents (%d corroborés) en %d ms",
        len(events), total_entities, len(normalized_sigma_hits), len(incidents), source_counts["corroborated"], duration_ms,
    )

    return {
        "meta": {
            "tool": "bt-knife",
            "engine": f"behavioral:{mode}" + (f":{ml_method}" if mode == "ml" else ""),
            "version": "1.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "scan_duration_ms": duration_ms,
        },
        "target": {
            "type": "behavioral_log",
            "value": display_name or str(path),
            "size_bytes": path.stat().st_size,
        },
        "summary": {
            "lines_read": lines_read,
            "events_parsed": len(events),
            "rejected_lines": rejected_lines,
            "span_days": span_days,
            "train_days_requested": train_days,
            "train_days_effective": effective_train_days,
            "train_days_auto_adjusted": auto_adjusted_train_days,
            "entities_total": total_entities,
            "ml_active_entities": ml_active_entities,
            "scored_entity_days": len(scores),
            "flagged_profiles": res.get("flagged", {}),
            "sigma_lines_scanned": sigma_lines_scanned,
            "sigma_hits_total": len(normalized_sigma_hits),
            "incidents_total": len(incidents),
            "incidents_by_source": source_counts,
        },
        "fields": res.get("fields", {}),
        "risk": {
            "level": risk_level,
            "score": risk_score,
            "factors": [
                f"{source_counts['corroborated']} incident(s) corroboré(s) Sigma + Comportement",
                f"{source_counts['unknown_only']} anomalie(s) comportementale(s) seule(s)",
                f"{source_counts['known_only']} alerte(s) Sigma seule(s)",
            ],
        },
        "top_alerts": top_alerts,
        "incidents": incidents[:100],
    }
