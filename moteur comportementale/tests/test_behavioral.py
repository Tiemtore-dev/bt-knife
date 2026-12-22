"""Tests fonctionnels, d'isolation par entité et de sécurité pour le moteur comportemental."""
from __future__ import annotations

import hmac
import math
import os
import stat
import sys
import zipfile
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from baseline_engine import BehavioralBaselineEngine, EntityBaseline, correlate_incidents, summarize_day
from download_datasets import safe_download, safe_unzip
from ml_engine import PerEntityMLEngine
from parseur import MAX_LINE_LEN, Parseur


def _make_user_events(user: str, host: str, start_ts: float, days: int, hour: int = 9, proc: str = "outlook", dur: float = 600.0):
    rng = np.random.default_rng(abs(hash((user, host, hour))) % (2**32))
    evs = []
    for d in range(days):
        n_ev = int(rng.integers(4, 8))
        for k in range(n_ev):
            h_jitter = int(rng.integers(0, 2))
            evs.append({
                "ts": start_ts + d * 86400 + (hour + h_jitter) * 3600 + k * int(rng.integers(300, 700)),
                "format": "test",
                "user": user,
                "host": host,
                "src_ip": "10.0.0.1",
                "auth_type": "kerberos",
                "process": proc,
                "action": "logon",
                "outcome": 1,
                "duration": float(max(60.0, dur * rng.lognormal(0.0, 0.2))),
            })
    return evs


def test_parseur_formats_and_duration_pairing():
    p = Parseur(annee=2026)
    lines = [
        "Mar  1 09:00:00 srv1 sshd[1234]: Accepted publickey for ALICE from 10.0.0.2 port 5000 ssh2",
        "Mar  1 09:10:00 srv1 sshd[1234]: pam_unix(sshd:session): session closed for user ALICE",
        "Mar  1 09:11:00 srv1 sshd[1235]: Failed password for bob from 10.0.0.9 port 5001 ssh2",
        "10,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "ts=2026-03-01T10:00:00Z user=carol host=pc3 outcome=fail action=logon",
        '{"EventTime":"2026-03-01 11:00:00","EventID":4624,"Hostname":"WS1.corp.local","TargetUserName":"CORP\\\\Dave","Image":"C:\\\\Windows\\\\System32\\\\cmd.exe"}',
        "x" * (MAX_LINE_LEN + 100),  # rejeté pour longueur
        "totally malformed line without structure",
    ]
    parsed = [p.ligne(l) for l in lines]
    evs = [e for e in parsed if e is not None]
    assert len(evs) == 6
    assert evs[0]["user"] == "alice" and evs[0]["host"] == "srv1" and evs[0]["outcome"] == 1
    assert evs[1]["duration"] == pytest.approx(600.0)
    assert evs[2]["user"] == "bob" and evs[2]["outcome"] == 0
    assert evs[3]["format"] == "lanl" and evs[3]["user"] == "u1" and evs[3]["host"] == "c2"
    assert evs[4]["format"] == "kv" and evs[4]["outcome"] == 0
    assert evs[5]["format"] == "windows_json" and evs[5]["user"] == "dave" and evs[5]["host"] == "ws1" and evs[5]["process"] == "cmd.exe"
    assert p.stats["rejets_trop_longs"] == 1


def test_parseur_pseudonymization_hmac():
    key = b"unit-test-secret-key"
    p = Parseur(annee=2026, pseudo_key=key)
    ev = p.ligne("Mar  1 09:00:00 srv1 sshd[10]: Accepted publickey for alice from 10.0.0.2 port 5000 ssh2")
    assert ev is not None
    assert "alice" not in ev["user"] and ev["user"].startswith("u_")
    assert "srv1" not in ev["host"] and ev["host"].startswith("h_")
    assert "10.0.0.2" not in ev["src_ip"] and ev["src_ip"].startswith("ip_")


def test_baseline_per_entity_isolation_and_persistence(tmp_path: Path):
    base_ts = 1772323200.0  # 2026-03-01 00:00:00 UTC
    evs = []
    evs += _make_user_events("alice", "pc_a", base_ts, days=20, hour=9, proc="excel", dur=600)
    evs += _make_user_events("bob", "pc_b", base_ts, days=20, hour=15, proc="git", dur=1200)
    # Jour 20 : alice fait une anomalie (nuit, pc_b, powershell), bob reste parfaitement normal
    for k in range(5):
        evs.append({
            "ts": base_ts + 20 * 86400 + 2 * 3600 + k * 60,
            "format": "test",
            "user": "alice",
            "host": "pc_b",
            "src_ip": "10.9.9.9",
            "auth_type": "ntlm",
            "process": "powershell",
            "action": "logon",
            "outcome": 0,
            "duration": 9000.0,
        })
    evs += _make_user_events("bob", "pc_b", base_ts + 20 * 86400, days=1, hour=15, proc="git", dur=1200)

    eng = BehavioralBaselineEngine(include_pairs=True, include_transitions=True)
    res = eng.fit_and_score(evs, train_days=20)

    assert "user:alice" in eng.entities and "user:bob" in eng.entities
    assert eng.entities["user:alice"] is not eng.entities["user:bob"]
    # Isolation : bob ne doit pas contenir pc_a ni powershell
    assert "pc_a" not in eng.entities["user:bob"].cat_counts.get("host", {})
    assert "powershell" not in eng.entities["user:bob"].cat_counts.get("process", {})

    sc_alice = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "alice" and s["jour"] == 20)
    sc_bob = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "bob" and s["jour"] == 20)
    assert sc_alice["score"] > sc_bob["score"] + 2.0
    assert sc_alice["nouveaute"] > 0
    assert eng.entities["user:alice"].quarantine.get("20") is not None
    assert eng.entities["user:bob"].quarantine == {}

    # Sauvegarde JSON atomique 0600 (sans pickle)
    state_file = tmp_path / "baseline_state.json"
    eng.save(state_file)
    mode = stat.S_IMODE(os.stat(state_file).st_mode)
    assert mode == 0o600
    reloaded = BehavioralBaselineEngine.load(state_file)
    assert set(reloaded.entities) == set(eng.entities)
    assert reloaded.entities["user:alice"].days_observed == eng.entities["user:alice"].days_observed


def test_baseline_cross_field_pair_inversion():
    base_ts = 1772323200.0
    evs = []
    # Pendant 20 jours : pc1 uniquement le matin (9h), pc2 uniquement l'après-midi (15h)
    evs += _make_user_events("alice", "pc1", base_ts, days=20, hour=9, proc="excel", dur=600)
    evs += _make_user_events("alice", "pc2", base_ts, days=20, hour=15, proc="excel", dur=600)
    # Jour 20 : journée normale
    evs += _make_user_events("alice", "pc1", base_ts + 20 * 86400, days=1, hour=9, proc="excel", dur=600)
    evs += _make_user_events("alice", "pc2", base_ts + 20 * 86400, days=1, hour=15, proc="excel", dur=600)
    # Jour 21 : inversion ! pc1 l'après-midi ET pc2 le matin (mêmes heures & machines individuellement !)
    evs += _make_user_events("alice", "pc1", base_ts + 21 * 86400, days=1, hour=15, proc="excel", dur=600)
    evs += _make_user_events("alice", "pc2", base_ts + 21 * 86400, days=1, hour=9, proc="excel", dur=600)

    eng = BehavioralBaselineEngine(include_pairs=True, include_transitions=True)
    res = eng.fit_and_score(evs, train_days=20)
    d20 = next(s for s in res["scores"] if s["type"] == "user" and s["jour"] == 20)
    d21 = next(s for s in res["scores"] if s["type"] == "user" and s["jour"] == 21)
    assert d21["signaux"]["pair:host×bucket"] > d20["signaux"]["pair:host×bucket"] + 2.0
    assert d21["score"] > d20["score"] + 1.5


def test_correlate_incidents_with_sigma():
    alerts = [
        {"type": "user", "entite": "alice", "jour": 10, "priorite": 1.2, "raisons": ["heure inhabituelle"], "maturite": "mature"},
        {"type": "host", "entite": "srv1", "jour": 10, "priorite": 0.9, "raisons": ["user nouveau : alice"], "maturite": "mature"},
        {"type": "user", "entite": "bob", "jour": 10, "priorite": 1.1, "raisons": ["volume"], "maturite": "mature"},
    ]
    liens = {("host", "srv1", 10): {"alice"}}
    sigma_hits = [
        {"user": "alice", "host": "srv1", "jour": 10, "rule_title": "Suspicious PowerShell", "level": "high"},
        {"user": "charlie", "host": "srv9", "jour": 10, "rule_title": "Mimikatz", "level": "critical"},
    ]
    inc = correlate_incidents(alerts, liens, sigma_hits=sigma_hits)
    sources = {i["user"]: i["source"] for i in inc}
    assert sources["alice"] == "corroborated"
    assert sources["bob"] == "unknown_only"
    assert sources["charlie"] == "known_only"
    # L'incident corroboré doit être classé en premier
    assert inc[0]["user"] == "alice"


@pytest.mark.parametrize("method", ["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"])
def test_per_entity_ml_engine_modes_and_isolation(method: str, tmp_path: Path):
    base_ts = 1772323200.0
    evs = []
    # Alice : 20 jours (ML actif), Charlie : 6 jours (cold-start -> fallback baseline)
    evs += _make_user_events("alice", "pc_a", base_ts, days=20, hour=9, proc="excel", dur=600)
    evs += _make_user_events("bob", "pc_b", base_ts, days=20, hour=14, proc="git", dur=1200)
    evs += _make_user_events("charlie", "pc_c", base_ts + 14 * 86400, days=6, hour=11, proc="word", dur=500)
    # Test jour 20 : alice anomale, bob normal, charlie normal (cold-start)
    for k in range(5):
        evs.append({
            "ts": base_ts + 20 * 86400 + 3 * 3600 + k * 60,
            "format": "test",
            "user": "alice",
            "host": "pc_b",
            "src_ip": "10.9.9.9",
            "auth_type": "ntlm",
            "process": "powershell",
            "action": "logon",
            "outcome": 0,
            "duration": 15000.0,
        })
    evs += _make_user_events("bob", "pc_b", base_ts + 20 * 86400, days=1, hour=14, proc="git", dur=1200)
    evs += _make_user_events("charlie", "pc_c", base_ts + 20 * 86400, days=1, hour=11, proc="word", dur=500)

    meng = PerEntityMLEngine(method=method, min_ml_days=12)
    res = meng.fit_and_score(evs, train_days=20)
    assert meng.ml_models["user:alice"].is_ml_active is True
    assert meng.ml_models["user:bob"].is_ml_active is True
    assert meng.ml_models["user:charlie"].is_ml_active is False  # cold-start fallback

    sc_a = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "alice" and s["jour"] == 20)
    sc_b = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "bob" and s["jour"] == 20)
    sc_c = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "charlie" and s["jour"] == 20)
    assert sc_a["score"] > sc_b["score"]
    assert sc_c["ml_active"] is False

    if method == "hybrid":
        out = tmp_path / "ml_state.json"
        meng.save(out)
        assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
        loaded = PerEntityMLEngine.load(out)
        assert loaded.ml_models["user:alice"].is_ml_active is True
        assert loaded.ml_models["user:charlie"].is_ml_active is False


def test_per_entity_ml_zero_variance_fallback():
    """Un compte de service parfaitement déterministe (variance 0) retombe proprement sur la baseline."""
    base_ts = 1772323200.0
    evs = [
        {
            "ts": base_ts + d * 86400 + 9 * 3600,
            "format": "test",
            "user": "svc_cron",
            "host": "srv1",
            "src_ip": "10.0.0.5",
            "auth_type": "kerberos",
            "process": "cron",
            "action": "logon",
            "outcome": 1,
            "duration": 60.0,
        }
        for d in range(20)
    ]
    evs.append({
        "ts": base_ts + 20 * 86400 + 3 * 3600,
        "format": "test",
        "user": "svc_cron",
        "host": "srv9",
        "src_ip": "10.9.9.9",
        "auth_type": "ntlm",
        "process": "powershell",
        "action": "logon",
        "outcome": 0,
        "duration": 3600.0,
    })
    meng = PerEntityMLEngine(method="hybrid", min_ml_days=12)
    res = meng.fit_and_score(evs, train_days=20)
    assert meng.ml_models["user:svc_cron"].is_ml_active is False
    sc = next(s for s in res["scores"] if s["type"] == "user" and s["entite"] == "svc_cron")
    assert sc["ml_active"] is False
    assert sc["score"] > 5.0
    assert sc["nouveaute"] > 0.0


def test_security_guards_download_and_zipslip(tmp_path: Path):
    from cli import _csv_cell

    with pytest.raises(ValueError, match="HTTPS"):
        safe_download("http://example.com/file.log", tmp_path / "file.log")
    zpath = tmp_path / "evil.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../escape.txt", "pwned")
    with pytest.raises(RuntimeError, match="Zip slip"):
        safe_unzip(zpath, tmp_path / "extract")
    assert not (tmp_path / "escape.txt").exists()

    # Lien symbolique dans une archive zip
    zlink = tmp_path / "link.zip"
    with zipfile.ZipFile(zlink, "w") as zf:
        zi = zipfile.ZipInfo("sym")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(RuntimeError, match="Lien symbolique"):
        safe_unzip(zlink, tmp_path / "extract_link")

    # Neutralisation d'injection de formule CSV (CWE-1236)
    assert _csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert _csv_cell("+1+1").startswith("'")
    assert _csv_cell("alice") == "alice"


def test_conformal_pvalues_soft_tail_and_rba():
    from conformal_rba import (
        RBAConfig,
        accumulate_rba_series,
        combine_conformal_pvalues,
        conformal_pvalues,
        soc_metrics,
        soft_conformal_score,
    )

    cal = np.linspace(0.0, 1.0, 30)
    # Deux anomalies très différentes dans la queue extrême
    test = np.array([0.2, 2.0, 10.0])
    p = conformal_pvalues(cal, test)
    assert p[0] > 0.7
    # p-value discrète crée un ex-æquo (1/31) pour 2.0 et 10.0
    assert p[1] == pytest.approx(p[2]) == pytest.approx(1.0 / 31.0)
    # soft_conformal_score préserve l'ordre strict de la queue !
    sc = soft_conformal_score(test, cal)
    assert sc[2] > sc[1] > sc[0]

    # Combinaison Fisher vs min
    p_comb = combine_conformal_pvalues([np.array([0.05]), np.array([0.05])], mode="fisher")
    assert p_comb[0] > 10.0

    # RBA décroît sur les jours sans incident et cumule deux signaux rapprochés + Sigma
    days = [1, 2, 3, 10]
    beh = np.array([2.0, 2.0, 0.0, 0.0])
    sig = np.array([0.0, 5.0, 0.0, 0.0])
    r = accumulate_rba_series(days, beh, sigma_points=sig, cfg=RBAConfig(decay=0.5))
    assert r[1] > r[0]  # cumul jour 2 (+ Sigma)
    assert r[2] == pytest.approx(r[1] * 0.5)
    assert r[3] < 0.1  # décroissance après 7 jours calmes

    # Métriques SOC : insider détecté dès le 2e jour (MTTD = 1.0)
    u = np.array(["u1", "u1", "u2", "u2", "u3", "u3"])
    d = np.array([10, 11, 10, 11, 10, 11])
    y = np.array([1, 1, 0, 0, 0, 0])
    s = np.array([0.1, 0.9, 0.5, 0.2, 0.4, 0.3])
    m = soc_metrics(u, d, y, s, k_list=(1,))
    assert m["ins_rec@1/j"] == 1.0
    assert m["mttd_med@1/j"] == 1.0
    assert m["prec@1/j"] == pytest.approx(0.5)
