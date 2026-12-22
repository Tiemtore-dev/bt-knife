"""Simulateur d'entreprise multi-entités (utilisateurs + machines + IPs + processus).

Fournit :
- `APP`, `TOT`, `monde(seed)` : interface compatible avec `test_critique.py`.
- `monde_v2(seed)` : scénario étendu ajoutant explicitement :
  * des attaques de **corrélation inter-champs** (heure normale ET machine normale
    séparément, mais couple heure×machine impossible pour cet utilisateur) ;
  * des attaques de **mouvement latéral séquentiel** (nouvel enchaînement de machines) ;
  * une **dérive lente** (« grenouille ébouillantée ») ;
  * un **changement de rôle légitime** ;
  * des **comptes déjà compromis pendant l'apprentissage**.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import numpy as np

APP = 30
TOT = 60

KINDS = [
    "compte volé",
    "attaque discrète",
    "rafale d'échecs",
    "dérive lente",
]


def monde(seed: int = 30, n_users: int = 150, n_hosts: int = 60):
    """Génère `TOT` jours d'événements d'authentification d'entreprise."""
    rng = np.random.default_rng(seed)
    truth: dict[int, dict] = {}
    ev: list[tuple] = []

    for u in range(n_users):
        dept = u % 6
        dept_hosts = [m for m in range(n_hosts) if m % 6 == dept]
        n_m = int(rng.integers(2, min(5, len(dept_hosts) + 1)))
        machines = [int(x) for x in rng.choice(dept_hosts, size=n_m, replace=False)]
        h_start = int(rng.integers(7, 11))
        h_end = h_start + int(rng.integers(7, 10))
        rate = float(rng.uniform(4, 14))
        p_fail = float(rng.uniform(0.0, 0.04))
        truth[u] = {
            "dept": dept,
            "machines": machines,
            "h_start": h_start,
            "h_end": h_end,
            "rate": rate,
            "p_fail": p_fail,
        }

    # Sélectionner des victimes distinctes par type d'incident + changements de rôle
    cand = [u for u in range(n_users) if u % 15 != 0]
    chosen = rng.choice(cand, size=8 * len(KINDS) + 6, replace=False)
    plan: dict[int, tuple[str, int]] = {}
    length = {
        "compte volé": 3,
        "attaque discrète": 4,
        "rafale d'échecs": 2,
        "dérive lente": 10,
    }
    idx = 0
    for kind in KINDS:
        for _ in range(8):
            u = int(chosen[idx])
            idx += 1
            d0 = int(rng.integers(APP + 2, TOT - length[kind] - 1))
            plan[u] = (kind, d0)
    role_changes = {int(chosen[idx + i]): int(rng.integers(APP + 3, TOT - 10)) for i in range(6)}

    for d in range(TOT):
        is_weekend = (d % 7) in (5, 6)
        for u, prof in truth.items():
            # Activité normale
            n_ev = rng.poisson(prof["rate"] * (0.15 if is_weekend else 1.0))
            hosts_pool = list(prof["machines"])
            if u in role_changes and d >= role_changes[u]:
                new_dept = (prof["dept"] + 1) % 6
                hosts_pool = [m for m in range(n_hosts) if m % 6 == new_dept][:3]
            for _ in range(n_ev):
                h = int(rng.integers(prof["h_start"], min(prof["h_end"], 23)))
                t = d * 86400 + h * 3600 + int(rng.integers(0, 3600))
                m = int(rng.choice(hosts_pool))
                typ = "Kerberos" if rng.random() < 0.85 else "NTLM"
                ok = 0 if rng.random() < prof["p_fail"] else 1
                ev.append((t, f"U{u}", f"C{m}", typ, ok))

            # Incident injecté
            if u in plan:
                kind, d0 = plan[u]
                if d0 <= d < d0 + length[kind]:
                    other_hosts = [m for m in range(n_hosts) if m % 6 != prof["dept"]]
                    if kind == "compte volé":
                        # Heure de nuit, machines étrangères, NTLM
                        for m in rng.choice(other_hosts, size=4, replace=False):
                            for _ in range(3):
                                t = d * 86400 + int(rng.integers(1, 5)) * 3600 + int(rng.integers(0, 3600))
                                ev.append((t, f"U{u}", f"C{int(m)}", "NTLM", 1))
                    elif kind == "attaque discrète":
                        # Mêmes heures normales, UNE seule nouvelle machine
                        m = int(rng.choice(other_hosts))
                        for _ in range(2):
                            h = int(rng.integers(prof["h_start"], min(prof["h_end"], 23)))
                            t = d * 86400 + h * 3600 + int(rng.integers(0, 3600))
                            ev.append((t, f"U{u}", f"C{m}", "Kerberos", 1))
                    elif kind == "rafale d'échecs":
                        # Rafale d'échecs sur une machine habituelle
                        m = int(rng.choice(prof["machines"]))
                        base_h = int(rng.integers(prof["h_start"], min(prof["h_end"], 23)))
                        for k in range(30):
                            t = d * 86400 + base_h * 3600 + k * 20
                            ev.append((t, f"U{u}", f"C{m}", "NTLM", 0))
                    elif kind == "dérive lente":
                        # Monte progressivement en volume + touche une nouvelle machine tardivement
                        step = d - d0 + 1
                        if step >= 3:
                            m = int(other_hosts[step % len(other_hosts)])
                            for _ in range(max(1, step // 2)):
                                h = int(rng.integers(prof["h_start"], min(prof["h_end"], 23)))
                                t = d * 86400 + h * 3600 + int(rng.integers(0, 3600))
                                ev.append((t, f"U{u}", f"C{m}", "Kerberos", 1))

    return ev, truth, plan, list(KINDS), length


def monde_v2(seed: int = 100, n_users: int = 150, n_hosts: int = 60, app_days: int = 35, tot_days: int = 70):
    """Jeu d'événements normalisés enrichis (user, host, src_ip, process, duration, outcome)
    avec scénarios avancés dont des **anomalies de corrélation inter-champs**.

    Retourne `(events, tag, victimes, role_changes, compromised)`.
    """
    rng = np.random.default_rng(seed)
    base_ts = int(datetime(2026, 3, 1).timestamp())
    procs_by_dept = {
        0: ["outlook", "excel", "chrome", "teams"],
        1: ["git", "python", "vscode", "ssh"],
        2: ["sap", "excel", "pdfviewer", "chrome"],
        3: ["powershell", "mmc", "rdp", "ssh"],
        4: ["word", "chrome", "zoom", "slack"],
        5: ["jira", "chrome", "terminal", "curl"],
    }
    truth: dict[int, dict] = {}
    for u in range(n_users):
        dept = u % 6
        dept_hosts = [m for m in range(n_hosts) if m % 6 == dept]
        # 2 machines habituelles : une de jour (matin), une de fin d'après-midi (pour tester corrélation heure×machine)
        hosts = [int(x) for x in rng.choice(dept_hosts, size=min(3, len(dept_hosts)), replace=False)]
        ip = f"10.{dept}.{u // 50}.{u % 50 + 1}"
        # L'utilisateur travaille surtout sur hosts[0] le matin (8-11h) et hosts[1] l'après-midi (14-17h)
        truth[u] = {
            "dept": dept,
            "hosts": hosts,
            "ip": ip,
            "procs": list(procs_by_dept[dept]),
            "dur_med": float(rng.uniform(300, 2400)),
            "rate": float(rng.uniform(6, 15)),
            "p_fail": float(rng.uniform(0.0, 0.03)),
        }

    kinds = [
        "compte volé",
        "attaque discrète",
        "rafale d'échecs",
        "dérive lente",
        "sessions longues",
        "corrélation heure×machine",
        "corrélation user×process",
    ]
    libres = [u for u in range(n_users)]
    rng.shuffle(libres)
    victimes: dict[str, list[int]] = {}
    plan: dict[int, tuple[str, int, int]] = {}  # user -> (kind, d0, length)
    idx = 0
    lengths = {
        "compte volé": 3,
        "attaque discrète": 4,
        "rafale d'échecs": 2,
        "dérive lente": 10,
        "sessions longues": 4,
        "corrélation heure×machine": 4,
        "corrélation user×process": 4,
    }
    for k in kinds:
        victimes[k] = [int(x) for x in libres[idx : idx + 8]]
        idx += 8
        for u in victimes[k]:
            d0 = int(rng.integers(app_days + 2, tot_days - lengths[k] - 1))
            plan[u] = (k, d0, lengths[k])
    compromised = [int(x) for x in libres[idx : idx + 6]]
    idx += 6
    role_changes = {int(x): int(rng.integers(app_days + 3, tot_days - 8)) for x in libres[idx : idx + 6]}

    events: list[dict] = []
    tag: dict[tuple[str, str, int], tuple[int, str]] = {}

    def add(day: int, hour: int, u: int, h: int, ip: str, auth: str, ok: int, proc: str, dur: float):
        ts = base_ts + day * 86400 + hour * 3600 + int(rng.integers(0, 3600))
        events.append({
            "ts": float(ts),
            "format": "sim_v2",
            "user": f"u{u}",
            "host": f"c{h}",
            "src_ip": ip,
            "auth_type": auth,
            "process": proc,
            "action": "logon" if ok else "auth_failure",
            "outcome": ok,
            "duration": round(max(1.0, dur), 1),
        })

    for d in range(tot_days):
        weekend = (d % 7) in (5, 6)
        for u, p in truth.items():
            # Activité normale avec vraie structure de corrélation (hosts[0] -> 8..11h, hosts[1] -> 14..17h)
            n_ev = int(rng.poisson(p["rate"] * (0.15 if weekend else 1.0)))
            active_hosts = p["hosts"]
            active_procs = p["procs"]
            if u in role_changes and d >= role_changes[u]:
                new_dept = (p["dept"] + 1) % 6
                active_hosts = [m for m in range(n_hosts) if m % 6 == new_dept][:2]
                active_procs = procs_by_dept[new_dept]
            for _ in range(n_ev):
                if len(active_hosts) >= 2 and u not in role_changes:
                    if rng.random() < 0.5:
                        h, hr = active_hosts[0], int(rng.integers(8, 12))
                    else:
                        h, hr = active_hosts[1], int(rng.integers(14, 18))
                else:
                    h = int(rng.choice(active_hosts))
                    hr = int(rng.integers(8, 18))
                ok = 0 if rng.random() < p["p_fail"] else 1
                proc = str(rng.choice(active_procs))
                auth = "kerberos" if rng.random() < 0.88 else "ntlm"
                dur = float(p["dur_med"] * rng.lognormal(0, 0.45))
                add(d, hr, u, h, p["ip"], auth, ok, proc, dur)

            # Compte déjà compromis dès jour 3
            if u in compromised and d >= 3:
                other = [m for m in range(n_hosts) if m % 6 != p["dept"]][:3]
                for m in other:
                    add(d, int(rng.integers(1, 5)), u, int(m), "10.9.9.9", "ntlm", 1, "powershell", 3600.0)
                if d >= app_days + 5:
                    tag[("user", f"u{u}", d)] = (u, "déjà compromis")

            if u in plan:
                kind, d0, ln = plan[u]
                if d0 <= d < d0 + ln:
                    tag[("user", f"u{u}", d)] = (u, kind)
                    other = [m for m in range(n_hosts) if m % 6 != p["dept"]]
                    if kind == "compte volé":
                        for m in rng.choice(other, size=3, replace=False):
                            tag[("host", f"c{int(m)}", d)] = (u, kind)
                            for _ in range(3):
                                add(d, int(rng.integers(1, 5)), u, int(m), "10.9.9.9", "ntlm", 1, "powershell", 2400.0)
                    elif kind == "attaque discrète":
                        m = int(rng.choice(other))
                        tag[("host", f"c{m}", d)] = (u, kind)
                        for _ in range(2):
                            add(d, int(rng.integers(9, 17)), u, m, p["ip"], "kerberos", 1, str(rng.choice(p["procs"])), p["dur_med"])
                    elif kind == "rafale d'échecs":
                        m = p["hosts"][0]
                        for _ in range(28):
                            add(d, int(rng.integers(9, 17)), u, m, p["ip"], "ntlm", 0, "ssh", 2.0)
                    elif kind == "dérive lente":
                        step = d - d0 + 1
                        if step >= 3:
                            m = int(other[step % len(other)])
                            for _ in range(max(1, step // 2)):
                                add(d, int(rng.integers(9, 17)), u, m, p["ip"], "kerberos", 1, p["procs"][0], p["dur_med"] * (1 + 0.1 * step))
                    elif kind == "sessions longues":
                        m = p["hosts"][0]
                        for _ in range(3):
                            add(d, int(rng.integers(8, 12)), u, m, p["ip"], "kerberos", 1, p["procs"][0], p["dur_med"] * 25.0)
                    elif kind == "corrélation heure×machine":
                        # Heures normales (8-11 & 14-17) ET machines normales (hosts[0] & hosts[1]),
                        # MAIS inversées : hosts[0] l'après-midi et hosts[1] le matin !
                        if len(p["hosts"]) >= 2:
                            for _ in range(6):
                                add(d, int(rng.integers(14, 18)), u, p["hosts"][0], p["ip"], "kerberos", 1, p["procs"][0], p["dur_med"])
                                add(d, int(rng.integers(8, 12)), u, p["hosts"][1], p["ip"], "kerberos", 1, p["procs"][0], p["dur_med"])
                    elif kind == "corrélation user×process":
                        # Processus normal pour d'autres utilisateurs de l'entreprise mais inhabituel pour cet utilisateur,
                        # exécuté sur sa propre machine à son heure habituelle
                        foreign_dept = (p["dept"] + 3) % 6
                        foreign_proc = procs_by_dept[foreign_dept][0]
                        for _ in range(4):
                            add(d, int(rng.integers(9, 17)), u, p["hosts"][0], p["ip"], "kerberos", 1, foreign_proc, p["dur_med"])

    events.sort(key=lambda e: e["ts"])
    return events, tag, victimes, role_changes, compromised
