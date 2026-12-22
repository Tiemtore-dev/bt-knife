"""Parseur de journaux multi-formats pour le moteur comportemental (bt-knife).

Formats supportés :
- Syslog / auth.log / OpenSSH / PAM (avec appariement ouverture/fermeture -> duration)
- Apache / Nginx (access et error logs)
- Windows Security & Sysmon JSON (OTRF / EVTX exporté en JSONL)
- JSONL générique, CSV, clé=valeur, LANL auth
- Repli par gabarits (à la manière de Drain) pour les messages syslog inconnus

Principes :
- Aucune ligne n'est jetée en silence : les rejets vont dans `rejets.log`.
- Sécurité : longueur de ligne bornée, regex sans backtracking catastrophique,
  pseudonymisation optionnelle (HMAC-SHA256).
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, TextIO

MAX_LINE_LEN = 16_384

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Regex simples et linéaires (sans quantificateurs imbriqués)
_RE_SYSLOG = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?:(?P<prog>[\w.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s+)?(?P<msg>.*)$"
)
_RE_ISO_SYSLOG = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_RE_SSH_AUTH = re.compile(
    r"^(?P<res>Accepted|Failed)\s+(?P<auth>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_RE_SSH_INVALID = re.compile(r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)")
_RE_PAM_SESSION = re.compile(
    r"session\s+(?P<state>opened|closed)\s+for\s+user\s+(?P<user>[^\s(]+)"
)
_RE_PAM_FAIL = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<src_ip>\S+))?(?:\s+user=(?P<user>\S+))?"
)
_RE_SUDO = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*?COMMAND=(?P<cmd>.+)$"
)
_RE_APACHE_ACCESS = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<url>\S+)\s+[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
)
_RE_APACHE_ERR = re.compile(
    r"^\[(?P<ts>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\]\s+"
    r"\[(?P<level>[^\]]+)\]\s+(?:\[client\s+(?P<src_ip>[^\]]+)\]\s+)?(?P<msg>.*)$"
)
_RE_KV = re.compile(r'([A-Za-z_][A-Za-z0-9_.\-]{0,40})=("(?:[^"\\]|\\.){0,256}"|\S{1,256})')
_RE_LANL = re.compile(
    r"^(?P<ts>\d+),(?P<src_user>[^,]+),(?P<dst_user>[^,]+),(?P<src_host>[^,]+),"
    r"(?P<dst_host>[^,]+),(?P<auth_type>[^,]+),(?P<logon_type>[^,]+),"
    r"(?P<orientation>[^,]+),(?P<outcome>Success|Fail)$"
)
_RE_TOKEN_NUM = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b0x[0-9a-fA-F]+\b|\b\d+\b")

# Alias Windows / Sysmon -> schéma normalisé
_WIN_KEYS = {
    "EventID": "event_id",
    "Channel": "channel",
    "Hostname": "host",
    "Computer": "host",
    "IpAddress": "src_ip",
    "SourceIp": "src_ip",
    "DestinationIp": "dst_ip",
    "DestinationHostname": "dst_host",
    "Image": "process",
    "NewProcessName": "process",
    "ProcessName": "process",
    "ParentImage": "parent_process",
    "LogonType": "logon_type",
    "AuthenticationPackageName": "auth_type",
    "CommandLine": "command_line",
    "TargetFilename": "target_file",
    "PipeName": "pipe_name",
    "ObjectName": "object_name",
    "ShareName": "share_name",
    "Task": "task",
}


def norm_user(u: str | None) -> str | None:
    """Normalise un identifiant utilisateur (minuscules, sans domaine)."""
    if not u:
        return None
    u = str(u).strip()
    if not u or u in ("-", "(unknown)"):
        return None
    if "\\" in u:
        u = u.rsplit("\\", 1)[1]
    if "@" in u and not u.startswith("@"):
        u = u.split("@", 1)[0]
    u = u.strip().lower()
    return u or None


def norm_host(h: str | None) -> str | None:
    """Normalise un nom de machine (minuscules, nom court sans FQDN si domaine)."""
    if not h:
        return None
    h = str(h).strip().lower().rstrip(".")
    if not h or h == "-":
        return None
    if "." in h and not all(p.isdigit() for p in h.split(".")):
        h = h.split(".", 1)[0]
    return h or None


def _parse_iso(val: str) -> float | None:
    val = str(val).strip()
    if not val:
        return None
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%m/%d/%Y %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
        "%a %b %d %H:%M:%S %Y",
    ):
        try:
            dt = datetime.strptime(val, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _template_message(msg: str) -> str:
    """Gabarit simplifié (remplace IPs, hex, nombres) pour regrouper les messages inconnus."""
    tpl = _RE_TOKEN_NUM.sub("<*>", msg.strip())
    tokens = tpl.split()
    return " ".join(tokens[:10])


def _safe_int(val) -> int | None:
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


class Parseur:
    """Parseur multi-formats produisant des événements normalisés compatibles avec `moteur.py`."""

    def __init__(self, annee: int | None = None, pseudo_key: bytes | None = None):
        self.annee = annee or datetime.now(timezone.utc).year
        self.pseudo_key = pseudo_key
        self.stats: Counter = Counter()
        self._sessions: dict[tuple[str, str, str], float] = {}
        self._csv_header: list[str] | None = None

    def _pseudo(self, kind: str, val: str | None) -> str | None:
        if val is None or self.pseudo_key is None:
            return val
        digest = hmac.new(self.pseudo_key, f"{kind}:{val}".encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        return f"{kind}_{digest}"

    def _finalize(self, ev: dict) -> dict:
        if "user" in ev:
            u = norm_user(ev.get("user"))
            if u:
                ev["user"] = self._pseudo("u", u)
            else:
                ev.pop("user", None)
        if "host" in ev:
            h = norm_host(ev.get("host"))
            if h:
                ev["host"] = self._pseudo("h", h)
            else:
                ev.pop("host", None)
        if "src_ip" in ev and ev["src_ip"] in ("", "-"):
            ev.pop("src_ip", None)
        elif "src_ip" in ev and self.pseudo_key is not None:
            ev["src_ip"] = self._pseudo("ip", str(ev["src_ip"]))
        if "src_host" in ev:
            sh = norm_host(ev.get("src_host"))
            if sh:
                ev["src_host"] = self._pseudo("h", sh)
            else:
                ev.pop("src_host", None)
        if "dst_host" in ev:
            dh = norm_host(ev.get("dst_host"))
            if dh:
                ev["dst_host"] = self._pseudo("h", dh)
            else:
                ev.pop("dst_host", None)
        # Reconstruire la durée de session via appariement ouverture/fermeture
        if ev.get("action") == "session_open" and ev.get("user") and ev.get("host"):
            sid = str(ev.get("session_id") or ev.get("pid") or "")
            self._sessions[(ev["host"], ev["user"], sid)] = ev["ts"]
        elif ev.get("action") == "session_close" and ev.get("user") and ev.get("host"):
            sid = str(ev.get("session_id") or ev.get("pid") or "")
            key = (ev["host"], ev["user"], sid)
            t_start = self._sessions.pop(key, None)
            if t_start is None:
                # Repli : plus ancienne session ouverte de cet utilisateur sur cette machine
                matches = [k for k in self._sessions if k[0] == ev["host"] and k[1] == ev["user"]]
                if matches:
                    t_start = self._sessions.pop(matches[0])
            if t_start is not None and ev["ts"] >= t_start:
                ev["duration"] = round(ev["ts"] - t_start, 2)
        return ev

    def _parse_json(self, line: str) -> dict | None:
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(d, dict):
            return None
        ts_raw = d.get("@timestamp") or d.get("EventTime") or d.get("TimeCreated") or d.get("ts") or d.get("timestamp")
        if isinstance(ts_raw, (int, float)):
            ts = float(ts_raw)
        elif ts_raw:
            ts = _parse_iso(str(ts_raw))
        else:
            return None
        if ts is None:
            return None

        ev: dict = {"ts": ts, "format": "windows_json" if ("EventID" in d or "Channel" in d) else "json"}
        # Utilisateur Windows/Sysmon (priorité : TargetUserName -> SubjectUserName -> User)
        user_raw = d.get("user") or d.get("TargetUserName") or d.get("SubjectUserName") or d.get("User")
        if user_raw and str(user_raw).strip() not in ("-", ""):
            ev["user"] = str(user_raw)
        for src_k, dst_k in _WIN_KEYS.items():
            if src_k in d and d[src_k] is not None and d[src_k] != "":
                ev[dst_k] = d[src_k]
        # Copier champs additionnels plats pertinents (sans le champ Message très verbeux)
        for k, v in d.items():
            if k in _WIN_KEYS or k in ("@timestamp", "EventTime", "TimeCreated", "Message", "tags", "@version", "user"):
                continue
            lk = k.lower()
            if lk in ("recordnumber", "processid", "threadid", "executionprocessid", "keywords", "opcodevalue"):
                continue
            if isinstance(v, (str, int, float, bool)) and len(str(v)) <= 200:
                ev.setdefault(lk, int(v) if isinstance(v, bool) else v)
        eid = _safe_int(d.get("EventID"))
        if eid is not None:
            ev["action"] = f"eid_{eid}"
            if eid == 4624:
                ev["action"] = "logon"; ev["outcome"] = 1
            elif eid == 4625:
                ev["action"] = "logon"; ev["outcome"] = 0
            elif eid == 4634 or eid == 4647:
                ev["action"] = "session_close"; ev["outcome"] = 1
            elif eid == 4688 or eid == 1:
                ev["action"] = "process_create"; ev["outcome"] = 1
            elif eid == 4672:
                ev["action"] = "special_privileges"; ev["outcome"] = 1
            elif eid == 4648:
                ev["action"] = "explicit_cred_logon"; ev["outcome"] = 1
            elif eid == 4720:
                ev["action"] = "user_created"; ev["outcome"] = 1
            elif eid == 3:
                ev["action"] = "network_connect"; ev["outcome"] = 1
            elif eid == 10:
                ev["action"] = "process_access"; ev["outcome"] = 1
            elif eid in (12, 13, 14):
                ev["action"] = "registry_event"; ev["outcome"] = 1
        if "process" in ev and isinstance(ev["process"], str):
            # Nom court de l'exécutable pour éviter la dilution par chemins complets
            ev["process"] = ev["process"].rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
        return self._finalize(ev)

    def _parse_syslog_msg(self, ev: dict, prog: str, msg: str) -> dict:
        ev["program"] = prog.split("(", 1)[0].lower()
        m = _RE_SSH_AUTH.match(msg)
        if m:
            ok = 1 if m.group("res") == "Accepted" else 0
            ev.update({
                "action": "ssh_auth",
                "outcome": ok,
                "auth_type": m.group("auth").lower(),
                "user": m.group("user"),
                "src_ip": m.group("src_ip"),
            })
            if m.group("port"):
                ev["port"] = int(m.group("port"))
            # Sur un Accepted, ouvrir implicitement une session pour l'appariement `session closed`
            if ok == 1:
                u = norm_user(m.group("user"))
                h = norm_host(ev.get("host"))
                if u and h:
                    key = (self._pseudo("h", h), self._pseudo("u", u), str(ev.get("pid") or ""))
                    self._sessions[key] = ev["ts"]
            return ev
        m = _RE_SSH_INVALID.match(msg)
        if m:
            ev.update({"action": "ssh_invalid_user", "outcome": 0, "user": m.group("user"), "src_ip": m.group("src_ip")})
            return ev
        m = _RE_PAM_SESSION.search(msg)
        if m:
            state = m.group("state")
            ev.update({"action": f"session_{'open' if state == 'opened' else 'close'}", "outcome": 1, "user": m.group("user")})
            return ev
        if "authentication failure;" in msg:
            m = _RE_PAM_FAIL.search(msg)
            ev.update({"action": "auth_failure", "outcome": 0})
            if m:
                if m.group("src_ip"):
                    ev["src_ip"] = m.group("src_ip")
                if m.group("user"):
                    ev["user"] = m.group("user")
            return ev
        if "sudo" in ev["program"]:
            m = _RE_SUDO.match(msg)
            if m:
                cmd = m.group("cmd").strip().split()[0].rsplit("/", 1)[-1]
                ev.update({"action": "sudo", "outcome": 1, "user": m.group("user"), "process": cmd})
                return ev
        # Repli par gabarit (type Drain)
        ev["action"] = _template_message(msg)
        ev["format"] = "syslog_template"
        return ev

    def _parse_syslog(self, line: str) -> dict | None:
        m = _RE_SYSLOG.match(line)
        if m:
            mon = _MONTHS[m.group("mon")]
            day = int(m.group("day"))
            hh, mm, ss = map(int, m.group("hms").split(":"))
            try:
                ts = datetime(self.annee, mon, day, hh, mm, ss, tzinfo=timezone.utc).timestamp()
            except ValueError:
                return None
            ev = {"ts": ts, "format": "syslog", "host": m.group("host")}
            if m.group("pid"):
                ev["pid"] = int(m.group("pid"))
            self._parse_syslog_msg(ev, m.group("prog") or "syslog", m.group("msg"))
            return self._finalize(ev)
        m = _RE_ISO_SYSLOG.match(line)
        if m:
            ts = _parse_iso(m.group("iso"))
            if ts is None:
                return None
            ev = {"ts": ts, "format": "syslog_iso", "host": m.group("host")}
            if m.group("pid"):
                ev["pid"] = int(m.group("pid"))
            self._parse_syslog_msg(ev, m.group("prog"), m.group("msg"))
            return self._finalize(ev)
        return None

    def _parse_apache(self, line: str) -> dict | None:
        m = _RE_APACHE_ACCESS.match(line)
        if m:
            ts = _parse_iso(m.group("ts"))
            if ts is None:
                return None
            status = int(m.group("status"))
            size = int(m.group("bytes")) if m.group("bytes").isdigit() else 0
            ev = {
                "ts": ts,
                "format": "apache_access",
                "host": "web",
                "src_ip": m.group("src_ip"),
                "action": f"http_{m.group('method').lower()}",
                "status": str(status),
                "url": m.group("url").split("?", 1)[0][:120],
                "bytes": size,
                "outcome": 0 if status >= 400 else 1,
            }
            if m.group("user") != "-":
                ev["user"] = m.group("user")
            return self._finalize(ev)
        m = _RE_APACHE_ERR.match(line)
        if m:
            ts = _parse_iso(m.group("ts"))
            if ts is None:
                return None
            level = m.group("level").lower()
            ev = {
                "ts": ts,
                "format": "apache_error",
                "host": "web",
                "level": level,
                "action": _template_message(m.group("msg")),
                "outcome": 0 if level in ("error", "crit", "alert", "emerg") else 1,
            }
            if m.group("src_ip"):
                ev["src_ip"] = m.group("src_ip").split(":", 1)[0]
            return self._finalize(ev)
        return None

    def _parse_lanl(self, line: str) -> dict | None:
        m = _RE_LANL.match(line)
        if not m:
            return None
        ev = {
            "ts": float(m.group("ts")),
            "format": "lanl",
            "user": m.group("src_user"),
            "host": m.group("dst_host"),
            "src_host": m.group("src_host"),
            "auth_type": m.group("auth_type").lower(),
            "logon_type": m.group("logon_type").lower(),
            "action": m.group("orientation").lower(),
            "outcome": 1 if m.group("outcome") == "Success" else 0,
        }
        return self._finalize(ev)

    def _parse_kv(self, line: str) -> dict | None:
        pairs = _RE_KV.findall(line)
        if len(pairs) < 3:
            return None
        d = {k.lower(): v.strip('"') for k, v in pairs}
        ts_raw = d.get("ts") or d.get("timestamp") or d.get("time") or d.get("date")
        if not ts_raw:
            return None
        ts = float(ts_raw) if ts_raw.replace(".", "", 1).isdigit() else _parse_iso(ts_raw)
        if ts is None:
            return None
        ev: dict = {"ts": ts, "format": "kv"}
        for k, v in d.items():
            if k in ("ts", "timestamp", "time", "date"):
                continue
            if k in ("user", "username", "account", "usr"):
                ev["user"] = v
            elif k in ("host", "hostname", "computer", "pc", "dst_host"):
                ev["host"] = v
            elif k in ("src_ip", "src", "ip", "client_ip"):
                ev["src_ip"] = v
            elif k in ("outcome", "result", "status"):
                lv = v.lower()
                ev["outcome"] = 1 if lv in ("1", "ok", "success", "accepted", "allow") else (0 if lv in ("0", "fail", "failed", "deny", "denied", "error") else v)
            else:
                ev[k] = v
        return self._finalize(ev)

    def _parse_csv_row(self, line: str) -> dict | None:
        if "," not in line:
            return None
        try:
            row = next(csv.reader(io.StringIO(line)))
        except (csv.Error, StopIteration):
            return None
        if self._csv_header is None:
            low = [c.strip().lower() for c in row]
            if any(c in low for c in ("date", "ts", "timestamp", "time")) and any(c in low for c in ("user", "pc", "host", "activity")):
                self._csv_header = low
                return {"_header": True}
            return None
        if len(row) != len(self._csv_header):
            return None
        d = dict(zip(self._csv_header, [c.strip() for c in row]))
        ts_raw = d.get("date") or d.get("ts") or d.get("timestamp") or d.get("time")
        if not ts_raw:
            return None
        ts = float(ts_raw) if ts_raw.replace(".", "", 1).isdigit() else _parse_iso(ts_raw)
        if ts is None:
            return None
        ev: dict = {"ts": ts, "format": "csv"}
        for k, v in d.items():
            if not v or k in ("id", "date", "ts", "timestamp", "time"):
                continue
            if k in ("pc", "computer", "hostname", "host"):
                ev["host"] = v
            elif k in ("activity", "action", "event"):
                ev["action"] = v.lower()
            elif k in ("outcome", "result"):
                ev["outcome"] = 1 if v.lower() in ("1", "success", "ok", "logon") else 0
            else:
                ev[k] = v
        return self._finalize(ev)

    def ligne(self, line: str) -> dict | None:
        line = line.rstrip("\r\n")
        if not line or len(line) > MAX_LINE_LEN:
            if len(line) > MAX_LINE_LEN:
                self.stats["rejets_trop_longs"] += 1
            return None
        s = line.lstrip()
        if s.startswith("{"):
            ev = self._parse_json(s)
            if ev:
                self.stats[ev["format"]] += 1
                return ev
        ev = self._parse_lanl(line)
        if ev:
            self.stats["lanl"] += 1
            return ev
        ev = self._parse_syslog(line)
        if ev:
            self.stats[ev["format"]] += 1
            return ev
        ev = self._parse_apache(line)
        if ev:
            self.stats[ev["format"]] += 1
            return ev
        ev = self._parse_kv(line)
        if ev:
            self.stats["kv"] += 1
            return ev
        ev = self._parse_csv_row(line)
        if ev:
            if ev.get("_header"):
                return None
            self.stats["csv"] += 1
            return ev
        return None

    def fichier(self, path: str | os.PathLike, rejets: TextIO | None = None) -> list[dict]:
        p = Path(path)
        self._csv_header = None
        out: list[dict] = []
        with p.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                ev = self.ligne(line)
                if ev is not None:
                    out.append(ev)
                elif line.strip():
                    self.stats["rejets"] += 1
                    if rejets is not None:
                        rejets.write(line[:512].rstrip("\r\n") + "\n")
        return out

    def iter_fichier(self, path: str | os.PathLike) -> Iterator[dict]:
        p = Path(path)
        self._csv_header = None
        with p.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                ev = self.ligne(line)
                if ev is not None:
                    yield ev


def main(argv: list[str]) -> int:
    args = argv[1:]
    annee = None
    if "--annee" in args:
        i = args.index("--annee")
        annee = int(args[i + 1])
        del args[i : i + 2]
    if not args:
        print("Usage : python3 parseur.py journaux... [--annee 2026]", file=sys.stderr)
        return 2
    p = Parseur(annee=annee)
    n = 0
    with open("evenements.jsonl", "w", encoding="utf-8") as out, open("rejets.log", "w", encoding="utf-8") as rej:
        for fp in args:
            for ev in p.fichier(fp, rej):
                out.write(json.dumps(ev, ensure_ascii=False) + "\n")
                n += 1
    print(f"{n} événements extraits, {p.stats['rejets']} rejets ({dict(p.stats)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
