"""
modules/netmon_analyzer.py — Module de monitoring réseau & historique des connexions.
══════════════════════════════════════════════════════════════════════════════════════
Fonctionnalités :
  1. Connexions actives (TCP/UDP) avec processus, PID, états
  2. Historique des connexions système (auth.log, wtmp, unified log macOS, Windows Event Log)
  3. Historique web (Chrome, Firefox, Safari, Brave, Edge — bases SQLite)
  4. Analyse TI automatique des IPs publiques découvertes

Platformes supportées : macOS, Linux, Windows
"""

import asyncio
import glob
import ipaddress
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional
from xml.etree import ElementTree as ET

from core.logger import log
from core.utils import VERSION


# ══════════════════════════════════════════════════════════════════════════════
# Constantes
# ══════════════════════════════════════════════════════════════════════════════

WELL_KNOWN_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    119: "NNTP", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "SMTP-Sub", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1434: "MSSQL-UDP", 1521: "Oracle", 1883: "MQTT",
    2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5672: "AMQP", 5900: "VNC", 6379: "Redis", 6443: "K8s-API",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Transport",
    27017: "MongoDB", 11211: "Memcached",
}

# Ports considérés comme suspects / risqués
SUSPICIOUS_PORTS = {
    4444, 4445, 5555, 6666, 6667, 6668, 6669,  # Backdoors / IRC
    1337, 31337,                                  # Elite / Sub7
    12345, 54321, 65535,                          # Trojans classiques
    8291,                                         # Mikrotik (souvent exploité)
    9001, 9030, 9050, 9051, 9150,                # Tor
    1080, 3128, 8118,                             # Proxies
}


def _is_private_ip(ip_str: str) -> bool:
    """Vérifie si une IP est privée (RFC 1918 / loopback / link-local)."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except (ValueError, TypeError):
        return True


def _get_service_name(port: int) -> str:
    """Retourne le nom du service pour un port donné."""
    return WELL_KNOWN_PORTS.get(port, f"port-{port}")


# ══════════════════════════════════════════════════════════════════════════════
# 1. CONNEXIONS ACTIVES
# ══════════════════════════════════════════════════════════════════════════════

def _parse_lsof_connections() -> list[dict]:
    """
    Fallback pour macOS : parse la sortie de `lsof -i -n -P` pour lister
    les connexions réseau sans nécessiter les privilèges root.
    """
    raw_connections = []
    try:
        proc = subprocess.run(
            ["lsof", "-i", "-n", "-P", "+c", "0"],
            capture_output=True, text=True, timeout=15,
        )
        if proc.returncode != 0:
            return []

        for line in proc.stdout.strip().splitlines()[1:]:  # Skip header
            parts = line.split()
            if len(parts) < 9:
                continue

            proc_name = parts[0]
            try:
                pid = int(parts[1])
            except ValueError:
                pid = 0

            # Type: IPv4/IPv6
            conn_type = parts[4]  # IPv4 or IPv6
            if conn_type not in ("IPv4", "IPv6"):
                continue

            # Protocol
            proto = parts[7].upper() if len(parts) > 7 else "TCP"
            if proto not in ("TCP", "UDP"):
                proto = "TCP"

            # Parse NAME column (last column): local->remote or local (for LISTEN)
            name_col = parts[-1] if parts[-1] != "(ESTABLISHED)" else parts[-2]
            state_col = parts[-1] if parts[-1].startswith("(") else ""
            state = state_col.strip("()") if state_col else "NONE"

            # Find the name field: it contains the addresses
            # Format: "host:port->host:port" or "host:port" or "*:port"
            name_idx = 8
            name_field = parts[name_idx] if len(parts) > name_idx else ""

            # Sometimes state is embedded: "host:port->host:port (ESTABLISHED)"
            if "->" in name_field:
                local_part, remote_part = name_field.split("->", 1)
                # Clean remote_part of state info
                remote_part = remote_part.split()[0] if " " in remote_part else remote_part
            else:
                local_part = name_field
                remote_part = ""

            def _parse_addr(addr_str):
                if not addr_str or addr_str == "*:*":
                    return "", 0
                # Handle IPv6 bracket notation [::1]:port
                if addr_str.startswith("["):
                    bracket_end = addr_str.rfind("]")
                    if bracket_end > 0:
                        ip = addr_str[1:bracket_end]
                        port_str = addr_str[bracket_end + 2:] if bracket_end + 2 < len(addr_str) else "0"
                    else:
                        return addr_str, 0
                elif ":" in addr_str:
                    last_colon = addr_str.rfind(":")
                    ip = addr_str[:last_colon]
                    port_str = addr_str[last_colon + 1:]
                else:
                    return addr_str, 0

                if ip == "*":
                    ip = "0.0.0.0"
                try:
                    port = int(port_str)
                except ValueError:
                    port = 0
                return ip, port

            local_ip, local_port = _parse_addr(local_part)
            remote_ip, remote_port = _parse_addr(remote_part)

            raw_connections.append({
                "protocol": proto,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state if state else ("LISTEN" if not remote_ip else "ESTABLISHED"),
                "pid": pid,
                "process": proc_name,
                "cmdline": proc_name,
            })

    except Exception as e:
        log.warning("   ⚠ Fallback lsof échoué : %s", e)

    return raw_connections


def _parse_netstat_connections() -> list[dict]:
    """
    Fallback pour Windows : parse la sortie de `netstat -ano` pour lister
    les connexions réseau.
    """
    raw_connections = []
    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True, text=True, timeout=15,
        )
        if proc.returncode != 0:
            return []

        for line in proc.stdout.strip().splitlines():
            line = line.strip()
            # Filtrer les lignes de connexion TCP/UDP
            if not line.startswith(("TCP", "UDP")):
                continue

            parts = line.split()
            if len(parts) < 4:
                continue

            proto = parts[0].upper()
            local_addr_str = parts[1]
            foreign_addr_str = parts[2]

            # TCP a un état, UDP non
            if proto == "TCP":
                if len(parts) >= 5:
                    state = parts[3]
                    try:
                        pid = int(parts[4])
                    except ValueError:
                        pid = 0
                else:
                    state = "UNKNOWN"
                    pid = 0
            else:  # UDP
                state = "NONE"
                try:
                    pid = int(parts[3])
                except ValueError:
                    pid = 0

            def _parse_addr_netstat(addr_str):
                if not addr_str or addr_str == "*:*":
                    return "", 0
                # IPv6: [::1]:port ou [::]:port
                if addr_str.startswith("["):
                    bracket_end = addr_str.rfind("]")
                    if bracket_end > 0:
                        ip = addr_str[1:bracket_end]
                        port_str = addr_str[bracket_end + 2:] if bracket_end + 2 < len(addr_str) else "0"
                    else:
                        return addr_str, 0
                else:
                    last_colon = addr_str.rfind(":")
                    if last_colon < 0:
                        return addr_str, 0
                    ip = addr_str[:last_colon]
                    port_str = addr_str[last_colon + 1:]

                if ip in ("*", "0.0.0.0"):
                    ip = "0.0.0.0"
                try:
                    port = int(port_str)
                except ValueError:
                    port = 0
                return ip, port

            local_ip, local_port = _parse_addr_netstat(local_addr_str)
            remote_ip, remote_port = _parse_addr_netstat(foreign_addr_str)

            # Résoudre le nom du processus via tasklist ou psutil
            proc_name = "unknown"
            if pid > 0:
                try:
                    import psutil as _ps
                    proc_name = _ps.Process(pid).name()
                except Exception:
                    # Fallback: tasklist
                    try:
                        tl = subprocess.run(
                            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                            capture_output=True, text=True, timeout=5,
                        )
                        if tl.returncode == 0 and tl.stdout.strip():
                            # "process.exe","1234",...
                            csv_parts = tl.stdout.strip().split('"')
                            if len(csv_parts) >= 2:
                                proc_name = csv_parts[1]
                    except Exception:
                        pass

            raw_connections.append({
                "protocol": proto.replace("V6", ""),  # TCPv6 → TCP
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "process": proc_name,
                "cmdline": proc_name,
            })

    except Exception as e:
        log.warning("   ⚠ Fallback netstat échoué : %s", e)

    return raw_connections


def _get_system_fallback_connections() -> tuple[list[dict], str]:
    """
    Sélectionne le fallback système approprié :
      - macOS/Linux → lsof
      - Windows → netstat -ano
    """
    system = platform.system().lower()
    if system == "windows":
        return _parse_netstat_connections(), "netstat"
    else:
        return _parse_lsof_connections(), "lsof"


def collect_active_connections() -> dict:
    """
    Collecte toutes les connexions TCP/UDP actives.
    Utilise psutil si disponible et autorisé, sinon :
      - macOS/Linux : lsof
      - Windows : netstat -ano
    """
    try:
        import psutil
        has_psutil = True
    except ImportError:
        has_psutil = False

    log.info("📡 Collecte des connexions actives...")

    connections = []
    external_ips = Counter()
    by_state = Counter()
    by_process = defaultdict(lambda: {"pid": 0, "connections": 0, "external": 0, "ports": set()})
    listen_ports = []

    # ── Collecter les connexions brutes ──────────────────────────────────
    raw_conns = []
    used_method = "psutil"

    if has_psutil:
        try:
            for conn in psutil.net_connections(kind="inet"):
                local_addr = conn.laddr
                remote_addr = conn.raddr if conn.raddr else None
                status = conn.status if conn.status else "NONE"
                pid = conn.pid or 0
                proto = "TCP" if conn.type == 1 else "UDP"

                proc_name = "unknown"
                proc_cmdline = ""
                if pid > 0:
                    try:
                        proc = psutil.Process(pid)
                        proc_name = proc.name()
                        try:
                            proc_cmdline = " ".join(proc.cmdline()[:3])
                        except (psutil.AccessDenied, psutil.ZombieProcess):
                            proc_cmdline = proc_name
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                raw_conns.append({
                    "protocol": proto,
                    "local_ip": local_addr.ip if local_addr else "",
                    "local_port": local_addr.port if local_addr else 0,
                    "remote_ip": remote_addr.ip if remote_addr else "",
                    "remote_port": remote_addr.port if remote_addr else 0,
                    "state": status,
                    "pid": pid,
                    "process": proc_name,
                    "cmdline": proc_cmdline,
                })
        except (PermissionError, Exception) as e:
            log.info("   ℹ psutil nécessite root, fallback sur commande système (%s)", type(e).__name__)
            raw_conns, used_method = _get_system_fallback_connections()
    else:
        raw_conns, used_method = _get_system_fallback_connections()

    log.info("   ✓ %d connexions collectées via %s", len(raw_conns), used_method)

    # ── Enrichir les connexions brutes ───────────────────────────────────
    for rc in raw_conns:
        try:
            local_ip = rc.get("local_ip", "")
            local_port = rc.get("local_port", 0)
            remote_ip = rc.get("remote_ip", "")
            remote_port = rc.get("remote_port", 0)
            status = rc.get("state", "NONE")
            pid = rc.get("pid", 0)
            proto = rc.get("protocol", "TCP")
            proc_name = rc.get("process", "unknown")
            proc_cmdline = rc.get("cmdline", proc_name)

            # Service
            service = ""
            if remote_port:
                service = _get_service_name(remote_port)
            elif local_port and status == "LISTEN":
                service = _get_service_name(local_port)

            # Vérifier si port suspect
            is_suspicious_port = (
                remote_port in SUSPICIOUS_PORTS or
                (local_port in SUSPICIOUS_PORTS and status == "LISTEN")
            )

            entry = {
                "protocol": proto,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": status,
                "pid": pid,
                "process": proc_name,
                "cmdline": proc_cmdline,
                "service": service,
                "is_external": bool(remote_ip and not _is_private_ip(remote_ip)),
                "is_suspicious_port": is_suspicious_port,
            }
            connections.append(entry)

            # Compteurs
            by_state[status] += 1

            if proc_name != "unknown":
                by_process[proc_name]["pid"] = pid
                by_process[proc_name]["connections"] += 1
                if remote_port:
                    by_process[proc_name]["ports"].add(remote_port)

            # IPs externes
            if remote_ip and not _is_private_ip(remote_ip):
                external_ips[remote_ip] += 1
                by_process[proc_name]["external"] += 1

            # Ports en écoute
            if status == "LISTEN":
                listen_ports.append({
                    "port": local_port,
                    "service": _get_service_name(local_port),
                    "process": proc_name,
                    "pid": pid,
                    "is_suspicious": local_port in SUSPICIOUS_PORTS,
                })

        except Exception as e:
            log.debug("Erreur enrichissement connexion: %s", e)
            continue

    # Construire le résultat par processus (convertir sets en listes pour JSON)
    process_summary = []
    for name, data in sorted(by_process.items(), key=lambda x: x[1]["connections"], reverse=True):
        process_summary.append({
            "name": name,
            "pid": data["pid"],
            "connections": data["connections"],
            "external": data["external"],
            "ports": sorted(data["ports"]),
        })

    # Top IPs externes
    top_external = [
        {"ip": ip, "connections": count}
        for ip, count in external_ips.most_common(50)
    ]

    # Détection de risques
    risks = []
    for conn in connections:
        if conn["is_suspicious_port"]:
            risks.append({
                "type": "suspicious_port",
                "detail": f"Port suspect {conn['remote_port'] or conn['local_port']} "
                          f"({conn['process']}, PID {conn['pid']})",
                "severity": "HIGH",
            })
    # Ports en écoute suspects
    for lp in listen_ports:
        if lp["is_suspicious"]:
            risks.append({
                "type": "suspicious_listen",
                "detail": f"Port {lp['port']} en écoute ({lp['process']}, PID {lp['pid']})",
                "severity": "CRITICAL",
            })

    return {
        "total": len(connections),
        "by_state": dict(by_state),
        "by_process": process_summary,
        "external_ips": top_external,
        "listen_ports": listen_ports,
        "connections": connections,
        "risks": risks,
    }


# ══════════════════════════════════════════════════════════════════════════════
# 2. HISTORIQUE DES CONNEXIONS SYSTÈME
# ══════════════════════════════════════════════════════════════════════════════

def _parse_last_output(output: str) -> list[dict]:
    """Parse la sortie de la commande `last` pour extraire les sessions."""
    sessions = []
    for line in output.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("wtmp") or line.startswith("btmp") or line.startswith("reboot"):
            continue
        # Format typique : user  pts/0  IP  Sat Aug 10 14:30  still logged in / duration
        parts = line.split()
        if len(parts) < 4:
            continue

        user = parts[0]
        terminal = parts[1] if len(parts) > 1 else ""
        # Trouver l'IP (si présente)
        ip = ""
        date_start_idx = 2
        if len(parts) > 2 and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[2]):
            ip = parts[2]
            date_start_idx = 3
        elif len(parts) > 2 and ":" in parts[2]:
            # Pas d'IP, c'est un terminal local
            date_start_idx = 2

        # Extraire la date
        date_str = " ".join(parts[date_start_idx:date_start_idx + 4])
        still_logged_in = "still logged in" in line or "still running" in line

        sessions.append({
            "user": user,
            "terminal": terminal,
            "ip": ip,
            "date": date_str,
            "still_active": still_logged_in,
            "raw": line,
        })

    return sessions


def _parse_auth_log(filepath: str, days: int = 7) -> dict:
    """Parse un fichier auth.log/secure pour extraire les événements d'authentification."""
    events = []
    failed_attempts = Counter()  # IP -> count
    successful_logins = []
    ssh_sessions = []

    # Patterns
    ssh_accepted_re = re.compile(
        r"(\w+\s+\d+\s+[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+Accepted\s+(\w+)\s+for\s+(\S+)\s+from\s+([\d.]+)"
    )
    ssh_failed_re = re.compile(
        r"(\w+\s+\d+\s+[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+Failed\s+(\w+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([\d.]+)"
    )
    sudo_re = re.compile(
        r"(\w+\s+\d+\s+[\d:]+)\s+\S+\s+sudo:\s+(\S+)\s+:"
    )

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                # SSH accepté
                m = ssh_accepted_re.search(line)
                if m:
                    events.append({
                        "type": "ssh_login",
                        "status": "success",
                        "date": m.group(1),
                        "method": m.group(2),
                        "user": m.group(3),
                        "ip": m.group(4),
                    })
                    successful_logins.append(m.group(4))
                    ssh_sessions.append({
                        "date": m.group(1), "user": m.group(3),
                        "ip": m.group(4), "method": m.group(2), "status": "success",
                    })
                    continue

                # SSH échoué
                m = ssh_failed_re.search(line)
                if m:
                    events.append({
                        "type": "ssh_login",
                        "status": "failed",
                        "date": m.group(1),
                        "method": m.group(2),
                        "user": m.group(3),
                        "ip": m.group(4),
                    })
                    failed_attempts[m.group(4)] += 1
                    ssh_sessions.append({
                        "date": m.group(1), "user": m.group(3),
                        "ip": m.group(4), "method": m.group(2), "status": "failed",
                    })
                    continue

                # Sudo
                m = sudo_re.search(line)
                if m:
                    events.append({
                        "type": "sudo",
                        "date": m.group(1),
                        "user": m.group(2),
                    })

    except FileNotFoundError:
        return {"error": f"Fichier introuvable : {filepath}"}
    except PermissionError:
        return {"error": f"Permission refusée : {filepath}"}

    # Détection brute force (> 5 échecs depuis la même IP)
    brute_force_ips = [
        {"ip": ip, "attempts": count}
        for ip, count in failed_attempts.most_common()
        if count >= 5
    ]

    return {
        "source": filepath,
        "total_events": len(events),
        "ssh_sessions": ssh_sessions,
        "successful_logins": len(successful_logins),
        "failed_attempts": dict(failed_attempts),
        "brute_force_detected": brute_force_ips,
        "events": events,
    }


def _parse_windows_event_log(days: int = 7) -> dict:
    """
    Parse le Windows Security Event Log via wevtutil pour les événements de connexion.

    Event IDs supportés :
      - 4624 : Login réussi (Logon Success)
      - 4625 : Login échoué (Logon Failure)
      - 4634 : Logoff
      - 4648 : Logon avec credentials explicites (runas)
      - 4672 : Privilèges spéciaux assignés
    """
    result = {
        "logins": [],
        "ssh_sessions": [],
        "failed_attempts": {},
        "brute_force_detected": [],
        "total_events": 0,
    }

    try:
        # Construire la requête XPath pour les événements de sécurité
        # Limiter aux N derniers jours via timediff
        ms_per_day = 86400000  # millisecondes dans un jour
        time_delta_ms = days * ms_per_day

        xpath_query = (
            f"*[System["
            f"(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4648 or EventID=4672)"
            f" and TimeCreated[timediff(@SystemTime) <= {time_delta_ms}]"
            f"]]"
        )

        proc = subprocess.run(
            ["wevtutil", "qe", "Security", "/q:" + xpath_query, "/f:xml", "/c:500"],
            capture_output=True, text=True, timeout=30,
        )

        if proc.returncode != 0:
            log.warning("   ⚠ wevtutil échoué (code %d) — droits administrateur requis ?", proc.returncode)
            return result

        # wevtutil retourne un flux XML sans root — wrapper pour parser
        xml_content = f"<Events>{proc.stdout}</Events>"

        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError:
            log.warning("   ⚠ Impossible de parser la sortie XML de wevtutil")
            return result

        failed_ips = Counter()

        # Namespace du Windows Event Log XML
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

        for event in root.findall(".//e:Event", ns):
            system_el = event.find("e:System", ns)
            event_data_el = event.find("e:EventData", ns)
            if system_el is None:
                continue

            event_id_el = system_el.find("e:EventID", ns)
            time_el = system_el.find("e:TimeCreated", ns)
            if event_id_el is None:
                continue

            event_id = int(event_id_el.text or "0")
            timestamp = time_el.get("SystemTime", "") if time_el is not None else ""

            # Extraire les champs EventData
            data_fields = {}
            if event_data_el is not None:
                for data in event_data_el.findall("e:Data", ns):
                    name = data.get("Name", "")
                    value = data.text or ""
                    data_fields[name] = value

            result["total_events"] += 1

            # ── 4624 : Logon Success ─────────────────────────────────────
            if event_id == 4624:
                logon_type = data_fields.get("LogonType", "")
                user = data_fields.get("TargetUserName", "unknown")
                domain = data_fields.get("TargetDomainName", "")
                source_ip = data_fields.get("IpAddress", "")
                auth_package = data_fields.get("AuthenticationPackageName", "")

                # Logon types : 2=Interactive, 3=Network, 7=Unlock, 10=RDP, 11=Cached
                logon_type_map = {
                    "2": "Interactive", "3": "Network", "7": "Unlock",
                    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
                }
                logon_type_str = logon_type_map.get(logon_type, f"Type-{logon_type}")

                # Ignorer les logins système
                if user.endswith("$") or user in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"):
                    continue

                result["logins"].append({
                    "user": user,
                    "terminal": logon_type_str,
                    "ip": source_ip if source_ip and source_ip != "-" else "local",
                    "date": timestamp[:19].replace("T", " ") if timestamp else "",
                    "still_active": False,
                    "domain": domain,
                    "auth_method": auth_package,
                })

                # Si IP externe → ajouter comme session (réseau/RDP)
                if source_ip and source_ip not in ("-", "127.0.0.1", "::1") and logon_type in ("3", "10"):
                    result["ssh_sessions"].append({
                        "date": timestamp[:19].replace("T", " ") if timestamp else "",
                        "ip": source_ip,
                        "user": user,
                        "method": auth_package or logon_type_str,
                        "success": True,
                        "source": "windows_event_log",
                    })

            # ── 4625 : Logon Failure ─────────────────────────────────────
            elif event_id == 4625:
                user = data_fields.get("TargetUserName", "unknown")
                source_ip = data_fields.get("IpAddress", "")
                failure_reason = data_fields.get("FailureReason", "")
                sub_status = data_fields.get("SubStatus", "")

                if user.endswith("$"):
                    continue

                if source_ip and source_ip not in ("-", "127.0.0.1", "::1"):
                    failed_ips[source_ip] += 1
                    result["ssh_sessions"].append({
                        "date": timestamp[:19].replace("T", " ") if timestamp else "",
                        "ip": source_ip,
                        "user": user,
                        "method": failure_reason or f"SubStatus: {sub_status}",
                        "success": False,
                        "source": "windows_event_log",
                    })

            # ── 4648 : Explicit Credential Logon ─────────────────────────
            elif event_id == 4648:
                user = data_fields.get("SubjectUserName", "unknown")
                target_user = data_fields.get("TargetUserName", "")
                target_server = data_fields.get("TargetServerName", "")

                if not user.endswith("$"):
                    result["logins"].append({
                        "user": f"{user} → {target_user}",
                        "terminal": "RunAs/Explicit",
                        "ip": target_server or "local",
                        "date": timestamp[:19].replace("T", " ") if timestamp else "",
                        "still_active": False,
                    })

        # ── Détection brute force ────────────────────────────────────────
        result["failed_attempts"] = dict(failed_ips)
        for ip, count in failed_ips.items():
            if count >= 5:
                result["brute_force_detected"].append({
                    "ip": ip,
                    "attempts": count,
                    "source": "windows_event_log",
                })

    except FileNotFoundError:
        log.warning("   ⚠ wevtutil non trouvé — pas un système Windows ?")
    except subprocess.TimeoutExpired:
        log.warning("   ⚠ wevtutil timeout — trop d'événements ?")
    except Exception as e:
        log.warning("   ⚠ Erreur parsing Windows Event Log : %s", e)

    return result


def collect_connection_history(days: int = 7, log_path: Optional[str] = None) -> dict:
    """
    Collecte l'historique des connexions système.
    Supporte macOS, Linux et Windows.
    """
    log.info("📜 Collecte de l'historique des connexions (%d jours)...", days)

    system = platform.system().lower()
    result = {
        "system": system,
        "days_requested": days,
        "logins": [],
        "ssh_sessions": [],
        "failed_attempts": {},
        "brute_force_detected": [],
        "anomalies": [],
    }

    # ── Historique de login ────────────────────────────────────────────────
    if system == "windows":
        # Windows : utiliser wevtutil pour lire le Windows Event Log
        win_data = _parse_windows_event_log(days=days)
        result["logins"] = win_data.get("logins", [])
        result["ssh_sessions"].extend(win_data.get("ssh_sessions", []))
        for ip, count in win_data.get("failed_attempts", {}).items():
            result["failed_attempts"][ip] = result["failed_attempts"].get(ip, 0) + count
        result["brute_force_detected"].extend(win_data.get("brute_force_detected", []))
        log.info("   ✓ %d événements depuis Windows Event Log", win_data.get("total_events", 0))
    else:
        # macOS / Linux : commande `last`
        try:
            last_cmd = ["last", "-n", "200"]
            proc = subprocess.run(last_cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                result["logins"] = _parse_last_output(proc.stdout)
                log.info("   ✓ %d sessions de login trouvées (last)", len(result["logins"]))
        except Exception as e:
            log.warning("   ⚠ Commande `last` échouée : %s", e)

    # ── Auth log ─────────────────────────────────────────────────────────
    auth_log_paths = []
    if log_path:
        auth_log_paths = [log_path]
    elif system == "linux":
        auth_log_paths = ["/var/log/auth.log", "/var/log/secure"]
    elif system == "darwin":
        auth_log_paths = ["/var/log/system.log"]

    for path in auth_log_paths:
        if os.path.exists(path):
            auth_data = _parse_auth_log(path, days=days)
            if "error" not in auth_data:
                result["ssh_sessions"].extend(auth_data.get("ssh_sessions", []))
                for ip, count in auth_data.get("failed_attempts", {}).items():
                    result["failed_attempts"][ip] = result["failed_attempts"].get(ip, 0) + count
                result["brute_force_detected"].extend(auth_data.get("brute_force_detected", []))
                log.info("   ✓ %d événements auth depuis %s", auth_data["total_events"], path)
            break

    # ── macOS unified log (SSH) ──────────────────────────────────────────
    if system == "darwin":
        try:
            log_cmd = [
                "log", "show",
                "--predicate", 'process == "sshd" OR process == "loginwindow"',
                "--last", f"{days}d",
                "--style", "compact",
            ]
            proc = subprocess.run(log_cmd, capture_output=True, text=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                ssh_lines = [
                    l for l in proc.stdout.splitlines()
                    if "sshd" in l.lower() or "authenticated" in l.lower()
                ]
                if ssh_lines:
                    log.info("   ✓ %d entrées SSH depuis unified log macOS", len(ssh_lines))
                    # Extraire les IPs des entrées
                    ip_pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
                    for line in ssh_lines[:100]:
                        ips = ip_pattern.findall(line)
                        for ip in ips:
                            if not _is_private_ip(ip):
                                result["ssh_sessions"].append({
                                    "date": line[:19] if len(line) > 19 else "",
                                    "ip": ip,
                                    "source": "unified_log",
                                    "raw": line[:200],
                                })
        except Exception as e:
            log.debug("   ⚠ Unified log macOS échoué : %s", e)

    # ── Détection d'anomalies ────────────────────────────────────────────
    all_ips = Counter()
    for session in result.get("ssh_sessions", []):
        ip = session.get("ip", "")
        if ip and not _is_private_ip(ip):
            all_ips[ip] += 1

    for login in result.get("logins", []):
        ip = login.get("ip", "")
        if ip and not _is_private_ip(ip):
            all_ips[ip] += 1

    # Anomalie : trop d'IPs uniques (dispersion géographique)
    if len(all_ips) > 10:
        result["anomalies"].append({
            "type": "high_ip_diversity",
            "detail": f"{len(all_ips)} IPs externes uniques détectées dans l'historique",
            "severity": "MEDIUM",
        })

    # Anomalie : brute force
    for bf in result.get("brute_force_detected", []):
        result["anomalies"].append({
            "type": "brute_force",
            "detail": f"Brute force SSH depuis {bf['ip']} ({bf['attempts']} tentatives)",
            "severity": "HIGH",
            "ip": bf["ip"],
        })

    return result


# ══════════════════════════════════════════════════════════════════════════════
# 3. HISTORIQUE WEB (NAVIGATEURS)
# ══════════════════════════════════════════════════════════════════════════════

def _get_browser_paths() -> dict[str, list[str]]:
    """Retourne les chemins des bases SQLite d'historique par navigateur."""
    home = Path.home()
    system = platform.system().lower()
    paths = {}

    if system == "darwin":
        # Chrome
        chrome_base = home / "Library" / "Application Support" / "Google" / "Chrome"
        chrome_profiles = list(chrome_base.glob("*/History")) if chrome_base.exists() else []
        if chrome_profiles:
            paths["Chrome"] = [str(p) for p in chrome_profiles]

        # Firefox
        firefox_base = home / "Library" / "Application Support" / "Firefox" / "Profiles"
        firefox_profiles = list(firefox_base.glob("*/places.sqlite")) if firefox_base.exists() else []
        if firefox_profiles:
            paths["Firefox"] = [str(p) for p in firefox_profiles]

        # Safari
        safari_db = home / "Library" / "Safari" / "History.db"
        if safari_db.exists():
            paths["Safari"] = [str(safari_db)]

        # Brave
        brave_base = home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser"
        brave_profiles = list(brave_base.glob("*/History")) if brave_base.exists() else []
        if brave_profiles:
            paths["Brave"] = [str(p) for p in brave_profiles]

    elif system == "linux":
        # Chrome
        chrome_paths = [
            home / ".config" / "google-chrome" / "Default" / "History",
            home / ".config" / "chromium" / "Default" / "History",
        ]
        chrome_found = [str(p) for p in chrome_paths if p.exists()]
        if chrome_found:
            paths["Chrome"] = chrome_found

        # Firefox
        firefox_base = home / ".mozilla" / "firefox"
        firefox_profiles = list(firefox_base.glob("*/places.sqlite")) if firefox_base.exists() else []
        if firefox_profiles:
            paths["Firefox"] = [str(p) for p in firefox_profiles]

        # Brave
        brave_paths = [
            home / ".config" / "BraveSoftware" / "Brave-Browser" / "Default" / "History",
        ]
        brave_found = [str(p) for p in brave_paths if p.exists()]
        if brave_found:
            paths["Brave"] = brave_found

    elif system == "windows":
        localappdata = Path(os.environ.get("LOCALAPPDATA", ""))
        appdata = Path(os.environ.get("APPDATA", ""))

        if not localappdata.exists():
            return paths

        # Chrome
        chrome_base = localappdata / "Google" / "Chrome" / "User Data"
        chrome_profiles = list(chrome_base.glob("*/History")) if chrome_base.exists() else []
        if chrome_profiles:
            paths["Chrome"] = [str(p) for p in chrome_profiles]

        # Firefox
        if appdata.exists():
            firefox_base = appdata / "Mozilla" / "Firefox" / "Profiles"
            firefox_profiles = list(firefox_base.glob("*/places.sqlite")) if firefox_base.exists() else []
            if firefox_profiles:
                paths["Firefox"] = [str(p) for p in firefox_profiles]

        # Brave
        brave_base = localappdata / "BraveSoftware" / "Brave-Browser" / "User Data"
        brave_profiles = list(brave_base.glob("*/History")) if brave_base.exists() else []
        if brave_profiles:
            paths["Brave"] = [str(p) for p in brave_profiles]

        # Edge (Chromium)
        edge_base = localappdata / "Microsoft" / "Edge" / "User Data"
        edge_profiles = list(edge_base.glob("*/History")) if edge_base.exists() else []
        if edge_profiles:
            paths["Edge"] = [str(p) for p in edge_profiles]

    return paths


def _read_chrome_history(db_path: str, days: int = 7) -> list[dict]:
    """Lit l'historique Chrome depuis sa base SQLite."""
    entries = []
    # Chrome verrouille sa DB, on copie dans un fichier temporaire
    tmp_path = None
    try:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".sqlite")
        os.close(tmp_fd)
        shutil.copy2(db_path, tmp_path)

        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()

        # Chrome stocke les timestamps en microsecondes depuis le 1er Jan 1601
        chrome_epoch = datetime(1601, 1, 1)
        cutoff = datetime.now() - timedelta(days=days)
        cutoff_chrome = int((cutoff - chrome_epoch).total_seconds() * 1_000_000)

        cursor.execute("""
            SELECT u.url, u.title, u.visit_count, u.last_visit_time
            FROM urls u
            WHERE u.last_visit_time > ?
            ORDER BY u.last_visit_time DESC
            LIMIT 5000
        """, (cutoff_chrome,))

        for row in cursor.fetchall():
            url, title, visit_count, last_visit = row
            # Convertir timestamp Chrome -> datetime
            try:
                dt = chrome_epoch + timedelta(microseconds=last_visit)
                date_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            except (OverflowError, OSError):
                date_str = ""

            entries.append({
                "url": url or "",
                "title": title or "",
                "visit_count": visit_count or 0,
                "last_visit": date_str,
                "browser": "Chrome",
            })

        conn.close()
    except Exception as e:
        log.warning("   ⚠ Erreur lecture Chrome : %s", e)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return entries


def _read_firefox_history(db_path: str, days: int = 7) -> list[dict]:
    """Lit l'historique Firefox depuis sa base SQLite."""
    entries = []
    tmp_path = None
    try:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".sqlite")
        os.close(tmp_fd)
        shutil.copy2(db_path, tmp_path)

        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()

        # Firefox : timestamps en microsecondes UNIX epoch
        cutoff = datetime.now() - timedelta(days=days)
        cutoff_unix = int(cutoff.timestamp() * 1_000_000)

        cursor.execute("""
            SELECT p.url, p.title, p.visit_count, p.last_visit_date
            FROM moz_places p
            WHERE p.last_visit_date > ?
            ORDER BY p.last_visit_date DESC
            LIMIT 5000
        """, (cutoff_unix,))

        for row in cursor.fetchall():
            url, title, visit_count, last_visit = row
            try:
                dt = datetime.fromtimestamp(last_visit / 1_000_000)
                date_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            except (OverflowError, OSError, TypeError):
                date_str = ""

            entries.append({
                "url": url or "",
                "title": title or "",
                "visit_count": visit_count or 0,
                "last_visit": date_str,
                "browser": "Firefox",
            })

        conn.close()
    except Exception as e:
        log.warning("   ⚠ Erreur lecture Firefox : %s", e)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return entries


def _read_safari_history(db_path: str, days: int = 7) -> list[dict]:
    """Lit l'historique Safari depuis sa base SQLite."""
    entries = []
    tmp_path = None
    try:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".sqlite")
        os.close(tmp_fd)
        shutil.copy2(db_path, tmp_path)

        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()

        # Safari : timestamps en secondes depuis le 1er Jan 2001 (Core Data epoch)
        core_data_epoch = datetime(2001, 1, 1)
        cutoff = datetime.now() - timedelta(days=days)
        cutoff_safari = (cutoff - core_data_epoch).total_seconds()

        cursor.execute("""
            SELECT hi.url, hv.title, hi.visit_count, hv.visit_time
            FROM history_items hi
            JOIN history_visits hv ON hi.id = hv.history_item
            WHERE hv.visit_time > ?
            ORDER BY hv.visit_time DESC
            LIMIT 5000
        """, (cutoff_safari,))

        for row in cursor.fetchall():
            url, title, visit_count, visit_time = row
            try:
                dt = core_data_epoch + timedelta(seconds=visit_time)
                date_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            except (OverflowError, OSError, TypeError):
                date_str = ""

            entries.append({
                "url": url or "",
                "title": title or "",
                "visit_count": visit_count or 0,
                "last_visit": date_str,
                "browser": "Safari",
            })

        conn.close()
    except Exception as e:
        log.warning("   ⚠ Erreur lecture Safari : %s", e)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return entries


def collect_web_history(days: int = 7, browser: str = "all") -> dict:
    """
    Collecte l'historique web depuis les navigateurs installés.

    Args:
        days: Nombre de jours d'historique
        browser: "chrome", "firefox", "safari", ou "all"
    """
    log.info("🌍 Collecte de l'historique web (%d jours, navigateur: %s)...", days, browser)

    available_browsers = _get_browser_paths()
    all_entries = []
    browsers_found = []

    # Filtrer par navigateur demandé
    if browser != "all":
        browser_map = {"chrome": "Chrome", "firefox": "Firefox", "safari": "Safari", "brave": "Brave", "edge": "Edge"}
        target = browser_map.get(browser.lower(), "")
        if target:
            available_browsers = {k: v for k, v in available_browsers.items() if k == target}

    readers = {
        "Chrome": _read_chrome_history,
        "Firefox": _read_firefox_history,
        "Safari": _read_safari_history,
        "Brave": _read_chrome_history,   # Brave utilise le même format que Chrome
        "Edge": _read_chrome_history,    # Edge Chromium utilise le même format que Chrome
    }

    for browser_name, db_paths in available_browsers.items():
        reader = readers.get(browser_name)
        if not reader:
            continue

        for db_path in db_paths:
            entries = reader(db_path, days=days)
            if entries:
                all_entries.extend(entries)
                if browser_name not in browsers_found:
                    browsers_found.append(browser_name)
                log.info("   ✓ %s : %d entrées depuis %s", browser_name, len(entries), db_path)

    # Analyser les domaines
    domain_counter = Counter()
    suspicious_urls = []
    from urllib.parse import urlparse as _urlparse

    # Mots-clés suspects dans les URLs
    suspicious_keywords = [
        "phishing", "malware", "hack", "exploit", "crack", "keygen",
        "warez", "torrent", "darkweb", "onion", "login-verify",
        "account-update", "secure-banking",
    ]

    for entry in all_entries:
        url = entry.get("url", "")
        try:
            parsed = _urlparse(url)
            domain = parsed.hostname or ""
            if domain:
                domain_counter[domain] += 1

            # Détecter les URLs suspectes
            url_lower = url.lower()
            for kw in suspicious_keywords:
                if kw in url_lower:
                    suspicious_urls.append({
                        "url": url,
                        "keyword": kw,
                        "browser": entry.get("browser", ""),
                        "last_visit": entry.get("last_visit", ""),
                    })
                    break
        except Exception:
            pass

    # Top domaines
    top_domains = [
        {"domain": d, "visits": c}
        for d, c in domain_counter.most_common(50)
    ]

    # Plage temporelle
    dates = [e["last_visit"] for e in all_entries if e.get("last_visit")]
    date_range = {}
    if dates:
        dates_sorted = sorted(dates)
        date_range = {"from": dates_sorted[0], "to": dates_sorted[-1]}

    return {
        "browsers_found": browsers_found,
        "total_entries": len(all_entries),
        "unique_domains": len(domain_counter),
        "date_range": date_range,
        "top_domains": top_domains,
        "suspicious_urls": suspicious_urls,
        "entries": all_entries[:500],  # Limiter pour la sortie
    }


# ══════════════════════════════════════════════════════════════════════════════
# 4. ANALYSE TI DES IPs DÉCOUVERTES
# ══════════════════════════════════════════════════════════════════════════════

async def analyze_discovered_ips(
    active_data: dict,
    history_data: dict,
    web_data: dict,
    max_ips: int = 20,
    timeout: int = 10,
) -> dict:
    """
    Collecte toutes les IPs publiques découvertes et les analyse via les sources TI.
    Réutilise le module ip_analyzer existant.
    """
    from modules.ip_analyzer import analyze_ip

    log.info("🛡️ Analyse TI des IPs découvertes (max: %d)...", max_ips)

    # Collecter toutes les IPs publiques
    all_ips = Counter()

    # Depuis connexions actives
    for entry in active_data.get("external_ips", []):
        ip = entry.get("ip", "")
        if ip:
            all_ips[ip] += entry.get("connections", 1)

    # Depuis historique connexions
    for session in history_data.get("ssh_sessions", []):
        ip = session.get("ip", "")
        if ip and not _is_private_ip(ip):
            all_ips[ip] += 1

    for login in history_data.get("logins", []):
        ip = login.get("ip", "")
        if ip and not _is_private_ip(ip):
            all_ips[ip] += 1

    # Depuis historique web (extraire les IPs des URLs)
    for entry in web_data.get("entries", []):
        url = entry.get("url", "")
        ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", url)
        if ip_match:
            ip = ip_match.group(1)
            if not _is_private_ip(ip):
                all_ips[ip] += 1

    # Prendre les top IPs
    top_ips = [ip for ip, _ in all_ips.most_common(max_ips)]

    if not top_ips:
        return {"total_unique_ips": 0, "total_analyzed": 0, "threats": [], "results": []}

    log.info("   📊 %d IPs publiques uniques trouvées, analyse des top %d...",
             len(all_ips), len(top_ips))

    # Analyser en parallèle
    tasks = [analyze_ip(ip, timeout=timeout) for ip in top_ips]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    analyzed = []
    threats = []

    for i, res in enumerate(results):
        ip = top_ips[i]
        if isinstance(res, Exception):
            analyzed.append({"ip": ip, "error": str(res)})
            continue

        risk = res.get("risk", {})
        geo = res.get("geolocation", {})

        entry = {
            "ip": ip,
            "occurrences": all_ips[ip],
            "risk_level": risk.get("level", "UNKNOWN"),
            "risk_score": risk.get("score", 0.0),
            "country": geo.get("country", ""),
            "country_code": geo.get("country_code", ""),
            "isp": geo.get("isp", ""),
            "org": geo.get("org", ""),
            "is_tor": res.get("detections", {}).get("is_tor_exit", False),
            "is_proxy": res.get("detections", {}).get("is_proxy", False),
            "dnsbl_listed": res.get("dnsbl", {}).get("listed_count", 0),
            "risk_factors": risk.get("risk_factors", []),
        }
        analyzed.append(entry)

        if risk.get("level") in ("MALICIOUS", "HIGH_RISK", "SUSPICIOUS"):
            threats.append(entry)

    return {
        "total_unique_ips": len(all_ips),
        "total_analyzed": len(top_ips),
        "threats": threats,
        "results": analyzed,
    }


# ══════════════════════════════════════════════════════════════════════════════
# ORCHESTRATEUR PRINCIPAL
# ══════════════════════════════════════════════════════════════════════════════

async def analyze_netmon(
    mode: str = "full",
    analyze: bool = False,
    max_ips: int = 20,
    days: int = 7,
    browser: str = "all",
    log_path: Optional[str] = None,
    timeout: int = 10,
    offline: bool = False,
) -> dict:
    """
    Point d'entrée principal du module netmon.

    Args:
        mode: "active" | "history" | "web" | "full"
        analyze: Si True, effectue une analyse TI des IPs découvertes
        max_ips: Nombre max d'IPs à analyser
        days: Nombre de jours d'historique
        browser: Navigateur cible ("chrome", "firefox", "safari", "all")
        log_path: Chemin custom vers un fichier de log
        timeout: Timeout par source TI
        offline: Mode hors-ligne (pas d'analyse TI)
    """
    start_time = time.time()

    log.info("🔌 Analyse netmon — mode: %s", mode)

    result = {
        "meta": {
            "tool": "donzark",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "mode": mode,
        },
        "target": {
            "type": "netmon",
            "value": mode,
        },
    }

    active_data = {}
    history_data = {}
    web_data = {}

    # ── Collecter selon le mode ──────────────────────────────────────────
    if mode in ("active", "full"):
        active_data = collect_active_connections()
        result["active_connections"] = active_data

    if mode in ("history", "full"):
        history_data = collect_connection_history(days=days, log_path=log_path)
        result["connection_history"] = history_data

    if mode in ("web", "full"):
        web_data = collect_web_history(days=days, browser=browser)
        result["web_history"] = web_data

    # ── Analyse TI des IPs ───────────────────────────────────────────────
    if analyze and not offline:
        ip_analysis = await analyze_discovered_ips(
            active_data=active_data,
            history_data=history_data,
            web_data=web_data,
            max_ips=max_ips,
            timeout=timeout,
        )
        result["ip_analysis"] = ip_analysis
    elif analyze and offline:
        log.warning("Mode OFFLINE : analyse TI des IPs ignorée")
        result["ip_analysis"] = {"skipped": True, "reason": "offline mode"}

    # ── Score de risque global ───────────────────────────────────────────
    risk_score = 0.0
    risk_factors = []

    # Risques depuis connexions actives
    active_risks = active_data.get("risks", [])
    for r in active_risks:
        if r.get("severity") == "CRITICAL":
            risk_score += 0.3
        elif r.get("severity") == "HIGH":
            risk_score += 0.15
        risk_factors.append(r.get("detail", ""))

    # Risques depuis historique
    history_anomalies = history_data.get("anomalies", [])
    for a in history_anomalies:
        if a.get("severity") == "HIGH":
            risk_score += 0.2
        elif a.get("severity") == "MEDIUM":
            risk_score += 0.1
        risk_factors.append(a.get("detail", ""))

    # Risques depuis web
    suspicious_count = len(web_data.get("suspicious_urls", []))
    if suspicious_count > 0:
        risk_score += min(0.2, suspicious_count * 0.05)
        risk_factors.append(f"{suspicious_count} URLs suspectes dans l'historique web")

    # Risques depuis analyse TI
    if "ip_analysis" in result and not result.get("ip_analysis", {}).get("skipped"):
        ti_threats = result["ip_analysis"].get("threats", [])
        for t in ti_threats:
            if t.get("risk_level") == "MALICIOUS":
                risk_score += 0.25
            elif t.get("risk_level") == "HIGH_RISK":
                risk_score += 0.15
            elif t.get("risk_level") == "SUSPICIOUS":
                risk_score += 0.05
            risk_factors.append(
                f"IP {t['ip']} — {t['risk_level']} "
                f"({t.get('country', '')}, {t.get('isp', '')})"
            )

    risk_score = min(risk_score, 1.0)

    if risk_score >= 0.8:
        level = "MALICIOUS"
    elif risk_score >= 0.5:
        level = "HIGH_RISK"
    elif risk_score >= 0.25:
        level = "SUSPICIOUS"
    else:
        level = "CLEAN"

    result["risk"] = {
        "score": round(risk_score, 4),
        "level": level,
        "risk_factors": risk_factors,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
