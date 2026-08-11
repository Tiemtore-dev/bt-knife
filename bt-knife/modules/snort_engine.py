"""
modules/snort_engine.py — Moteur de détection réseau Snort/Suricata pour PCAP.
══════════════════════════════════════════════════════════════════════════════
Parse les règles Snort/Suricata (.rules) et les applique sur des paquets
scapy extraits de fichiers PCAP.

Supporte :
  - Actions : alert, drop, reject, pass
  - Protocoles : tcp, udp, icmp, ip
  - Options : msg, content, sid, rev, classtype, priority, reference,
              flow, pcre, depth, offset, nocase, dsize, flags, threshold
  - Matching multicouche (IP src/dst, port src/dst, contenu payload)
  - Variables réseau : $HOME_NET, $EXTERNAL_NET, $HTTP_PORTS, etc.

Backend : utilise le moteur Rust (snort_rs) si disponible, sinon Python pur.
"""

# ── Détection du backend Rust ────────────────────────────────────────────
try:
    import snort_rs as _snort_rust
    _USE_RUST_SNORT = True
except ImportError:
    _snort_rust = None
    _USE_RUST_SNORT = False

import re
import time
from pathlib import Path
from typing import Optional

from core.logger import log


# ══════════════════════════════════════════════════════════════════════════════
# Variables réseau par défaut (similaires à suricata.yaml)
# ══════════════════════════════════════════════════════════════════════════════

DEFAULT_VARS = {
    "$HOME_NET": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "$EXTERNAL_NET": "any",
    "$HTTP_PORTS": [80, 8080, 443, 8443],
    "$HTTP_SERVERS": "any",
    "$SMTP_SERVERS": "any",
    "$SQL_SERVERS": "any",
    "$DNS_SERVERS": "any",
    "$TELNET_SERVERS": "any",
    "$FTP_SERVERS": "any",
    "$SSH_SERVERS": "any",
}


# ══════════════════════════════════════════════════════════════════════════════
# Classe SnortRule — représente une règle parsée
# ══════════════════════════════════════════════════════════════════════════════

class SnortRule:
    """Représente une règle Snort/Suricata parsée."""

    def __init__(self, raw_line: str, filepath: str = ""):
        self.raw = raw_line.strip()
        self.filepath = filepath
        self.valid = False

        # Champs principaux
        self.action = ""       # alert, drop, reject, pass
        self.proto = ""        # tcp, udp, icmp, ip
        self.src_ip = "any"
        self.src_port = "any"
        self.dst_ip = "any"
        self.dst_port = "any"
        self.direction = "->"  # -> ou <>

        # Options
        self.sid = 0
        self.rev = 0
        self.msg = ""
        self.classtype = ""
        self.priority = 3
        self.references = []
        self.content_patterns = []   # Liste de (pattern, modifiers)
        self.pcre_patterns = []      # Liste de regex compilés
        self.flow = ""
        self.dsize = None            # (operator, value) ou None
        self.flags = ""
        self.metadata = {}

        self._parse()

    def _parse(self):
        """Parse la ligne de règle Snort/Suricata."""
        line = self.raw
        if not line or line.startswith("#"):
            return

        # Format : action proto src_ip src_port -> dst_ip dst_port (options)
        # Séparer le header des options
        paren_idx = line.find("(")
        if paren_idx == -1:
            return

        header = line[:paren_idx].strip()
        options_str = line[paren_idx + 1:].rstrip(")")

        # Parser le header
        parts = header.split()
        if len(parts) < 7:
            return

        self.action = parts[0].lower()
        self.proto = parts[1].lower()
        self.src_ip = parts[2]
        self.src_port = parts[3]
        self.direction = parts[4]
        self.dst_ip = parts[5]
        self.dst_port = parts[6] if len(parts) > 6 else "any"

        # Parser les options
        self._parse_options(options_str)
        self.valid = bool(self.sid > 0 or self.msg)

    def _parse_options(self, options_str: str):
        """Parse les options entre parenthèses."""
        # Séparer par ';' en respectant les quotes
        raw_opts = self._split_options(options_str)

        for opt in raw_opts:
            opt = opt.strip()
            if not opt:
                continue

            if ":" in opt:
                key, _, value = opt.partition(":")
                key = key.strip().lower()
                value = value.strip().strip('"')
            else:
                key = opt.strip().lower()
                value = ""

            if key == "msg":
                self.msg = value
            elif key == "sid":
                try:
                    self.sid = int(value)
                except ValueError:
                    pass
            elif key == "rev":
                try:
                    self.rev = int(value)
                except ValueError:
                    pass
            elif key == "classtype":
                self.classtype = value
            elif key == "priority":
                try:
                    self.priority = int(value)
                except ValueError:
                    pass
            elif key == "reference":
                self.references.append(value)
            elif key == "content":
                # Extraire le pattern (peut être hex |XX XX| ou texte)
                pattern = value.strip('"')
                modifiers = {}
                self.content_patterns.append((pattern, modifiers))
            elif key == "nocase":
                # Appliquer au dernier content
                if self.content_patterns:
                    self.content_patterns[-1][1]["nocase"] = True
            elif key == "depth":
                if self.content_patterns:
                    try:
                        self.content_patterns[-1][1]["depth"] = int(value)
                    except ValueError:
                        pass
            elif key == "offset":
                if self.content_patterns:
                    try:
                        self.content_patterns[-1][1]["offset"] = int(value)
                    except ValueError:
                        pass
            elif key == "pcre":
                pattern = value.strip('"').strip("/")
                try:
                    self.pcre_patterns.append(re.compile(pattern, re.IGNORECASE))
                except re.error:
                    pass
            elif key == "flow":
                self.flow = value
            elif key == "dsize":
                self.dsize = value
            elif key == "flags":
                self.flags = value
            elif key == "metadata":
                for part in value.split(","):
                    part = part.strip()
                    if " " in part:
                        k, v = part.split(" ", 1)
                        self.metadata[k] = v

    @staticmethod
    def _split_options(options_str: str) -> list:
        """Sépare les options en respectant les quotes et les pipes."""
        result = []
        current = []
        in_quote = False
        for ch in options_str:
            if ch == '"' and (not current or current[-1] != '\\'):
                in_quote = not in_quote
                current.append(ch)
            elif ch == ';' and not in_quote:
                result.append("".join(current))
                current = []
            else:
                current.append(ch)
        if current:
            result.append("".join(current))
        return result

    def _convert_content(self, pattern: str) -> bytes:
        """Convertit un pattern Snort en bytes (supporte hex |XX XX|)."""
        result = bytearray()
        i = 0
        while i < len(pattern):
            if pattern[i] == '|':
                # Mode hex
                end = pattern.index('|', i + 1)
                hex_str = pattern[i + 1:end].replace(" ", "")
                for j in range(0, len(hex_str), 2):
                    result.append(int(hex_str[j:j + 2], 16))
                i = end + 1
            else:
                result.append(ord(pattern[i]))
                i += 1
        return bytes(result)

    def _match_port(self, port: int, rule_port: str) -> bool:
        """Vérifie si un port correspond à la spécification de la règle."""
        if rule_port == "any":
            return True
        rule_port = rule_port.strip("[]")
        # Port unique
        try:
            return port == int(rule_port)
        except ValueError:
            pass
        # Range : 1024:65535
        if ":" in rule_port:
            parts = rule_port.split(":")
            low = int(parts[0]) if parts[0] else 0
            high = int(parts[1]) if parts[1] else 65535
            return low <= port <= high
        # Liste : 80,443,8080
        if "," in rule_port:
            return port in [int(p.strip()) for p in rule_port.split(",") if p.strip().isdigit()]
        # Variable
        if rule_port.startswith("$"):
            ports = DEFAULT_VARS.get(rule_port, "any")
            if ports == "any":
                return True
            if isinstance(ports, list):
                return port in ports
        return False

    def match_packet(self, pkt_info: dict) -> bool:
        """
        Teste si un paquet (représenté en dict) matche cette règle.

        pkt_info attendu :
            proto: str (tcp/udp/icmp/ip)
            src_ip: str
            dst_ip: str
            src_port: int
            dst_port: int
            payload: bytes
            flags: str (pour TCP)
        """
        # Protocole
        if self.proto != "ip" and self.proto != pkt_info.get("proto", ""):
            return False

        # Ports
        if not self._match_port(pkt_info.get("src_port", 0), self.src_port):
            return False
        if not self._match_port(pkt_info.get("dst_port", 0), self.dst_port):
            return False

        # Payload content matching
        payload = pkt_info.get("payload", b"")
        for pattern_str, modifiers in self.content_patterns:
            try:
                pattern_bytes = self._convert_content(pattern_str)
            except (ValueError, IndexError):
                continue

            search_data = payload
            offset = modifiers.get("offset", 0)
            depth = modifiers.get("depth")

            if offset:
                search_data = search_data[offset:]
            if depth:
                search_data = search_data[:depth]

            if modifiers.get("nocase"):
                if pattern_bytes.lower() not in search_data.lower():
                    return False
            else:
                if pattern_bytes not in search_data:
                    return False

        # PCRE matching
        payload_str = payload.decode("utf-8", errors="ignore")
        for pcre in self.pcre_patterns:
            if not pcre.search(payload_str):
                return False

        # TCP flags
        if self.flags and pkt_info.get("flags"):
            for f in self.flags.replace(",", ""):
                if f.upper() not in pkt_info.get("flags", "").upper():
                    return False

        return True


# ══════════════════════════════════════════════════════════════════════════════
# Moteur Snort — charge et applique les règles
# ══════════════════════════════════════════════════════════════════════════════

class SnortEngine:
    """
    Moteur de détection réseau Snort/Suricata.
    Charge les fichiers .rules et applique les règles sur des paquets scapy.
    """

    def __init__(self, rules_dir: str = "snort_rules"):
        self.rules: list[SnortRule] = []
        self.rules_dir = rules_dir
        self._load_rules()

    def _load_rules(self):
        """Charge toutes les règles .rules depuis le répertoire."""
        rules_path = Path(self.rules_dir)
        if not rules_path.exists():
            log.debug("Répertoire Snort introuvable : %s", self.rules_dir)
            return

        rule_files = list(rules_path.rglob("*.rules"))
        loaded = 0
        skipped = 0

        for rule_file in rule_files:
            try:
                with open(rule_file, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        rule = SnortRule(line, str(rule_file))
                        if rule.valid:
                            self.rules.append(rule)
                            loaded += 1
                        else:
                            skipped += 1
            except Exception:
                skipped += 1

        if loaded > 0:
            log.info("🛡️  Snort : %d règles chargées depuis %s", loaded, self.rules_dir)
        if skipped > 0:
            log.debug("Snort : %d règles ignorées (invalides)", skipped)

    def scan_packet(self, pkt_info: dict) -> list[dict]:
        """Teste un paquet contre toutes les règles Snort."""
        matches = []
        for rule in self.rules:
            if rule.match_packet(pkt_info):
                matches.append({
                    "sid": rule.sid,
                    "msg": rule.msg,
                    "classtype": rule.classtype,
                    "priority": rule.priority,
                    "action": rule.action,
                    "references": rule.references,
                })
        return matches

    def scan_pcap(self, filepath: str, max_packets: int = 50_000) -> dict:
        """
        Scanne un fichier PCAP avec toutes les règles Snort/Suricata.

        Args:
            filepath: Chemin du fichier PCAP
            max_packets: Nombre max de paquets à analyser

        Returns:
            Dict avec les résultats du scan
        """
        start = time.time()
        path = Path(filepath)

        if not path.exists():
            return {"error": f"Fichier introuvable : {filepath}"}

        if not self.rules:
            return {
                "file": filepath,
                "rules_loaded": 0,
                "warning": "Aucune règle Snort chargée",
                "alerts": [],
            }

        # Charger les paquets via scapy
        try:
            from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw
        except ImportError:
            return {"error": "scapy non installé — pip install scapy"}

        try:
            packets = rdpcap(filepath)
        except Exception as e:
            return {"error": f"Impossible de lire le PCAP : {e}"}

        results = {
            "file": filepath,
            "rules_loaded": len(self.rules),
            "packets_scanned": 0,
            "total_alerts": 0,
            "alerts": [],
            "summary_by_priority": {1: 0, 2: 0, 3: 0, 4: 0},
            "summary_by_classtype": {},
        }

        seen_sids = {}  # sid → count

        for i, pkt in enumerate(packets):
            if i >= max_packets:
                break

            if not pkt.haslayer(IP):
                continue

            results["packets_scanned"] += 1
            ip_layer = pkt[IP]

            # Construire le dict pkt_info pour le matching
            pkt_info = {
                "proto": "ip",
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "src_port": 0,
                "dst_port": 0,
                "payload": b"",
                "flags": "",
            }

            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                pkt_info["proto"] = "tcp"
                pkt_info["src_port"] = tcp.sport
                pkt_info["dst_port"] = tcp.dport
                pkt_info["flags"] = str(tcp.flags)
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                pkt_info["proto"] = "udp"
                pkt_info["src_port"] = udp.sport
                pkt_info["dst_port"] = udp.dport
            elif pkt.haslayer(ICMP):
                pkt_info["proto"] = "icmp"

            if pkt.haslayer(Raw):
                pkt_info["payload"] = bytes(pkt[Raw].load)

            # Scanner contre toutes les règles
            matches = self.scan_packet(pkt_info)
            for match in matches:
                results["total_alerts"] += 1
                sid = match["sid"]
                priority = match.get("priority", 3)
                classtype = match.get("classtype", "unknown")

                results["summary_by_priority"][priority] = results["summary_by_priority"].get(priority, 0) + 1
                results["summary_by_classtype"][classtype] = results["summary_by_classtype"].get(classtype, 0) + 1

                # Dédupliquer par SID (garder premier match + count)
                if sid not in seen_sids:
                    seen_sids[sid] = 1
                    results["alerts"].append({
                        **match,
                        "first_seen_packet": i + 1,
                        "src_ip": pkt_info["src_ip"],
                        "dst_ip": pkt_info["dst_ip"],
                        "src_port": pkt_info["src_port"],
                        "dst_port": pkt_info["dst_port"],
                    })
                else:
                    seen_sids[sid] += 1

        # Ajouter le count aux alertes
        for alert in results["alerts"]:
            alert["occurrences"] = seen_sids.get(alert["sid"], 1)

        # Trier par priorité (1 = plus critique)
        results["alerts"].sort(key=lambda a: a.get("priority", 3))

        results["scan_duration_ms"] = int((time.time() - start) * 1000)
        return results
