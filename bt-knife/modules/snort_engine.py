"""
modules/snort_engine.py - Moteur de detection reseau Snort/Suricata pour PCAP.
Wrapper autour du moteur Rust (snort_rs) haute performance.
"""

import time
from pathlib import Path

import snort_rs

from core.logger import log


_BASE_DIR = Path(__file__).resolve().parent.parent


class SnortEngine:
    """
    Moteur de detection reseau Snort/Suricata.
    Charge les fichiers .rules et les applique sur des paquets via le moteur Rust.
    """

    def __init__(self, rules_dir: str = "snort_rules"):
        candidate = Path(rules_dir)
        if not candidate.is_absolute() and not candidate.exists():
            pkg_candidate = _BASE_DIR / rules_dir
            if pkg_candidate.exists():
                candidate = pkg_candidate
        self.rules_dir = str(candidate)
        self._engine = snort_rs.SnortEngine()
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        """Charge toutes les regles .rules depuis le repertoire."""
        try:
            stats = self._engine.load_rules(self.rules_dir)
            loaded = stats.get("loaded", 0)
            skipped = stats.get("skipped", 0)
            self.rules = [None] * self._engine.rule_count()
            if loaded > 0:
                log.info("Snort : %d regles chargees depuis %s", loaded, self.rules_dir)
            if skipped > 0:
                log.debug("Snort : %d regles ignorees (invalides)", skipped)
        except Exception as e:
            log.debug("Snort non disponible : %s", e)
            self.rules = []

    def scan_packet(self, pkt_info: dict) -> list[dict]:
        """Teste un paquet contre toutes les regles Snort."""
        try:
            return self._engine.scan_packet(pkt_info)
        except Exception as e:
            log.debug("Erreur scan_packet Snort : %s", e)
            return []

    def scan_pcap(self, filepath: str, max_packets: int = 50_000) -> dict:
        """
        Scanne un fichier PCAP avec toutes les regles Snort/Suricata.
        Utilise scapy pour le parsing et snort_rs pour le matching.
        """
        start = time.time()
        path = Path(filepath)

        if not path.exists():
            return {"error": f"Fichier introuvable : {filepath}"}

        if not self.rules:
            return {
                "file": filepath,
                "rules_loaded": 0,
                "warning": "Aucune regle Snort chargee",
                "alerts": [],
            }

        # Parser le PCAP avec scapy
        try:
            from scapy.all import rdpcap, IP, TCP, UDP, Raw
        except ImportError:
            return {"error": "scapy non installe - pip install scapy"}

        try:
            packets = rdpcap(filepath)
        except Exception as e:
            return {"error": f"Erreur lecture PCAP : {e}"}

        results = {
            "file": filepath,
            "rules_loaded": self._engine.rule_count(),
            "packets_scanned": 0,
            "total_alerts": 0,
            "alerts": [],
            "summary_by_priority": {},
            "summary_by_classtype": {},
        }

        seen_sids = set()

        for i, pkt in enumerate(packets):
            if i >= max_packets:
                break
            if not pkt.haslayer(IP):
                continue

            results["packets_scanned"] += 1
            ip = pkt[IP]

            pkt_info = {
                "proto": "tcp" if pkt.haslayer(TCP) else ("udp" if pkt.haslayer(UDP) else "ip"),
                "src_ip": ip.src,
                "dst_ip": ip.dst,
                "src_port": pkt.sport if hasattr(pkt, "sport") else 0,
                "dst_port": pkt.dport if hasattr(pkt, "dport") else 0,
                "payload": bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b"",
                "flags": str(pkt[TCP].flags) if pkt.haslayer(TCP) else "",
            }

            matches = self.scan_packet(pkt_info)
            for m in matches:
                results["total_alerts"] += 1
                priority = m.get("priority", 3)
                classtype = m.get("classtype", "unknown")
                results["summary_by_priority"][priority] = results["summary_by_priority"].get(priority, 0) + 1
                results["summary_by_classtype"][classtype] = results["summary_by_classtype"].get(classtype, 0) + 1

                sid = m.get("sid", 0)
                if sid not in seen_sids:
                    seen_sids.add(sid)
                    results["alerts"].append({
                        **m,
                        "packet_index": i,
                        "src": f"{pkt_info['src_ip']}:{pkt_info['src_port']}",
                        "dst": f"{pkt_info['dst_ip']}:{pkt_info['dst_port']}",
                    })

        results["scan_duration_ms"] = int((time.time() - start) * 1000)
        return results
