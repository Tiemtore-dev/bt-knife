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

    @staticmethod
    def _packet_to_dict(pkt, IP, IPv6, TCP, UDP, ICMP, Raw) -> dict | None:
        """Convertit un paquet Scapy (IPv4/IPv6) en dict pour snort_rs."""
        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            ip_proto = int(ip_layer.proto)
        elif pkt.haslayer(IPv6):
            ip_layer = pkt[IPv6]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            ip_proto = int(ip_layer.nh)
        else:
            return None

        if pkt.haslayer(TCP):
            proto = "tcp"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            proto = "udp"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
            flags = ""
        elif pkt.haslayer(ICMP):
            proto = "icmp"
            src_port = 0
            dst_port = 0
            flags = ""
        elif ip_proto == 58:
            proto = "icmpv6"
            src_port = 0
            dst_port = 0
            flags = ""
        else:
            proto = "ip"
            src_port = 0
            dst_port = 0
            flags = ""

        return {
            "proto": proto,
            "ip_proto": ip_proto,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "payload": bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b"",
            "flags": flags,
        }

    def scan_packets(self, packets, filepath: str = "", max_packets: int = 50_000, batch_size: int = 2000) -> dict:
        """
        Scanne une liste de paquets Scapy déjà chargés via scan_packets_batch (Rayon).
        Évite de relire le fichier PCAP deux fois.
        """
        start = time.time()
        if not self.rules:
            return {
                "file": filepath,
                "rules_loaded": 0,
                "warning": "Aucune regle Snort chargee",
                "alerts": [],
            }

        try:
            from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw
        except ImportError:
            return {"error": "scapy non installe - pip install scapy"}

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
        batch: list[dict] = []
        batch_indices: list[int] = []

        def _flush_batch():
            if not batch:
                return
            matches = self._engine.scan_packets_batch(batch)
            for m in matches:
                results["total_alerts"] += 1
                priority = m.get("priority", 3)
                classtype = m.get("classtype", "unknown")
                results["summary_by_priority"][priority] = results["summary_by_priority"].get(priority, 0) + 1
                results["summary_by_classtype"][classtype] = results["summary_by_classtype"].get(classtype, 0) + 1

                sid = m.get("sid", 0)
                if sid not in seen_sids:
                    seen_sids.add(sid)
                    local_idx = int(m.get("packet_index", 0))
                    pkt_info = batch[local_idx]
                    pkt_idx = batch_indices[local_idx]
                    results["alerts"].append({
                        **m,
                        "packet_index": pkt_idx,
                        "src": f"{pkt_info['src_ip']}:{pkt_info['src_port']}",
                        "dst": f"{pkt_info['dst_ip']}:{pkt_info['dst_port']}",
                    })
            batch.clear()
            batch_indices.clear()

        for i, pkt in enumerate(packets):
            if i >= max_packets:
                break
            pkt_info = self._packet_to_dict(pkt, IP, IPv6, TCP, UDP, ICMP, Raw)
            if pkt_info is None:
                continue
            results["packets_scanned"] += 1
            batch.append(pkt_info)
            batch_indices.append(i)
            if len(batch) >= batch_size:
                _flush_batch()

        _flush_batch()
        results["scan_duration_ms"] = int((time.time() - start) * 1000)
        return results

    def scan_pcap(self, filepath: str, max_packets: int = 50_000) -> dict:
        """
        Scanne un fichier PCAP avec toutes les regles Snort/Suricata.
        Utilise scapy pour le parsing et snort_rs (batch Rayon) pour le matching.
        """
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
        try:
            from scapy.all import rdpcap
        except ImportError:
            return {"error": "scapy non installe - pip install scapy"}

        try:
            packets = rdpcap(filepath)
        except Exception as e:
            return {"error": f"Erreur lecture PCAP : {e}"}

        return self.scan_packets(packets, filepath=filepath, max_packets=max_packets)
