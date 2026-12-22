"""
modules/attack_reconstructor.py — Module de reconstitution d'attaques.
══════════════════════════════════════════════════════════════════════
Corrèle les événements provenant de multiples sources (PCAP, logs,
Sigma, Snort) pour reconstruire la chronologie d'une attaque et
mapper les phases au framework MITRE ATT&CK.

Fonctionnalités :
  1. Normalisation des événements en SecurityEvent uniformes
  2. Ingestion multi-source (PCAP, logs, Sigma, Snort IDS)
  3. Mapping automatique Sigma tags / Snort classtype → MITRE ATT&CK
  4. Construction d'une timeline chronologique
  5. Identification des acteurs (attaquant / victime / C2)
  6. Regroupement par phase Kill Chain
  7. Calcul de métriques et recommandations
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from core.logger import log


# ══════════════════════════════════════════════════════════════════════════════
# SecurityEvent — Événement de sécurité normalisé
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class SecurityEvent:
    """
    Représentation unifiée d'un événement de sécurité,
    quelle que soit sa source d'origine.
    """
    timestamp: float                     # UNIX epoch (secondes)
    event_type: str                      # "network" | "sigma" | "snort" | "ioc" | "threat"
    source_ip: str = ""                  # IP source
    dest_ip: str = ""                    # IP destination
    source_port: int = 0                 # Port source
    dest_port: int = 0                   # Port destination
    protocol: str = ""                   # TCP/UDP/DNS/HTTP/ICMP...
    severity: str = "INFO"               # CRITICAL/HIGH/MEDIUM/LOW/INFO
    title: str = ""                      # Titre de l'alerte/événement
    description: str = ""                # Description détaillée
    mitre_tactic: str = ""               # Tactique MITRE ATT&CK
    mitre_technique: str = ""            # ID technique (ex: T1190)
    kill_chain_phase: str = ""           # Phase Kill Chain dérivée
    raw_data: dict = field(default_factory=dict)

    def __lt__(self, other: SecurityEvent) -> bool:
        """Permet le tri chronologique par timestamp."""
        return self.timestamp < other.timestamp


# ══════════════════════════════════════════════════════════════════════════════
# Mappings MITRE ATT&CK
# ══════════════════════════════════════════════════════════════════════════════

# Mapping tactique MITRE → phase Kill Chain
TACTIC_TO_KILL_CHAIN: dict[str, str] = {
    "reconnaissance":        "🔍 Reconnaissance",
    "resource-development":  "🔧 Resource Development",
    "initial-access":        "🚪 Initial Access",
    "execution":             "⚙️ Execution",
    "persistence":           "🔗 Persistence",
    "privilege-escalation":  "📈 Privilege Escalation",
    "defense-evasion":       "🛡️ Defense Evasion",
    "credential-access":     "🔑 Credential Access",
    "discovery":             "🔭 Discovery",
    "lateral-movement":      "🏃 Lateral Movement",
    "collection":            "📦 Collection",
    "command-and-control":   "🎯 Command & Control",
    "exfiltration":          "📤 Exfiltration",
    "impact":                "💥 Impact",
}

# Mapping Snort classtype → tactique MITRE ATT&CK
SNORT_CLASSTYPE_TO_TACTIC: dict[str, str] = {
    # Reconnaissance
    "attempted-recon":           "reconnaissance",
    "successful-recon-limited":  "reconnaissance",
    "successful-recon-largescale": "reconnaissance",
    "misc-activity":             "reconnaissance",
    "network-scan":              "reconnaissance",
    "icmp-event":                "reconnaissance",
    # Initial Access
    "attempted-admin":           "initial-access",
    "web-application-attack":    "initial-access",
    "web-application-activity":  "initial-access",
    "attempted-user":            "initial-access",
    "successful-admin":          "initial-access",
    "successful-user":           "initial-access",
    # Execution
    "shellcode-detect":          "execution",
    "rpc-portmap-decode":        "execution",
    # Persistence
    "trojan-activity":           "persistence",
    "suspicious-login":          "persistence",
    # Credential Access
    "unsuccessful-user":         "credential-access",
    "default-login-attempt":     "credential-access",
    # Defense Evasion
    "protocol-command-decode":   "defense-evasion",
    "policy-violation":          "defense-evasion",
    "bad-unknown":               "defense-evasion",
    "not-suspicious":            "defense-evasion",
    # C2
    "trojan-activity":           "command-and-control",
    "misc-attack":               "command-and-control",
    # Exfiltration
    "suspicious-filename-detect": "exfiltration",
    "string-detect":              "exfiltration",
    # Lateral Movement
    "system-call-detect":        "lateral-movement",
    # Impact
    "denial-of-service":         "impact",
    "attempted-dos":             "impact",
    "kickass-porn":              "impact",
}

# Sévérité Sigma → sévérité normalisée
SIGMA_SEVERITY_MAP: dict[str, str] = {
    "critical":      "CRITICAL",
    "high":          "HIGH",
    "medium":        "MEDIUM",
    "low":           "LOW",
    "informational": "INFO",
}

# Sévérité Snort priority → sévérité normalisée
SNORT_PRIORITY_MAP: dict[int, str] = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
    4: "LOW",
}

# Recommandations par phase Kill Chain
PHASE_RECOMMENDATIONS: dict[str, list[str]] = {
    "🔍 Reconnaissance": [
        "Bloquer les IPs sources des scans au niveau du pare-feu",
        "Vérifier les politiques de network segmentation",
        "Activer le rate-limiting sur les services exposés",
    ],
    "🚪 Initial Access": [
        "Patcher les vulnérabilités exploitées (CVEs identifiées)",
        "Renforcer les règles WAF pour bloquer les patterns d'attaque détectés",
        "Auditer les services exposés sur Internet",
    ],
    "⚙️ Execution": [
        "Restreindre l'exécution de scripts (AppLocker, SELinux)",
        "Auditer les processus lancés sur les hôtes compromis",
        "Vérifier les tâches planifiées et services ajoutés",
    ],
    "🔗 Persistence": [
        "Scanner les web shells sur les serveurs web",
        "Vérifier les clés de registre Run/RunOnce (Windows)",
        "Auditer les cron jobs et services systemd (Linux)",
    ],
    "📈 Privilege Escalation": [
        "Auditer les binaires SUID/SGID (Linux) et les tokens (Windows)",
        "Vérifier les modifications de groupes privilégiés",
        "Appliquer le principe du moindre privilège",
    ],
    "🛡️ Defense Evasion": [
        "Vérifier l'intégrité des logs (SIEM, syslog)",
        "Auditer les modifications de règles de pare-feu",
        "Analyser les processus tentant de désactiver les protections",
    ],
    "🔑 Credential Access": [
        "Forcer le changement de tous les mots de passe compromis",
        "Activer le MFA sur tous les comptes",
        "Vérifier les accès aux bases de credentials (SAM, LSASS, /etc/shadow)",
    ],
    "🔭 Discovery": [
        "Surveiller les commandes de discovery (whoami, net user, id)",
        "Restreindre les permissions d'énumération Active Directory",
    ],
    "🏃 Lateral Movement": [
        "Isoler les machines compromises du réseau",
        "Segmenter le réseau pour limiter les déplacements",
        "Désactiver les protocoles non nécessaires (SMB, RDP, WinRM)",
    ],
    "🎯 Command & Control": [
        "Bloquer les domaines/IPs C2 identifiés au niveau DNS et pare-feu",
        "Analyser le trafic chiffré vers des IPs suspectes",
        "Déployer un proxy TLS pour l'inspection du trafic sortant",
    ],
    "📤 Exfiltration": [
        "Analyser les volumes de données transférés vers l'extérieur",
        "Bloquer les protocoles de tunneling (DNS over HTTPS, ICMP tunneling)",
        "Activer le DLP (Data Loss Prevention) sur les flux sortants",
    ],
    "💥 Impact": [
        "Activer les sauvegardes et vérifier leur intégrité",
        "Isoler les systèmes impactés",
        "Documenter l'impact pour le rapport d'incident",
    ],
}


# ══════════════════════════════════════════════════════════════════════════════
# AttackReconstructor — Moteur de corrélation et reconstitution
# ══════════════════════════════════════════════════════════════════════════════

class AttackReconstructor:
    """
    Corrèle les événements multi-sources pour reconstituer une attaque.

    Usage :
        reconstructor = AttackReconstructor()
        reconstructor.ingest_pcap_result(pcap_result)
        reconstructor.ingest_log_result(log_result)
        reconstructor.ingest_sigma_alerts(sigma_alerts)
        reconstructor.ingest_snort_alerts(snort_alerts)
        result = reconstructor.reconstruct()
    """

    def __init__(self):
        self.events: list[SecurityEvent] = []
        self._base_timestamp: float = time.time()

    # ── Ingestion PCAP ──────────────────────────────────────────────────

    def ingest_pcap_result(self, result: dict) -> int:
        """
        Ingère les résultats d'une analyse PCAP complète.

        Args:
            result: Dict retourné par pcap_analyzer.analyze_pcap()

        Returns:
            Nombre d'événements créés
        """
        count = 0
        base_ts = self._base_timestamp

        # ── Conversations réseau → événements network ────────────────
        for i, conv in enumerate(result.get("conversations", [])):
            if not isinstance(conv, dict):
                continue
            self.events.append(SecurityEvent(
                timestamp=base_ts + i * 0.001,  # Ordre relatif
                event_type="network",
                source_ip=conv.get("src_ip", ""),
                dest_ip=conv.get("dst_ip", ""),
                dest_port=conv.get("dst_port", 0),
                protocol=conv.get("proto", ""),
                severity="INFO",
                title=f"Conversation réseau ({conv.get('packets', 0)} paquets)",
                description=(
                    f"{conv.get('src_ip', '?')} → {conv.get('dst_ip', '?')}:"
                    f"{conv.get('dst_port', '?')} ({conv.get('proto', '?')}) "
                    f"— {conv.get('packets', 0)} paquets, "
                    f"{conv.get('bytes', 0)} octets"
                ),
                mitre_tactic=self._infer_tactic_from_port(conv.get("dst_port", 0)),
                kill_chain_phase=TACTIC_TO_KILL_CHAIN.get(
                    self._infer_tactic_from_port(conv.get("dst_port", 0)), ""
                ),
                raw_data=conv,
            ))
            count += 1

        # ── Menaces PCAP → événements threat ─────────────────────────
        for i, threat in enumerate(result.get("threats", [])):
            if isinstance(threat, str):
                tactic = self._infer_tactic_from_threat_text(threat)
                self.events.append(SecurityEvent(
                    timestamp=base_ts + 1000 + i,
                    event_type="threat",
                    severity="HIGH",
                    title=threat[:100],
                    description=threat,
                    mitre_tactic=tactic,
                    kill_chain_phase=TACTIC_TO_KILL_CHAIN.get(tactic, ""),
                    raw_data={"threat_text": threat},
                ))
                count += 1

        # ── IOCs réseau → événements ioc ─────────────────────────────
        iocs = result.get("iocs", {})
        if isinstance(iocs, dict):
            for ip in iocs.get("external_ips", [])[:20]:
                self.events.append(SecurityEvent(
                    timestamp=base_ts + 2000,
                    event_type="ioc",
                    dest_ip=ip,
                    severity="MEDIUM",
                    title=f"IP externe détectée : {ip}",
                    description=f"Communication avec IP externe {ip}",
                    mitre_tactic="command-and-control",
                    kill_chain_phase=TACTIC_TO_KILL_CHAIN["command-and-control"],
                    raw_data={"ip": ip, "type": "external_ip"},
                ))
                count += 1

            for url in iocs.get("urls", [])[:10]:
                self.events.append(SecurityEvent(
                    timestamp=base_ts + 3000,
                    event_type="ioc",
                    severity="MEDIUM",
                    title=f"URL détectée : {url[:60]}",
                    description=f"URL extraite du trafic réseau : {url}",
                    mitre_tactic="initial-access",
                    kill_chain_phase=TACTIC_TO_KILL_CHAIN["initial-access"],
                    raw_data={"url": url, "type": "url"},
                ))
                count += 1

        # ── DNS queries → événements network ─────────────────────────
        dns = result.get("dns", {})
        if isinstance(dns, dict):
            for i, query in enumerate(dns.get("queries", [])[:20]):
                domain = query if isinstance(query, str) else query.get("query", "")
                if domain:
                    self.events.append(SecurityEvent(
                        timestamp=base_ts + 4000 + i,
                        event_type="network",
                        protocol="DNS",
                        severity="INFO",
                        title=f"Requête DNS : {domain}",
                        description=f"Résolution DNS vers {domain}",
                        mitre_tactic="discovery",
                        kill_chain_phase=TACTIC_TO_KILL_CHAIN["discovery"],
                        raw_data={"domain": domain, "type": "dns_query"},
                    ))
                    count += 1

        log.info("📊 Reconstitution : %d événements ingérés depuis PCAP", count)
        return count

    # ── Ingestion Log ───────────────────────────────────────────────────

    def ingest_log_result(self, result: dict) -> int:
        """
        Ingère les résultats d'une analyse de logs.

        Args:
            result: Dict retourné par log_analyzer.analyze_log()

        Returns:
            Nombre d'événements créés
        """
        count = 0
        base_ts = self._base_timestamp + 10000

        # ── IOCs extraits → événements ioc ───────────────────────────
        extracted = result.get("extracted_iocs", {})
        if isinstance(extracted, dict):
            # IPs
            ips_data = extracted.get("ips", {})
            if isinstance(ips_data, dict):
                for item in ips_data.get("top", [])[:15]:
                    ip = item.get("value", "")
                    occ = item.get("occurrences", 1)
                    self.events.append(SecurityEvent(
                        timestamp=base_ts,
                        event_type="ioc",
                        source_ip=ip,
                        severity="MEDIUM" if occ > 5 else "LOW",
                        title=f"IP détectée dans les logs : {ip} ({occ}x)",
                        description=f"IP {ip} vue {occ} fois dans les logs",
                        mitre_tactic="reconnaissance" if occ > 10 else "",
                        kill_chain_phase=(
                            TACTIC_TO_KILL_CHAIN["reconnaissance"] if occ > 10 else ""
                        ),
                        raw_data=item,
                    ))
                    count += 1

            # URLs
            urls_data = extracted.get("urls", {})
            if isinstance(urls_data, dict):
                for item in urls_data.get("top", [])[:10]:
                    url = item.get("value", "")
                    self.events.append(SecurityEvent(
                        timestamp=base_ts + 100,
                        event_type="ioc",
                        severity="MEDIUM",
                        title=f"URL suspecte dans les logs : {url[:50]}",
                        description=f"URL {url} — {item.get('occurrences', 1)} occurrences",
                        mitre_tactic="initial-access",
                        kill_chain_phase=TACTIC_TO_KILL_CHAIN["initial-access"],
                        raw_data=item,
                    ))
                    count += 1

        # ── Menaces détectées → événements threat ────────────────────
        threats_sum = result.get("threats_summary", {})
        for threat in threats_sum.get("threats", []):
            level = threat.get("level", "UNKNOWN")
            severity = "CRITICAL" if level == "MALICIOUS" else "HIGH"
            self.events.append(SecurityEvent(
                timestamp=base_ts + 500,
                event_type="threat",
                source_ip=threat.get("value", "") if threat.get("type") == "ip" else "",
                severity=severity,
                title=f"Menace {threat.get('type', '?')}: {threat.get('value', '?')} ({level})",
                description=(
                    f"IOC {threat.get('type', '?')} : {threat.get('value', '?')} "
                    f"— niveau {level}, {threat.get('occurrences', 0)} occurrences"
                ),
                mitre_tactic="command-and-control" if threat.get("type") == "ip" else "initial-access",
                kill_chain_phase=TACTIC_TO_KILL_CHAIN.get(
                    "command-and-control" if threat.get("type") == "ip" else "initial-access", ""
                ),
                raw_data=threat,
            ))
            count += 1

        log.info("📊 Reconstitution : %d événements ingérés depuis les logs", count)
        return count

    # ── Ingestion Sigma ─────────────────────────────────────────────────

    def ingest_sigma_alerts(self, alerts: list[dict]) -> int:
        """
        Ingère les alertes Sigma.

        Args:
            alerts: Liste de dicts avec keys: title, level, tags, count, first_line

        Returns:
            Nombre d'événements créés
        """
        count = 0
        base_ts = self._base_timestamp + 20000

        for i, alert in enumerate(alerts):
            # Extraire la tactique/technique depuis les tags Sigma
            tactic, technique = self._parse_sigma_tags(alert.get("tags", []))
            level = alert.get("level", alert.get("severity", "medium")).lower()
            severity = SIGMA_SEVERITY_MAP.get(level, "MEDIUM")

            self.events.append(SecurityEvent(
                timestamp=base_ts + i,
                event_type="sigma",
                severity=severity,
                title=alert.get("title", alert.get("rule", "Règle Sigma")),
                description=(
                    f"Règle Sigma : {alert.get('title', '')} "
                    f"(niveau {level}, {alert.get('count', 1)} occurrences)"
                ),
                mitre_tactic=tactic,
                mitre_technique=technique,
                kill_chain_phase=TACTIC_TO_KILL_CHAIN.get(tactic, ""),
                raw_data=alert,
            ))
            count += 1

        log.info("📊 Reconstitution : %d alertes Sigma ingérées", count)
        return count

    # ── Ingestion Snort ─────────────────────────────────────────────────

    def ingest_snort_alerts(self, alerts: list[dict]) -> int:
        """
        Ingère les alertes Snort/Suricata IDS.

        Args:
            alerts: Liste de dicts avec keys: sid, msg, classtype, priority,
                    src_ip, dst_ip, src_port, dst_port, occurrences

        Returns:
            Nombre d'événements créés
        """
        count = 0
        base_ts = self._base_timestamp + 30000

        for i, alert in enumerate(alerts):
            classtype = alert.get("classtype", "unknown")
            tactic = SNORT_CLASSTYPE_TO_TACTIC.get(classtype, "")
            priority = alert.get("priority", 3)
            severity = SNORT_PRIORITY_MAP.get(priority, "MEDIUM")

            self.events.append(SecurityEvent(
                timestamp=base_ts + i,
                event_type="snort",
                source_ip=alert.get("src_ip", ""),
                dest_ip=alert.get("dst_ip", ""),
                source_port=alert.get("src_port", 0),
                dest_port=alert.get("dst_port", 0),
                severity=severity,
                title=f"[SID:{alert.get('sid', 0)}] {alert.get('msg', 'Alerte Snort')}",
                description=(
                    f"Snort IDS — {alert.get('msg', '')} "
                    f"(SID {alert.get('sid', 0)}, P{priority}, "
                    f"{alert.get('occurrences', 1)} occurrences)"
                ),
                mitre_tactic=tactic,
                kill_chain_phase=TACTIC_TO_KILL_CHAIN.get(tactic, ""),
                raw_data=alert,
            ))
            count += 1

        log.info("📊 Reconstitution : %d alertes Snort ingérées", count)
        return count

    # ── Reconstitution ──────────────────────────────────────────────────

    def reconstruct(self) -> dict:
        """
        Reconstruit la chronologie de l'attaque à partir de tous les
        événements ingérés.

        Returns:
            Dict structuré avec timeline, acteurs, phases, recommandations
        """
        start_time = time.time()

        if not self.events:
            return {
                "meta": {"tool": "bt-knife", "module": "attack_reconstructor"},
                "target": {"type": "reconstruction", "value": "multi-source"},
                "error": "Aucun événement à analyser",
            }

        # ── 1. Tri chronologique ─────────────────────────────────────
        sorted_events = sorted(self.events)

        # ── 2. Identification des acteurs ────────────────────────────
        actors = self._identify_actors(sorted_events)

        # ── 3. Regroupement par phase Kill Chain ─────────────────────
        phases = self._group_by_phase(sorted_events)

        # ── 4. Couverture MITRE ATT&CK ──────────────────────────────
        mitre_coverage = self._compute_mitre_coverage(sorted_events)

        # ── 5. Sévérité globale ──────────────────────────────────────
        severity_counts = Counter(e.severity for e in sorted_events)
        event_type_counts = Counter(e.event_type for e in sorted_events)

        # ── 6. Score de risque ───────────────────────────────────────
        risk_score = self._compute_risk_score(
            sorted_events, severity_counts, len(phases)
        )

        # ── 7. Recommandations ───────────────────────────────────────
        recommendations = self._generate_recommendations(phases)

        # ── 8. Timeline (top events pour l'affichage) ────────────────
        # Prioriser les événements high/critical, puis les autres
        display_events = self._select_display_events(sorted_events, max_events=30)

        # ── Résultat final ───────────────────────────────────────────
        result = {
            "meta": {
                "tool": "bt-knife",
                "version": "1.0.0",
                "module": "attack_reconstructor",
                "scan_date": datetime.now(timezone.utc).isoformat(),
                "scan_duration_ms": 0,
            },
            "target": {
                "type": "reconstruction",
                "value": "multi-source",
            },
            "summary": {
                "total_events": len(sorted_events),
                "severity_counts": dict(severity_counts),
                "event_type_counts": dict(event_type_counts),
                "phases_detected": len(phases),
                "phase_names": list(phases.keys()),
                "actors_count": len(actors),
                "mitre_tactics_covered": len(mitre_coverage),
            },
            "risk": {
                "score": risk_score,
                "level": (
                    "CRITICAL" if risk_score >= 0.8 else
                    "HIGH" if risk_score >= 0.6 else
                    "MEDIUM" if risk_score >= 0.3 else
                    "LOW"
                ),
            },
            "actors": actors,
            "phases": {
                phase_name: {
                    "event_count": len(events),
                    "severity_max": max(
                        (e.severity for e in events),
                        key=lambda s: ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(s)
                        if s in ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] else 0,
                    ),
                    "events": [
                        {
                            "title": e.title,
                            "severity": e.severity,
                            "type": e.event_type,
                            "src": f"{e.source_ip}:{e.source_port}" if e.source_port else e.source_ip,
                            "dst": f"{e.dest_ip}:{e.dest_port}" if e.dest_port else e.dest_ip,
                            "mitre": e.mitre_technique or e.mitre_tactic,
                        }
                        for e in events[:10]  # Max 10 par phase
                    ],
                }
                for phase_name, events in phases.items()
            },
            "mitre_coverage": mitre_coverage,
            "timeline": [
                {
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                    "severity": e.severity,
                    "title": e.title,
                    "source": f"{e.source_ip}:{e.source_port}" if e.source_port else e.source_ip,
                    "dest": f"{e.dest_ip}:{e.dest_port}" if e.dest_port else e.dest_ip,
                    "phase": e.kill_chain_phase,
                    "mitre": e.mitre_technique or e.mitre_tactic,
                }
                for e in display_events
            ],
            "recommendations": recommendations,
        }

        result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
        return result

    # ── Méthodes internes ───────────────────────────────────────────────

    def _identify_actors(self, events: list[SecurityEvent]) -> list[dict]:
        """Identifie les acteurs (IPs) et détermine leur rôle."""
        ip_stats: dict[str, dict] = defaultdict(lambda: {
            "as_source": 0, "as_dest": 0,
            "critical_events": 0, "high_events": 0,
            "event_types": Counter(),
        })

        for event in events:
            if event.source_ip:
                stats = ip_stats[event.source_ip]
                stats["as_source"] += 1
                stats["event_types"][event.event_type] += 1
                if event.severity == "CRITICAL":
                    stats["critical_events"] += 1
                elif event.severity == "HIGH":
                    stats["high_events"] += 1

            if event.dest_ip and event.dest_ip != event.source_ip:
                stats = ip_stats[event.dest_ip]
                stats["as_dest"] += 1
                stats["event_types"][event.event_type] += 1

        actors = []
        for ip, stats in sorted(
            ip_stats.items(),
            key=lambda x: x[1]["as_source"] + x[1]["as_dest"],
            reverse=True,
        )[:15]:
            # Déterminer le rôle
            role = self._determine_role(ip, stats)
            actors.append({
                "ip": ip,
                "role": role,
                "as_source": stats["as_source"],
                "as_dest": stats["as_dest"],
                "total_events": stats["as_source"] + stats["as_dest"],
                "critical": stats["critical_events"],
                "high": stats["high_events"],
                "event_types": dict(stats["event_types"]),
            })

        return actors

    def _determine_role(self, ip: str, stats: dict) -> str:
        """Détermine le rôle d'un acteur (IP) dans l'attaque."""
        # IPs privées sont probablement des victimes
        is_private = any(
            ip.startswith(prefix) for prefix in
            ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3",
             "192.168.", "127.", "169.254.")
        )

        if stats["critical_events"] > 0 and stats["as_source"] > stats["as_dest"]:
            return "🔴 Attaquant" if not is_private else "🟡 Compromis"
        elif stats["critical_events"] > 0 and stats["as_dest"] > stats["as_source"]:
            return "🎯 Victime"
        elif not is_private and stats["as_source"] > 0:
            if stats["event_types"].get("snort", 0) > 0:
                return "🔴 Attaquant"
            return "🟠 Suspect"
        elif is_private and stats["as_dest"] > stats["as_source"]:
            return "🎯 Victime"
        elif is_private:
            return "🔵 Interne"
        else:
            return "⚪ Externe"

    def _group_by_phase(
        self, events: list[SecurityEvent],
    ) -> dict[str, list[SecurityEvent]]:
        """Regroupe les événements par phase Kill Chain."""
        phases: dict[str, list[SecurityEvent]] = {}

        # Ordre canonique des phases
        phase_order = list(TACTIC_TO_KILL_CHAIN.values())

        for event in events:
            phase = event.kill_chain_phase
            if not phase:
                continue
            if phase not in phases:
                phases[phase] = []
            phases[phase].append(event)

        # Trier par ordre Kill Chain
        sorted_phases = {}
        for p in phase_order:
            if p in phases:
                sorted_phases[p] = phases[p]

        # Ajouter les phases non reconnues à la fin
        for p, evts in phases.items():
            if p not in sorted_phases:
                sorted_phases[p] = evts

        return sorted_phases

    def _compute_mitre_coverage(
        self, events: list[SecurityEvent],
    ) -> list[dict]:
        """Calcule la couverture MITRE ATT&CK."""
        tactic_data: dict[str, dict] = defaultdict(lambda: {
            "count": 0, "techniques": set(), "max_severity": "INFO",
        })

        severity_order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

        for event in events:
            if not event.mitre_tactic:
                continue
            data = tactic_data[event.mitre_tactic]
            data["count"] += 1
            if event.mitre_technique:
                data["techniques"].add(event.mitre_technique)
            # Mise à jour de la sévérité max
            if severity_order.index(event.severity) > severity_order.index(data["max_severity"]):
                data["max_severity"] = event.severity

        coverage = []
        for tactic, data in sorted(
            tactic_data.items(),
            key=lambda x: x[1]["count"],
            reverse=True,
        ):
            phase = TACTIC_TO_KILL_CHAIN.get(tactic, tactic)
            coverage.append({
                "tactic": tactic,
                "phase": phase,
                "event_count": data["count"],
                "techniques": sorted(data["techniques"]),
                "max_severity": data["max_severity"],
            })

        return coverage

    def _compute_risk_score(
        self,
        events: list[SecurityEvent],
        severity_counts: Counter,
        num_phases: int,
    ) -> float:
        """Calcule le score de risque global [0.0, 1.0]."""
        score = 0.0

        # Pondération par sévérité
        score += severity_counts.get("CRITICAL", 0) * 0.15
        score += severity_counts.get("HIGH", 0) * 0.05
        score += severity_counts.get("MEDIUM", 0) * 0.01

        # Bonus pour couverture multi-phase (signe d'attaque avancée)
        if num_phases >= 5:
            score += 0.3
        elif num_phases >= 3:
            score += 0.15
        elif num_phases >= 2:
            score += 0.05

        # Bonus pour diversité des sources
        source_types = set(e.event_type for e in events)
        if len(source_types) >= 3:
            score += 0.1

        return min(round(score, 2), 1.0)

    def _generate_recommendations(
        self, phases: dict[str, list[SecurityEvent]],
    ) -> list[dict]:
        """Génère des recommandations basées sur les phases détectées."""
        recommendations = []

        for phase_name in phases:
            recs = PHASE_RECOMMENDATIONS.get(phase_name, [])
            if recs:
                recommendations.append({
                    "phase": phase_name,
                    "actions": recs,
                })

        return recommendations

    def _select_display_events(
        self,
        events: list[SecurityEvent],
        max_events: int = 30,
    ) -> list[SecurityEvent]:
        """Sélectionne les événements les plus pertinents pour l'affichage."""
        # Séparer par priorité
        critical = [e for e in events if e.severity == "CRITICAL"]
        high = [e for e in events if e.severity == "HIGH"]
        medium = [e for e in events if e.severity == "MEDIUM"]
        other = [e for e in events if e.severity not in ("CRITICAL", "HIGH", "MEDIUM")]

        # Prendre en priorité les plus sévères
        selected = []
        for pool in [critical, high, medium, other]:
            remaining = max_events - len(selected)
            if remaining <= 0:
                break
            selected.extend(pool[:remaining])

        return sorted(selected)

    # ── Helpers de mapping ──────────────────────────────────────────────

    @staticmethod
    def _parse_sigma_tags(tags: list) -> tuple[str, str]:
        """
        Parse les tags Sigma pour extraire la tactique et la technique MITRE.

        Formats supportés :
            - attack.initial_access → tactic = "initial-access"
            - attack.t1190 → technique = "T1190"

        Returns:
            (tactic, technique)
        """
        tactic = ""
        technique = ""

        for tag in tags:
            if not isinstance(tag, str):
                continue
            tag_lower = tag.lower().strip()

            if tag_lower.startswith("attack.t") and len(tag_lower) > 9:
                # C'est une technique (ex: attack.t1190)
                technique = tag_lower.replace("attack.", "").upper()
            elif tag_lower.startswith("attack."):
                # C'est une tactique (ex: attack.initial_access)
                raw_tactic = tag_lower.replace("attack.", "").replace("_", "-")
                if raw_tactic in TACTIC_TO_KILL_CHAIN:
                    tactic = raw_tactic

        return tactic, technique

    @staticmethod
    def _infer_tactic_from_port(port: int) -> str:
        """Infère une tactique MITRE depuis un port de destination."""
        RECON_PORTS = {21, 22, 23, 25, 80, 443, 445, 3389, 8080, 8443}
        C2_PORTS = {4444, 5555, 6666, 8888, 1337, 31337, 12345, 9001}
        LATERAL_PORTS = {445, 3389, 5985, 5986, 22}

        if port in C2_PORTS:
            return "command-and-control"
        elif port in LATERAL_PORTS:
            return "lateral-movement"
        elif port in RECON_PORTS:
            return ""  # Trop ambigu pour les ports standards
        return ""

    @staticmethod
    def _infer_tactic_from_threat_text(text: str) -> str:
        """Infère une tactique MITRE depuis le texte d'une menace."""
        text_lower = text.lower()

        if any(kw in text_lower for kw in ["scan", "recon", "probe"]):
            return "reconnaissance"
        elif any(kw in text_lower for kw in ["shell", "exploit", "injection", "sqli"]):
            return "initial-access"
        elif any(kw in text_lower for kw in ["curl", "wget", "powershell", "exec"]):
            return "execution"
        elif any(kw in text_lower for kw in ["backdoor", "persist", "web shell"]):
            return "persistence"
        elif any(kw in text_lower for kw in ["priv", "sudo", "suid"]):
            return "privilege-escalation"
        elif any(kw in text_lower for kw in ["c2", "beacon", "command", "trojan"]):
            return "command-and-control"
        elif any(kw in text_lower for kw in ["exfil", "dns tunnel", "data"]):
            return "exfiltration"
        elif any(kw in text_lower for kw in ["brute", "password", "credential"]):
            return "credential-access"
        elif any(kw in text_lower for kw in ["suspect", "suspicious", "user-agent"]):
            return "reconnaissance"
        return ""


# ══════════════════════════════════════════════════════════════════════════════
# Fonction utilitaire — analyse complète
# ══════════════════════════════════════════════════════════════════════════════

async def reconstruct_attack(
    pcap_path: Optional[str] = None,
    log_path: Optional[str] = None,
    timeout: int = 10,
    max_iocs: int = 20,
    sigma_engine=None,
    snort_engine=None,
) -> dict:
    """
    Fonction principale : analyse les sources et reconstruit l'attaque.

    Args:
        pcap_path: Chemin vers un fichier PCAP (optionnel)
        log_path: Chemin vers un fichier de log (optionnel)
        timeout: Timeout pour les analyses TI
        max_iocs: Max IOCs pour l'auto-analyse

    Returns:
        Dict structuré avec la reconstitution complète
    """
    reconstructor = AttackReconstructor()

    if not pcap_path and not log_path:
        return {"error": "Spécifiez au moins un fichier PCAP (--pcap) ou un fichier log (--log)"}

    # ── Analyse PCAP ─────────────────────────────────────────────────
    if pcap_path:
        log.info("📡 Analyse PCAP pour reconstitution : %s", pcap_path)
        from modules.pcap_analyzer import analyze_pcap
        pcap_result = await analyze_pcap(
            pcap_path,
            auto_analyze=False,  # Pas d'auto-analyse TI (trop lent)
            timeout=timeout,
            max_iocs=max_iocs,
            snort_engine=snort_engine,
        )

        if "error" not in pcap_result:
            reconstructor.ingest_pcap_result(pcap_result)

            # Ingérer les alertes Snort si disponibles
            snort_ids = pcap_result.get("snort_ids", {})
            snort_alerts = snort_ids.get("alerts", [])
            if snort_alerts:
                reconstructor.ingest_snort_alerts(snort_alerts)

    # ── Analyse Log ──────────────────────────────────────────────────
    if log_path:
        log.info("📋 Analyse de logs pour reconstitution : %s", log_path)
        from modules.log_analyzer import analyze_log
        log_result = await analyze_log(
            log_path,
            extract_only=True,  # Extraction IOC seulement
            timeout=timeout,
            max_iocs=max_iocs,
        )

        if "error" not in log_result:
            reconstructor.ingest_log_result(log_result)

        # Scanner avec Sigma
        try:
            if sigma_engine is not None:
                sigma = sigma_engine
            else:
                from modules.sigma_engine import SigmaEngine
                from pathlib import Path
                base_dir = Path(__file__).resolve().parent.parent
                sigma = SigmaEngine(str(base_dir / "sigma_rules"))
            if sigma.rules:
                sigma_result = sigma.scan_file(log_path)
                sigma_alerts = sigma_result.get("alerts", [])
                if sigma_alerts:
                    reconstructor.ingest_sigma_alerts(sigma_alerts)
        except Exception as e:
            log.debug("Sigma non disponible pour reconstitution : %s", e)

    # ── Reconstitution ───────────────────────────────────────────────
    result = reconstructor.reconstruct()
    return result
