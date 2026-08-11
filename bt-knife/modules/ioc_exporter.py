"""
modules/ioc_exporter.py — Export d'IOCs en formats standards.
════════════════════════════════════════════════════════════
Formats supportés :
  - STIX 2.1 (JSON Bundle)
  - MISP (JSON Event)
  - CSV
"""

import csv
import io
import json
from datetime import datetime, timezone
from typing import Optional

from core.logger import log
from core.utils import VERSION


def export_stix2(analysis_result: dict) -> str:
    """
    Exporte les résultats d'analyse en STIX 2.1 Bundle.

    Args:
        analysis_result: Résultat d'une analyse bt-knife

    Returns:
        JSON string du bundle STIX
    """
    import uuid

    target = analysis_result.get("target", {})
    risk = analysis_result.get("risk", {})
    sources = analysis_result.get("sources", [])
    target_type = target.get("type", "url")
    target_value = target.get("value", "")

    # Mapping type cible → STIX observable type
    stix_type_map = {
        "url": "url",
        "ip": "ipv4-addr",
        "domain": "domain-name",
        "file": "file",
        "hash": "file",
    }

    bundle_id = f"bundle--{uuid.uuid4()}"
    now = datetime.now(timezone.utc).isoformat()

    objects = []

    # Identity (bt-knife)
    identity_id = f"identity--{uuid.uuid4()}"
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "bt-knife",
        "identity_class": "tool",
        "description": f"bt-knife v{VERSION} Blue Team Knife",
    })

    # Observable
    observable_id = f"{stix_type_map.get(target_type, 'artifact')}--{uuid.uuid4()}"
    observable = {
        "type": stix_type_map.get(target_type, "artifact"),
        "spec_version": "2.1",
        "id": observable_id,
    }
    if target_type == "url":
        observable["value"] = target_value
    elif target_type == "ip":
        observable["value"] = target_value
    elif target_type == "domain":
        observable["value"] = target_value
    elif target_type in ("file", "hash"):
        hashes = analysis_result.get("hashes", {})
        observable["hashes"] = {
            k.upper().replace("SHA", "SHA-"): v
            for k, v in hashes.items()
            if k in ("md5", "sha1", "sha256", "sha512")
        }
        if "sha256" in hashes:
            observable["hashes"]["SHA-256"] = hashes["sha256"]

    objects.append(observable)

    # Indicator
    if risk.get("level") in ("MALICIOUS", "HIGH_RISK", "SUSPICIOUS"):
        indicator_id = f"indicator--{uuid.uuid4()}"
        pattern_type_map = {
            "url": f"[url:value = '{target_value}']",
            "ip": f"[ipv4-addr:value = '{target_value}']",
            "domain": f"[domain-name:value = '{target_value}']",
            "hash": f"[file:hashes.'SHA-256' = '{target_value}']",
        }
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "name": f"Malicious {target_type}: {target_value}",
            "description": f"Detected by bt-knife. Risk level: {risk.get('level')}. Score: {risk.get('score', 0)}",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern_type_map.get(target_type, f"[artifact:payload_bin = '{target_value}']"),
            "pattern_type": "stix",
            "valid_from": now,
            "created_by_ref": identity_id,
            "labels": [risk.get("level", "").lower()],
        })

        # Relationship
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": indicator_id,
            "target_ref": observable_id,
        })

    # Sightings from sources
    for source in sources:
        if source.get("verdict") in ("MALICIOUS", "SUSPICIOUS"):
            objects.append({
                "type": "sighting",
                "spec_version": "2.1",
                "id": f"sighting--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "first_seen": now,
                "sighting_of_ref": observable_id if not risk.get("level") else indicator_id,
                "where_sighted_refs": [identity_id],
                "summary": True,
                "description": f"Detected by {source.get('name', 'unknown')}: {source.get('detections', '')}",
            })

    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }

    return json.dumps(bundle, indent=2, ensure_ascii=False)


def export_misp(analysis_result: dict) -> str:
    """
    Exporte les résultats d'analyse en format MISP Event JSON.

    Args:
        analysis_result: Résultat d'une analyse bt-knife

    Returns:
        JSON string de l'événement MISP
    """
    import uuid

    target = analysis_result.get("target", {})
    risk = analysis_result.get("risk", {})
    sources = analysis_result.get("sources", [])
    target_type = target.get("type", "url")
    target_value = target.get("value", "")
    now = datetime.now(timezone.utc)

    # Mapping type → catégorie MISP
    misp_category_map = {
        "url": "Network activity",
        "ip": "Network activity",
        "domain": "Network activity",
        "file": "Payload delivery",
        "hash": "Payload delivery",
    }

    misp_type_map = {
        "url": "url",
        "ip": "ip-dst",
        "domain": "domain",
        "file": "filename|sha256",
        "hash": "sha256",
    }

    threat_level_map = {
        "MALICIOUS": "1",
        "HIGH_RISK": "2",
        "SUSPICIOUS": "3",
        "CLEAN": "4",
    }

    attributes = []

    # Attribut principal
    attributes.append({
        "type": misp_type_map.get(target_type, "text"),
        "category": misp_category_map.get(target_type, "Other"),
        "value": target_value,
        "to_ids": True,
        "comment": f"bt-knife risk score: {risk.get('score', 0):.2f}",
    })

    # IOCs additionnels
    iocs = analysis_result.get("embedded_iocs", {}).get("iocs", {})
    for ip in iocs.get("ipv4", [])[:10]:
        attributes.append({
            "type": "ip-dst",
            "category": "Network activity",
            "value": ip,
            "to_ids": True,
            "comment": "Extracted IOC",
        })
    for domain in iocs.get("domain", [])[:10]:
        attributes.append({
            "type": "domain",
            "category": "Network activity",
            "value": domain,
            "to_ids": True,
            "comment": "Extracted IOC",
        })

    # Sources detections
    for source in sources:
        if source.get("verdict") in ("MALICIOUS", "SUSPICIOUS"):
            attributes.append({
                "type": "text",
                "category": "External analysis",
                "value": f"{source.get('name', 'unknown')}: {source.get('detections', '')}",
                "to_ids": False,
                "comment": f"Verdict: {source.get('verdict', '')}",
            })

    event = {
        "Event": {
            "uuid": str(uuid.uuid4()),
            "info": f"bt-knife analysis: {target_type} {target_value}",
            "date": now.strftime("%Y-%m-%d"),
            "threat_level_id": threat_level_map.get(risk.get("level", "CLEAN"), "4"),
            "analysis": "2",  # Completed
            "published": False,
            "Attribute": attributes,
            "Tag": [
                {"name": f"bt-knife:risk-level={risk.get('level', 'UNKNOWN')}"},
                {"name": f"bt-knife:score={risk.get('score', 0):.2f}"},
            ],
        }
    }

    return json.dumps(event, indent=2, ensure_ascii=False)


def export_csv(analysis_result: dict) -> str:
    """
    Exporte les résultats d'analyse en CSV.

    Args:
        analysis_result: Résultat d'une analyse bt-knife

    Returns:
        String CSV
    """
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow([
        "type", "value", "verdict", "score",
        "source", "detections", "scan_date",
    ])

    target = analysis_result.get("target", {})
    risk = analysis_result.get("risk", {})
    scan_date = analysis_result.get("meta", {}).get("scan_date", "")

    # Ligne principale
    writer.writerow([
        target.get("type", ""),
        target.get("value", ""),
        risk.get("level", ""),
        risk.get("score", ""),
        "bt-knife (aggregate)",
        risk.get("verdict", ""),
        scan_date,
    ])

    # Lignes par source
    for source in analysis_result.get("sources", []):
        writer.writerow([
            target.get("type", ""),
            target.get("value", ""),
            source.get("verdict", ""),
            source.get("score", ""),
            source.get("name", ""),
            source.get("detections", ""),
            scan_date,
        ])

    return output.getvalue()


def export_iocs(analysis_result: dict, format: str = "stix2") -> str:
    """
    Exporte les résultats d'analyse dans le format demandé.

    Args:
        analysis_result: Résultat d'une analyse bt-knife
        format: Format de sortie (stix2, misp, csv)

    Returns:
        String formatée
    """
    exporters = {
        "stix2": export_stix2,
        "stix": export_stix2,
        "misp": export_misp,
        "csv": export_csv,
    }

    exporter = exporters.get(format.lower())
    if not exporter:
        raise ValueError(f"Format non supporté : {format}. Formats disponibles : {', '.join(exporters.keys())}")

    return exporter(analysis_result)
