"""
modules/ioc_exporter.py - Export d'IOCs en STIX 2.1, MISP et CSV.
Wrapper autour du moteur Rust (ioc_export_rs) haute performance.
"""

import ioc_export_rs


def export_stix2(analysis_result: dict) -> str:
    """Exporte les resultats d'analyse en format STIX 2.1 Bundle JSON."""
    return ioc_export_rs.export_stix2(analysis_result)


def export_misp(analysis_result: dict) -> str:
    """Exporte les resultats d'analyse en format MISP Event JSON."""
    return ioc_export_rs.export_misp(analysis_result)


def export_csv(analysis_result: dict) -> str:
    """Exporte les resultats d'analyse en CSV."""
    return ioc_export_rs.export_csv(analysis_result)


def export_iocs(analysis_result: dict, format: str = "stix2") -> str:
    """
    Exporte les resultats d'analyse dans le format demande.

    Args:
        analysis_result: Resultat d'une analyse bt-knife
        format: Format de sortie (stix2, misp, csv)
    """
    exporters = {
        "stix2": export_stix2,
        "stix": export_stix2,
        "misp": export_misp,
        "csv": export_csv,
    }

    exporter = exporters.get(format.lower())
    if not exporter:
        raise ValueError(
            f"Format non supporte : {format}. "
            f"Formats disponibles : {', '.join(exporters.keys())}"
        )

    return exporter(analysis_result)
