"""
scripts/update_rules.py — Script de mise à jour automatique des règles (Sigma, YARA, Snort).
═════════════════════════════════════════════════════════════════════════════════════════════
Télécharge et met à jour automatiquement :
  1. Règles Sigma depuis SigmaHQ (https://github.com/SigmaHQ/sigma)
  2. Règles YARA depuis Yara-Rules (https://github.com/Yara-Rules/rules)
  3. Règles Snort/Suricata depuis Emerging Threats Open (https://rules.emergingthreats.net)

Fonctionne à 100% en Python pur (compatible macOS, Linux, Windows).
"""

import io
import os
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

# Ajouter le répertoire racine au sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

try:
    from core.logger import log
except ImportError:
    import logging
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
    log = logging.getLogger("update_rules")


SIGMA_ZIP_URL = "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip"
SIGMA_ALT_ZIP_URL = "https://github.com/SigmaHQ/sigma/archive/refs/heads/main.zip"
YARA_ZIP_URL = "https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip"
SNORT_RULES_URL = "https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules"


def _download_stream(url: str, dest_path: Path, timeout: int = 120) -> bool:
    """Télécharge un fichier volumineux en streaming sur le disque."""
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) bt-knife/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as response, open(dest_path, "wb") as out_file:
            shutil.copyfileobj(response, out_file)
        return True
    except Exception as e:
        log.error("❌ Échec de téléchargement depuis %s : %s", url[:60], e)
        return False


def update_snort_rules(target_dir: Path) -> bool:
    """Télécharge et met à jour les règles Snort Emerging Threats (48 Mo)."""
    log.info("📡 [1/3] Téléchargement des règles Snort (Emerging Threats Open ~48 Mo)...")
    target_dir.mkdir(parents=True, exist_ok=True)
    out_file = target_dir / "emerging-all.rules"
    
    if _download_stream(SNORT_RULES_URL, out_file, timeout=120):
        try:
            with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                rule_count = sum(1 for line in f if line.strip().startswith("alert "))
            log.info("✅ Snort : %d règles mises à jour avec succès dans %s", rule_count, out_file.name)
            return True
        except Exception as e:
            log.warning("⚠️ Règles Snort téléchargées mais erreur de lecture des lignes : %s", e)
            return True
    return False


def update_sigma_rules(target_dir: Path) -> bool:
    """Télécharge et extrait les règles Sigma depuis SigmaHQ."""
    log.info("📝 [2/3] Téléchargement des règles Sigma (SigmaHQ/sigma)...")
    target_dir.mkdir(parents=True, exist_ok=True)
    temp_zip = target_dir / "_sigma_temp.zip"

    success = False
    for url in [SIGMA_ZIP_URL, SIGMA_ALT_ZIP_URL]:
        if _download_stream(url, temp_zip, timeout=120):
            success = True
            break

    if not success or not temp_zip.exists():
        log.error("❌ Échec du téléchargement de l'archive SigmaHQ")
        return False

    try:
        count = 0
        with zipfile.ZipFile(temp_zip) as zf:
            for member in zf.infolist():
                if member.filename.endswith((".yml", ".yaml")) and "rules/" in member.filename:
                    parts = member.filename.split("rules/", 1)
                    if len(parts) > 1 and parts[1]:
                        rel_path = parts[1]
                        dest_file = target_dir / rel_path
                        dest_file.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member) as src, open(dest_file, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        count += 1

        log.info("✅ Sigma : %d règles YAML mises à jour dans %s", count, target_dir)
        return True
    except Exception as e:
        log.error("❌ Échec de l'extraction des règles Sigma : %s", e)
        return False
    finally:
        if temp_zip.exists():
            temp_zip.unlink(missing_ok=True)


def update_yara_rules(target_dir: Path) -> bool:
    """Télécharge et extrait les règles YARA depuis Yara-Rules/rules."""
    log.info("🔬 [3/3] Téléchargement des règles YARA (Yara-Rules/rules)...")
    target_dir.mkdir(parents=True, exist_ok=True)
    temp_zip = target_dir / "_yara_temp.zip"

    if not _download_stream(YARA_ZIP_URL, temp_zip, timeout=120):
        log.error("❌ Échec du téléchargement des règles YARA")
        return False

    try:
        count = 0
        with zipfile.ZipFile(temp_zip) as zf:
            for member in zf.infolist():
                if member.filename.endswith((".yar", ".yara")):
                    parts = Path(member.filename).parts
                    if len(parts) > 1:
                        rel_path = Path(*parts[1:])
                        dest_file = target_dir / rel_path
                        dest_file.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member) as src, open(dest_file, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        count += 1

        log.info("✅ YARA : %d règles .yar mises à jour dans %s", count, target_dir)
        return True
    except Exception as e:
        log.error("❌ Échec de l'extraction des règles YARA : %s", e)
        return False
    finally:
        if temp_zip.exists():
            temp_zip.unlink(missing_ok=True)


def update_all_rules(base_dir: Path = None) -> bool:
    """Met à jour les 3 jeux de règles (Snort, Sigma, YARA)."""
    base_dir = base_dir or BASE_DIR
    log.info("🔄 Début de la mise à jour automatique des règles de détection...")

    snort_ok = update_snort_rules(base_dir / "snort_rules")
    sigma_ok = update_sigma_rules(base_dir / "sigma_rules")
    yara_ok = update_yara_rules(base_dir / "rules")

    if snort_ok and sigma_ok and yara_ok:
        log.info("🎉 Toutes les règles (Snort, Sigma, YARA) ont été mises à jour avec succès !")
        return True
    else:
        log.warning("⚠️ La mise à jour s'est terminée avec des résultats partiels.")
        return False


if __name__ == "__main__":
    update_all_rules()
