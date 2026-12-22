"""Script reproductible pour télécharger les jeux de données publics de référence.

Jeux téléchargés (légers, publics, sans authentification) :
1. SEA / Schonlau masquerade dataset (coulls/masquerade) : 50 utilisateurs Unix, 231 blocs d'intrus.
2. ADFA-LD (ait-aecid/anomaly-detection-log-datasets) : séquences système Linux, 6 familles d'attaques.
3. Loghub (logpai/loghub) : OpenSSH_2k.log, Linux_2k.log, Apache_2k.log.
4. OTRF Security-Datasets : vrais journaux Windows Security/Sysmon (psremoting, sharpwmi).
5. CERT Insider Threat answers.tar.bz2 (CMU KiltHub) : référence de scénarios.

Usage : python3 download_datasets.py
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import urllib.request
import zipfile
from pathlib import Path

BASE = Path(__file__).resolve().parent / "data"

SOURCES = {
    "sea/mask.dat": "https://raw.githubusercontent.com/coulls/masquerade/master/mask.dat",
    "sea/summary.dat": "https://raw.githubusercontent.com/coulls/masquerade/master/summary.dat",
    "loghub/OpenSSH_2k.log": "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
    "loghub/Linux_2k.log": "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log",
    "loghub/Apache_2k.log": "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
    "otrf/covenant_psremoting_command.zip": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/covenant_psremoting_command.zip",
    "otrf/covenant_sharpwmi_create_dcerpc_wmi.zip": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/covenant_sharpwmi_create_dcerpc_wmi.zip",
    "cert/answers.tar.bz2": "https://ndownloader.figshare.com/files/24857828",
}
for _name in (
    "adfa_train",
    "adfa_test_normal",
    "adfa_test_abnormal",
    "adfa_test_abnormal_Adduser",
    "adfa_test_abnormal_Hydra_FTP",
    "adfa_test_abnormal_Hydra_SSH",
    "adfa_test_abnormal_Java_Meterpreter",
    "adfa_test_abnormal_Meterpreter",
    "adfa_test_abnormal_Web_Shell",
):
    SOURCES[f"adfa/{_name}"] = (
        f"https://raw.githubusercontent.com/ait-aecid/anomaly-detection-log-datasets/main/adfa_verazuo/{_name}"
    )

MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024  # 25 Mo par fichier


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_download(url: str, dest: Path) -> None:
    if not url.startswith("https://"):
        raise ValueError(f"Seul HTTPS est autorisé : {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "bt-knife-ueba-research/1.0"})
    tmp = dest.with_suffix(dest.suffix + ".part")
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise RuntimeError(f"Fichier trop volumineux (> {MAX_DOWNLOAD_BYTES} octets) : {url}")
                out.write(chunk)
        os.replace(tmp, dest)
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise


def safe_unzip(zip_path: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    base_resolved = out_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise RuntimeError(f"Lien symbolique interdit dans le zip : {member.filename}")
            target = (out_dir / member.filename).resolve()
            if not str(target).startswith(str(base_resolved) + os.sep):
                raise RuntimeError(f"Zip slip détecté : {member.filename}")
            if member.file_size > 50 * 1024 * 1024:
                raise RuntimeError(f"Membre zip trop volumineux : {member.filename}")
            zf.extract(member, out_dir)


def main() -> int:
    manifest: dict[str, dict] = {}
    for rel, url in sorted(SOURCES.items()):
        dest = BASE / rel
        if not dest.exists():
            print(f"[download] {rel} ...")
            safe_download(url, dest)
        else:
            print(f"[cached]   {rel}")
        manifest[rel] = {
            "url": url,
            "bytes": dest.stat().st_size,
            "sha256": sha256_file(dest),
        }
    for zrel, out_sub in (
        ("otrf/covenant_psremoting_command.zip", "otrf/psremoting"),
        ("otrf/covenant_sharpwmi_create_dcerpc_wmi.zip", "otrf/sharpwmi"),
    ):
        out_dir = BASE / out_sub
        if not any(out_dir.glob("*.json")):
            safe_unzip(BASE / zrel, out_dir)
    manifest_path = BASE / "manifest_sha256.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Manifeste écrit : {manifest_path} ({len(manifest)} fichiers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
