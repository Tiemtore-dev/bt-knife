"""
scripts/update_rules.py — Mise à jour automatique multi-dépôts des règles (Sigma, YARA, Snort/Suricata).
════════════════════════════════════════════════════════════════════════════════════════════════════
Sources Sigma vérifiées (avec déduplication par ID UUID + hash canonique SHA-256) :
  - SigmaHQ/sigma (rules, rules-emerging-threats, rules-dfir, rules-threat-hunting, rules-compliance)
  - Yamato-Security/hayabusa-rules (sigma/ et hayabusa/)
  - Hatchepsoute/sigma-rules
  - mbabinski/Sigma-Rules
  - joesecurity/sigma-rules
  - sbousseaden/sigma
  - nasbench/sigma-rules
  - cisagov/Detection_Rules
  - RussianPanda95/Sigma-Rules
  - magicsword-io/LOLDrivers (sparse checkout detections/sigma)
  - mdecrevoisier/SIGMA-detection-rules
  - tsale/Sigma_rules
  - P4T12ICK/Sigma-Rule-Repository

Sources Snort/Suricata vérifiées (avec déduplication par SID + hash canonique SHA-256) :
  - Proofpoint Emerging Threats Open (rules.emergingthreatspro.com/open/snort-2.9.0/emerging.rules.tar.gz)
  - Cisco Talos / Snort Community v2 (snort.org/downloads/community/community-rules.tar.gz)
  - Cisco Talos / Snort Community v3 (snort.org/downloads/community/snort3-community-rules.tar.gz)
  - NSA ELITEWOLF OT/ICS (github.com/nsacyber/ELITEWOLF, conversion .txt -> .rules + SID déterministes)
  - Abuse.ch SSLBL TLS Cert (sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules)
  - Abuse.ch SSLBL JA3 (sslbl.abuse.ch/blacklist/ja3_fingerprints.rules)
  - Abuse.ch SSLBL Botnet C2 IP (sslbl.abuse.ch/blacklist/sslipblacklist.rules)
  - Abuse.ch Feodo Tracker (feodotracker.abuse.ch/downloads/feodotracker.tar.gz)
  - OISF Traffic ID (openinfosecfoundation.org/rules/trafficid/trafficid.rules)
  - Positive Technologies Open (ptrules.com/files/ptopen.rules.tar.gz)
  - Travis Green Hunting Rules (github.com/travisbgreen/hunting-rules)
  - Stamus Networks Lateral Movement (ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz)
  - PAW Patrules (rules.pawpatrules.fr/suricata/paw-patrules.tar.gz)
  - Etnetera Aggressive IP (security.etnetera.cz/feeds/etn_aggressive.rules)
  - AssoEchap Stalkerware Indicators (github.com/AssoEchap/stalkerware-indicators)
  - aleksibovellan Nmap Detection (github.com/aleksibovellan/opnsense-suricata-nmaps)
  - The Hunters Ledger Open (the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules)
  - Pb-22 Network Detections (github.com/Pb-22/Network_Detections)
  - daffainfo/suricata-rules (sparse checkout http/)
  - ARPSyndicate/vedas-signatures (sparse checkout suricata/)

Sources YARA vérifiées (avec déduplication par SHA-256 normalisé) :
  - Neo23x0/signature-base (sparse checkout yara/)
  - reversinglabs/reversinglabs-yara-rules (yara/)
  - elastic/protections-artifacts (sparse checkout yara/rules/)
  - JPCERTCC/jpcert-yara
  - Yara-Rules/rules (hors *_index.yar et deprecated/)
  - InQuest/yara-rules (conversion .rule -> .yar)
  - InQuest/awesome-yara (catalogue/index curaté — suivi SHA sans import .yar)
  - ditekshen/detection (sparse checkout yara/ — malware/suspicious/packed/office/RMM)
  - bartblaze/Yara-rules (sparse checkout rules/ — crimeware/ransomware/APT/generic)
  - kevoreilly/CAPEv2 (sparse checkout data/yara/ — stealers/loaders/RATs)
  - RussianPanda95/Yara-Rules (stealers & loaders — AMOS/ACR/Atomic/Aurora/AndeLoader)
  - malpedia/signator-rules (sparse checkout rules/ — signatures ELF/Windows auto-générées)
  - mandiant/red_team_tool_countermeasures (sparse checkout rules/ — C2/loaders/outils)
  - delivr-to/detections (sparse checkout yara-rules/ — delivery/scripts/archives)

Fonctionnement :
  - Vérifie rapidement les SHA distants via `git ls-remote` (sans re-cloner les dépôts à jour).
  - Vérifie les en-têtes HTTP `ETag` / `Last-Modified` (304 Not Modified) pour les flux Snort/Suricata.
  - Clone uniquement les dépôts nouveaux ou modifiés (`--depth 1`, hooks désactivés, no submodules).
  - Valide chaque fichier YAML Sigma (`yaml.safe_load`), chaque règle Snort/Suricata et chaque fichier YARA (déduplication).
  - Extrait les archives `.tar.gz`/`.zip` de manière sécurisée (anti path-traversal, symlinks et bombes).
  - Conserve l'état dans `sigma_rules/.sync_state.json`, `snort_rules/.sync_state.json` et `rules/.sync_state.json` (écriture atomique).
  - Respecte le mode hors-ligne (`sources.is_offline()`) et `DONZARK_AUTO_UPDATE_RULES=0`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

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


YARA_ZIP_URL = "https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip"
SNORT_RULES_URL = "https://rules.emergingthreatspro.com/open/snort-2.9.0/emerging.rules.tar.gz"

SYNC_STATE_FILENAME = ".sync_state.json"
MAX_RULE_BYTES = 512 * 1024  # 512 KiB max par fichier YAML Sigma
MAX_YARA_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB max par fichier YARA
MAX_SNORT_DOWNLOAD_BYTES = 80 * 1024 * 1024  # 80 MiB max par flux/archive Snort
MAX_SNORT_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB max par fichier .rules extrait
MAX_SNORT_ARCHIVE_BYTES = 120 * 1024 * 1024  # 120 MiB max décompressé
MAX_SNORT_ARCHIVE_MEMBERS = 500
ALLOWED_REPO_PREFIX = "https://github.com/"
DEFAULT_CHECK_INTERVAL_SECONDS = 3600  # 1h entre deux vérifications CLI automatiques

# Domaines HTTPS explicitement autorisés pour le téléchargement de flux Snort/Suricata/YARA
ALLOWED_SNORT_HOSTS = frozenset({
    "rules.emergingthreatspro.com",
    "rules.emergingthreats.net",
    "www.snort.org",
    "snort.org",
    "snort-org-site.s3.amazonaws.com",
    "sslbl.abuse.ch",
    "feodotracker.abuse.ch",
    "openinfosecfoundation.org",
    "www.openinfosecfoundation.org",
    "ptrules.com",
    "github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "ti.stamus-networks.io",
    "rules.pawpatrules.fr",
    "security.etnetera.cz",
    "the-hunters-ledger.com",
})

_SNORT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

_RULE_ACTION_PREFIXES = ("alert ", "drop ", "reject ", "sdrop ")
_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_REV_RE = re.compile(r"\brev\s*:\s*(\d+)\s*;")
_SYNTHETIC_SID_BASE = 90_000_000
_SYNTHETIC_SID_MOD = 9_000_000

SKIP_DIR_NAMES = frozenset({
    ".git",
    ".github",
    "deprecated",
    "regression_data",
    "tests",
    "test",
    "unsupported",
    "documentation",
    "docs",
    "images",
    "other",
    "assets",
    "scripts",
    "tools",
    "examples",
    "samples",
    "node_modules",
    "__pycache__",
})


@dataclass(frozen=True)
class SigmaRepoSpec:
    slug: str
    url: str
    # Sous-dossiers du dépôt à scanner : (source_rel, dest_rel_under_sigma_rules)
    # Si vide, scanne tout le dépôt vers `community/<slug>/`.
    mappings: tuple[tuple[str, str], ...] = ()
    priority: int = 100
    sparse: bool = False


SIGMA_REPOS: tuple[SigmaRepoSpec, ...] = (
    SigmaRepoSpec(
        slug="sigmahq-sigma",
        url="https://github.com/SigmaHQ/sigma.git",
        mappings=(
            ("rules", ""),
            ("rules-emerging-threats", "emerging_threats"),
            ("rules-dfir", "dfir"),
            ("rules-threat-hunting", "threat_hunting"),
            ("rules-compliance", "compliance"),
        ),
        priority=10,
    ),
    SigmaRepoSpec(
        slug="hayabusa-rules",
        url="https://github.com/Yamato-Security/hayabusa-rules.git",
        mappings=(
            ("sigma", "community/hayabusa-rules/sigma"),
            ("hayabusa", "community/hayabusa-rules/hayabusa"),
        ),
        priority=20,
    ),
    SigmaRepoSpec(
        slug="hatchepsoute",
        url="https://github.com/Hatchepsoute/sigma-rules.git",
        priority=30,
    ),
    SigmaRepoSpec(
        slug="sbousseaden",
        url="https://github.com/sbousseaden/sigma.git",
        priority=40,
    ),
    SigmaRepoSpec(
        slug="mbabinski",
        url="https://github.com/mbabinski/Sigma-Rules.git",
        priority=45,
    ),
    SigmaRepoSpec(
        slug="nasbench",
        url="https://github.com/nasbench/sigma-rules.git",
        priority=50,
    ),
    SigmaRepoSpec(
        slug="joesecurity",
        url="https://github.com/joesecurity/sigma-rules.git",
        priority=55,
    ),
    SigmaRepoSpec(
        slug="russianpanda95",
        url="https://github.com/RussianPanda95/Sigma-Rules.git",
        priority=60,
    ),
    SigmaRepoSpec(
        slug="loldrivers",
        url="https://github.com/magicsword-io/LOLDrivers.git",
        mappings=(("detections/sigma", "community/loldrivers"),),
        priority=65,
        sparse=True,
    ),
    SigmaRepoSpec(
        slug="cisagov-detection-rules",
        url="https://github.com/cisagov/Detection_Rules.git",
        priority=70,
    ),
    SigmaRepoSpec(
        slug="mdecrevoisier-sigma",
        url="https://github.com/mdecrevoisier/SIGMA-detection-rules.git",
        priority=75,
    ),
    SigmaRepoSpec(
        slug="tsale-sigma",
        url="https://github.com/tsale/Sigma_rules.git",
        priority=80,
    ),
    SigmaRepoSpec(
        slug="p4t12ick-sigma",
        url="https://github.com/P4T12ICK/Sigma-Rule-Repository.git",
        mappings=(("detection-rules", "community/p4t12ick-sigma"),),
        priority=85,
    ),
)


@dataclass
class DedupIndex:
    seen_ids: set[str] = field(default_factory=set)
    seen_hashes: set[str] = field(default_factory=set)
    indexed_files: int = 0


def _validate_repo_url(url: str) -> bool:
    return (
        isinstance(url, str)
        and url.startswith(ALLOWED_REPO_PREFIX)
        and url.endswith(".git")
        and ".." not in url
        and not any(ch in url for ch in (" ", "\t", "\n", "\r", ";", "&", "|", "`"))
    )


def _is_valid_sigma_doc(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    title = doc.get("title")
    logsource = doc.get("logsource")
    detection = doc.get("detection")
    if not isinstance(title, str) or not title.strip():
        return False
    if not isinstance(logsource, dict) or not logsource:
        return False
    if not isinstance(detection, dict) or "condition" not in detection:
        return False
    return True


def _canonical_rule_hash(doc: dict[str, Any]) -> str:
    payload = {
        "title": str(doc.get("title", "")).strip().lower(),
        "logsource": doc.get("logsource", {}),
        "detection": doc.get("detection", {}),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _extract_sigma_docs(path: Path) -> list[dict[str, Any]]:
    """Lit et valide les documents YAML Sigma d'un fichier (avec garde taille/symlink)."""
    try:
        if path.is_symlink() or not path.is_file():
            return []
        if path.stat().st_size > MAX_RULE_BYTES:
            return []
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if "detection:" not in raw or "logsource:" not in raw or "title:" not in raw:
            return []
        docs = [d for d in yaml.safe_load_all(raw) if _is_valid_sigma_doc(d)]
        return docs
    except Exception:
        return []


def _derived_ids(doc: dict[str, Any]) -> list[str]:
    """Extrait les UUID d'origine référencés en `related: [{type: derived}]` (ex. hayabusa-rules)."""
    related = doc.get("related")
    if not isinstance(related, list):
        return []
    out: list[str] = []
    for entry in related:
        if isinstance(entry, dict) and str(entry.get("type", "")).strip().lower() == "derived":
            rid = str(entry.get("id", "") or "").strip().lower()
            if rid:
                out.append(rid)
    return out


def _register_doc(index: DedupIndex, doc: dict[str, Any]) -> bool:
    """Enregistre une règle dans l'index. Retourne True si elle est nouvelle, False si doublon."""
    rule_id = str(doc.get("id", "") or "").strip().lower()
    content_hash = _canonical_rule_hash(doc)
    derived = _derived_ids(doc)
    if (
        (rule_id and rule_id in index.seen_ids)
        or any(rid in index.seen_ids for rid in derived)
        or content_hash in index.seen_hashes
    ):
        return False
    if rule_id:
        index.seen_ids.add(rule_id)
    index.seen_hashes.add(content_hash)
    return True


def _has_skipped_dir(rel_path: Path) -> bool:
    return any(part.lower() in SKIP_DIR_NAMES for part in rel_path.parts[:-1])


def build_dedup_index(target_dir: Path) -> DedupIndex:
    """Indexe toutes les règles Sigma déjà présentes localement pour éviter les doublons."""
    index = DedupIndex()
    if not target_dir.exists():
        return index
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith(".")]
        root_path = Path(root)
        for fname in files:
            if not fname.endswith((".yml", ".yaml")):
                continue
            fpath = root_path / fname
            docs = _extract_sigma_docs(fpath)
            if not docs:
                continue
            index.indexed_files += 1
            for doc in docs:
                _register_doc(index, doc)
    return index


def _load_sync_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"repos": {}, "last_check_epoch": 0}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("repos", {})
            data.setdefault("last_check_epoch", 0)
            return data
    except Exception:
        pass
    return {"repos": {}, "last_check_epoch": 0}


def _save_sync_state_atomic(state_path: Path, state: dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sync_state_", suffix=".tmp", dir=str(state_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False, sort_keys=True)
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _git_remote_head_sha(url: str, timeout: int = 12) -> Optional[str]:
    if not _validate_repo_url(url):
        return None
    try:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        res = subprocess.run(
            ["git", "ls-remote", "--", url, "HEAD"],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        sha = res.stdout.strip().splitlines()[0].split()[0]
        if re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return sha.lower()
        return None
    except Exception:
        return None


def _git_shallow_clone(
    url: str,
    dest: Path,
    timeout: int = 90,
    sparse_paths: tuple[str, ...] = (),
) -> bool:
    if not _validate_repo_url(url):
        log.warning("⚠️ URL de dépôt refusée (hors allowlist) : %s", url)
        return False
    try:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        if sparse_paths:
            res = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "clone",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-recurse-submodules",
                    "--sparse",
                    "--single-branch",
                    "--",
                    url,
                    str(dest),
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
            if res.returncode != 0:
                log.warning("⚠️ Échec sparse clone %s : %s", url, (res.stderr or "").strip()[:180])
                return False
            res2 = subprocess.run(
                ["git", "-C", str(dest), "sparse-checkout", "set", "--", *sparse_paths],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
            if res2.returncode != 0:
                log.warning("⚠️ Échec sparse-checkout %s : %s", url, (res2.stderr or "").strip()[:180])
                return False
            return True

        res = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "clone",
                "--depth",
                "1",
                "--no-recurse-submodules",
                "--single-branch",
                "--",
                url,
                str(dest),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        if res.returncode != 0:
            log.warning("⚠️ Échec clone %s : %s", url, (res.stderr or "").strip()[:180])
            return False
        return True
    except Exception as exc:
        log.warning("⚠️ Erreur clone %s : %s", url, exc)
        return False


def _import_repo_rules(
    repo: SigmaRepoSpec,
    repo_dir: Path,
    target_dir: Path,
    index: DedupIndex,
) -> dict[str, int]:
    """Importe et déduplique les règles Sigma valides depuis un dépôt cloné."""
    added = 0
    dups = 0
    invalid = 0
    target_resolved = target_dir.resolve()
    repo_resolved = repo_dir.resolve()

    if repo.mappings:
        pairs = [(repo_dir / src_rel, target_dir / dst_rel if dst_rel else target_dir) for src_rel, dst_rel in repo.mappings]
    else:
        pairs = [(repo_dir, target_dir / "community" / repo.slug)]

    for src_root, dst_root in pairs:
        if not src_root.exists() or not src_root.is_dir():
            continue
        for root, dirs, files in os.walk(src_root):
            dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith("."))
            root_path = Path(root)
            for fname in sorted(files):
                if not fname.endswith((".yml", ".yaml")):
                    continue
                fpath = root_path / fname
                if fpath.is_symlink():
                    continue
                try:
                    if not fpath.resolve().is_relative_to(repo_resolved):
                        continue
                    rel_to_src = fpath.relative_to(src_root)
                except ValueError:
                    continue
                if _has_skipped_dir(rel_to_src):
                    continue

                docs = _extract_sigma_docs(fpath)
                if not docs:
                    invalid += 1
                    continue

                is_any_new = False
                for doc in docs:
                    if _register_doc(index, doc):
                        is_any_new = True
                    else:
                        dups += 1

                if not is_any_new:
                    continue

                dest_file = (dst_root / rel_to_src).resolve()
                if not dest_file.is_relative_to(target_resolved):
                    continue
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fpath, dest_file)
                added += 1

    return {"added": added, "duplicates": dups, "invalid": invalid}


def deduplicate_sigma_directory(target_dir: Path) -> dict[str, int]:
    """
    Passe de déduplication sur le répertoire `sigma_rules/` existant.
    Conserve la première occurrence (en priorisant les dossiers officiels avant `community/`).
    """
    index = DedupIndex()
    kept = 0
    removed = 0
    invalid = 0

    if not target_dir.exists():
        return {"kept": 0, "removed": 0, "invalid": 0}

    all_files: list[Path] = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith(".")]
        root_path = Path(root)
        for fname in files:
            if fname.endswith((".yml", ".yaml")):
                all_files.append(root_path / fname)

    # Priorité : règles principales / officielles d'abord, `community/` ensuite
    all_files.sort(key=lambda p: (1 if "community" in p.relative_to(target_dir).parts else 0, str(p)))

    for fpath in all_files:
        docs = _extract_sigma_docs(fpath)
        if not docs:
            invalid += 1
            continue
        is_any_new = False
        for doc in docs:
            if _register_doc(index, doc):
                is_any_new = True
        if is_any_new:
            kept += 1
        else:
            fpath.unlink(missing_ok=True)
            removed += 1

    return {"kept": kept, "removed": removed, "invalid": invalid}


def sync_sigma_rules(
    target_dir: Optional[Path] = None,
    force: bool = False,
    min_interval_seconds: int = 0,
    repos: tuple[SigmaRepoSpec, ...] = SIGMA_REPOS,
) -> dict[str, Any]:
    """
    Vérifie les mises à jour sur les dépôts Sigma GitHub configurés, télécharge
    uniquement les dépôts nouveaux/modifiés et fusionne avec déduplication.
    """
    target_dir = (target_dir or (BASE_DIR / "sigma_rules")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    state_path = target_dir / SYNC_STATE_FILENAME

    # Respecter le mode hors-ligne et le flag d'environnement
    if os.getenv("DONZARK_AUTO_UPDATE_RULES", "1") == "0" and not force:
        return {"skipped": True, "reason": "DONZARK_AUTO_UPDATE_RULES=0", "rules_added": 0}
    try:
        from sources import is_offline

        if is_offline() and not force:
            return {"skipped": True, "reason": "offline", "rules_added": 0}
    except Exception:
        pass

    state = _load_sync_state(state_path)
    now_epoch = time.time()
    last_check = float(state.get("last_check_epoch") or 0)
    if not force and min_interval_seconds > 0 and (now_epoch - last_check) < min_interval_seconds:
        return {
            "skipped": True,
            "reason": f"cooldown ({int(now_epoch - last_check)}s < {min_interval_seconds}s)",
            "rules_added": 0,
        }

    # Vérifier rapidement les SHA distants
    ordered_repos = sorted(repos, key=lambda r: r.priority)
    pending: list[tuple[SigmaRepoSpec, str]] = []
    details: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    for repo in ordered_repos:
        remote_sha = _git_remote_head_sha(repo.url)
        if not remote_sha:
            details[repo.slug] = {"status": "unreachable"}
            errors.append(f"{repo.slug}: unreachable")
            continue
        prev = state.setdefault("repos", {}).get(repo.slug, {})
        if not force and prev.get("sha") == remote_sha:
            details[repo.slug] = {"status": "up_to_date", "sha": remote_sha[:10]}
            continue
        pending.append((repo, remote_sha))

    total_added = 0
    total_dups = 0
    total_invalid = 0
    repos_updated = 0

    if pending:
        log.info("📝 Sigma : %d/%d dépôt(s) à synchroniser...", len(pending), len(ordered_repos))
        index = build_dedup_index(target_dir)

        for repo, remote_sha in pending:
            with tempfile.TemporaryDirectory(prefix=f"sigma_{repo.slug}_") as tmp_dir:
                clone_dest = Path(tmp_dir) / repo.slug
                sparse_paths = tuple(src for src, _ in repo.mappings) if repo.sparse and repo.mappings else ()
                if not _git_shallow_clone(repo.url, clone_dest, sparse_paths=sparse_paths):
                    details[repo.slug] = {"status": "clone_failed", "sha": remote_sha[:10]}
                    errors.append(f"{repo.slug}: clone_failed")
                    continue

                stats = _import_repo_rules(repo, clone_dest, target_dir, index)
                total_added += stats["added"]
                total_dups += stats["duplicates"]
                total_invalid += stats["invalid"]
                repos_updated += 1

                now_iso = datetime.now(timezone.utc).isoformat()
                state["repos"][repo.slug] = {
                    "url": repo.url,
                    "sha": remote_sha,
                    "last_synced": now_iso,
                    "added": stats["added"],
                    "duplicates_skipped": stats["duplicates"],
                    "invalid_skipped": stats["invalid"],
                }
                details[repo.slug] = {
                    "status": "updated",
                    "sha": remote_sha[:10],
                    **stats,
                }
                log.info(
                    "  ✅ %s (%s) : +%d nouvelles, %d doublons ignorés, %d non-Sigma ignorés",
                    repo.slug,
                    remote_sha[:8],
                    stats["added"],
                    stats["duplicates"],
                    stats["invalid"],
                )
    else:
        log.debug("Sigma : tous les dépôts vérifiés sont déjà à jour.")

    state["last_check_epoch"] = now_epoch
    state["last_check_iso"] = datetime.now(timezone.utc).isoformat()
    _save_sync_state_atomic(state_path, state)

    return {
        "skipped": False,
        "repos_checked": len(ordered_repos),
        "repos_updated": repos_updated,
        "rules_added": total_added,
        "duplicates_skipped": total_dups,
        "invalid_skipped": total_invalid,
        "errors": errors,
        "details": details,
    }


def auto_check_sigma_rules_on_cli(min_interval_seconds: Optional[int] = None) -> dict[str, Any]:
    """
    Hook léger appelé au lancement CLI : vérifie les mises à jour Sigma avec
    intervalle minimal (1h par défaut, surchargeable via `DONZARK_SIGMA_CHECK_INTERVAL`).
    Ne lève jamais d'exception fatale si le réseau est indisponible.
    """
    if min_interval_seconds is None:
        try:
            min_interval_seconds = int(
                os.getenv("DONZARK_SIGMA_CHECK_INTERVAL", str(DEFAULT_CHECK_INTERVAL_SECONDS))
            )
        except ValueError:
            min_interval_seconds = DEFAULT_CHECK_INTERVAL_SECONDS
    try:
        return sync_sigma_rules(
            target_dir=BASE_DIR / "sigma_rules",
            force=False,
            min_interval_seconds=min_interval_seconds,
        )
    except Exception as exc:
        log.debug("Vérification auto Sigma ignorée : %s", exc)
        return {"skipped": True, "reason": str(exc), "rules_added": 0}


def _validate_snort_url(url: str) -> bool:
    """Valide qu'une URL de flux Snort/Suricata est HTTPS et sur un domaine autorisé."""
    if not isinstance(url, str) or any(ch in url for ch in (" ", "\t", "\n", "\r", "\\")):
        return False
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme == "https"
        and host in ALLOWED_SNORT_HOSTS
        and not parsed.username
        and not parsed.password
        and ".." not in parsed.path
    )


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Autorise uniquement les redirections HTTPS vers des hôtes de la liste blanche."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _validate_snort_url(resolved):
            raise urllib.error.HTTPError(
                resolved,
                403,
                f"Redirection refusée hors allowlist : {resolved[:80]}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _download_stream(url: str, dest_path: Path, timeout: int = 120) -> bool:
    """Télécharge un fichier volumineux en streaming sur le disque (avec validation URL et limite)."""
    if not _validate_snort_url(url):
        log.error("❌ URL de téléchargement refusée (hors allowlist HTTPS) : %s", url[:80])
        return False
    try:
        opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())
        req = urllib.request.Request(url, headers={"User-Agent": _SNORT_USER_AGENT})
        total = 0
        with opener.open(req, timeout=timeout) as response, open(dest_path, "wb") as out_file:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_SNORT_DOWNLOAD_BYTES:
                    raise ValueError(f"Téléchargement dépassant la limite ({MAX_SNORT_DOWNLOAD_BYTES} octets)")
                out_file.write(chunk)
        return True
    except Exception as e:
        dest_path.unlink(missing_ok=True)
        log.error("❌ Échec de téléchargement depuis %s : %s", url[:80], e)
        return False


@dataclass(frozen=True)
class SnortSourceSpec:
    slug: str
    url: str
    kind: str  # "tar_gz", "rules_file", "git_repo"
    priority: int = 100
    sparse_paths: tuple[str, ...] = ()
    extensions: tuple[str, ...] = (".rules",)
    reassign_colliding_sids: bool = False
    description: str = ""


SNORT_SOURCES: tuple[SnortSourceSpec, ...] = (
    # Sources explicitement demandées
    SnortSourceSpec(
        slug="emerging-threats-open",
        url="https://rules.emergingthreatspro.com/open/snort-2.9.0/emerging.rules.tar.gz",
        kind="tar_gz",
        priority=10,
        description="Proofpoint Emerging Threats Open (Snort 2.9, BSD/GPLv2)",
    ),
    SnortSourceSpec(
        slug="snort-community-v2",
        url="https://www.snort.org/downloads/community/community-rules.tar.gz",
        kind="tar_gz",
        priority=20,
        description="Cisco Talos Snort 2.9 Community Rules",
    ),
    SnortSourceSpec(
        slug="snort-community-v3",
        url="https://www.snort.org/downloads/community/snort3-community-rules.tar.gz",
        kind="tar_gz",
        priority=25,
        description="Cisco Talos Snort 3 Community Rules",
    ),
    SnortSourceSpec(
        slug="nsacyber-elitewolf",
        url="https://github.com/nsacyber/ELITEWOLF.git",
        kind="git_repo",
        priority=30,
        extensions=(".rules", ".txt"),
        reassign_colliding_sids=True,
        description="NSA ELITEWOLF OT/ICS Snort signatures",
    ),
    SnortSourceSpec(
        slug="abusech-sslbl-tls-cert",
        url="https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules",
        kind="rules_file",
        priority=40,
        description="Abuse.ch SSLBL malicious TLS certificate fingerprints (CC0-1.0)",
    ),
    SnortSourceSpec(
        slug="abusech-sslbl-ja3",
        url="https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules",
        kind="rules_file",
        priority=41,
        description="Abuse.ch SSLBL malicious JA3 fingerprints (CC0-1.0)",
    ),
    SnortSourceSpec(
        slug="abusech-sslbl-ip",
        url="https://sslbl.abuse.ch/blacklist/sslipblacklist.rules",
        kind="rules_file",
        priority=42,
        description="Abuse.ch SSLBL botnet C2 IP blacklist (CC0-1.0)",
    ),
    # Sources additionnelles vérifiées (index officiel OISF + GitHub)
    SnortSourceSpec(
        slug="abusech-feodotracker",
        url="https://feodotracker.abuse.ch/downloads/feodotracker.tar.gz",
        kind="tar_gz",
        priority=45,
        description="Abuse.ch Feodo Tracker botnet C2 IPs (CC0-1.0)",
    ),
    SnortSourceSpec(
        slug="oisf-trafficid",
        url="https://openinfosecfoundation.org/rules/trafficid/trafficid.rules",
        kind="rules_file",
        priority=50,
        description="OISF Suricata Traffic ID ruleset (MIT)",
    ),
    SnortSourceSpec(
        slug="ptrules-open",
        url="https://ptrules.com/files/ptopen.rules.tar.gz",
        kind="tar_gz",
        priority=55,
        description="Positive Technologies Open attack detection rules (MIT)",
    ),
    SnortSourceSpec(
        slug="tgreen-hunting",
        url="https://github.com/travisbgreen/hunting-rules/raw/master/hunting.rules.tar.gz",
        kind="tar_gz",
        priority=60,
        description="Travis Green threat hunting Suricata rules (GPL-3.0)",
    ),
    SnortSourceSpec(
        slug="stamus-lateral",
        url="https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz",
        kind="tar_gz",
        priority=65,
        description="Stamus Networks Windows lateral movement rules (GPL-3.0)",
    ),
    SnortSourceSpec(
        slug="pawpatrules",
        url="https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz",
        kind="tar_gz",
        priority=70,
        description="PAW Patrules Suricata DNS/C2/malware rules (CC-BY-SA-4.0)",
    ),
    SnortSourceSpec(
        slug="etnetera-aggressive",
        url="https://security.etnetera.cz/feeds/etn_aggressive.rules",
        kind="rules_file",
        priority=75,
        description="Etnetera aggressive attacker IP feed (MIT)",
    ),
    SnortSourceSpec(
        slug="echap-stalkerware",
        url="https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/suricata.rules",
        kind="rules_file",
        priority=80,
        description="AssoEchap stalkerware indicators (CC-BY-4.0)",
    ),
    SnortSourceSpec(
        slug="aleksibovellan-nmap",
        url="https://raw.githubusercontent.com/aleksibovellan/opnsense-suricata-nmaps/main/local.rules",
        kind="rules_file",
        priority=85,
        description="Nmap scan detection rules (MIT)",
    ),
    SnortSourceSpec(
        slug="hunters-ledger-open",
        url="https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules",
        kind="rules_file",
        priority=90,
        description="The Hunters Ledger threat-intel rules (CC-BY-4.0)",
    ),
    SnortSourceSpec(
        slug="pb22-open",
        url="https://raw.githubusercontent.com/Pb-22/Network_Detections/main/feed/suricata/pb22.rules",
        kind="rules_file",
        priority=95,
        description="Pb-22 PCAP-validated Suricata rules (BSD-3-Clause)",
    ),
    SnortSourceSpec(
        slug="daffainfo-suricata",
        url="https://github.com/daffainfo/suricata-rules.git",
        kind="git_repo",
        priority=100,
        sparse_paths=("http",),
        description="daffainfo CVE/HTTP Suricata rules (Apache-2.0)",
    ),
    SnortSourceSpec(
        slug="vedas-signatures",
        url="https://github.com/ARPSyndicate/vedas-signatures.git",
        kind="git_repo",
        priority=105,
        sparse_paths=("suricata",),
        description="ARPSyndicate vedas-signatures CVE Suricata rules (MIT)",
    ),
)


@dataclass
class SnortDedupIndex:
    seen_sids: set[int] = field(default_factory=set)
    seen_hashes: set[str] = field(default_factory=set)


def _normalize_snort_line(line: str) -> Optional[str]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if not stripped.startswith(_RULE_ACTION_PREFIXES):
        return None
    if "(" not in stripped or ")" not in stripped:
        return None
    return stripped


def _canonical_snort_hash(rule_line: str) -> str:
    # Retire rev:/sid: pour détecter les doublons sémantiques stricts
    normalized = _SID_RE.sub("", rule_line)
    normalized = _REV_RE.sub("", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()


def _synthetic_sid(slug: str, rule_hash: str) -> int:
    digest = hashlib.sha256(f"{slug}:{rule_hash}".encode("utf-8")).digest()
    offset = int.from_bytes(digest[:4], "big") % _SYNTHETIC_SID_MOD
    return _SYNTHETIC_SID_BASE + offset


def _download_snort_http(
    url: str,
    dest_path: Path,
    etag: str = "",
    last_modified: str = "",
    timeout: int = 120,
) -> tuple[str, dict[str, str]]:
    """
    Télécharge un flux Snort/Suricata en supportant ETag/Last-Modified (HTTP 304).
    Retourne (status, headers_meta) où status in {"downloaded", "not_modified", "error"}.
    """
    if not _validate_snort_url(url):
        log.error("❌ URL Snort refusée (hors allowlist HTTPS) : %s", url[:80])
        return "error", {"error": "url_blocked"}

    headers = {"User-Agent": _SNORT_USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())
    req = urllib.request.Request(url, headers=headers)
    try:
        total = 0
        with opener.open(req, timeout=timeout) as response, open(dest_path, "wb") as out_file:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_SNORT_DOWNLOAD_BYTES:
                    raise ValueError(f"Flux dépassant la limite ({MAX_SNORT_DOWNLOAD_BYTES} octets)")
                out_file.write(chunk)
            return "downloaded", {
                "etag": response.headers.get("ETag", ""),
                "last_modified": response.headers.get("Last-Modified", ""),
                "bytes": str(total),
            }
    except urllib.error.HTTPError as exc:
        dest_path.unlink(missing_ok=True)
        if exc.code == 304:
            return "not_modified", {}
        log.warning("⚠️ Échec HTTP %d pour %s", exc.code, url[:80])
        return "error", {"error": f"http_{exc.code}"}
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        log.warning("⚠️ Échec téléchargement Snort %s : %s", url[:80], exc)
        return "error", {"error": str(exc)[:120]}


def _safe_extract_tar_rules(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Extrait uniquement les fichiers .rules d'une archive .tar.gz en toute sécurité."""
    extracted: list[Path] = []
    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    member_count = 0

    with tarfile.open(archive_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member_count > MAX_SNORT_ARCHIVE_MEMBERS:
                log.warning("⚠️ Archive %s : limite de %d fichiers atteinte", archive_path.name, MAX_SNORT_ARCHIVE_MEMBERS)
                break
            if not member.isfile() or member.issym() or member.islnk():
                continue
            name = member.name.replace("\\", "/")
            if not name.endswith(".rules"):
                continue
            member_path = Path(name)
            if member_path.is_absolute() or ".." in member_path.parts:
                continue
            if member.size < 0 or member.size > MAX_SNORT_FILE_BYTES:
                continue
            total_bytes += member.size
            if total_bytes > MAX_SNORT_ARCHIVE_BYTES:
                log.warning("⚠️ Archive %s : limite décompressée atteinte", archive_path.name)
                break

            # Conserver le nom relatif propre (sans le préfixe racine "rules/")
            parts = [p for p in member_path.parts if p not in ("", ".")]
            if len(parts) > 1 and parts[0] in ("rules", "community-rules", "snort3-community-rules"):
                rel = Path(*parts[1:])
            else:
                rel = Path(*parts)
            target = (dest_resolved / rel).resolve()
            if not target.is_relative_to(dest_resolved):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)

            src_f = tf.extractfile(member)
            if src_f is None:
                continue
            written = 0
            with src_f, open(target, "wb") as out_f:
                while True:
                    chunk = src_f.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_SNORT_FILE_BYTES:
                        raise ValueError(f"Fichier {member.name} dépasse MAX_SNORT_FILE_BYTES")
                    out_f.write(chunk)
            extracted.append(target)

    return extracted


def _write_filtered_snort_dir(
    source: SnortSourceSpec,
    raw_files: list[Path],
    raw_root: Path,
    dest_dir: Path,
    index: SnortDedupIndex,
) -> dict[str, int]:
    """
    Écrit les règles Snort/Suricata validées et dédupliquées d'une source dans `dest_dir`.
    Remplace atomiquement le sous-répertoire de la source.
    """
    staging = dest_dir.parent / f".tmp_{source.slug}_{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)

    added = 0
    dups = 0
    sid_reassigned = 0
    files_written = 0
    local_sids: set[int] = set()
    raw_root_resolved = raw_root.resolve()
    staging_resolved = staging.resolve()

    try:
        for rfile in sorted(raw_files):
            if rfile.is_symlink() or not rfile.is_file():
                continue
            if rfile.stat().st_size > MAX_SNORT_FILE_BYTES:
                continue
            try:
                rfile_resolved = rfile.resolve()
                if not rfile_resolved.is_relative_to(raw_root_resolved):
                    continue
                rel = rfile_resolved.relative_to(raw_root_resolved)
            except ValueError:
                continue
            if _has_skipped_dir(rel):
                continue

            out_lines: list[str] = []
            text = rfile.read_text(encoding="utf-8", errors="ignore")
            for raw_line in text.splitlines():
                rule_line = _normalize_snort_line(raw_line)
                if not rule_line:
                    continue
                rhash = _canonical_snort_hash(rule_line)
                if rhash in index.seen_hashes:
                    dups += 1
                    continue

                sid_match = _SID_RE.search(rule_line)
                sid = int(sid_match.group(1)) if sid_match else 0
                if sid <= 0:
                    continue

                if sid in index.seen_sids or sid in local_sids:
                    if source.reassign_colliding_sids:
                        new_sid = _synthetic_sid(source.slug, rhash)
                        while new_sid in index.seen_sids or new_sid in local_sids:
                            new_sid += 1
                        rule_line = _SID_RE.sub(f"sid:{new_sid};", rule_line, count=1)
                        sid = new_sid
                        sid_reassigned += 1
                    else:
                        dups += 1
                        continue

                index.seen_hashes.add(rhash)
                index.seen_sids.add(sid)
                local_sids.add(sid)
                out_lines.append(rule_line)

            if not out_lines:
                continue

            # Toujours écrire avec l'extension .rules pour snort_rs
            rel_out = rel.with_suffix(".rules") if rel.suffix.lower() != ".rules" else rel
            dest_file = (staging_resolved / rel_out).resolve()
            if not dest_file.is_relative_to(staging_resolved):
                continue
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            dest_file.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
            files_written += 1
            added += len(out_lines)

        if dest_dir.exists():
            shutil.rmtree(dest_dir, ignore_errors=True)
        staging.replace(dest_dir)
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise

    return {
        "added": added,
        "duplicates": dups,
        "sid_reassigned": sid_reassigned,
        "files": files_written,
    }


def _index_existing_snort_dir(source_dir: Path, index: SnortDedupIndex) -> int:
    """Indexe les règles d'une source déjà à jour pour la déduplication des sources suivantes."""
    count = 0
    if not source_dir.exists():
        return 0
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        root_path = Path(root)
        for fname in files:
            if not fname.endswith(".rules"):
                continue
            fpath = root_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                if fpath.stat().st_size > MAX_SNORT_FILE_BYTES:
                    continue
                for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                    rule_line = _normalize_snort_line(line)
                    if not rule_line:
                        continue
                    index.seen_hashes.add(_canonical_snort_hash(rule_line))
                    m = _SID_RE.search(rule_line)
                    if m:
                        index.seen_sids.add(int(m.group(1)))
                    count += 1
            except Exception:
                continue
    return count


def sync_snort_rules(
    target_dir: Optional[Path] = None,
    force: bool = False,
    min_interval_seconds: int = 0,
    sources: tuple[SnortSourceSpec, ...] = SNORT_SOURCES,
) -> dict[str, Any]:
    """
    Synchronise et déduplique les sources Snort/Suricata configurées dans `snort_rules/<slug>/`.
    Supporte `tar_gz`, `rules_file` (avec ETag/Last-Modified 304) et `git_repo` (`git ls-remote`).
    """
    target_dir = (target_dir or (BASE_DIR / "snort_rules")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    state_path = target_dir / SYNC_STATE_FILENAME

    if os.getenv("DONZARK_AUTO_UPDATE_RULES", "1") == "0" and not force:
        return {"skipped": True, "reason": "DONZARK_AUTO_UPDATE_RULES=0", "rules_added": 0}
    try:
        from sources import is_offline

        if is_offline() and not force:
            return {"skipped": True, "reason": "offline", "rules_added": 0}
    except Exception:
        pass

    state = _load_sync_state(state_path)
    state.setdefault("sources", {})
    now_epoch = time.time()
    last_check = float(state.get("last_check_epoch") or 0)
    if not force and min_interval_seconds > 0 and (now_epoch - last_check) < min_interval_seconds:
        return {
            "skipped": True,
            "reason": f"cooldown ({int(now_epoch - last_check)}s < {min_interval_seconds}s)",
            "rules_added": 0,
        }

    # Nettoyer les éventuels répertoires temporaires orphelins `.tmp_*`
    for entry in list(target_dir.iterdir()):
        if entry.is_dir() and entry.name.startswith(".tmp_"):
            shutil.rmtree(entry, ignore_errors=True)

    ordered_sources = sorted(sources, key=lambda s: s.priority)
    index = SnortDedupIndex()
    details: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    sources_updated = 0
    total_rules = 0
    total_dups = 0

    for source in ordered_sources:
        dest_dir = target_dir / source.slug
        prev = state["sources"].get(source.slug, {})

        if source.kind == "git_repo":
            free_bytes = shutil.disk_usage(target_dir).free
            min_free = (400 if source.sparse_paths else 100) * 1024 * 1024
            if free_bytes < min_free:
                existing = _index_existing_snort_dir(dest_dir, index)
                total_rules += existing
                details[source.slug] = {"status": "skipped_low_disk", "free_mb": free_bytes // (1024 * 1024)}
                errors.append(f"{source.slug}: low_disk ({free_bytes // (1024 * 1024)} MiB free)")
                continue
            remote_sha = _git_remote_head_sha(source.url)
            if not remote_sha:
                existing = _index_existing_snort_dir(dest_dir, index)
                total_rules += existing
                details[source.slug] = {"status": "unreachable", "existing": existing}
                errors.append(f"{source.slug}: unreachable")
                continue
            if not force and prev.get("sha") == remote_sha and dest_dir.exists():
                existing = _index_existing_snort_dir(dest_dir, index)
                total_rules += existing
                details[source.slug] = {"status": "up_to_date", "sha": remote_sha[:10], "rules": existing}
                continue

            with tempfile.TemporaryDirectory(prefix=f"snort_{source.slug}_") as tmp_dir:
                clone_dest = Path(tmp_dir) / source.slug
                if not _git_shallow_clone(source.url, clone_dest, sparse_paths=source.sparse_paths):
                    existing = _index_existing_snort_dir(dest_dir, index)
                    total_rules += existing
                    details[source.slug] = {"status": "clone_failed", "sha": remote_sha[:10]}
                    errors.append(f"{source.slug}: clone_failed")
                    continue

                raw_files: list[Path] = []
                scan_roots = [clone_dest / sp for sp in source.sparse_paths] if source.sparse_paths else [clone_dest]
                for sr in scan_roots:
                    if not sr.exists():
                        continue
                    for root, dirs, files in os.walk(sr):
                        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith("."))
                        rp = Path(root)
                        for fn in sorted(files):
                            if any(fn.lower().endswith(ext) for ext in source.extensions):
                                if "readme" in fn.lower() or "license" in fn.lower():
                                    continue
                                raw_files.append(rp / fn)

                stats = _write_filtered_snort_dir(source, raw_files, clone_dest, dest_dir, index)
                sources_updated += 1
                total_rules += stats["added"]
                total_dups += stats["duplicates"]
                state["sources"][source.slug] = {
                    "url": source.url,
                    "kind": source.kind,
                    "sha": remote_sha,
                    "last_synced": datetime.now(timezone.utc).isoformat(),
                    **stats,
                }
                details[source.slug] = {"status": "updated", "sha": remote_sha[:10], **stats}
                log.info(
                    "  ✅ [Snort] %s (%s) : %d règles (%d doublons ignorés, %d SID réassignés)",
                    source.slug,
                    remote_sha[:8],
                    stats["added"],
                    stats["duplicates"],
                    stats["sid_reassigned"],
                )
        else:
            with tempfile.TemporaryDirectory(prefix=f"snort_{source.slug}_") as tmp_dir:
                tmp_path = Path(tmp_dir)
                dl_file = tmp_path / ("feed.tar.gz" if source.kind == "tar_gz" else f"{source.slug}.rules")
                etag = "" if force or not dest_dir.exists() else str(prev.get("etag", ""))
                last_mod = "" if force or not dest_dir.exists() else str(prev.get("last_modified", ""))
                status, meta = _download_snort_http(source.url, dl_file, etag=etag, last_modified=last_mod)

                if status == "not_modified":
                    existing = _index_existing_snort_dir(dest_dir, index)
                    total_rules += existing
                    details[source.slug] = {"status": "up_to_date", "rules": existing}
                    continue
                if status != "downloaded":
                    existing = _index_existing_snort_dir(dest_dir, index)
                    total_rules += existing
                    details[source.slug] = {"status": "download_failed", "error": meta.get("error", "")}
                    errors.append(f"{source.slug}: {meta.get('error', 'download_failed')}")
                    continue

                if source.kind == "tar_gz":
                    extract_dir = tmp_path / "extracted"
                    extract_dir.mkdir(parents=True, exist_ok=True)
                    try:
                        raw_files = _safe_extract_tar_rules(dl_file, extract_dir)
                    except Exception as exc:
                        existing = _index_existing_snort_dir(dest_dir, index)
                        total_rules += existing
                        details[source.slug] = {"status": "extract_failed", "error": str(exc)[:120]}
                        errors.append(f"{source.slug}: extract_failed")
                        continue
                    raw_root = extract_dir
                else:
                    raw_files = [dl_file]
                    raw_root = tmp_path

                stats = _write_filtered_snort_dir(source, raw_files, raw_root, dest_dir, index)
                sources_updated += 1
                total_rules += stats["added"]
                total_dups += stats["duplicates"]
                state["sources"][source.slug] = {
                    "url": source.url,
                    "kind": source.kind,
                    "etag": meta.get("etag", ""),
                    "last_modified": meta.get("last_modified", ""),
                    "last_synced": datetime.now(timezone.utc).isoformat(),
                    **stats,
                }
                details[source.slug] = {"status": "updated", **stats}
                log.info(
                    "  ✅ [Snort] %s : %d règles (%d doublons ignorés)",
                    source.slug,
                    stats["added"],
                    stats["duplicates"],
                )

    # Retirer l'ancien fichier monolithique obsolète si emerging-threats-open est synchronisé
    legacy_file = target_dir / "emerging-all.rules"
    if legacy_file.exists() and (target_dir / "emerging-threats-open").is_dir():
        legacy_file.unlink(missing_ok=True)
        log.info("  🧹 Ancien fichier obsolète %s remplacé par emerging-threats-open/", legacy_file.name)

    state["last_check_epoch"] = now_epoch
    state["last_check_iso"] = datetime.now(timezone.utc).isoformat()
    state["total_rules"] = total_rules
    _save_sync_state_atomic(state_path, state)

    return {
        "skipped": False,
        "sources_checked": len(ordered_sources),
        "sources_updated": sources_updated,
        "total_rules": total_rules,
        "duplicates_skipped": total_dups,
        "errors": errors,
        "details": details,
    }


def auto_check_snort_rules_on_cli(min_interval_seconds: Optional[int] = None) -> dict[str, Any]:
    """Hook léger pour vérifier les mises à jour Snort/Suricata avec intervalle minimal."""
    if min_interval_seconds is None:
        try:
            min_interval_seconds = int(
                os.getenv("DONZARK_SNORT_CHECK_INTERVAL", str(DEFAULT_CHECK_INTERVAL_SECONDS))
            )
        except ValueError:
            min_interval_seconds = DEFAULT_CHECK_INTERVAL_SECONDS
    try:
        return sync_snort_rules(
            target_dir=BASE_DIR / "snort_rules",
            force=False,
            min_interval_seconds=min_interval_seconds,
        )
    except Exception as exc:
        log.debug("Vérification auto Snort ignorée : %s", exc)
        return {"skipped": True, "reason": str(exc), "sources_updated": 0}


def update_snort_rules(target_dir: Path, force: bool = True) -> bool:
    """Met à jour et déduplique les règles Snort/Suricata depuis toutes les sources configurées."""
    log.info("📡 [1/3] Synchronisation multi-sources Snort/Suricata (%d sources)...", len(SNORT_SOURCES))
    res = sync_snort_rules(target_dir=target_dir, force=force, min_interval_seconds=0)
    ok = not res.get("skipped") and len(res.get("errors", [])) < len(SNORT_SOURCES)
    log.info(
        "✅ Snort/Suricata : %d/%d source(s) mise(s) à jour, %d règles uniques (%d doublons ignorés, %d erreur(s))",
        res.get("sources_updated", 0),
        res.get("sources_checked", len(SNORT_SOURCES)),
        res.get("total_rules", 0),
        res.get("duplicates_skipped", 0),
        len(res.get("errors", [])),
    )
    return ok


def update_sigma_rules(target_dir: Path, force: bool = True) -> bool:
    """Met à jour et déduplique les règles Sigma depuis tous les dépôts GitHub configurés."""
    log.info("📝 [2/3] Synchronisation multi-dépôts des règles Sigma (%d sources)...", len(SIGMA_REPOS))
    res = sync_sigma_rules(target_dir=target_dir, force=force, min_interval_seconds=0)
    ok = not res.get("skipped") and len(res.get("errors", [])) < len(SIGMA_REPOS)
    log.info(
        "✅ Sigma : %d dépôt(s) mis à jour, +%d règles ajoutées, %d doublons ignorés",
        res.get("repos_updated", 0),
        res.get("rules_added", 0),
        res.get("duplicates_skipped", 0),
    )
    return ok


@dataclass(frozen=True)
class YaraRepoSpec:
    slug: str
    url: str
    # Sous-dossiers du dépôt à scanner : (source_rel, dest_rel_under_rules)
    # source_rel="" signifie la racine du dépôt ; dest_rel="" signifie directement rules/.
    mappings: tuple[tuple[str, str], ...] = ()
    priority: int = 100
    sparse: bool = False
    flatten: bool = False
    extensions: tuple[str, ...] = (".yar", ".yara")
    skip_index_files: bool = False
    kind: str = "rules"  # "rules" ou "catalog" (ex. InQuest/awesome-yara)
    description: str = ""


YARA_REPOS: tuple[YaraRepoSpec, ...] = (
    YaraRepoSpec(
        slug="signature-base",
        url="https://github.com/Neo23x0/signature-base.git",
        mappings=(("yara", "signature-base"),),
        priority=10,
        sparse=True,
        description="Neo23x0 signature-base (Florian Roth / THOR YARA rules)",
    ),
    YaraRepoSpec(
        slug="reversinglabs",
        url="https://github.com/reversinglabs/reversinglabs-yara-rules.git",
        mappings=(("yara", "reversinglabs"),),
        priority=20,
        flatten=True,
        description="ReversingLabs YARA rules",
    ),
    YaraRepoSpec(
        slug="elastic",
        url="https://github.com/elastic/protections-artifacts.git",
        mappings=(("yara/rules", "elastic"),),
        priority=30,
        sparse=True,
        flatten=True,
        description="Elastic Security protections-artifacts YARA rules",
    ),
    YaraRepoSpec(
        slug="jpcert",
        url="https://github.com/JPCERTCC/jpcert-yara.git",
        mappings=(("", "jpcert"),),
        priority=40,
        flatten=True,
        description="JPCERT/CC public YARA rules",
    ),
    YaraRepoSpec(
        slug="yara-rules",
        url="https://github.com/Yara-Rules/rules.git",
        mappings=(("", ""),),
        priority=50,
        skip_index_files=True,
        description="Yara-Rules/rules community collection",
    ),
    YaraRepoSpec(
        slug="inquest-yara-rules",
        url="https://github.com/InQuest/yara-rules.git",
        mappings=(("", "inquest"),),
        priority=60,
        extensions=(".yar", ".yara", ".rule"),
        description="InQuest YARA rules (.rule converted to .yar)",
    ),
    YaraRepoSpec(
        slug="inquest-awesome-yara",
        url="https://github.com/InQuest/awesome-yara.git",
        priority=70,
        kind="catalog",
        description="InQuest awesome-yara curated catalog/index (README only, no .yar files)",
    ),
    # Dépôts complémentaires issus de awesome-yara (stealers, loaders, scripts, ELF, crimeware)
    YaraRepoSpec(
        slug="ditekshen",
        url="https://github.com/ditekshen/detection.git",
        mappings=(("yara", "ditekshen"),),
        priority=80,
        sparse=True,
        description="ditekshen malware, suspicious, packed, office, RMM & tools YARA rules",
    ),
    YaraRepoSpec(
        slug="bartblaze",
        url="https://github.com/bartblaze/Yara-rules.git",
        mappings=(("rules", "bartblaze"),),
        priority=85,
        sparse=True,
        description="bartblaze YARA rules (APT, crimeware, generic, hacktools, ransomware)",
    ),
    YaraRepoSpec(
        slug="capev2",
        url="https://github.com/kevoreilly/CAPEv2.git",
        mappings=(("data/yara", "capev2"),),
        priority=90,
        sparse=True,
        description="CAPEv2 sandbox YARA signatures (stealers, loaders, RATs, ransomware)",
    ),
    YaraRepoSpec(
        slug="russianpanda95",
        url="https://github.com/RussianPanda95/Yara-Rules.git",
        mappings=(("", "russianpanda95"),),
        priority=95,
        description="RussianPanda95 stealer & loader YARA rules (AMOS, ACR, Atomic, Aurora, AndeLoader)",
    ),
    YaraRepoSpec(
        slug="malpedia-signator",
        url="https://github.com/malpedia/signator-rules.git",
        mappings=(("rules", "malpedia"),),
        priority=100,
        sparse=True,
        description="Malpedia Signator auto-generated ELF & Windows malware family rules",
    ),
    YaraRepoSpec(
        slug="mandiant-rtt",
        url="https://github.com/mandiant/red_team_tool_countermeasures.git",
        mappings=(("rules", "mandiant"),),
        priority=105,
        sparse=True,
        description="Mandiant Red Team Tool Countermeasures YARA rules",
    ),
    YaraRepoSpec(
        slug="delivr-to",
        url="https://github.com/delivr-to/detections.git",
        mappings=(("yara-rules", "delivr-to"),),
        priority=110,
        sparse=True,
        description="delivr.to modern delivery, archive, OneNote & script detections",
    ),
)

_YARA_RULE_DECL_RE = re.compile(
    r"^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_]\w*",
    re.MULTILINE,
)
_YARA_INDEX_NAMES = frozenset({
    "index.yar",
    "index_w_mobile.yar",
})


def _is_yara_index_file(filename: str) -> bool:
    low = filename.lower()
    return low in _YARA_INDEX_NAMES or low.endswith("_index.yar") or low.endswith("_index.yara")


def _canonical_yara_hash(raw_text: str) -> str:
    # Normalise les fins de ligne et espaces en bout de ligne pour dédupliquer les copies exactes
    normalized = "\n".join(line.rstrip() for line in raw_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
    return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()


def _is_valid_yara_text(text: str) -> bool:
    return bool(text and _YARA_RULE_DECL_RE.search(text))


def _build_yara_dedup_index(target_dir: Path) -> set[str]:
    seen_hashes: set[str] = set()
    if not target_dir.exists():
        return seen_hashes
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith(".")]
        root_path = Path(root)
        for fname in files:
            if not fname.lower().endswith((".yar", ".yara")):
                continue
            fpath = root_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                if fpath.stat().st_size > MAX_YARA_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
                if _is_valid_yara_text(text):
                    seen_hashes.add(_canonical_yara_hash(text))
            except Exception:
                continue
    return seen_hashes


def _import_yara_repo(
    repo: YaraRepoSpec,
    repo_dir: Path,
    target_dir: Path,
    seen_hashes: set[str],
) -> dict[str, int]:
    """Importe et déduplique les règles YARA valides depuis un dépôt cloné."""
    added = 0
    dups = 0
    invalid = 0
    skipped_index = 0
    target_resolved = target_dir.resolve()
    repo_resolved = repo_dir.resolve()

    if repo.mappings:
        pairs = [
            (repo_dir / src_rel if src_rel else repo_dir, target_dir / dst_rel if dst_rel else target_dir)
            for src_rel, dst_rel in repo.mappings
        ]
    else:
        pairs = [(repo_dir, target_dir / repo.slug)]

    for src_root, dst_root in pairs:
        if not src_root.exists() or not src_root.is_dir():
            continue
        dst_resolved = dst_root.resolve()
        if not dst_resolved.is_relative_to(target_resolved):
            continue

        for root, dirs, files in os.walk(src_root):
            dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIR_NAMES and not d.startswith("."))
            root_path = Path(root)
            for fname in sorted(files):
                low = fname.lower()
                if not any(low.endswith(ext) for ext in repo.extensions):
                    continue
                if repo.skip_index_files and _is_yara_index_file(fname):
                    skipped_index += 1
                    continue

                fpath = root_path / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                try:
                    if not fpath.resolve().is_relative_to(repo_resolved):
                        continue
                    if fpath.stat().st_size > MAX_YARA_FILE_BYTES:
                        invalid += 1
                        continue
                    rel_to_src = fpath.relative_to(src_root)
                except ValueError:
                    continue
                if _has_skipped_dir(rel_to_src):
                    continue

                text = fpath.read_text(encoding="utf-8", errors="ignore")
                if not _is_valid_yara_text(text):
                    invalid += 1
                    continue

                content_hash = _canonical_yara_hash(text)
                if content_hash in seen_hashes:
                    dups += 1
                    continue

                rel_out = Path(fpath.name) if repo.flatten else rel_to_src
                # Convertir .rule -> .yar pour compatibilité yara-python et yara_rs
                if rel_out.suffix.lower() == ".rule":
                    rel_out = rel_out.with_suffix(".yar")

                dest_file = (dst_resolved / rel_out).resolve()
                if not dest_file.is_relative_to(target_resolved):
                    continue
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(fpath, dest_file)
                seen_hashes.add(content_hash)
                added += 1

    return {"added": added, "duplicates": dups, "invalid": invalid, "index_skipped": skipped_index}


def _count_awesome_yara_links(repo_dir: Path) -> int:
    readme = repo_dir / "README.md"
    if readme.is_symlink() or not readme.is_file():
        return 0
    try:
        if readme.stat().st_size > MAX_YARA_FILE_BYTES:
            return 0
        text = readme.read_text(encoding="utf-8", errors="ignore")
        return len(set(re.findall(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", text)))
    except Exception:
        return 0


def sync_yara_rules(
    target_dir: Optional[Path] = None,
    force: bool = False,
    min_interval_seconds: int = 0,
    repos: tuple[YaraRepoSpec, ...] = YARA_REPOS,
) -> dict[str, Any]:
    """
    Vérifie les mises à jour sur les dépôts YARA GitHub configurés, télécharge
    uniquement les dépôts nouveaux/modifiés et fusionne avec déduplication SHA-256.
    """
    target_dir = (target_dir or (BASE_DIR / "rules")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    state_path = target_dir / SYNC_STATE_FILENAME

    if os.getenv("DONZARK_AUTO_UPDATE_RULES", "1") == "0" and not force:
        return {"skipped": True, "reason": "DONZARK_AUTO_UPDATE_RULES=0", "rules_added": 0}
    try:
        from sources import is_offline

        if is_offline() and not force:
            return {"skipped": True, "reason": "offline", "rules_added": 0}
    except Exception:
        pass

    state = _load_sync_state(state_path)
    now_epoch = time.time()
    last_check = float(state.get("last_check_epoch") or 0)
    if not force and min_interval_seconds > 0 and (now_epoch - last_check) < min_interval_seconds:
        return {
            "skipped": True,
            "reason": f"cooldown ({int(now_epoch - last_check)}s < {min_interval_seconds}s)",
            "rules_added": 0,
        }

    ordered_repos = sorted(repos, key=lambda r: r.priority)
    pending: list[tuple[YaraRepoSpec, str]] = []
    details: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    for repo in ordered_repos:
        remote_sha = _git_remote_head_sha(repo.url)
        if not remote_sha:
            details[repo.slug] = {"status": "unreachable"}
            errors.append(f"{repo.slug}: unreachable")
            continue
        prev = state.setdefault("repos", {}).get(repo.slug, {})
        if not force and prev.get("sha") == remote_sha:
            status = "catalog_up_to_date" if repo.kind == "catalog" else "up_to_date"
            details[repo.slug] = {"status": status, "sha": remote_sha[:10]}
            continue
        pending.append((repo, remote_sha))

    total_added = 0
    total_dups = 0
    total_invalid = 0
    repos_updated = 0

    if pending:
        log.info("🔬 YARA : %d/%d dépôt(s) à synchroniser...", len(pending), len(ordered_repos))
        seen_hashes = _build_yara_dedup_index(target_dir)

        for repo, remote_sha in pending:
            free_bytes = shutil.disk_usage(target_dir).free
            min_free = (200 if repo.sparse else 100) * 1024 * 1024
            if free_bytes < min_free:
                details[repo.slug] = {"status": "skipped_low_disk", "free_mb": free_bytes // (1024 * 1024)}
                errors.append(f"{repo.slug}: low_disk ({free_bytes // (1024 * 1024)} MiB free)")
                continue

            with tempfile.TemporaryDirectory(prefix=f"yara_{repo.slug}_") as tmp_dir:
                clone_dest = Path(tmp_dir) / repo.slug
                sparse_paths = (
                    tuple(src for src, _ in repo.mappings if src)
                    if repo.sparse and repo.mappings
                    else ()
                )
                if not _git_shallow_clone(repo.url, clone_dest, sparse_paths=sparse_paths):
                    details[repo.slug] = {"status": "clone_failed", "sha": remote_sha[:10]}
                    errors.append(f"{repo.slug}: clone_failed")
                    continue

                now_iso = datetime.now(timezone.utc).isoformat()
                if repo.kind == "catalog":
                    link_count = _count_awesome_yara_links(clone_dest)
                    repos_updated += 1
                    state["repos"][repo.slug] = {
                        "url": repo.url,
                        "kind": "catalog",
                        "sha": remote_sha,
                        "last_synced": now_iso,
                        "catalog_links": link_count,
                    }
                    details[repo.slug] = {
                        "status": "catalog_updated",
                        "sha": remote_sha[:10],
                        "catalog_links": link_count,
                    }
                    log.info(
                        "  📚 [YARA catalog] %s (%s) : %d dépôts référencés (index README uniquement)",
                        repo.slug,
                        remote_sha[:8],
                        link_count,
                    )
                    continue

                stats = _import_yara_repo(repo, clone_dest, target_dir, seen_hashes)
                total_added += stats["added"]
                total_dups += stats["duplicates"]
                total_invalid += stats["invalid"]
                repos_updated += 1

                state["repos"][repo.slug] = {
                    "url": repo.url,
                    "kind": "rules",
                    "sha": remote_sha,
                    "last_synced": now_iso,
                    "added": stats["added"],
                    "duplicates_skipped": stats["duplicates"],
                    "invalid_skipped": stats["invalid"],
                    "index_skipped": stats["index_skipped"],
                }
                details[repo.slug] = {
                    "status": "updated",
                    "sha": remote_sha[:10],
                    **stats,
                }
                log.info(
                    "  ✅ [YARA] %s (%s) : +%d nouvelles, %d doublons ignorés, %d invalides/non-YARA ignorés",
                    repo.slug,
                    remote_sha[:8],
                    stats["added"],
                    stats["duplicates"],
                    stats["invalid"],
                )
    else:
        log.debug("YARA : tous les dépôts vérifiés sont déjà à jour.")

    state["last_check_epoch"] = now_epoch
    state["last_check_iso"] = datetime.now(timezone.utc).isoformat()
    _save_sync_state_atomic(state_path, state)

    return {
        "skipped": False,
        "repos_checked": len(ordered_repos),
        "repos_updated": repos_updated,
        "rules_added": total_added,
        "duplicates_skipped": total_dups,
        "invalid_skipped": total_invalid,
        "errors": errors,
        "details": details,
    }


def auto_check_yara_rules_on_cli(min_interval_seconds: Optional[int] = None) -> dict[str, Any]:
    """Hook léger pour vérifier les mises à jour YARA avec intervalle minimal."""
    if min_interval_seconds is None:
        try:
            min_interval_seconds = int(
                os.getenv("DONZARK_YARA_CHECK_INTERVAL", str(DEFAULT_CHECK_INTERVAL_SECONDS))
            )
        except ValueError:
            min_interval_seconds = DEFAULT_CHECK_INTERVAL_SECONDS
    try:
        return sync_yara_rules(
            target_dir=BASE_DIR / "rules",
            force=False,
            min_interval_seconds=min_interval_seconds,
        )
    except Exception as exc:
        log.debug("Vérification auto YARA ignorée : %s", exc)
        return {"skipped": True, "reason": str(exc), "rules_added": 0}


def update_yara_rules(target_dir: Path, force: bool = True) -> bool:
    """Met à jour et déduplique les règles YARA depuis tous les dépôts GitHub configurés."""
    log.info("🔬 [3/3] Synchronisation multi-dépôts des règles YARA (%d sources)...", len(YARA_REPOS))
    res = sync_yara_rules(target_dir=target_dir, force=force, min_interval_seconds=0)
    ok = not res.get("skipped") and len(res.get("errors", [])) < len(YARA_REPOS)
    log.info(
        "✅ YARA : %d/%d dépôt(s) mis à jour, +%d règles ajoutées, %d doublons ignorés, %d erreur(s)",
        res.get("repos_updated", 0),
        res.get("repos_checked", len(YARA_REPOS)),
        res.get("rules_added", 0),
        res.get("duplicates_skipped", 0),
        len(res.get("errors", [])),
    )
    return ok


def update_all_rules(base_dir: Path | None = None) -> bool:
    """Met à jour les 3 jeux de règles (Snort, Sigma multi-dépôts dédupliqués, YARA multi-dépôts)."""
    base_dir = base_dir or BASE_DIR
    log.info("🔄 Début de la mise à jour automatique des règles de détection...")

    snort_ok = update_snort_rules(base_dir / "snort_rules")
    sigma_ok = update_sigma_rules(base_dir / "sigma_rules", force=True)
    yara_ok = update_yara_rules(base_dir / "rules", force=True)

    if snort_ok and sigma_ok and yara_ok:
        log.info("🎉 Toutes les règles (Snort, Sigma, YARA) ont été mises à jour avec succès !")
        return True
    log.warning("⚠️ La mise à jour s'est terminée avec des résultats partiels.")
    return False


if __name__ == "__main__":
    force_flag = "--force" in sys.argv
    if "--sigma-only" in sys.argv:
        sync_sigma_rules(BASE_DIR / "sigma_rules", force=force_flag, min_interval_seconds=0)
    elif "--snort-only" in sys.argv:
        sync_snort_rules(BASE_DIR / "snort_rules", force=force_flag, min_interval_seconds=0)
    elif "--yara-only" in sys.argv:
        sync_yara_rules(BASE_DIR / "rules", force=force_flag, min_interval_seconds=0)
    else:
        update_all_rules()
