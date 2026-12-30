"""
modules/file_analyzer.py — Module d'analyse de fichiers.
══════════════════════════════════════════════════════════
Fonctionnalités :
  1. Calcul de hachages : MD5, SHA1, SHA256, SHA512, SSDEEP, TLSH
  2. Identification du type (magic bytes vs extension)
  3. Analyse statique selon le type (PE, PDF, Office, ZIP, Scripts, ELF)
  4. Extraction de strings (URLs, IPs, emails, clés registre)
  5. Calcul d'entropie (Shannon par section)
  6. Upload optionnel vers sandboxes
  7. Lookup hash avant upload
  8. YARA scan
"""

import asyncio
import base64
import binascii
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config import settings
from core.logger import log
from core.utils import VERSION, hash_file, byte_entropy, extract_iocs, shannon_entropy
from sources import get_enabled_sources
from sources.base_source import SourceResult


# ══════════════════════════════════════════════════════════════════════════════
# Identification du type de fichier
# ══════════════════════════════════════════════════════════════════════════════

def _detect_file_type(filepath: str) -> dict:
    """Détecte le type de fichier via magic bytes et extension."""
    result = {
        "magic_type": "unknown",
        "extension": Path(filepath).suffix.lower(),
        "mime_type": "application/octet-stream",
        "mismatch": False,
    }

    try:
        import magic
        mime = magic.Magic(mime=True)
        desc = magic.Magic()
        result["mime_type"] = mime.from_file(filepath)
        result["magic_type"] = desc.from_file(filepath)
    except ImportError:
        log.debug("python-magic non installé — détection par extension uniquement")
        # Fallback : détection par magic bytes manuellement
        try:
            with open(filepath, "rb") as f:
                header = f.read(16)
            if header[:2] == b"MZ":
                result["magic_type"] = "PE executable"
                result["mime_type"] = "application/x-dosexec"
            elif header[:4] == b"%PDF":
                result["magic_type"] = "PDF document"
                result["mime_type"] = "application/pdf"
            elif header[:4] == b"PK\x03\x04":
                result["magic_type"] = "ZIP archive"
                result["mime_type"] = "application/zip"
            elif header[:4] == b"\x7fELF":
                result["magic_type"] = "ELF executable"
                result["mime_type"] = "application/x-elf"
            elif header[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                result["magic_type"] = "OLE2 compound document"
                result["mime_type"] = "application/x-ole-storage"
        except Exception:
            pass
    except Exception as e:
        log.warning("Erreur détection type fichier : %s", e)

    # Vérifier mismatch extension / contenu
    ext_map = {
        ".exe": "application/x-dosexec",
        ".dll": "application/x-dosexec",
        ".pdf": "application/pdf",
        ".zip": "application/zip",
        ".docx": "application/zip",
        ".xlsx": "application/zip",
        ".pptx": "application/zip",
        ".doc": "application/x-ole-storage",
    }
    expected = ext_map.get(result["extension"])
    if expected and result["mime_type"] != expected:
        result["mismatch"] = True

    return result


# ══════════════════════════════════════════════════════════════════════════════
# Extraction de strings
# ══════════════════════════════════════════════════════════════════════════════

def _extract_strings(filepath: str, min_length: int = 6) -> dict:
    """Extrait les strings lisibles d'un fichier binaire et identifie les IOCs."""
    strings = []
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        # Strings ASCII
        ascii_pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
        for match in ascii_pattern.finditer(data):
            s = match.group().decode("ascii", errors="ignore")
            strings.append(s)

        # Strings Unicode (UTF-16 LE)
        unicode_pattern = re.compile(
            rb"(?:[\x20-\x7e]\x00){%d,}" % min_length
        )
        for match in unicode_pattern.finditer(data):
            try:
                s = match.group().decode("utf-16-le", errors="ignore")
                strings.append(s)
            except Exception:
                pass
    except Exception as e:
        log.warning("Erreur extraction strings : %s", e)

    # Extraire les IOCs des strings
    all_text = "\n".join(strings)
    iocs = extract_iocs(all_text)

    return {
        "total_strings": len(strings),
        "iocs_found": iocs,
        "suspicious_strings": [
            s for s in strings
            if any(kw in s.lower() for kw in [
                "http://", "https://", "cmd.exe", "powershell",
                "CreateProcess", "VirtualAlloc", "WriteProcessMemory",
                "HKEY_", "\\AppData\\", "\\Temp\\",
            ])
        ][:50],
    }


# ══════════════════════════════════════════════════════════════════════════════
# Analyse par type de fichier
# ══════════════════════════════════════════════════════════════════════════════

def _analyze_pe(filepath: str) -> dict:
    """Analyse statique d'un exécutable PE (EXE/DLL)."""
    result = {"type": "PE", "analyzed": False}
    try:
        import pefile
        pe = pefile.PE(filepath)
        result["analyzed"] = True

        # Sections
        sections = []
        for section in pe.sections:
            name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
            entropy = section.get_entropy()
            sections.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(entropy, 4),
                "suspicious": entropy > 7.0,
            })
        result["sections"] = sections

        # Imports
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore")
                funcs = [imp.name.decode("utf-8", errors="ignore")
                         for imp in entry.imports if imp.name]
                imports.append({"dll": dll_name, "functions": funcs[:20]})
        result["imports"] = imports

        # Exports
        exports = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    exports.append(exp.name.decode("utf-8", errors="ignore"))
        result["exports"] = exports[:50]

        # Indicateurs de packing
        high_entropy_sections = [s for s in sections if s["entropy"] > 7.0]
        result["packing_indicators"] = {
            "high_entropy_sections": len(high_entropy_sections),
            "likely_packed": len(high_entropy_sections) > 0,
        }

        # Compilation timestamp
        result["compile_time"] = str(datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp))

        pe.close()
    except ImportError:
        log.debug("pefile non installé — analyse PE ignorée")
    except Exception as e:
        result["error"] = str(e)

    return result


def _analyze_pdf(filepath: str) -> dict:
    """Analyse statique d'un document PDF."""
    result = {"type": "PDF", "analyzed": False}
    try:
        import fitz  # pymupdf
        doc = fitz.open(filepath)
        result["analyzed"] = True
        result["pages"] = doc.page_count

        # Recherche de JavaScript et d'URLs
        js_found = False
        urls_found = []
        for page in doc:
            text = page.get_text()
            if "javascript" in text.lower() or "/JS" in text:
                js_found = True
            # Extraire URLs
            url_pattern = re.compile(r"https?://[^\s<>\"']+")
            urls_found.extend(url_pattern.findall(text))

        result["has_javascript"] = js_found
        result["urls"] = list(set(urls_found))[:20]
        result["suspicious"] = js_found

        doc.close()
    except ImportError:
        log.debug("pymupdf non installé — analyse PDF ignorée")
    except Exception as e:
        result["error"] = str(e)

    return result


def _analyze_office(filepath: str) -> dict:
    """Analyse statique d'un document Office (macros VBA, OLE)."""
    result = {"type": "Office", "analyzed": False}
    try:
        from oletools.olevba import VBA_Parser
        vba_parser = VBA_Parser(filepath)
        result["analyzed"] = True

        if vba_parser.detect_vba_macros():
            result["has_macros"] = True
            macros = []
            for _, _, vba_filename, vba_code in vba_parser.extract_macros():
                macros.append({
                    "filename": vba_filename,
                    "code_preview": vba_code[:500],
                    "length": len(vba_code),
                })
            result["macros"] = macros[:10]

            # Analyse des patterns suspects
            suspicious = []
            for keyword, description in vba_parser.analyze_macros():
                suspicious.append({"keyword": keyword, "type": description})
            result["suspicious_patterns"] = suspicious[:20]
        else:
            result["has_macros"] = False

        vba_parser.close()
    except ImportError:
        log.debug("oletools non installé — analyse Office ignorée")
    except Exception as e:
        result["error"] = str(e)

    return result


def _analyze_archive(filepath: str) -> dict:
    """Analyse d'une archive ZIP."""
    import zipfile
    result = {"type": "Archive", "analyzed": False}
    try:
        with zipfile.ZipFile(filepath, "r") as zf:
            result["analyzed"] = True
            entries = []
            total_uncompressed = 0
            for info in zf.infolist():
                total_uncompressed += info.file_size
                entries.append({
                    "filename": info.filename,
                    "compressed_size": info.compress_size,
                    "uncompressed_size": info.file_size,
                    "is_dir": info.is_dir(),
                })
            result["entries"] = entries[:50]
            result["entry_count"] = len(zf.infolist())

            # Détection zip bomb
            compressed_size = os.path.getsize(filepath)
            ratio = total_uncompressed / max(compressed_size, 1)
            result["zip_bomb_risk"] = ratio > 100
            result["compression_ratio"] = round(ratio, 2)
    except Exception as e:
        result["error"] = str(e)

    return result


# ══════════════════════════════════════════════════════════════════════════════
# YARA scan
# ══════════════════════════════════════════════════════════════════════════════

# Variables externes standard (THOR / signature-base, VirusTotal / InQuest)
YARA_DEFAULT_EXTERNALS = {
    "filename": "",
    "filepath": "",
    "extension": "",
    "filetype": "",
    "owner": "",
    "new_file": True,
}

# Règle auxiliaire partagée (000_common_rules.yar) pour les règles ELF qui y font référence
_IS_ELF_PRELUDE = """
private rule is__elf {
    strings:
        $__btk_elf_hdr = { 7F 45 4C 46 }
    condition:
        $__btk_elf_hdr at 0
}
"""
_IS_ELF_USAGE_RE = re.compile(r"\bis__elf\b")
_IS_ELF_DEF_RE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+is__elf\b", re.MULTILINE)

# Bornes de sécurité pour la passe de décodage Base64 statique (scripts)
_SCRIPT_EXTENSIONS = frozenset({
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".psm1",
    ".bat", ".cmd", ".sh", ".bash", ".py", ".pl", ".php", ".txt", ".unknown", "",
})
_MAX_B64_SCAN_BYTES = 2 * 1024 * 1024  # 2 MiB max pour la recherche Base64
_MAX_B64_OUTPUT_BYTES = 512 * 1024     # 512 KiB max par couche décodée
_MAX_B64_LAYERS = 6
_B64_QUOTED_CHUNK_RE = re.compile(rb'["\']([A-Za-z0-9+/=]{10,})["\']')
_B64_STANDALONE_RE = re.compile(rb'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])')


def _is_mostly_text(blob: bytes) -> bool:
    if not blob:
        return False
    printable = sum(1 for b in blob if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(blob)) >= 0.75


def _try_decode_b64_bytes(candidate: bytes) -> Optional[bytes]:
    if len(candidate) < 24 or len(candidate) > _MAX_B64_OUTPUT_BYTES * 2:
        return None
    cleaned = b"".join(candidate.split())
    if len(cleaned) < 24:
        return None
    padded = cleaned + b"=" * (-len(cleaned) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not decoded or len(decoded) > _MAX_B64_OUTPUT_BYTES:
        return None
    # Accepter le texte ASCII/UTF-8 lisible, ou un binaire exécutable imbriqué (MZ/ELF)
    if _is_mostly_text(decoded) or decoded[:2] == b"MZ" or decoded[:4] == b"\x7fELF":
        return decoded
    # Vérifier le cas PowerShell UTF-16LE encodé en Base64 (-enc)
    if len(decoded) >= 16 and len(decoded) % 2 == 0 and decoded[1::2].count(0) >= len(decoded) // 4:
        try:
            u16 = decoded.decode("utf-16-le", errors="ignore").encode("utf-8", errors="ignore")
            if _is_mostly_text(u16) and len(u16) >= 16:
                return u16
        except Exception:
            pass
    return None


def extract_decoded_script_layers(
    data: bytes,
    extension: str = "",
    max_layers: int = _MAX_B64_LAYERS,
) -> list[dict]:
    """
    Décodage Base64 statique et borné (sans exécution) sur les scripts/textes.
    Gère les tableaux de fragments Base64 concaténés (ex. VBScript Array(...))
    ainsi que les blobs Base64 autonomes (ASCII/UTF-8 et PowerShell UTF-16LE).
    """
    if not data or len(data) > _MAX_B64_SCAN_BYTES:
        return []
    ext = (extension or "").lower()
    # Ne pas scanner les binaires natifs purs sauf petite taille ou extension script
    if ext not in _SCRIPT_EXTENSIONS:
        return []
    if data[:2] == b"MZ" or data[:4] in (b"\x7fELF", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0"):
        return []
    if not _is_mostly_text(data[:4096]):
        return []

    layers: list[dict] = []
    seen_payloads: set[bytes] = set()

    # 1. Fragments Base64 quotés consécutifs (ex. VBS Array("...", "..."), JS/PS)
    quoted_chunks = _B64_QUOTED_CHUNK_RE.findall(data)
    if len(quoted_chunks) >= 2:
        joined = b"".join(quoted_chunks)
        # Vérifier qu'il ne s'agit pas de simple texte alphabétique court
        if len(joined) >= 64:
            decoded = _try_decode_b64_bytes(joined)
            if decoded and decoded not in seen_payloads:
                seen_payloads.add(decoded)
                layers.append({"kind": "base64_concat", "chunks": len(quoted_chunks), "data": decoded})

    # 2. Blobs Base64 autonomes (sur le fichier brut et sur la couche concaténée si présente)
    sources = [("file", data)]
    if layers:
        sources.append(("base64_concat", layers[0]["data"]))
    for src_kind, src_bytes in sources:
        for m in _B64_STANDALONE_RE.finditer(src_bytes):
            if len(layers) >= max_layers:
                break
            decoded = _try_decode_b64_bytes(m.group(0))
            if decoded and decoded not in seen_payloads:
                seen_payloads.add(decoded)
                layers.append({"kind": f"base64_blob:{src_kind}", "chunks": 1, "data": decoded})
        if len(layers) >= max_layers:
            break

    return layers


def _compile_single_yara_file(yara_mod, rule_file: Path):
    """Compile un fichier YARA avec support des externes standard et de `is__elf`."""
    low = rule_file.name.lower()
    if (
        rule_file.is_symlink()
        or low in ("index.yar", "index_w_mobile.yar")
        or low.endswith(("_index.yar", "_index.yara"))
    ):
        return None
    try:
        src = rule_file.read_text(encoding="utf-8", errors="ignore")
        if _IS_ELF_USAGE_RE.search(src) and not _IS_ELF_DEF_RE.search(src):
            # Conserver les directives `import "..."` en tête avant la règle privée is__elf
            lines = src.splitlines(keepends=True)
            insert_at = 0
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("import "):
                    insert_at = idx + 1
            patched = "".join(lines[:insert_at]) + _IS_ELF_PRELUDE + "\n" + "".join(lines[insert_at:])
            return yara_mod.compile(source=patched, externals=YARA_DEFAULT_EXTERNALS, includes=False)
        return yara_mod.compile(filepath=str(rule_file), externals=YARA_DEFAULT_EXTERNALS, includes=False)
    except (yara_mod.SyntaxError, yara_mod.Error, OSError):
        return None


def compile_yara_rules(rules_dir: str = "rules") -> tuple[list, int]:
    """
    Compile récursivement toutes les règles .yar/.yara d'un répertoire.
    Retourne (compiled_rules, skipped_count).
    """
    rules_path = Path(rules_dir)
    if not rules_path.exists():
        return [], 0

    all_rule_files = sorted(
        list(rules_path.rglob("*.yar")) + list(rules_path.rglob("*.yara"))
    )
    if not all_rule_files:
        return [], 0

    import yara

    compiled_rules = []
    skipped = 0
    for rule_file in all_rule_files:
        compiled = _compile_single_yara_file(yara, rule_file)
        if compiled is not None:
            compiled_rules.append(compiled)
        else:
            skipped += 1
    return compiled_rules, skipped


def _build_yara_match_externals(filepath: str) -> dict:
    p = Path(filepath)
    return {
        **YARA_DEFAULT_EXTERNALS,
        "filename": p.name,
        "filepath": str(filepath),
        "extension": p.suffix.lower(),
    }


def scan_bytes_with_yara(
    data: bytes,
    compiled_rules: list,
    filename: str = "",
    filepath: str = "",
    extension: str = "",
    timeout_per_rule: int = 5,
    decode_base64: bool = True,
) -> dict:
    """
    Scanne un buffer binaire en mémoire avec des règles YARA compilées.
    Exécute aussi une passe de décodage Base64 statique sur les scripts avant scan.
    """
    ext = (extension or Path(filename).suffix).lower()
    match_externals = {
        **YARA_DEFAULT_EXTERNALS,
        "filename": filename,
        "filepath": filepath or filename,
        "extension": ext,
    }
    all_matches: list[dict] = []
    seen_keys: set[tuple[str, str, str]] = set()

    targets: list[tuple[str, bytes]] = [("raw", data)]
    decoded_layers: list[dict] = []
    if decode_base64:
        decoded_layers = extract_decoded_script_layers(data, extension=ext)
        for idx, layer in enumerate(decoded_layers):
            targets.append((f"decoded:{layer['kind']}#{idx}", layer["data"]))

    for layer_label, target_bytes in targets:
        for compiled in compiled_rules:
            try:
                matches = compiled.match(
                    data=target_bytes,
                    externals=match_externals,
                    timeout=timeout_per_rule,
                )
                for m in matches:
                    key = (m.rule, m.namespace, layer_label)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    entry = {"rule": m.rule, "namespace": m.namespace, "tags": m.tags}
                    if layer_label != "raw":
                        entry["layer"] = layer_label
                    all_matches.append(entry)
            except Exception:
                pass

    return {
        "matches": all_matches,
        "decoded_layers": [
            {"kind": l["kind"], "chunks": l["chunks"], "size_bytes": len(l["data"])}
            for l in decoded_layers
        ],
    }


def _yara_scan(
    filepath: str,
    rules_dir: str = "rules",
    precompiled_yara: Optional[tuple[list, int]] = None,
) -> dict:
    """
    Scan YARA — charge récursivement toutes les règles .yar/.yara des sous-dossiers.
    Inclut une passe de décodage Base64 statique sur les scripts avant scan.
    """
    result = {
        "scanned": False,
        "matches": [],
        "rules_loaded": 0,
        "rules_skipped": 0,
        "decoded_layers": [],
    }

    try:
        if precompiled_yara is not None:
            compiled_rules, skipped = precompiled_yara
        else:
            compiled_rules, skipped = compile_yara_rules(rules_dir)

        if not compiled_rules and skipped == 0:
            return result

        result["rules_loaded"] = len(compiled_rules)
        result["rules_skipped"] = skipped

        if skipped > 0:
            log.debug("📋 YARA : %d règles chargées, %d ignorées (syntaxe invalide)", len(compiled_rules), skipped)
        else:
            log.info("📋 YARA : %d fichiers de règles chargés", len(compiled_rules))

        p = Path(filepath)
        file_data = p.read_bytes()
        scan_out = scan_bytes_with_yara(
            data=file_data,
            compiled_rules=compiled_rules,
            filename=p.name,
            filepath=str(filepath),
            extension=p.suffix.lower(),
            decode_base64=True,
        )
        all_matches = scan_out["matches"]
        result["decoded_layers"] = scan_out["decoded_layers"]

        result["scanned"] = True
        result["matches"] = all_matches
        if all_matches:
            log.warning("🚨 YARA: %d règles matchées!", len(all_matches))

    except ImportError:
        log.debug("yara-python non installé — scan YARA ignoré")
    except Exception as e:
        result["error"] = str(e)
        log.warning("Erreur YARA : %s", e)

    return result


# ══════════════════════════════════════════════════════════════════════════════
# Hash lookup via sources
# ══════════════════════════════════════════════════════════════════════════════

async def _lookup_hash_sources(sha256: str, timeout: int = 10) -> list[SourceResult]:
    """Interroge les sources capables de hash lookup."""
    sources = get_enabled_sources(timeout=timeout)
    tasks = []
    for source in sources:
        tasks.append(source.check_file_hash(sha256))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    final = []
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            final.append(SourceResult(
                source_name=sources[i].name, enabled=True,
                verdict="ERROR", error=str(result),
            ))
        elif result.verdict != "NOT_SUPPORTED":
            final.append(result)
    return final


# ══════════════════════════════════════════════════════════════════════════════
# Analyseur principal
# ══════════════════════════════════════════════════════════════════════════════

async def analyze_file(
    filepath: str,
    no_upload: bool = False,
    timeout: int = 10,
    precompiled_yara: Optional[tuple[list, int]] = None,
) -> dict:
    """
    Analyse complète d'un fichier.

    Args:
        filepath: Chemin du fichier
        no_upload: Si True, uniquement hash lookup (pas d'upload)
        timeout: Timeout par source

    Returns:
        Dict avec tous les résultats d'analyse
    """
    start_time = time.time()
    filepath = os.path.abspath(filepath)

    if not os.path.exists(filepath):
        return {"error": f"Fichier introuvable : {filepath}"}

    file_size = os.path.getsize(filepath)
    log.info("📁 Analyse fichier : %s (%d octets)", filepath, file_size)

    result = {
        "meta": {
            "tool": "donzark",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "file",
            "value": filepath,
            "filename": Path(filepath).name,
            "size_bytes": file_size,
        },
    }

    # ── 1. Hachages ──────────────────────────────────────────────────────
    log.info("🔑 Calcul des hachages...")
    hashes = hash_file(filepath)

    # SSDEEP (optionnel)
    try:
        import ssdeep
        hashes["ssdeep"] = ssdeep.hash_from_file(filepath)
    except ImportError:
        pass
    except Exception:
        pass

    result["hashes"] = hashes

    # ── 2. Type de fichier ───────────────────────────────────────────────
    result["file_type"] = _detect_file_type(filepath)

    # ── 3. Entropie globale ──────────────────────────────────────────────
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        result["entropy"] = {
            "global": round(byte_entropy(data), 4),
            "likely_packed": byte_entropy(data) > 7.0,
        }
    except Exception as e:
        result["entropy"] = {"error": str(e)}

    # ── 4. Extraction de strings ─────────────────────────────────────────
    result["strings"] = _extract_strings(filepath)

    # ── 5. Analyse statique par type ─────────────────────────────────────
    mime = result["file_type"]["mime_type"]
    if "dosexec" in mime or "pe" in result["file_type"]["magic_type"].lower():
        result["static_analysis"] = _analyze_pe(filepath)
    elif "pdf" in mime:
        result["static_analysis"] = _analyze_pdf(filepath)
    elif "ole" in mime or result["file_type"]["extension"] in (".doc", ".xls", ".ppt"):
        result["static_analysis"] = _analyze_office(filepath)
    elif "zip" in mime or result["file_type"]["extension"] in (".zip", ".docx", ".xlsx", ".pptx"):
        result["static_analysis"] = _analyze_archive(filepath)
        # Si c'est un Office XML, tenter aussi l'analyse Office
        if result["file_type"]["extension"] in (".docx", ".xlsx", ".pptx"):
            office_result = _analyze_office(filepath)
            if office_result.get("analyzed"):
                result["office_analysis"] = office_result
    else:
        result["static_analysis"] = {"type": "unknown", "analyzed": False}

    # ── 6. YARA scan ─────────────────────────────────────────────────────
    base_dir = Path(__file__).resolve().parent.parent
    result["yara"] = _yara_scan(filepath, str(base_dir / "rules"), precompiled_yara=precompiled_yara)

    # ── 7. Hash lookup via sources TI ────────────────────────────────────
    sha256 = hashes.get("sha256", "")
    if sha256:
        log.info("🔍 Lookup hash sur les sources TI...")
        source_results = await _lookup_hash_sources(sha256, timeout=timeout)
        result["sources"] = [
            {
                "name": sr.source_name,
                "verdict": sr.verdict,
                "detections": sr.detections,
                "score": sr.score,
                "response_time_ms": sr.response_time_ms,
                "error": sr.error,
            }
            for sr in source_results
        ]
    else:
        result["sources"] = []

    # ── 8. Avertissement upload ──────────────────────────────────────────
    if no_upload:
        result["upload"] = {"skipped": True, "reason": "--no-upload"}
    elif file_size > 32 * 1024 * 1024:
        result["upload"] = {"skipped": True, "reason": "Fichier > 32 MB"}
    else:
        result["upload"] = {"skipped": True, "reason": "Upload non implémenté (mode CLI non interactif)"}

    # ── Temps total ──────────────────────────────────────────────────────
    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)

    return result
