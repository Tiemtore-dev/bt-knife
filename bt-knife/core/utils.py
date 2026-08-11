"""
core/utils.py — Fonctions utilitaires communes pour bt-knife.
══════════════════════════════════════════════════════════════
- Hachage de fichiers (MD5, SHA1, SHA256, SHA512)
- Entropie de Shannon
- Validation / normalisation d'entrées
- Résolution de raccourcisseurs d'URL
- Extraction d'IOCs (IPs, domaines, URLs, hashes, emails)
- Décodage de payloads base64
"""

import base64
import hashlib
import math
import re
import socket
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import validators

from core.logger import log


# ══════════════════════════════════════════════════════════════════════════════
# Constantes
# ══════════════════════════════════════════════════════════════════════════════

VERSION = "1.0.0"

# Raccourcisseurs d'URL connus
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
    "bl.ink", "lnkd.in", "youtu.be", "amzn.to", "rb.gy",
}

# Domaines légitimes pour détection de typosquatting
LEGITIMATE_DOMAINS = [
    "google.com", "facebook.com", "amazon.com", "apple.com", "microsoft.com",
    "paypal.com", "netflix.com", "instagram.com", "twitter.com", "linkedin.com",
    "yahoo.com", "dropbox.com", "github.com", "stackoverflow.com", "reddit.com",
    "whatsapp.com", "telegram.org", "zoom.us", "slack.com", "discord.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "outlook.com", "hotmail.com", "gmail.com", "icloud.com",
]

# Mots-clés suspects dans les URLs
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "confirm",
    "password", "signin", "banking", "wallet", "suspend", "alert",
    "urgent", "restore", "unlock", "authenticate", "validate",
    "paypal", "ebay", "amazon", "apple", "microsoft",
]


# ══════════════════════════════════════════════════════════════════════════════
# Hachage
# ══════════════════════════════════════════════════════════════════════════════

def hash_file(filepath: str, algorithms: list[str] = None) -> dict[str, str]:
    """
    Calcule les hachages d'un fichier.

    Args:
        filepath: Chemin du fichier
        algorithms: Liste d'algorithmes (défaut: MD5, SHA1, SHA256, SHA512)

    Returns:
        Dict {algorithme: hash_hex}
    """
    if algorithms is None:
        algorithms = ["md5", "sha1", "sha256", "sha512"]

    hashers = {}
    for algo in algorithms:
        try:
            hashers[algo] = hashlib.new(algo)
        except ValueError:
            log.warning("Algorithme de hachage non supporté : %s", algo)

    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Fichier introuvable : {filepath}")

    with open(path, "rb") as f:
        while chunk := f.read(8192):
            for h in hashers.values():
                h.update(chunk)

    return {algo: h.hexdigest() for algo, h in hashers.items()}


def hash_string(data: str, algorithm: str = "sha256") -> str:
    """Calcule le hash d'une chaîne de caractères."""
    return hashlib.new(algorithm, data.encode("utf-8")).hexdigest()


# ══════════════════════════════════════════════════════════════════════════════
# Entropie
# ══════════════════════════════════════════════════════════════════════════════

def shannon_entropy(data: str) -> float:
    """Calcule l'entropie de Shannon en bits."""
    if not data:
        return 0.0
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    n = len(data)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def byte_entropy(data: bytes) -> float:
    """Calcule l'entropie de Shannon pour des données binaires."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((f / n) * math.log2(f / n) for f in freq if f > 0)


# ══════════════════════════════════════════════════════════════════════════════
# Validation et normalisation
# ══════════════════════════════════════════════════════════════════════════════

_IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def is_valid_url(url: str) -> bool:
    """Valide une URL."""
    try:
        result = urlparse(url)
        return all([result.scheme in ("http", "https"), result.netloc])
    except Exception:
        return False


def is_valid_ip(ip: str) -> bool:
    """Valide une adresse IPv4."""
    if not _IP_PATTERN.match(ip):
        return False
    parts = ip.split(".")
    return all(0 <= int(p) <= 255 for p in parts)


def is_valid_domain(domain: str) -> bool:
    """Valide un nom de domaine."""
    try:
        return bool(validators.domain(domain))
    except Exception:
        return False


def is_valid_hash(h: str) -> Optional[str]:
    """
    Détecte le type de hash (MD5, SHA1, SHA256, SHA512).

    Returns:
        Type de hash ou None si invalide
    """
    h = h.strip().lower()
    if re.match(r"^[a-f0-9]{32}$", h):
        return "md5"
    if re.match(r"^[a-f0-9]{40}$", h):
        return "sha1"
    if re.match(r"^[a-f0-9]{64}$", h):
        return "sha256"
    if re.match(r"^[a-f0-9]{128}$", h):
        return "sha512"
    return None


def normalize_url(url: str) -> str:
    """Normalise une URL pour l'analyse."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    # Supprimer le fragment
    if "#" in url:
        url = url.split("#")[0]
    return url


def sanitize_input(value: str) -> str:
    """Nettoie une entrée utilisateur (supprime caractères de contrôle)."""
    return re.sub(r"[\x00-\x08\x0e-\x1f\x7f]", "", value.strip())


# ══════════════════════════════════════════════════════════════════════════════
# Résolution de raccourcisseurs d'URL
# ══════════════════════════════════════════════════════════════════════════════

def is_shortened_url(url: str) -> bool:
    """Détecte si une URL est un raccourcisseur connu."""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().lstrip("www.")
        return domain in URL_SHORTENERS
    except Exception:
        return False


async def resolve_shortened_url(url: str, max_redirects: int = 10, timeout: int = 5) -> list[str]:
    """
    Déroule la chaîne complète de redirections d'une URL raccourcie.

    Args:
        url: URL raccourcie
        max_redirects: Nombre max de redirections à suivre
        timeout: Timeout par requête en secondes

    Returns:
        Liste des URLs dans la chaîne de redirection
    """
    import aiohttp

    chain = [url]
    current = url

    try:
        async with aiohttp.ClientSession() as session:
            for _ in range(max_redirects):
                try:
                    async with session.head(
                        current,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=timeout),
                        ssl=False,
                    ) as resp:
                        if resp.status in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location", "")
                            if location and location != current:
                                chain.append(location)
                                current = location
                                continue
                        break
                except Exception:
                    break
    except Exception as e:
        log.warning("Erreur résolution URL raccourcie %s : %s", url, e)

    return chain


# ══════════════════════════════════════════════════════════════════════════════
# Extraction d'IOCs
# ══════════════════════════════════════════════════════════════════════════════

# Patterns de détection d'IOCs
IOC_PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|info|biz|io|co|ru|cn|xyz|top|tk|ml|ga|cf|gq|"
        r"edu|gov|mil|int|eu|uk|de|fr|es|it|nl|au|ca|br|jp|kr|in)\b"
    ),
    "url": re.compile(
        r"https?://[^\s<>\"')\]}{,;]+", re.IGNORECASE
    ),
    "email": re.compile(
        r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
    ),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "registry_key": re.compile(
        r"\b(?:HKEY_[A-Z_]+\\[\w\\]+)\b"
    ),
    "file_path_windows": re.compile(
        r"[A-Za-z]:\\(?:[^\\\s<>\"'|?*]+\\)*[^\\\s<>\"'|?*]+"
    ),
}

# IPs privées à exclure de l'extraction d'IOCs
_PRIVATE_IP_RANGES = re.compile(
    r"^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|255\.255\.255\.255)"
)


def extract_iocs(text: str, exclude_private_ips: bool = True) -> dict[str, list[str]]:
    """
    Extrait tous les IOCs (indicateurs de compromission) d'un texte.

    Args:
        text: Texte source
        exclude_private_ips: Exclure les IPs privées

    Returns:
        Dict avec les IOCs trouvés par type
    """
    iocs = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = list(set(pattern.findall(text)))
        if ioc_type == "ipv4" and exclude_private_ips:
            matches = [ip for ip in matches if not _PRIVATE_IP_RANGES.match(ip)]
        if matches:
            iocs[ioc_type] = sorted(matches)
    return iocs


# ══════════════════════════════════════════════════════════════════════════════
# Décodage Base64
# ══════════════════════════════════════════════════════════════════════════════

_B64_PATTERN = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def extract_base64_payloads(text: str) -> list[dict]:
    """
    Détecte et décode les payloads base64 dans un texte.

    Returns:
        Liste de dicts {encoded, decoded, contains_iocs}
    """
    results = []
    for match in _B64_PATTERN.finditer(text):
        encoded = match.group()
        try:
            decoded = base64.b64decode(encoded).decode("utf-8", errors="ignore")
            # Vérifier que le décodage produit du texte lisible (pas du binaire pur)
            if decoded and any(c.isalpha() for c in decoded[:20]):
                iocs = extract_iocs(decoded)
                results.append({
                    "encoded": encoded[:80] + ("..." if len(encoded) > 80 else ""),
                    "decoded": decoded[:200] + ("..." if len(decoded) > 200 else ""),
                    "contains_iocs": bool(iocs),
                    "iocs": iocs,
                })
        except Exception:
            continue
    return results


# ══════════════════════════════════════════════════════════════════════════════
# Typosquatting
# ══════════════════════════════════════════════════════════════════════════════

def _levenshtein_distance(s1: str, s2: str) -> int:
    """Calcule la distance de Levenshtein entre deux chaînes."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row

    return prev_row[-1]


def check_typosquatting(domain: str, threshold: int = 3) -> list[dict]:
    """
    Compare un domaine avec une liste de domaines légitimes pour
    détecter du typosquatting.

    Args:
        domain: Domaine à vérifier
        threshold: Distance max de Levenshtein pour considérer suspect

    Returns:
        Liste de domaines légitimes proches avec leur distance
    """
    domain = domain.lower().strip()
    results = []

    for legit in LEGITIMATE_DOMAINS:
        dist = _levenshtein_distance(domain, legit)
        if 0 < dist <= threshold:
            results.append({
                "legitimate_domain": legit,
                "distance": dist,
                "suspicious": True,
            })

    return sorted(results, key=lambda x: x["distance"])


# ══════════════════════════════════════════════════════════════════════════════
# Helpers réseau
# ══════════════════════════════════════════════════════════════════════════════

def reverse_dns(ip: str) -> Optional[str]:
    """Résolution DNS inverse d'une IP."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return None


def get_hostname_from_url(url: str) -> str:
    """Extrait le hostname d'une URL."""
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        return parsed.hostname or ""
    except Exception:
        return ""
