"""
core/utils.py - Fonctions utilitaires communes pour bt-knife.
Thin wrapper autour du moteur Rust (utils_rs) pour les fonctions CPU-bound.
Les fonctions reseau (reverse_dns, resolve_shortened_url, get_hostname_from_url)
restent en Python car elles utilisent des libs Python (socket, aiohttp, urllib).
"""

import socket
from typing import Optional
from urllib.parse import urlparse

from core.logger import log

# Import du moteur Rust
import utils_rs as _rs

# Constantes (servies par le moteur Rust)
VERSION = _rs.get_version()
URL_SHORTENERS = set(_rs.get_url_shorteners())
LEGITIMATE_DOMAINS = _rs.get_legitimate_domains()
SUSPICIOUS_KEYWORDS = _rs.get_suspicious_keywords()


# Hachage (Rust)
def hash_file(filepath: str, algorithms: list[str] = None) -> dict[str, str]:
    """Calcule les hachages d'un fichier (MD5, SHA1, SHA256, SHA512)."""
    return _rs.hash_file(filepath, algorithms)


def hash_string(data: str, algorithm: str = "sha256") -> str:
    """Calcule le hash d'une chaine de caracteres."""
    return _rs.hash_string(data, algorithm)


# Entropie (Rust)
def shannon_entropy(data: str) -> float:
    """Calcule l'entropie de Shannon en bits."""
    return _rs.shannon_entropy(data)


def byte_entropy(data: bytes) -> float:
    """Calcule l'entropie de Shannon pour des donnees binaires."""
    return _rs.byte_entropy(data)


# Validation et normalisation (Rust)
def is_valid_url(url: str) -> bool:
    """Valide une URL."""
    return _rs.is_valid_url(url)


def is_valid_ip(ip: str) -> bool:
    """Valide une adresse IPv4."""
    return _rs.is_valid_ip(ip)


def is_valid_domain(domain: str) -> bool:
    """Valide un nom de domaine."""
    return _rs.is_valid_domain(domain)


def is_valid_hash(h: str) -> Optional[str]:
    """Detecte le type de hash (MD5, SHA1, SHA256, SHA512). Retourne le type ou None."""
    return _rs.is_valid_hash(h)


def normalize_url(url: str) -> str:
    """Normalise une URL pour l'analyse."""
    return _rs.normalize_url(url)


def sanitize_input(value: str) -> str:
    """Nettoie une entree utilisateur (supprime caracteres de controle)."""
    return _rs.sanitize_input(value)


def is_shortened_url(url: str) -> bool:
    """Detecte si une URL est un raccourcisseur connu."""
    return _rs.is_shortened_url(url)


# Extraction d'IOCs (Rust)
def extract_iocs(
    text: str,
    exclude_private_ips: bool = True,
    max_input_size: int = 10 * 1024 * 1024,
    max_per_type: int = 10_000,
) -> dict[str, list[str]]:
    """
    Extrait tous les IOCs (indicateurs de compromission) d'un texte.

    Args:
        text: Texte source
        exclude_private_ips: Exclure les IPs privees
        max_input_size: Taille max d'entree (protection ReDoS)
        max_per_type: Nombre max d'IOCs par type (protection memoire)

    Returns:
        Dict avec les IOCs trouves par type
    """
    return _rs.extract_iocs(text, exclude_private_ips, max_input_size, max_per_type)


# Decodage Base64 (Rust)
def extract_base64_payloads(text: str) -> list[dict]:
    """Detecte et decode les payloads base64 dans un texte."""
    return _rs.extract_base64_payloads(text)


# Typosquatting (Rust)
def check_typosquatting(domain: str, threshold: int = 3) -> list[dict]:
    """
    Compare un domaine avec une liste de domaines legitimes pour
    detecter du typosquatting.
    """
    return _rs.check_typosquatting(domain, threshold)


# Helpers reseau (restent en Python - I/O reseau)
def reverse_dns(ip: str) -> Optional[str]:
    """Resolution DNS inverse d'une IP."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return None


async def resolve_shortened_url(
    url: str, max_redirects: int = 10, timeout: int = 5
) -> list[str]:
    """Deroule la chaine complete de redirections d'une URL raccourcie."""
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
        log.debug("Erreur resolution URL raccourcie : %s", e)

    return chain


def get_hostname_from_url(url: str) -> str:
    """Extrait le hostname d'une URL."""
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        return parsed.hostname or ""
    except Exception:
        return ""
