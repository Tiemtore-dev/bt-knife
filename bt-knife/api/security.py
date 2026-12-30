"""
api/security.py — Authentification, validation de chemins et protection uploads.
════════════════════════════════════════════════════════════════════════════════
Garantit que l'API locale ne peut pas être exploitée depuis une page Web
tierce (CORS strict, validation Origin, cookie SameSite=Strict ou X-API-Key)
et empêche la lecture de fichiers sensibles ou les uploads démesurés.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Iterable, Optional

from fastapi import Depends, HTTPException, Request, UploadFile, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from config import BASE_DIR
from core.logger import log

# ── Constantes de sécurité ───────────────────────────────────────────────────
API_KEY_HEADER_NAME = "X-API-Key"
SESSION_COOKIE_NAME = "donzark_session"
TOKEN_FILE_PATH = BASE_DIR / ".donzark-api.token"

def _env_compat(new_key: str, old_key: str, default: str = "") -> str:
    return os.getenv(new_key) or os.getenv(old_key) or default

MAX_UPLOAD_MB = int(_env_compat("DONZARK_MAX_UPLOAD_MB", "BT_KNIFE_MAX_UPLOAD_MB", "100"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MAX_LOCAL_FILE_BYTES = int(_env_compat("DONZARK_MAX_LOCAL_MB", "BT_KNIFE_MAX_LOCAL_MB", "250")) * 1024 * 1024

DEFAULT_ALLOWED_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
]

# Noms / motifs bloqués pour l'accès aux chemins locaux
_SENSITIVE_NAMES = {
    ".env",
    ".envrc",
    ".donzark-api.token",
    ".donzark.env",
    ".bt-knife-api.token",
    ".bt-knife.env",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    "donzark.db",
    "donzark-history.db",
    "bt-knife.db",
    "bt-knife-history.db",
    "id_rsa",
    "id_dsa",
    "id_ed25519",
    "id_ecdsa",
    "shadow",
    "gshadow",
    "master.passwd",
    "credentials",
}
_SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".kdbx"}
_SENSITIVE_DIR_PARTS = {".ssh", ".aws", ".gnupg", ".kube"}

_api_key_header = APIKeyHeader(name=API_KEY_HEADER_NAME, auto_error=False)
_bearer_scheme = HTTPBearer(auto_error=False)


def get_allowed_origins() -> list[str]:
    """Retourne les origines CORS autorisées."""
    custom = _env_compat("DONZARK_CORS_ORIGINS", "BT_KNIFE_CORS_ORIGINS", "").strip()
    if custom:
        return [o.strip().rstrip("/") for o in custom.split(",") if o.strip()]
    return list(DEFAULT_ALLOWED_ORIGINS)


def is_strict_auth() -> bool:
    """Si True, même localhost `/` exige une authentification explicite par token."""
    return _env_compat("DONZARK_STRICT_AUTH", "BT_KNIFE_STRICT_AUTH", "false").strip().lower() in ("1", "true", "yes", "on")


def is_loopback_host(host: Optional[str]) -> bool:
    """Vérifie si l'adresse IP client est une adresse loopback locale."""
    if not host:
        return False
    if host in ("localhost", "testclient"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def get_or_create_api_token() -> str:
    """Récupère le token API depuis l'env ou un fichier local 0600, sinon le génère."""
    env_token = _env_compat("DONZARK_API_TOKEN", "BT_KNIFE_API_TOKEN", "").strip()
    if env_token:
        return env_token

    if TOKEN_FILE_PATH.exists():
        try:
            existing = TOKEN_FILE_PATH.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        except OSError:
            pass

    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(str(TOKEN_FILE_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (token + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:
        log.warning("Impossible d'écrire %s : %s", TOKEN_FILE_PATH, exc)
    return token


def compute_session_cookie_value(api_token: str) -> str:
    """Dérive une valeur de cookie signée par HMAC sans exposer le token brut."""
    return hmac.new(
        api_token.encode("utf-8"),
        b"bt-knife-session-v1",
        hashlib.sha256,
    ).hexdigest()


def verify_api_token(candidate: Optional[str], expected: str) -> bool:
    """Compare deux tokens en temps constant."""
    if not candidate or not expected:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def verify_session_cookie(cookie_value: Optional[str], api_token: str) -> bool:
    """Vérifie le cookie de session HMAC en temps constant."""
    if not cookie_value or not api_token:
        return False
    expected = compute_session_cookie_value(api_token)
    return hmac.compare_digest(cookie_value.encode("utf-8"), expected.encode("utf-8"))


def _validate_origin_header(request: Request) -> None:
    """Rejette toute requête cross-origin non autorisée (protection CSRF/DNS-rebinding)."""
    origin = request.headers.get("origin")
    if not origin:
        return
    normalized = origin.rstrip("/")
    allowed = get_allowed_origins()
    if normalized not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origine non autorisée",
        )


async def require_auth(
    request: Request,
    header_key: Optional[str] = Depends(_api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> str:
    """
    Dépendance d'authentification FastAPI.
    Accepte :
      - En-tête `X-API-Key: <token>`
      - En-tête `Authorization: Bearer <token>`
      - Cookie `bt_knife_session` (SameSite=Strict, loopback uniquement hors mode strict)
    """
    _validate_origin_header(request)
    expected_token = getattr(request.app.state, "api_token", None) or get_or_create_api_token()

    # 1. Header X-API-Key ou Bearer
    candidate = header_key or (bearer.credentials if bearer else None)
    if candidate and verify_api_token(candidate, expected_token):
        return "token"

    # 2. Cookie de session SameSite=Strict (uniquement loopback)
    client_host = request.client.host if request.client else None
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_val and is_loopback_host(client_host) and verify_session_cookie(cookie_val, expected_token):
        return "session"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentification requise (X-API-Key, Bearer token ou session locale)",
        headers={"WWW-Authenticate": "Bearer"},
    )


def validate_local_path(raw_path: str, allowed_suffixes: Optional[Iterable[str]] = None) -> Path:
    """
    Valide qu'un chemin local pointe vers un fichier régulier lisible et non sensible.
    Protège contre la lecture de clés/secrets (.env, token, ~/.ssh, etc.).
    """
    if not raw_path or "\x00" in raw_path:
        raise HTTPException(status_code=400, detail="Chemin de fichier invalide")

    try:
        resolved = Path(raw_path).expanduser().resolve(strict=True)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Fichier introuvable : {raw_path}")
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Chemin inaccessible : {exc}")

    if not resolved.is_file():
        raise HTTPException(status_code=400, detail="Le chemin doit pointer vers un fichier régulier")

    # Vérifier la liste blanche de répertoires si configurée
    allowed_roots_env = os.getenv("BT_KNIFE_ALLOWED_PATHS", "").strip()
    if allowed_roots_env:
        roots = [Path(r.strip()).expanduser().resolve() for r in allowed_roots_env.split(",") if r.strip()]
        if not any(resolved.is_relative_to(root) for root in roots):
            raise HTTPException(
                status_code=403,
                detail="Accès refusé : chemin hors des répertoires autorisés (BT_KNIFE_ALLOWED_PATHS)",
            )

    # Bloquer les fichiers/dossiers sensibles
    name_lower = resolved.name.lower()
    if (
        name_lower in _SENSITIVE_NAMES
        or name_lower.startswith(".env.")
        or resolved.suffix.lower() in _SENSITIVE_SUFFIXES
        or any(part.lower() in _SENSITIVE_DIR_PARTS for part in resolved.parts)
    ):
        raise HTTPException(
            status_code=403,
            detail="Accès refusé : lecture de fichier sensible ou de secrets interdite",
        )

    if allowed_suffixes is not None:
        normalized_suffixes = {s.lower() for s in allowed_suffixes}
        if resolved.suffix.lower() not in normalized_suffixes:
            raise HTTPException(
                status_code=400,
                detail=f"Extension non supportée ({resolved.suffix}). Attendues : {', '.join(sorted(normalized_suffixes))}",
            )

    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Impossible de lire la taille du fichier : {exc}")

    if size > MAX_LOCAL_FILE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Fichier trop volumineux ({size} octets > {MAX_LOCAL_FILE_BYTES} max)",
        )

    return resolved


async def save_upload_to_temp(
    upload: UploadFile,
    max_bytes: int = MAX_UPLOAD_BYTES,
    allowed_suffixes: Optional[Iterable[str]] = None,
) -> Path:
    """
    Sauvegarde un fichier uploadé en streaming vers un fichier temporaire sécurisé.
    Lève HTTP 413 si la taille dépasse max_bytes. L'appelant doit supprimer le fichier.
    """
    orig_name = upload.filename or "upload.bin"
    raw_suffix = Path(orig_name).suffix
    safe_suffix = re.sub(r"[^a-zA-Z0-9._-]", "", raw_suffix)[:16]

    if allowed_suffixes is not None:
        normalized = {s.lower() for s in allowed_suffixes}
        if safe_suffix.lower() not in normalized:
            raise HTTPException(
                status_code=400,
                detail=f"Extension non autorisée ({safe_suffix or 'aucune'}). Attendues : {', '.join(sorted(normalized))}",
            )

    tmp = tempfile.NamedTemporaryFile(delete=False, prefix="bt_knife_", suffix=safe_suffix or ".bin")
    tmp_path = Path(tmp.name)
    total = 0
    chunk_size = 1024 * 1024  # 1 MiB

    try:
        while True:
            chunk = await upload.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                tmp.close()
                tmp_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=413,
                    detail=f"Fichier uploadé trop volumineux (> {max_bytes // (1024 * 1024)} Mo)",
                )
            tmp.write(chunk)
        tmp.close()
    except HTTPException:
        raise
    except Exception as exc:
        tmp.close()
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Erreur lors de l'enregistrement du fichier : {exc}") from exc

    return tmp_path


def sanitize_env_value(value: str) -> str:
    """Nettoie une valeur destinée à un fichier .env (bloque retours ligne et caractères de contrôle)."""
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise HTTPException(status_code=400, detail="Valeur invalide : caractères de contrôle interdits")
    return value.strip()
