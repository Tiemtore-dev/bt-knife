"""
api/schemas.py — Schémas Pydantic v2 pour l'API bt-knife.
═══════════════════════════════════════════════════════════
Validation stricte des entrées et contrats explicites pour la documentation OpenAPI.
"""

from __future__ import annotations

import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.utils import is_valid_domain, is_valid_hash, is_valid_ip


# ── Modèles de base ──────────────────────────────────────────────────────────

class AnalysisOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout: int = Field(default=10, ge=1, le=120, description="Timeout par source TI (secondes)")
    offline: Optional[bool] = Field(default=None, description="Force le mode hors-ligne pour cette requête")


# ── Analyseurs IOC ───────────────────────────────────────────────────────────

class UrlAnalyzeRequest(AnalysisOptions):
    url: str = Field(..., min_length=3, max_length=4096, description="URL à analyser")
    use_ml: bool = Field(default=True, description="Activer le scoring ML LightGBM")
    follow_redirects: bool = Field(default=True, description="Suivre les redirections HTTP")

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        val = v.strip()
        if not val:
            raise ValueError("URL vide")
        if is_valid_ip(val):
            raise ValueError(f"'{val}' est une adresse IP ; utilisez l'endpoint /api/v1/analyze/ip")
        if not val.startswith(("http://", "https://")):
            val = f"https://{val}"
        return val


class IpAnalyzeRequest(AnalysisOptions):
    ip: str = Field(..., min_length=7, max_length=45, description="Adresse IPv4 à analyser")

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        val = v.strip()
        if not is_valid_ip(val):
            raise ValueError(f"Adresse IP invalide : '{val}'")
        return val


class DomainAnalyzeRequest(AnalysisOptions):
    domain: str = Field(..., min_length=3, max_length=255, description="Nom de domaine à analyser")

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        val = v.strip().lower()
        if not is_valid_domain(val):
            raise ValueError(f"Nom de domaine invalide : '{val}'")
        return val


class HashAnalyzeRequest(AnalysisOptions):
    hash: str = Field(..., min_length=32, max_length=128, description="Hash MD5, SHA1, SHA256 ou SHA512")

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, v: str) -> str:
        val = v.strip().lower()
        if not is_valid_hash(val):
            raise ValueError(f"Hash invalide (attendu MD5, SHA1, SHA256 ou SHA512) : '{val}'")
        return val


class EmailAnalyzeRequest(AnalysisOptions):
    email: str = Field(..., min_length=5, max_length=320, description="Adresse email à analyser")

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        val = v.strip()
        if not re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", val):
            raise ValueError(f"Adresse email invalide : '{val}'")
        return val


class CveAnalyzeRequest(AnalysisOptions):
    cve_id: str = Field(..., min_length=9, max_length=32, description="Identifiant CVE (ex: CVE-2021-44228)")

    @field_validator("cve_id")
    @classmethod
    def validate_cve(cls, v: str) -> str:
        val = v.strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,}$", val):
            raise ValueError(f"Format CVE invalide : '{val}' (attendu CVE-YYYY-NNNNN)")
        return val


class BulkAnalyzeRequest(AnalysisOptions):
    iocs: list[str] = Field(..., min_length=1, max_length=100, description="Liste d'IOCs (IP, URL, domaine, hash)")
    max_iocs: int = Field(default=50, ge=1, le=100, description="Nombre maximum d'IOCs traités")
    use_ml: bool = Field(default=False, description="Activer le ML pour les URLs du lot")


class ExtractIocsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=2_000_000, description="Texte brut à analyser")
    exclude_private_ips: bool = Field(default=True, description="Exclure les IPs privées RFC 1918")
    max_per_type: int = Field(default=1000, ge=1, le=10_000)


# ── Chemins locaux & NetMon & Watch ──────────────────────────────────────────

class LocalFileRequest(AnalysisOptions):
    local_path: str = Field(..., min_length=1, max_length=2048)
    no_upload: bool = Field(default=True)


class LocalPcapRequest(AnalysisOptions):
    local_path: str = Field(..., min_length=1, max_length=2048)
    auto_analyze: bool = Field(default=True)
    max_iocs: int = Field(default=20, ge=1, le=100)


class LocalLogRequest(AnalysisOptions):
    local_path: str = Field(..., min_length=1, max_length=2048)
    extract_only: bool = Field(default=False)
    run_sigma: bool = Field(default=True)
    max_iocs: int = Field(default=50, ge=1, le=200)


class LocalBehavioralRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local_path: str = Field(..., min_length=1, max_length=2048)
    mode: Literal["baseline", "ml"] = Field(default="ml")
    ml_method: Literal["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"] = Field(default="hybrid")
    train_days: int = Field(default=30, ge=1, le=365)
    year: Optional[int] = Field(default=None, ge=1970, le=2100)
    run_sigma: bool = Field(default=True)
    max_lines: int = Field(default=200_000, ge=10, le=1_000_000)
    rba_decay: float = Field(default=0.55, ge=0.05, le=0.99)
    pseudonymize: bool = Field(default=False)


class LocalReconstructRequest(AnalysisOptions):
    pcap_path: Optional[str] = Field(default=None, max_length=2048)
    log_path: Optional[str] = Field(default=None, max_length=2048)
    max_iocs: int = Field(default=20, ge=1, le=100)


class NetmonRequest(AnalysisOptions):
    mode: Literal["active", "history", "web", "full"] = Field(default="full")
    analyze: bool = Field(default=False, description="Enrichir les IPs découvertes via les sources TI")
    max_ips: int = Field(default=20, ge=1, le=100)
    days: int = Field(default=7, ge=1, le=365)
    browser: Literal["all", "chrome", "firefox", "safari", "brave", "edge"] = Field(default="all")
    log_path: Optional[str] = Field(default=None, max_length=2048)


class WatchCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="Surveillance", min_length=1, max_length=100)
    targets: list[str] = Field(..., min_length=1, max_length=100, description="URLs, IPs ou domaines à surveiller")
    interval_seconds: int = Field(default=300, ge=15, le=86_400, description="Intervalle de scan en secondes")
    timeout: int = Field(default=10, ge=1, le=60)
    offline: Optional[bool] = Field(default=None)


# ── Exports, Auth & Configuration ────────────────────────────────────────────

class ExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: dict[str, Any] = Field(..., description="Objet résultat retourné par un analyseur bt-knife")
    format: Literal["stix2", "misp", "csv", "json", "html"] = Field(default="stix2")


class AuthLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=8, max_length=512)


class SourceConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: Optional[bool] = None
    api_key: Optional[str] = Field(default=None, max_length=512)
    api_url: Optional[str] = Field(default=None, max_length=512)
    persist_env: bool = Field(default=True, description="Sauvegarder la modification dans .env")


class GlobalSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    offline: Optional[bool] = None
    ml_enabled: Optional[bool] = None
    timeout: Optional[int] = Field(default=None, ge=1, le=120)
