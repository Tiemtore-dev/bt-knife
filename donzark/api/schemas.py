"""
api/schemas.py — Schémas Pydantic v2 pour l'API bt-knife.
═══════════════════════════════════════════════════════════
Validation stricte des entrées et contrats explicites pour la documentation OpenAPI.
"""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


# ── Modèles de base ──────────────────────────────────────────────────────────

class AnalysisOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout: int = Field(default=10, ge=1, le=120, description="Timeout par source TI (secondes)")
    offline: Optional[bool] = Field(default=None, description="Force le mode hors-ligne pour cette requête")


# ── Extraction IOC ───────────────────────────────────────────────────────────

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

    result: dict[str, Any] = Field(..., description="Objet résultat retourné par un analyseur Donzark")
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
