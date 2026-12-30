"""
config.py — Chargement de la configuration depuis les variables d'environnement.
══════════════════════════════════════════════════════════════════════════════════
RÈGLE ABSOLUE : aucune valeur sensible ne doit apparaître dans le code source.
Tout est lu depuis os.environ (alimenté par .env via python-dotenv).
Si XXXX_ENABLED=false → le module est ignoré sans lever d'erreur.
Si XXXX_ENABLED=true mais API_KEY vide → warning dans les logs, module désactivé.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# ── Charger les variables d'environnement depuis .env ────────────────────────
BASE_DIR = Path(__file__).resolve().parent

# Ordre de recherche du fichier .env :
# 1. Répertoire de travail actuel (Path.cwd() / ".env")
# 2. Répertoire du package/projet (BASE_DIR / ".env")
# 3. Répertoire utilisateur (Path.home() / ".bt-knife.env" et Path.home() / ".env")
_env_candidates = [
    Path.cwd() / ".env",
    BASE_DIR / ".env",
    Path.home() / ".donzark.env",
    Path.home() / ".bt-knife.env",
    Path.home() / ".env",
]

_env_loaded = False
for _candidate in _env_candidates:
    if _candidate.exists():
        load_dotenv(_candidate, override=False)
        _env_loaded = True



# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

def _bool(val: Optional[str], default: bool = False) -> bool:
    """Convertit une variable d'environnement en booléen."""
    if val is None:
        return default
    return val.strip().lower() in ("true", "1", "yes", "on")


def _int(val: Optional[str], default: int = 0) -> int:
    """Convertit une variable d'environnement en entier."""
    if val is None:
        return default
    try:
        return int(val.strip())
    except (ValueError, TypeError):
        return default


def _float(val: Optional[str], default: float = 0.0) -> float:
    """Convertit une variable d'environnement en flottant."""
    if val is None:
        return default
    try:
        return float(val.strip())
    except (ValueError, TypeError):
        return default


# ══════════════════════════════════════════════════════════════════════════════
# Data classes de configuration
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class SourceConfig:
    """Configuration d'une source de threat intelligence."""
    name: str
    enabled: bool
    api_key: str = ""
    api_url: str = ""
    requires_key: bool = True

    @property
    def is_available(self) -> bool:
        """Vérifie si la source est activée ET opérationnelle (clé présente si requise)."""
        if not self.enabled:
            return False
        if self.requires_key and (not self.api_key or self.api_key == "your_key_here"):
            return False
        return True


@dataclass
class MLConfig:
    """Configuration du moteur ML."""
    enabled: bool = True
    model_path: str = "ml/models/best_model_pipeline.pkl"
    meta_path: str = "ml/models/best_model_meta.json"
    threshold: float = 0.4569


@dataclass
class CacheConfig:
    """Configuration du cache SQLite."""
    enabled: bool = True
    db_path: str = "donzark.db"
    ttl_vt: int = 3600          # 1h pour VirusTotal
    ttl_domain: int = 86400     # 24h pour les domaines
    ttl_default: int = 3600     # 1h par défaut


@dataclass
class OutputConfig:
    """Configuration de la sortie."""
    format: str = "terminal"    # terminal | json | html
    file: str = ""
    log_level: str = "INFO"
    log_file: str = "donzark.log"


# ══════════════════════════════════════════════════════════════════════════════
# Configuration globale
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class Config:
    """Configuration globale de bt-knife, chargée depuis les variables d'environnement."""

    # Sources
    sources: dict = field(default_factory=dict)

    # ML
    ml: MLConfig = field(default_factory=MLConfig)

    # Cache
    cache: CacheConfig = field(default_factory=CacheConfig)

    # Output
    output: OutputConfig = field(default_factory=OutputConfig)

    # Runtime (modifiable par les options CLI)
    timeout: int = 10
    workers: int = 5
    verbose: bool = False
    quiet: bool = False
    dry_run: bool = False

    @classmethod
    def load(cls) -> "Config":
        """Charge la configuration complète depuis les variables d'environnement."""
        config = cls()

        # ── Sources ──────────────────────────────────────────────────────
        source_defs = [
            ("virustotal",          "VIRUSTOTAL",           True,  "https://www.virustotal.com/api/v3"),
            ("urlscan",             "URLSCAN",              True,  "https://urlscan.io/api/v1"),
            ("abuseipdb",           "ABUSEIPDB",            True,  "https://api.abuseipdb.com/api/v2"),
            ("shodan",              "SHODAN",               True,  "https://api.shodan.io"),
            ("otx",                 "OTX",                  True,  "https://otx.alienvault.com/api/v1"),
            ("threatfox",           "THREATFOX",            True,  "https://threatfox-api.abuse.ch/api/v1"),
            ("phishtank",           "PHISHTANK",            False, "https://checkurl.phishtank.com/checkurl/"),
            ("google_safebrowsing", "GOOGLE_SAFEBROWSING",  True,  "https://safebrowsing.googleapis.com/v4"),
            ("hybrid_analysis",     "HYBRID_ANALYSIS",      True,  "https://www.hybrid-analysis.com/api/v2"),
            ("metadefender",        "METADEFENDER",         True,  "https://api.metadefender.com/v4"),
            ("malwarebazaar",       "MALWAREBAZAAR",        False, "https://mb-api.abuse.ch/api/v1"),
            ("urlhaus",             "URLHAUS",              False, "https://urlhaus-api.abuse.ch/v1"),
        ]

        for name, env_prefix, requires_key, default_url in source_defs:
            config.sources[name] = SourceConfig(
                name=name,
                enabled=_bool(os.getenv(f"{env_prefix}_ENABLED"), default=True),
                api_key=os.getenv(f"{env_prefix}_API_KEY", ""),
                api_url=os.getenv(f"{env_prefix}_API_URL", default_url),
                requires_key=requires_key,
            )

        # ── ML ───────────────────────────────────────────────────────────
        config.ml = MLConfig(
            enabled=_bool(os.getenv("ML_ENABLED"), default=True),
            model_path=os.getenv("ML_MODEL_PATH", "ml/models/best_model_pipeline.pkl"),
            meta_path=os.getenv("ML_META_PATH", "ml/models/best_model_meta.json"),
            threshold=_float(os.getenv("ML_THRESHOLD"), default=0.4569),
        )

        # ── Cache ────────────────────────────────────────────────────────
        config.cache = CacheConfig(
            enabled=_bool(os.getenv("CACHE_ENABLED"), default=True),
            db_path=os.getenv("CACHE_DB_PATH", "donzark.db"),
            ttl_vt=_int(os.getenv("CACHE_TTL_VT"), default=3600),
            ttl_domain=_int(os.getenv("CACHE_TTL_DOMAIN"), default=86400),
            ttl_default=_int(os.getenv("CACHE_TTL_DEFAULT"), default=3600),
        )

        # ── Output ───────────────────────────────────────────────────────
        config.output = OutputConfig(
            format=os.getenv("OUTPUT_FORMAT", "terminal"),
            file=os.getenv("OUTPUT_FILE", ""),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            log_file=os.getenv("LOG_FILE", "donzark.log"),
        )

        return config

    def get_source(self, name: str) -> SourceConfig:
        """Retourne la configuration d'une source par son nom."""
        return self.sources.get(name, SourceConfig(name=name, enabled=False))

    def get_enabled_sources(self) -> list:
        """Retourne la liste des sources activées et opérationnelles."""
        return [s for s in self.sources.values() if s.is_available]

    def get_disabled_sources(self) -> list:
        """Retourne la liste des sources désactivées ou non opérationnelles."""
        return [s for s in self.sources.values() if not s.is_available]


# ── Instance globale (chargée au premier import) ────────────────────────────
settings = Config.load()
