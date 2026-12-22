"""
api — Couche API REST FastAPI pour bt-knife.
═════════════════════════════════════════════
Expose toutes les capacités de la CLI bt-knife via HTTP/JSON structuré
avec validation Pydantic v2, sécurité localhost/token, gestion de tâches
et cache des moteurs natifs Rust/YARA.
"""

from api.app import app, create_app

__all__ = ["app", "create_app"]
