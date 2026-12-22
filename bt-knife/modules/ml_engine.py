"""
modules/ml_engine.py — Moteur ML de bt-knife.
════════════════════════════════════════════════
Interface entre bt-knife et le modèle ML de l'utilisateur.
Encapsule le chargement, l'extraction de features et la prédiction.
"""

import hashlib
import os
from pathlib import Path
from typing import Optional

from config import settings
from core.logger import log
from ml.model import MLResult, ModelLoader
from ml.features import collect_all_features


MODEL_RELEASE_URL = "https://github.com/Tiemtore-dev/bt-knife/releases/download/v1.0.0/best_model_pipeline.pkl"

# Hash SHA256 attendu du modèle officiel v1.0.0.
# À mettre à jour à chaque nouvelle release du modèle.
MODEL_SHA256 = os.environ.get("BT_KNIFE_MODEL_SHA256", "")


def _compute_file_sha256(filepath: str) -> str:
    """Calcule le SHA256 d'un fichier par blocs (économe en mémoire)."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


def _verify_model_integrity(model_path: str, expected_hash: str = "") -> bool:
    """Vérifie l'intégrité du modèle ML via son hash SHA256.

    Si aucun hash attendu n'est fourni, émet un warning mais accepte le modèle
    (mode permissif pour les modèles custom).

    Returns:
        True si le modèle est vérifié ou si aucun hash n'est configuré.
        False si le hash ne correspond pas.
    """
    actual_hash = _compute_file_sha256(model_path)
    effective_hash = expected_hash or MODEL_SHA256

    if not effective_hash:
        log.warning(
            "⚠️ Aucun hash SHA256 configuré pour le modèle ML — "
            "intégrité non vérifiable. Définir BT_KNIFE_MODEL_SHA256 "
            "ou passer expected_hash pour sécuriser. Hash actuel : %s",
            actual_hash,
        )
        return True  # Mode permissif

    if actual_hash != effective_hash:
        log.error(
            "🚨 INTÉGRITÉ COMPROMISE — Le hash SHA256 du modèle ML ne correspond pas !\n"
            "   Attendu : %s\n"
            "   Obtenu  : %s\n"
            "   Le fichier sera supprimé. Vérifiez la source du modèle.",
            effective_hash,
            actual_hash,
        )
        return False

    log.info("✅ Intégrité du modèle ML vérifiée (SHA256 OK)")
    return True


def _download_model_if_missing(model_path: str) -> bool:
    """Télécharge automatiquement le modèle ML depuis GitHub Releases s'il est absent."""
    path = Path(model_path)
    if path.exists():
        return True

    path.parent.mkdir(parents=True, exist_ok=True)
    log.info("🤖 Modèle ML absent — Téléchargement depuis GitHub Release v1.0.0...")
    try:
        import urllib.request
        urllib.request.urlretrieve(MODEL_RELEASE_URL, str(path))
        log.info("✅ Modèle ML téléchargé avec succès (%s)", path.name)

        # Vérifier l'intégrité après téléchargement
        if not _verify_model_integrity(str(path)):
            path.unlink(missing_ok=True)
            log.error("🚨 Modèle ML supprimé — intégrité compromise")
            return False

        return True
    except Exception as e:
        log.warning("⚠️ Impossible de télécharger le modèle ML depuis GitHub : %s", e)
        return False


class MLEngine:
    """
    Moteur ML de bt-knife.
    Charge le modèle configuré et fournit les méthodes predict_url / predict_file.
    """

    def __init__(self, model_path: str = None, meta_path: str = None, threshold: float = None):
        base_dir = Path(__file__).resolve().parent.parent

        self._model_path = model_path or str(base_dir / settings.ml.model_path)
        self._meta_path = meta_path or str(base_dir / settings.ml.meta_path)
        self._threshold = threshold or settings.ml.threshold
        self._loader: Optional[ModelLoader] = None
        self._loaded = False

    @property
    def is_enabled(self) -> bool:
        return settings.ml.enabled

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def load(self) -> bool:
        """Charge le modèle ML. Télécharge automatiquement le modèle depuis GitHub si absent."""
        if not self.is_enabled:
            log.info("Moteur ML désactivé dans la configuration")
            return False

        _download_model_if_missing(self._model_path)

        self._loader = ModelLoader(self._model_path, self._meta_path)
        self._loaded = self._loader.load()
        return self._loaded

    def predict_url(self, url: str, extra_features: dict = None) -> Optional[MLResult]:
        """
        Prédit la malveillance d'une URL.

        Args:
            url: URL à analyser
            extra_features: Features supplémentaires (optionnel)

        Returns:
            MLResult avec score, label, confidence, features_used, explanation
        """
        if not self._loaded:
            if not self.load():
                return None

        # Collecte des 25 features
        features = collect_all_features(url)
        if not features:
            log.warning("Collecte de features échouée pour %s", url)
            return None

        # Ajout des features supplémentaires si fournies
        if extra_features:
            features.update(extra_features)

        return self._loader.predict(features)

    def predict_file(self, filepath: str, features: dict = None) -> Optional[MLResult]:
        """
        Prédit la malveillance d'un fichier (placeholder).
        L'utilisateur doit fournir un modèle de classification de fichiers
        ou des features pré-calculées.

        Args:
            filepath: Chemin du fichier
            features: Features pré-extraites

        Returns:
            MLResult ou None si non supporté
        """
        if not features:
            log.info(
                "Prédiction ML de fichiers : pas de modèle fichier disponible. "
                "Fournir des features via le paramètre features."
            )
            return None

        if not self._loaded:
            if not self.load():
                return None

        return self._loader.predict(features)

    @property
    def model_info(self) -> dict:
        """Retourne les métadonnées du modèle chargé."""
        if self._loader and self._loaded:
            return self._loader.meta
        return {}
