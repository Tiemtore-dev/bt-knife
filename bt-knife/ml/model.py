"""
ml/model.py — Chargement et interface du modèle ML.
═══════════════════════════════════════════════════
Charge le pipeline LightGBM calibré et ses métadonnées.
Expose une interface predict() standardisée.
"""

import hashlib
import json
import os
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import pandas as pd

from core.logger import log

# Filtrer uniquement les warnings sklearn de compatibilité (pas tous les warnings)
warnings.filterwarnings("ignore", category=FutureWarning, module="sklearn")
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")


@dataclass
class MLResult:
    """Résultat d'une prédiction ML."""
    score: float                     # 0.0 = bénin, 1.0 = malveillant
    label: str                       # BENIGN | MALICIOUS | SUSPICIOUS
    confidence: float
    confidence_level: str            # TRÈS ÉLEVÉE | ÉLEVÉE | MODÉRÉE | FAIBLE
    threshold: float
    features_used: list
    features_values: dict
    explanation: Optional[dict] = None


class ModelLoader:
    """
    Charge et gère le modèle ML de bt-knife.
    Interface avec le pipeline LightGBM calibré de l'utilisateur.
    """

    def __init__(self, model_path: str, meta_path: str):
        self._model_path = model_path
        self._meta_path = meta_path
        self._pipeline = None
        self._meta = None
        self._threshold = 0.5
        self._feature_names = []
        self._num_features = []
        self._cat_features = []
        self._bin_features = []

    @property
    def is_loaded(self) -> bool:
        return self._pipeline is not None

    def load(self) -> bool:
        """
        Charge le pipeline et les métadonnées.
        Retourne True si le chargement réussit.
        """
        if not os.path.exists(self._model_path):
            log.error("Modèle ML introuvable : %s", self._model_path)
            return False
        if not os.path.exists(self._meta_path):
            log.error("Métadonnées ML introuvables : %s", self._meta_path)
            return False

        # Hack compatibilité scikit-learn
        try:
            import sklearn.compose._column_transformer
            if not hasattr(sklearn.compose._column_transformer, '_RemainderColsList'):
                class _RemainderColsList(list):
                    pass
                sklearn.compose._column_transformer._RemainderColsList = _RemainderColsList
        except Exception:
            pass

        try:
            import sklearn.impute._base
            if not hasattr(sklearn.impute._base.SimpleImputer, '_fill_dtype'):
                sklearn.impute._base.SimpleImputer._fill_dtype = np.float64
        except Exception:
            pass

        try:
            # ⚠️ SÉCURITÉ : joblib.load() utilise pickle en interne.
            # Le fichier doit être vérifié (SHA256) AVANT ce point.
            # Voir modules/ml_engine.py → _verify_model_integrity().
            log.debug("Chargement du pipeline ML depuis %s", self._model_path)
            self._pipeline = joblib.load(self._model_path)

            with open(self._meta_path, "r", encoding="utf-8") as f:
                self._meta = json.load(f)

            self._threshold = self._meta.get("threshold", 0.5)
            self._feature_names = self._meta.get("feature_names", [])
            self._num_features = self._meta.get("num_features", [])
            self._cat_features = self._meta.get("cat_features", [])
            self._bin_features = self._meta.get("bin_features", [])

            log.info(
                "✅ Modèle ML chargé : %s (seuil=%.4f, %d features)",
                self._meta.get("model_name", "LightGBM"),
                self._threshold,
                len(self._feature_names),
            )
            return True
        except Exception as e:
            log.error("Impossible de charger le modèle ML : %s", e)
            return False

    def predict(self, raw_features: dict) -> Optional[MLResult]:
        """
        Effectue une prédiction à partir des features brutes.

        Args:
            raw_features: Dict de features collectées (25 features)

        Returns:
            MLResult ou None si erreur
        """
        if not self.is_loaded:
            log.error("Modèle non chargé — appeler load() d'abord")
            return None

        # Aligner sur les colonnes du modèle
        row = {}
        for f in self._feature_names:
            val = raw_features.get(f, 0)
            if f in self._cat_features:
                val = str(val).strip().lower() if val else "inconnu"
                if val in ("nan", "none", "null", "", "0", "-"):
                    val = "inconnu"
            row[f] = val

        X = pd.DataFrame([row], columns=self._feature_names)

        try:
            proba = self._pipeline.predict_proba(X)[0]
        except Exception as e:
            log.error("Erreur prédiction ML : %s", e)
            return None

        score = float(proba[1])
        predicted = int(score >= self._threshold)
        confidence = score if predicted == 1 else (1 - score)

        # Label
        if predicted == 1:
            label = "MALICIOUS"
        elif score >= self._threshold * 0.7:
            label = "SUSPICIOUS"
        else:
            label = "BENIGN"

        # Niveau de confiance
        if confidence >= 0.90:
            confidence_level = "TRÈS ÉLEVÉE"
        elif confidence >= 0.75:
            confidence_level = "ÉLEVÉE"
        elif confidence >= 0.60:
            confidence_level = "MODÉRÉE"
        else:
            confidence_level = "FAIBLE"

        return MLResult(
            score=round(score, 4),
            label=label,
            confidence=round(confidence, 4),
            confidence_level=confidence_level,
            threshold=round(self._threshold, 4),
            features_used=self._feature_names,
            features_values={
                k: round(v, 4) if isinstance(v, float) else v
                for k, v in raw_features.items()
            },
        )

    @property
    def meta(self) -> dict:
        return self._meta or {}

    @property
    def threshold(self) -> float:
        return self._threshold
