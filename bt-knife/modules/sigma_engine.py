"""
modules/sigma_engine.py - Moteur de detection Sigma pour l'analyse de logs.
Wrapper autour du moteur Rust (sigma_rs) haute performance.
"""

from pathlib import Path
import sigma_rs

from core.logger import log

_BASE_DIR = Path(__file__).resolve().parent.parent


class SigmaEngine:
    """
    Moteur de detection Sigma.
    Charge les regles .yml/.yaml depuis un repertoire et les applique sur des logs.
    Utilise le moteur Rust sigma_rs pour le matching haute performance.
    """

    def __init__(self, rules_dir: str = "sigma_rules"):
        candidate = Path(rules_dir)
        if not candidate.is_absolute() and not candidate.exists():
            pkg_candidate = _BASE_DIR / rules_dir
            if pkg_candidate.exists():
                candidate = pkg_candidate
        self.rules_dir = str(candidate)
        self._engine = sigma_rs.SigmaEngine()
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        """Charge toutes les regles Sigma depuis le repertoire."""
        try:
            stats = self._engine.load_rules(self.rules_dir)
            loaded = stats.get("loaded", 0)
            skipped = stats.get("skipped", 0)
            # Expose rule count as a list-like interface for backward compat
            self.rules = [None] * self._engine.rule_count()
            if loaded > 0:
                log.info("Sigma : %d regles chargees depuis %s", loaded, self.rules_dir)
            if skipped > 0:
                log.debug("Sigma : %d fichiers ignores (invalides)", skipped)
        except Exception as e:
            log.debug("Sigma non disponible : %s", e)
            self.rules = []

    def scan_line(self, log_line: str, log_fields: dict = None) -> list[dict]:
        """Teste une ligne de log contre toutes les regles Sigma."""
        try:
            return self._engine.scan_line(log_line)
        except Exception as e:
            log.debug("Erreur scan_line Sigma : %s", e)
            return []

    def scan_file(self, filepath: str, max_lines: int = 100_000) -> dict:
        """
        Scanne un fichier de log avec toutes les regles Sigma.

        Returns:
            Dict avec les resultats du scan
        """
        try:
            return self._engine.scan_file(filepath, max_lines)
        except Exception as e:
            return {"error": str(e)}
