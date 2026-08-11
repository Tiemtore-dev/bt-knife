"""
modules/sigma_engine.py — Moteur de détection Sigma pour l'analyse de logs.
══════════════════════════════════════════════════════════════════════════════
Charge et applique des règles Sigma (YAML) sur des fichiers de log.
Supporte :
  - Règles Sigma en YAML (format officiel SigmaHQ)
  - Détection par mots-clés, expressions régulières, et opérateurs logiques
  - Matching sur les champs de log structurés ou bruts

Backend : utilise le moteur Rust (sigma_rs) si disponible, sinon Python pur.
"""

# ── Détection du backend Rust ────────────────────────────────────────────
try:
    import sigma_rs as _sigma_rust
    _USE_RUST_SIGMA = True
except ImportError:
    _sigma_rust = None
    _USE_RUST_SIGMA = False

import re
import time
from pathlib import Path

import yaml

from core.logger import log


class SigmaRule:
    """Représente une règle Sigma parsée."""

    def __init__(self, data: dict, filepath: str = ""):
        self.title = data.get("title", "Untitled")
        self.id = data.get("id", "")
        self.status = data.get("status", "")
        self.description = data.get("description", "")
        self.level = data.get("level", "medium")  # low, medium, high, critical
        self.author = data.get("author", "")
        self.tags = data.get("tags", [])
        self.logsource = data.get("logsource", {})
        self.detection = data.get("detection", {})
        self.falsepositives = data.get("falsepositives", [])
        self.filepath = filepath

    def _match_condition(self, log_line: str, log_fields: dict) -> bool:
        """Évalue les conditions de détection sur une ligne de log."""
        detection = self.detection
        condition = detection.get("condition", "selection")

        # Récupérer les sélections
        selections = {}
        for key, value in detection.items():
            if key == "condition":
                continue
            selections[key] = value

        if not selections:
            return False

        # Évaluer chaque sélection
        selection_results = {}
        for sel_name, sel_value in selections.items():
            selection_results[sel_name] = self._evaluate_selection(
                sel_value, log_line, log_fields
            )

        # Évaluer la condition
        return self._evaluate_condition(condition, selection_results)

    def _evaluate_selection(self, selection: any, log_line: str, log_fields: dict) -> bool:
        """Évalue une sélection Sigma."""
        if isinstance(selection, dict):
            # Chaque clé est un champ, chaque valeur est un pattern
            for field, pattern in selection.items():
                field_parts = field.split("|")
                field_name = field_parts[0]
                modifiers = field_parts[1:] if len(field_parts) > 1 else []

                # Récupérer la valeur du champ
                field_value = log_fields.get(field_name, log_line)

                if not self._match_value(field_value, pattern, modifiers):
                    return False
            return True

        elif isinstance(selection, list):
            # OR entre les éléments
            for item in selection:
                if isinstance(item, str):
                    if item.lower() in log_line.lower():
                        return True
                elif isinstance(item, dict):
                    if self._evaluate_selection(item, log_line, log_fields):
                        return True
            return False

        elif isinstance(selection, str):
            return selection.lower() in log_line.lower()

        return False

    def _match_value(self, field_value: str, pattern: any, modifiers: list) -> bool:
        """Match une valeur de champ avec un pattern Sigma."""
        field_str = str(field_value).lower()

        if isinstance(pattern, list):
            # OR entre les patterns
            return any(self._match_single(field_str, str(p).lower(), modifiers) for p in pattern)
        else:
            return self._match_single(field_str, str(pattern).lower(), modifiers)

    def _match_single(self, field_value: str, pattern: str, modifiers: list) -> bool:
        """Match un seul pattern."""
        if "re" in modifiers:
            try:
                return bool(re.search(pattern, field_value, re.IGNORECASE))
            except re.error:
                return False

        if "contains" in modifiers:
            return pattern in field_value

        if "startswith" in modifiers:
            return field_value.startswith(pattern)

        if "endswith" in modifiers:
            return field_value.endswith(pattern)

        # Wildcards
        if "*" in pattern:
            regex_pattern = re.escape(pattern).replace(r"\*", ".*")
            try:
                return bool(re.match(regex_pattern, field_value, re.IGNORECASE))
            except re.error:
                return False

        return pattern == field_value

    def _evaluate_condition(self, condition: str, selection_results: dict) -> bool:
        """Évalue une condition Sigma de manière sécurisée (sans eval).

        Supporte : 'selection', 'selection and not filter',
        'sel1 or sel2', '1 of selection*', 'all of selection*',
        et les combinaisons avec parenthèses simples.
        """
        # Gérer les patterns "1 of ..." / "all of ..."
        cond_lower = condition.strip().lower()
        if cond_lower.startswith("1 of ") or cond_lower.startswith("any of "):
            pattern = condition.split("of", 1)[1].strip().rstrip("*")
            for name, result in selection_results.items():
                if name.startswith(pattern) or pattern == "them":
                    if result:
                        return True
            return False

        if cond_lower.startswith("all of "):
            pattern = condition.split("of", 1)[1].strip().rstrip("*")
            matching = [r for n, r in selection_results.items()
                        if n.startswith(pattern) or pattern == "them"]
            return all(matching) if matching else False

        # Remplacer les noms de sélection par True/False (plus long d'abord)
        expr = condition
        for name, result in sorted(selection_results.items(), key=lambda x: -len(x[0])):
            expr = expr.replace(name, "T" if result else "F")

        # Parser sécurisé : tokeniser et évaluer
        return self._safe_eval_bool(expr)

    @staticmethod
    def _safe_eval_bool(expr: str) -> bool:
        """Parse sécurisé d'expressions booléennes (T/F + and/or/not/parenthèses).

        Remplace eval() par un parser récursif qui ne peut exécuter
        aucun code arbitraire.
        """
        # Tokeniser
        tokens = []
        i = 0
        expr = expr.strip()
        while i < len(expr):
            if expr[i] in " \t":
                i += 1
            elif expr[i] == "(":
                tokens.append("(")
                i += 1
            elif expr[i] == ")":
                tokens.append(")")
                i += 1
            elif expr[i] == "T":
                tokens.append(True)
                i += 1
            elif expr[i] == "F":
                tokens.append(False)
                i += 1
            elif expr[i:i+4].lower() == "true":
                tokens.append(True)
                i += 4
            elif expr[i:i+5].lower() == "false":
                tokens.append(False)
                i += 5
            elif expr[i:i+3].lower() == "and":
                tokens.append("and")
                i += 3
            elif expr[i:i+2].lower() == "or":
                tokens.append("or")
                i += 2
            elif expr[i:i+3].lower() == "not":
                tokens.append("not")
                i += 3
            else:
                i += 1  # Ignorer les caractères non reconnus

        if not tokens:
            return False

        # Parser récursif descendant : OR → AND → NOT → ATOM
        pos = [0]

        def parse_or():
            left = parse_and()
            while pos[0] < len(tokens) and tokens[pos[0]] == "or":
                pos[0] += 1
                left = left or parse_and()
            return left

        def parse_and():
            left = parse_not()
            while pos[0] < len(tokens) and tokens[pos[0]] == "and":
                pos[0] += 1
                left = left and parse_not()
            return left

        def parse_not():
            if pos[0] < len(tokens) and tokens[pos[0]] == "not":
                pos[0] += 1
                return not parse_not()
            return parse_atom()

        def parse_atom():
            if pos[0] >= len(tokens):
                return False
            t = tokens[pos[0]]
            if t == "(":
                pos[0] += 1
                result = parse_or()
                if pos[0] < len(tokens) and tokens[pos[0]] == ")":
                    pos[0] += 1
                return result
            if isinstance(t, bool):
                pos[0] += 1
                return t
            pos[0] += 1
            return False

        try:
            return parse_or()
        except Exception:
            # Fallback : True si au moins un T dans les tokens
            return True in tokens

    def match(self, log_line: str, log_fields: dict = None) -> bool:
        """Teste si une ligne de log matche cette règle."""
        return self._match_condition(log_line, log_fields or {})


class SigmaEngine:
    """
    Moteur de détection Sigma.
    Charge les règles .yml/.yaml depuis un répertoire et les applique sur des logs.
    """

    def __init__(self, rules_dir: str = "sigma_rules"):
        self.rules: list[SigmaRule] = []
        self.rules_dir = rules_dir
        self._load_rules()

    def _load_rules(self):
        """Charge toutes les règles Sigma depuis le répertoire."""
        rules_path = Path(self.rules_dir)
        if not rules_path.exists():
            log.debug("Répertoire Sigma introuvable : %s", self.rules_dir)
            return

        rule_files = list(rules_path.rglob("*.yml")) + list(rules_path.rglob("*.yaml"))

        loaded = 0
        skipped = 0
        for rule_file in rule_files:
            try:
                with open(rule_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if data and "detection" in data:
                    self.rules.append(SigmaRule(data, str(rule_file)))
                    loaded += 1
                else:
                    skipped += 1
            except Exception:
                skipped += 1

        if loaded > 0:
            log.info("📋 Sigma : %d règles chargées depuis %s", loaded, self.rules_dir)
        if skipped > 0:
            log.debug("Sigma : %d fichiers ignorés (invalides)", skipped)

    def scan_line(self, log_line: str, log_fields: dict = None) -> list[dict]:
        """Teste une ligne de log contre toutes les règles Sigma."""
        matches = []
        for rule in self.rules:
            if rule.match(log_line, log_fields):
                matches.append({
                    "rule": rule.title,
                    "id": rule.id,
                    "level": rule.level,
                    "description": rule.description,
                    "tags": rule.tags,
                    "falsepositives": rule.falsepositives,
                })
        return matches

    def scan_file(self, filepath: str, max_lines: int = 100_000) -> dict:
        """
        Scanne un fichier de log avec toutes les règles Sigma.

        Returns:
            Dict avec les résultats du scan
        """
        start = time.time()
        path = Path(filepath)

        if not path.exists():
            return {"error": f"Fichier introuvable : {filepath}"}

        results = {
            "file": filepath,
            "rules_loaded": len(self.rules),
            "lines_scanned": 0,
            "total_matches": 0,
            "alerts": [],
            "summary_by_level": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        }

        if not self.rules:
            results["warning"] = "Aucune règle Sigma chargée"
            return results

        seen_rules = set()
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line_num, line in enumerate(f, 1):
                    if line_num > max_lines:
                        break
                    line = line.strip()
                    if not line:
                        continue

                    results["lines_scanned"] += 1
                    matches = self.scan_line(line)

                    for match in matches:
                        results["total_matches"] += 1
                        level = match.get("level", "medium")
                        results["summary_by_level"][level] = results["summary_by_level"].get(level, 0) + 1

                        rule_key = match["rule"]
                        if rule_key not in seen_rules:
                            seen_rules.add(rule_key)
                            results["alerts"].append({
                                **match,
                                "first_seen_line": line_num,
                                "sample_line": line[:200],
                            })
        except Exception as e:
            results["error"] = str(e)

        results["scan_duration_ms"] = int((time.time() - start) * 1000)
        return results
