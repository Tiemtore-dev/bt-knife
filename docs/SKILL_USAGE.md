# Registre d'utilisation des skills

| ID | Date | Skill (provenance) | Mécanisme | Action exigée | Preuve observable | Statut | Blocage |
|---|---|---|---|---|---|---|---|
| SKL-01 | 2026-12-16 | `skill-activation-gate` (`.agents/skills`) | Lecture `SKILL.md` | Préflight visible + suivi persistant | Préflight émis + présent fichier | VERIFIED | Aucun |
| SKL-02 | 2026-12-22 | `task-completion` (`.agents/skills`) | Lecture `SKILL.md` | Cycle complet (code, tests, docs, audit sécurité corrigé) | API + Web + tests + `docs/API_AND_WEB.md` + correctifs sécurité vérifiés | VERIFIED | Aucun |
| SKL-03 | 2026-12-22 | `implementation-completion-gate` (`.agents/skills`) | Lecture `SKILL.md` | Matrice persistante + vérification preuves avant verdict | `docs/COMPLETION_MATRIX.md` (8/8 `VERIFIED`, `COMPLETE`) | VERIFIED | Aucun |
| SKL-04 | 2026-12-16 | `official-docs-first` (`.agents/skills`) | Lecture `SKILL.md` | Consulter docs officielles FastAPI, Pydantic v2, Uvicorn, Tailwind v4 | Recherches documentaires exécutées avant implémentation | VERIFIED | Aucun |
| SKL-05 | 2026-12-16 | `library-integration-check` (`.agents/skills`) | Lecture `SKILL.md` | Vérifier contrats/versions FastAPI 0.168.1, Pydantic 2.14.4, React 19, Vite 6, Tailwind v4 | Versions vérifiées et intégration testée à la frontière HTTP/UI | VERIFIED | Aucun |
| SKL-06 | 2026-12-22 | `language-syntax-check` (`.agents/skills`) | Lecture `SKILL.md` | Vérifier compatibilité Python 3.14.8 et TypeScript 5.8 strict | `pytest tests/test_api.py` (19/19) + `tsc -b` exit 0 | VERIFIED | Aucun |
| SKL-07 | 2026-12-22 | `frontend-ui` + `frontend-design` (`.agents/skills`) | Lecture `SKILL.md` + références | Tokens OKLCH light/dark, mobile-first, WCAG 2.2 AA, vérif navigateur | 16/16 contrastes PASS + Playwright/axe-core PASS (0 overflow, CLS ≤ 0.01, 0 axe, screenshots inspectés) | VERIFIED | Aucun |
| SKL-08 | 2026-12-22 | `security-audit-fix` (`.agents/skills`) | Lecture `SKILL.md` | Seconde passe sécurité complète + correctifs + re-vérification | 7 constats corrigés (`TrustedHostMiddleware`, bornes `Form`, CSP `script-src 'self'`, `theme-init.js`, schéma `https?://` CVE, blocklist chemins, `.env` atomique `0600`, single-flight rules update) + tests négatifs PASS | VERIFIED | Aucun |
