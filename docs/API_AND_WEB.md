# Donzark Web & API

Interface Web React/TypeScript et API REST FastAPI pour **Donzark** *(anciennement `bt-knife`)*.

## Architecture

- **Backend API** : [`donzark/api/`](../donzark/api) (FastAPI + Uvicorn + Pydantic v2)
  - Expose les modules sous `/api/v1/*`
  - Documentation interactive OpenAPI : `http://127.0.0.1:8000/docs`
  - Précharge en tâche de fond les moteurs natifs (`sigma_rs`, `snort_rs`, YARA) via `lifespan`
  - Historique persistant SQLite (`donzark-history.db`)
  - Gestion de tâches `Watch` en arrière-plan et job de mise à jour des règles (single-flight)
  - Mode hors-ligne global ou par requête (isolé par `ContextVar` asynchrone)
- **Frontend Web** : [`donzark-web/`](../donzark-web) (React 19 + TypeScript strict + Vite + Tailwind v4)
  - Design tokens OKLCH calibrés WCAG 2.2 AA (thèmes clair / sombre / auto)
  - Responsive mobile-first (375 px / 768 px / 1280 px), navigation clavier et `prefers-reduced-motion`
  - 8 vues opérationnelles : Tableau de bord (+ historique), Extracteur IOC (`utils_rs` local), Fichiers & YARA, PCAP & Snort IDS, Logs & Sigma, Comportement (UEBA), NetMon & Watch, Paramètres & Règles (clés `.env`, cache SQLite/RAM, mise à jour/rechargement des règles)

## Démarrage rapide

Depuis la racine du dépôt, lancez l’installation puis le serveur avec le même script Python sous Windows, macOS et Linux.

```bash
python setup_donzark.py
python setup_donzark.py --serve
```

Ouvrez `http://127.0.0.1:8000` pour l’interface Web ou `http://127.0.0.1:8000/docs` pour Swagger UI. Le lancement via `donzark-api` ou `donzark serve` relance la compilation si les sources Web ont changé ou si le build manque. Si vous fournissez déjà un dossier compilé avec `BT_KNIFE_WEB_DIST`, le serveur utilise ce dossier directement.

Pour l’enrichissement en ligne, [renseignez vos propres clés de fournisseurs](../README.fr.md#clés-threat-intelligence) dans `donzark/.env`. Le jeton Donzark sert à l’accès à l’API locale.

Options des commandes installées `donzark-api` et `donzark serve` :
- `--host 127.0.0.1` (défaut : loopback uniquement)
- `--port 8000`
- `--reload` (rechargement automatique en développement)
- `--no-preload` (désactive le préchauffage asynchrone des règles Sigma/Snort/YARA au démarrage)

### Mode développement frontend (Hot Reload)

Dans un second terminal :

```bash
cd donzark-web
npm run dev
```

Le proxy Vite (`http://127.0.0.1:5173`) redirige `/api` vers `http://127.0.0.1:8000` en injectant automatiquement le jeton local `.donzark-api.token`.

## Sécurité

- **Authentification** : jeton API lu depuis `DONZARK_API_TOKEN` (repli `BT_KNIFE_API_TOKEN`) ou généré dans `donzark/.donzark-api.token` (permissions `0600`). Accepté via `X-API-Key`, `Authorization: Bearer <token>` ou cookie de session HMAC `HttpOnly; SameSite=Strict` posé automatiquement sur loopback (`/`). Définir `DONZARK_STRICT_AUTH=true` pour exiger le jeton même sur loopback.
- **Anti-CSRF & DNS Rebinding** : middleware `TrustedHostMiddleware` (`127.0.0.1`, `localhost`, `::1`, personnalisable via `BT_KNIFE_ALLOWED_HOSTS`), CORS strict et vérification de l'en-tête `Origin` (`BT_KNIFE_CORS_ORIGINS`).
- **Content Security Policy** : `script-src 'self'` sans script inline sur la SPA (`/theme-init.js` externe). `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Accès fichiers locaux** : blocage des fichiers sensibles (`.env`, `.envrc`, `.netrc`, `.npmrc`, `.git-credentials`, `.donzark-api.token`, `.bt-knife-api.token`, `.pem`, `.key`, `~/.ssh`, etc.) ; restriction optionnelle à une liste blanche de dossiers via `BT_KNIFE_ALLOWED_PATHS`.
- **Limites d'uploads et de paramètres** : streaming avec limite (`BT_KNIFE_MAX_UPLOAD_MB`, défaut 100 Mo) et bornes strictes sur `timeout` (`1..120`) et `max_iocs`.
- **Exports & écriture `.env`** : échappement HTML/JS anti-XSS sur les rapports HTML (`core/reporter.py`), écriture atomique `0600` pour `.env`.

## Endpoints principaux (`/api/v1`)

| Groupe | Méthode & Chemin | Rôle |
|---|---|---|
| Santé / Auth | `GET /health`, `GET /auth/status`, `POST /auth/login`, `POST /auth/logout` | Santé publique et gestion de session |
| Extraction IOC | `POST /utils/extract-iocs` | Extraction locale d'IOCs et Base64 (Rust `utils_rs`) |
| Fichiers & Réseau | `POST /analyze/{file,pcap,log}` (+ `/local`) | Upload multipart ou chemin local : YARA, Snort IDS, Sigma & enrichissement TI auto |
| Comportement (UEBA) | `POST /analyze/behavioral` (+ `/local`) | Profils par entité (baseline/ML), RBA & corroboration `sigma_rs` |
| Monitoring & Export | `POST /netmon`, `GET/POST/DELETE /watch/tasks`, `POST /export` | NetMon, Watch continu, export STIX 2.1 / MISP / CSV / JSON / HTML |
| Administration | `GET /status`, `GET/PUT /config/sources`, `PUT /config/settings`, `/cache/*`, `/rules/{update,reload}`, `/jobs/{id}`, `/history/*` | Statut, clés API masquées, cache, règles, historique SQLite |
