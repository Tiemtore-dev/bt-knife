# Donzark Web & API

Interface Web React/TypeScript et API REST FastAPI pour **Donzark** *(anciennement `bt-knife`)*.

## Architecture

- **Backend API** : [`bt-knife/api/`](../bt-knife/api) (FastAPI + Uvicorn + Pydantic v2)
  - Expose les modules sous `/api/v1/*`
  - Documentation interactive OpenAPI : `http://127.0.0.1:8000/docs`
  - Précharge en tâche de fond les moteurs natifs (`sigma_rs`, `snort_rs`, YARA) via `lifespan`
  - Historique persistant SQLite (`donzark-history.db`)
  - Gestion de tâches `Watch` en arrière-plan et job de mise à jour des règles (single-flight)
  - Mode hors-ligne global ou par requête (isolé par `ContextVar` asynchrone)
- **Frontend Web** : [`bt-knife-web/`](../bt-knife-web) (React 19 + TypeScript strict + Vite + Tailwind v4)
  - Design tokens OKLCH calibrés WCAG 2.2 AA (thèmes clair / sombre / auto)
  - Responsive mobile-first (375 px / 768 px / 1280 px), navigation clavier et `prefers-reduced-motion`
  - 8 vues opérationnelles : Tableau de bord (+ historique), Analyseur IOC (`ip`, `domain`, `hash`, `cve`, `bulk`, `extract`), Fichiers & YARA, PCAP & Snort IDS, Logs & Sigma, Comportement (UEBA), NetMon & Watch, Paramètres & Règles (clés `.env`, cache SQLite/RAM, mise à jour/rechargement des règles)

## Démarrage rapide

### 1. Compiler le frontend (une seule fois ou après modification UI)

```bash
cd bt-knife-web
npm ci
npm run build
```

### 2. Lancer l'API + l'interface Web (port 8000)

```bash
cd bt-knife
source .venv/bin/activate
python main.py serve
```

Ouvrir `http://127.0.0.1:8000` (UI Web) ou `http://127.0.0.1:8000/docs` (Swagger UI).

Options disponibles :
- `--host 127.0.0.1` (défaut : loopback uniquement)
- `--port 8000`
- `--reload` (rechargement automatique en développement)
- `--no-preload` (désactive le préchauffage asynchrone des règles Sigma/Snort/YARA au démarrage)

### 3. Mode développement frontend (Hot Reload)

Dans un second terminal :

```bash
cd bt-knife-web
npm run dev
```

Le proxy Vite (`http://127.0.0.1:5173`) redirige `/api` vers `http://127.0.0.1:8000` en injectant automatiquement le jeton local `.donzark-api.token`.

## Sécurité

- **Authentification** : jeton API lu depuis `DONZARK_API_TOKEN` (repli `BT_KNIFE_API_TOKEN`) ou généré dans `bt-knife/.donzark-api.token` (permissions `0600`). Accepté via `X-API-Key`, `Authorization: Bearer <token>` ou cookie de session HMAC `HttpOnly; SameSite=Strict` posé automatiquement sur loopback (`/`). Définir `DONZARK_STRICT_AUTH=true` pour exiger le jeton même sur loopback.
- **Anti-CSRF & DNS Rebinding** : middleware `TrustedHostMiddleware` (`127.0.0.1`, `localhost`, `::1`, personnalisable via `BT_KNIFE_ALLOWED_HOSTS`), CORS strict et vérification de l'en-tête `Origin` (`BT_KNIFE_CORS_ORIGINS`).
- **Content Security Policy** : `script-src 'self'` sans script inline sur la SPA (`/theme-init.js` externe). `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **Accès fichiers locaux** : blocage des fichiers sensibles (`.env`, `.envrc`, `.netrc`, `.npmrc`, `.git-credentials`, `.donzark-api.token`, `.bt-knife-api.token`, `.pem`, `.key`, `~/.ssh`, etc.) ; restriction optionnelle à une liste blanche de dossiers via `BT_KNIFE_ALLOWED_PATHS`.
- **Limites d'uploads et de paramètres** : streaming avec limite (`BT_KNIFE_MAX_UPLOAD_MB`, défaut 100 Mo) et bornes strictes sur `timeout` (`1..120`) et `max_iocs`.
- **Exports & écriture `.env`** : échappement HTML/JS anti-XSS sur les rapports HTML (`core/reporter.py`), écriture atomique `0600` pour `.env`.

## Endpoints principaux (`/api/v1`)

| Groupe | Méthode & Chemin | Rôle |
|---|---|---|
| Santé / Auth | `GET /health`, `GET /auth/status`, `POST /auth/login`, `POST /auth/logout` | Santé publique et gestion de session |
| Analyse IOC | `POST /analyze/{ip,domain,hash,cve,bulk}`, `POST /utils/extract-iocs` | Threat Intelligence, DNS/WHOIS/SSL, Rust `utils_rs` |
| Fichiers & Réseau | `POST /analyze/{file,pcap,log}` (+ `/local`) | Upload multipart ou chemin local : YARA, Snort IDS, Sigma |
| Comportement (UEBA) | `POST /analyze/behavioral` (+ `/local`) | Profils par entité (baseline/ML), RBA & corroboration `sigma_rs` |
| Monitoring & Export | `POST /netmon`, `GET/POST/DELETE /watch/tasks`, `POST /export` | NetMon, Watch continu, export STIX 2.1 / MISP / CSV / JSON / HTML |
| Administration | `GET /status`, `GET/PUT /config/sources`, `PUT /config/settings`, `/cache/*`, `/rules/{update,reload}`, `/jobs/{id}`, `/history/*` | Statut, clés API masquées, cache, règles, historique SQLite |

```bash
cd bt-knife-web
npm run build
```
