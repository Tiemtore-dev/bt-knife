# bt-knife — Blue Team Knife & Moteur Comportemental (UEBA + RBA + Sigma)

![bt-knife](image.png)

**bt-knife** est une plateforme Blue Team locale orientée investigation SOC, Threat Intelligence et détection hybride :
- **Menaces connues** : moteur Rust **`sigma_rs`** (3 684 règles Sigma avec filtrage strict `logsource` et matching structuré JSON/texte), **`snort_rs`** (IDS Snort/Suricata), **`yara_rs`** (YARA), et 12 sources Threat Intelligence.
- **Menaces inconnues & dérives** : moteur comportemental **strictement par entité** (un modèle indépendant par utilisateur et un modèle indépendant par machine), combinant profils statistiques bayésiens, corrélations inter-champs, ML individuel (`Mahalanobis LedoitWolf`, `LOF`, `IsolationForest`, `OneClassSVM`, `hybrid log1p`), **Conformal Prediction douce** et **Risk-Based Alerting (RBA)**.
- **Corroboration Sigma + Comportement** : les alertes connues (`sigma_rs`) et les écarts personnels (UEBA) sont fusionnés dans un score de risque cumulatif décroissant par entité (`corroborated` / `unknown_only` / `known_only`).

### Interface Web (tableau de bord réel)

![Tableau de bord bt-knife](docs/dashboard.png)

---

## 1. Architecture du dépôt

```text
bt-knife/
├── bt-knife/                       # Cœur Python + API REST FastAPI + 7 moteurs natifs Rust
│   ├── api/                        # API REST v1 (/api/v1/*), auth token/cookie HMAC, CSP stricte
│   │   ├── app.py                  # Application FastAPI + service SPA bt-knife-web/dist
│   │   ├── schemas.py              # Contrats Pydantic v2
│   │   ├── security.py             # Auth, CORS/Origin, TrustedHost, blocage chemins sensibles
│   │   ├── state.py                # EngineRegistry, ScanHistoryStore SQLite, WatchManager, JobManager
│   │   └── routers/                # system, analyze, files, behavioral, monitoring
│   ├── engines/                    # 7 crates Rust (PyO3) : sigma_rs, snort_rs, yara_rs,
│   │                               #   log_analyzer_rs, ioc_export_rs, cache_rs, utils_rs
│   ├── modules/                    # Analyseurs IOC, fichier, PCAP, log, NetMon, MITRE ATT&CK,
│   │                               #   behavioral_analyzer.py (intégration UEBA + RBA + Sigma)
│   ├── sigma_rules/                # Règles Sigma YAML (3 684 chargées avec filtrage logsource)
│   ├── snort_rules/                # Règles IDS Snort/Suricata
│   ├── rules/                      # Règles YARA
│   └── tests/                      # Tests unitaires et d'intégration (test_api.py, test_core.py…)
├── bt-knife-web/                   # Interface Web React 19 / TypeScript 5.8 / Vite 6 / Tailwind v4
├── moteur comportementale/         # Recherche UEBA, parseur multi-formats, baselines, ML, RBA & benchmarks
│   ├── parseur.py                  # Syslog/SSH/PAM, Apache, Windows/Sysmon JSON, LANL, CSV, KV + HMAC
│   ├── baseline_engine.py          # Phase 1 : profil personnel par entité (shrinkage bayésien, paires, Markov, CUSUM)
│   ├── ml_engine.py                # Phase 2 : ML individuel par entité (LedoitWolf, LOF, IForest, OCSVM, hybrid log1p)
│   ├── conformal_rba.py            # Calibration conforme douce & Risk-Based Alerting + métriques SOC
│   ├── cli.py                      # CLI autonome (baseline | ml | corrélation Sigma JSONL)
│   ├── download_datasets.py        # Téléchargement reproductible (HTTPS, SHA-256, anti zip-slip)
│   ├── benchmark*.py               # Bancs d'essai isolés : CERT r4.2, SEA, ADFA-LD, OpenStack, AWSCTD, BGL, Hadoop, OTRF
│   ├── results_*.json              # Résultats bruts vérifiables des expériences
│   ├── RAPPORT_MODELES.md          # Rapport de recherche détaillé et journal des améliorations
│   └── tests/test_behavioral.py    # 13 tests unitaires, d'isolation et de sécurité
├── demo/                           # Exemples légers (capture.pcap, sample_access.log)
└── docs/                           # Documentation API/Web, matrice de complétude, suivi des skills
```

> L'ancienne application desktop `bt-knife-app/` a été retirée au profit de l'architecture unifiée **`bt-knife` (API FastAPI) + `bt-knife-web` (React/TS)**.

---

## 2. Méthodologie scientifique du moteur comportemental

Ce moteur suit un protocole expérimental strict afin d'éviter tout biais d'évaluation ou sur-ajustement :

### 2.1 Principes d'évaluation obligatoires
1. **Un jeu de données = un entraînement 100 % isolé.** Aucun modèle n'a jamais été entraîné en mélangeant des datasets différents (CERT r4.2, SEA/Schonlau, ADFA-LD, OpenStack, AWSCTD, BGL, Hadoop, `monde_v2`).
2. **Un modèle par entité (`user:<id>` et `host:<id>`).** Aucun modèle global partagé : un compte admin très actif et un compte métier calme ne sont jamais jugés avec les mêmes habitudes.
3. **Un témoin au hasard** est systématiquement affiché (sur des fenêtres longues, le hasard « attrape » artificiellement jusqu'à 83 % des insiders en recall par utilisateur !).
4. **Un contre-témoin global (`IsolationForest` sans identité)** prouve concrètement l'apport des modèles individuels.
5. **Comparaison à fausses alertes égales** (`TPR@1%FPR`, `TPR@5%FPR`, `0,2 FP/jour`) et **métriques SOC réelles** (`PR-AUC`, `Precision@5/10/20 par jour`, `Insider Recall@K/j`, `MTTD` médian en jours).
6. **Vérité terrain exacte au jour près.** Sur CERT r4.2, les labels proviennent des fichiers d'événements exacts `answers/r4.2-{1,2,3}/*.csv` (et non de simples intervalles `[start, end]` contenant des jours sains).
7. **Itération pilotée par l'erreur** : chaque évolution a été motivée par un diagnostic chiffré et revalidée sur des données non vues.

### 2.2 Architecture en 2 phases + RBA couplé à Sigma

```text
Journaux bruts (SSH, Sysmon, Windows, Apache, LANL, CSV, KV)
   ├──► sigma_rs (Rust, logsource strict + JSON structuré) ─────────┐
   │      → Menaces CONNUES (hits rule/level/user/host/day)          │
   └──► parseur.py (normalisation + durée session + HMAC optionnel) │
          │                                                          │
          ▼                                                          ▼
   [Phase 1] EntityBaseline (1 modèle / user, 1 / host)        Corroboration
     • Shrinkage bayésien hiérarchique (démarrage à froid)      & RBA cumulatif
     • Paires inter-champs (host×bucket adouci ±1h, host×proc)  R_t = γ·R_{t-1}
     • Transitions Markov d'ordre 1 (réservées aux `user`)          + r_beh(t)
     • Calibrage leave-one-out + excès positifs (z+)                + r_sigma(t)
     • Quarantaine + plafond ancré (anti-empoisonnement)            + bonus corrob
     • Détecteur séquentiel CUSUM (dérives lentes)                   │
     • Audit santé des profils déjà compromis                        ▼
          │                                                   Incidents priorisés
          ▼                                                   • corroborated
   [Phase 2] EntityMLModel (1 modèle / entité si ≥ 12 j)      • unknown_only
     • Canal A (endpoint : logon/device/file)                 • known_only
     • Canal B (email / source bruitée séparée)
     • Mahalanobis LedoitWolf + LOF + Baseline + CUSUM
     • Fusion consensus `log1p` + `MAX(A,B)` / `Noisy-OR`
     • Pondération conforme douce : score × (1 - p_conf)
```

### 2.3 Défauts majeurs découverts puis corrigés

| # | Problème diagnostiqué | Correction | Impact mesuré |
|---|---|---|---|
| 1 | **`host` noyait `user`** (100 % du top-70 des FP sur `monde_v2` étaient des machines partagées) | Normalisation séparée `user` vs `host` + Markov réservé aux `user` | `monde_v2` : **25 % → 89,3 %** |
| 2 | Frontières horaires brutales + attaques mono-signal noyées (`sessions longues`, `h×mach`) | Tranches horaires adoucies (`±1 h`) + score `0,50 × moy(top_4) + 0,50 × max(z)` | `monde_v2` (gr. 100 @2 FP/j) : **89,3 % → 100 %** (`AUC 0,972`) |
| 3 | `z-scores` négatifs pénalisant les utilisateurs calmes sur jours `http`-seul | Excès positifs uniquement (`z+`, `sum(Z+)`) + bonus inédit + `CUSUM` | CERT 3 sources : `AUC_all 0,596 → 0,747`, `S1 = 100 %` |
| 4 | `IsolationForest` par user dégradait l'hybride (`0,631 AUC` sur CERT) | Retrait d'`IForest` de `hybrid` + fusion consensus **`log1p`** (`Base + Mahalanobis + LOF + CUSUM`) | CERT 3 sources : `AUC 0,968`, `TPR@5% = 76,4 %` ; `monde_v2` inédites 300–302 : **84,5 % @0,2 FP/j** |
| 5 | Dilution par `email.csv` (`2,63 M` lignes) dans un vecteur plat | **Architecture multi-canaux** (Canal A endpoint + Canal B email) | CERT 4 sources : `TPR@5%` **46,2 % → 58,2 %**, `AUC 0,913 → 0,930` |
| 6 | p-values conformes discrètes plafonnées (`1/31`) cassant le Top-K | **Pondération conforme douce** `score × (1 - p_conf)` + RBA continu | CERT 4 sources : **`PR-AUC = 0,1175`** (**×9,1** vs global) |
| 7 | **Bug critique `sigma_rs`** : `logsource` parsé puis ignoré à la compilation | Conservation/indexation `logsource` + matching structuré JSON + booléen complet dans `engines/sigma_rs/src/lib.rs` | `mimikatz` : **5 307 hits / 200 l. → 36 hits / 6 026 evs** (`98 ms`), `dcsync` : **5 505 → 0 FP** |

---

## 3. Synthèse des résultats vérifiés

![Synthèse des benchmarks bt-knife](docs/benchmarks_overview.png)

### 3.1 CERT Insider Threat r4.2 (`4 335 799` événements réels, `1 000` users, `541` jours exacts observables)

Apprentissage propre `train_days = 120` (0 incident avant J160) — **`245 292` jours-utilisateurs** évalués (`http.csv` 14,5 Go exclu pour espace disque local).

| Méthode | `AUC_obs` | **`PR-AUC`** | `TPR@1%` | `TPR@5%` | `P@5/j` | `Ins@5/j` | `Ins@10/j` | `MTTD5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `hasard` (témoin) | 0,508 | 0,0023 | 0,9 % | 5,2 % | 0,21 % | 5,6 % | 8,3 % | 22,5 j |
| `IsolationForest GLOBAL` (contre-témoin) | 0,841 | 0,0129 | 9,2 % | 22,0 % | 1,83 % | 29,2 % | 40,3 % | 0,0 j |
| `Conformal p-val discrète (Fisher)` | 0,898 | 0,0148 | 7,2 % | 40,5 % | 1,68 % | 31,9 % | 55,6 % | 0,0 j |
| `MULTI-CANAL MAX(A,B)` (brut, 100 % fit) | **0,930** | 0,1088 | 34,8 % | **58,2 %** | 7,96 % | **73,6 %** | **87,5 %** | **0,0 j** |
| **`RBA continu (γ=0,50)`** | 0,842 | 0,1144 | **36,8 %** | 56,0 % | **8,07 %** | 70,8 % | 77,8 % | **0,0 j** |
| **`RBA soft-conforme (γ=0,60)`** | 0,872 | **0,1175** | 34,0 % | 52,3 % | 7,65 % | 72,2 % | 77,8 % | **0,0 j** |

*(Sur le seul canal endpoint `logon+device+file`, le Canal A atteint **`AUC_ldf = 0,969`**.)*

### 3.2 Couplage `Sigma + Comportement (RBA)` sur CERT r4.2 (`4,34 M` evs)

| Régime SOC | Système | `AUC` | **`PR-AUC`** | `P@5/j` | `Ins@5/j` | `Ins@10/j` | `MTTD5` |
|---|---|---:|---:|---:|---:|---:|---:|
| **R1 — Zero-day (0 % Sigma)** | Sigma seul | 0,506 | 0,0023 | 0,26 % | 6,9 % | 15,3 % | 15,0 j |
| | **Couplé Sigma + RBA** | **0,848** | **0,1139** | **8,07 %** | **70,8 %** | **77,8 %** | **0,0 j** |
| **R2 — SOC mixte (40 % Sigma, 1 % FP/j)** | Sigma seul | 0,691 | 0,0355 | 5,61 % | 72,2 % | 83,3 % | 4,5 j |
| | Comportement seul (RBA) | 0,848 | 0,1139 | 8,07 % | 70,8 % | 77,8 % | 0,0 j |
| | **Couplé Sigma + RBA** | **0,946** | **0,2836** | **12,15 %** | **88,9 %** | **93,1 %** | **0,0 j** |
| **R3 — Sigma bruité (40 % Sigma, 5 % FP/j)** | Sigma seul | 0,671 | 0,0092 | 1,52 % | 29,2 % | 51,4 % | 12,0 j |
| | **Couplé Sigma + RBA** | **0,881** | **0,1561** | **7,54 %** | **84,7 %** | **88,9 %** | 1,0 j |

### 3.3 Autres jeux réels isolés

| Jeu de données | Meilleure baseline | `IsolationForest` | `Mahalanobis` | **`HYBRIDE log1p`** | `hasard` |
|---|---|---|---|---|---|
| **OpenStack** (cloud/VM) | Markov : **1,000 AUC** | 0,633 | 0,990 | **1,000 AUC (`100 % @1%`)** | 0,495 |
| **AWSCTD** (malware API) | Markov : 0,892 | 0,600 | **0,996 AUC (`98,2 % @1%`)** | **0,985 AUC (`80 % @1%`)** | 0,491 |
| **BGL** (Blue Gene/L) | OOV : **0,993 AUC** | 0,760 | 0,931 | 0,913 | 0,511 |
| **SEA / Schonlau** (Unix) | Naive Bayes : 0,941 | 0,622 | — | **0,944 AUC (`46,3 % @1%`)** | 0,517 |
| **ADFA-LD** (syscalls) | Markov : **0,656 AUC** | 0,555 | 0,640 | 0,641 | 0,503 |
| **Hadoop** (`train = 17`) | Unigramme : 0,549 | 0,581 | **0,584** | 0,570 | 0,516 |

### 3.4 Moteur Rust `sigma_rs` corrigé (vraies traces OTRF & Loghub, `3 684` règles chargées)

| Trace | Avant (`sigma_rs` brut, 200 l.) | Après (`sigma_rs` corrigé, complet) |
|---|---|---|
| `mimikatz` (`6 026` evs) | `5 307` hits (`26,5`/l.) | **`36` hits (`0,006`/ev, `98 ms`)** |
| `ntdsutil` (`11 184` evs) | `3 406` hits (`17,0`/l.) | **`255` hits (`0,023`/ev, `239 ms`)** |
| `dcsync` (`869` evs) | `5 505` hits (`27,5`/l.) | **`0` hit (`137 ms`)** |
| `psremoting` (`4 284` evs) | bruit massif | **`220` hits (`0,051`/ev, `140 ms`)** |
| `sharpwmi` (`2 343` evs) | bruit massif | **`4` hits (`0,002`/ev, `163 ms`)** |
| `OpenSSH_2k.log` / `Linux_2k.log` / `Apache_2k.log` | — | **`1 257` / `490` / `0` hits** (`21–39 ms`) |

### 3.5 Positionnement face à la littérature et aux autres modèles (CERT r4.2)

| Famille de modèles | Paradigme | Utilise `http.csv` ? | ROC-AUC | Remarque d'équité / portée |
|---|---|---|---:|---|
| `IsolationForest GLOBAL` *(contre-témoin ici)* | Non supervisé global | Non | `0,841` | Sans identité : `PR-AUC 0,0129` (×9 plus faible que RBA) |
| Baselines plates (OCSVM, HMM) *(littérature)* | Non supervisé | Variable | `0,83 – 0,89` | Dépassées par notre modèle multi-canal par entité |
| Autoencodeur + IsolationForest *(littérature)* | Non supervisé | Oui | `0,887 – 0,903` | Dépassé malgré l'absence de `http.csv` chez nous |
| **Notre `MULTI-CANAL MAX(A,B)`** | **Non supervisé / entité** | **Non** | **`0,930`** | **`PR-AUC 0,1088` · `87,5 %` Ins@10/j · explicable** |
| **Notre Canal A (endpoint pur)** | **Non supervisé / entité** | **Non** | **`0,969`** | Mesuré sur les `322` jours `logon/device/file` |
| Transformer Encoder (ex. UBS, arXiv 2025/26) | Non supervisé séquentiel | Oui | `~0,950` | Plus lourd ; nécessite des séquences longues d'entraînement |
| Hybrides GNN + Bi-LSTM *(littérature)* | Non supervisé graphe | Oui | `0,95 – 0,98` | Capte les chemins multi-sauts (prochaine évolution ciblée) |
| XGBoost / CatBoost *(littérature supervisée)* | **Supervisé (labels requis)** | Oui | `> 0,99` | Non comparable : exige des attaques déjà étiquetées |

> **Précaution de lecture :** plusieurs articles académiques rapportent des `F1` de `96–98 %` sur des jeux **rééquilibrés**. Sur la vraie rareté opérationnelle de CERT r4.2 (`0,22 %` de jours positifs), les vraies métriques SOC sont **`PR-AUC`**, **`Precision@K/j`** et **`MTTD`** — c'est pourquoi le couplage **`Sigma + RBA`** (`PR-AUC 0,2836`, `93,1 % Ins@10/j`, `MTTD 0,0 j`) est mis en avant ici en toute transparence.

---

## 4. Installation & utilisation

### 4.1 Recompiler `sigma_rs` (macOS / Linux)

```bash
cd bt-knife
PY="$PWD/.venv/bin/python"
# macOS :
RUSTFLAGS="-C link-arg=-undefined -C link-arg=dynamic_lookup" PYO3_PYTHON="$PY" cargo build --release -p sigma_rs
SP="$("$PY" -c "import site; print(site.getsitepackages()[0])")"
cp target/release/libsigma_rs.dylib "$SP/sigma_rs/sigma_rs.cpython-314-darwin.so"
# Linux : remplacer .dylib par .so et adapter le nom d'extension
```

### 4.2 Lancer l'API REST FastAPI + Interface Web

```bash
# Construire le frontend React (une fois)
cd bt-knife-web && npm install && npm run build

# Démarrer l'API (sert aussi bt-knife-web/dist sur http://127.0.0.1:8000/)
cd ../bt-knife
.venv/bin/python main.py serve
```

Documentation interactive OpenAPI : `http://127.0.0.1:8000/docs`. Le token API est généré dans `bt-knife/.bt-knife-api.token` (`0600`).

### 4.3 Nouveaux endpoints comportementaux (UEBA + RBA + Sigma)

| Méthode | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/analyze/behavioral` | Upload multipart d'un fichier de log (`mode`, `ml_method`, `train_days`, `year`, `run_sigma`, `rba_decay`, `pseudonymize`) |
| `POST` | `/api/v1/analyze/behavioral/local` | Analyse d'un chemin local protégé par `validate_local_path` |

Exemple `curl` :

```bash
TOKEN="$(cat bt-knife/.bt-knife-api.token)"
curl -s -X POST "http://127.0.0.1:8000/api/v1/analyze/behavioral" \
  -H "X-API-Key: $TOKEN" \
  -F "file=@auth.log" \
  -F "mode=ml" \
  -F "ml_method=hybrid" \
  -F "train_days=30" \
  -F "run_sigma=true" | jq '.summary, .risk, .incidents[:3]'
```

### 4.4 Entraîner le moteur comportemental en CLI autonome (nouveaux logs)

```bash
cd "moteur comportementale"
export BTK_PSEUDO_KEY="cle-locale-secrete"   # optionnel : pseudonymisation HMAC-SHA256

# Phase 1 : Baseline par entité
python3 cli.py mes_logs.log --mode baseline --jours 30 --annee 2026 --out out_base

# Phase 2 : ML individuel par entité (hybrid log1p)
python3 cli.py mes_logs.log --mode ml --ml-method hybrid --jours 30 --annee 2026 --out out_ml

# Avec alertes Sigma exportées en JSONL
python3 cli.py mes_logs.log --mode ml --ml-method hybrid --jours 30 \
  --sigma-hits alertes_sigma.jsonl --out out_coupled
```

Pour ajouter un format de log inédit, il suffit d'ajouter une méthode `_parse_<format>(self, line)` dans `moteur comportementale/parseur.py` retournant un dict `{ts, user, host, src_ip, action, outcome, process, ...}`.

### 4.5 Tests & reproduction des benchmarks

```bash
# Tests API FastAPI + intégration comportementale/Sigma
cd bt-knife && .venv/bin/python -m pytest tests/test_api.py -v
.venv/bin/python -m pytest tests/test_core.py -k TestSigmaEngine -v

# Tests unitaires et clippy Rust sigma_rs
RUSTFLAGS="-C link-arg=-undefined -C link-arg=dynamic_lookup" cargo clippy -p sigma_rs --all-targets -- -D warnings
RUSTFLAGS="-C link-arg=-undefined -C link-arg=dynamic_lookup" cargo test -p sigma_rs --lib

# Tests moteur comportemental (isolation, RBA, Conformal, sécurité)
cd "../moteur comportementale" && python3 -m pytest tests/test_behavioral.py -v

# Téléchargement des jeux légers publics (hors CERT r4.2 1,5 Go) et benchmarks
python3 download_datasets.py
python3 benchmark_extra_datasets.py
```

*(Les datasets volumineux `moteur comportementale/data/` sont exclus de Git via `.gitignore`.)*

---

## 5. Sécurité & limites honnêtes

### Mesures de sécurité en place
- **API locale durcie** : authentification par token (`0600`) / cookie HMAC `HttpOnly; SameSite=Strict`, `TrustedHostMiddleware`, CORS strict, CSP `script-src 'self'`, bornes d'upload (`413`), validation Pydantic v2 (`422`), blocage des fichiers sensibles (`.env`, `.pem`, `/etc/passwd`, etc.).
- **Moteur comportemental** : zéro `pickle`, `eval`, `exec`, `yaml.load` ou `subprocess` ; sauvegarde atomique JSON `0600` bornée ; neutralisation CWE-1236 sur exports CSV ; pseudonymisation HMAC-SHA256 via variable d'environnement ; protection HTTPS / zip-slip / liens symboliques dans `download_datasets.py`.
- **`sigma_rs`** : regex linéaires (crate Rust `regex`, résistant ReDoS) et filtrage `logsource` strict.

### Limites connues
- **Granularité journalière** sur le profil comportemental principal (idéal pour insiders, dérives et comptes compromis ; compléter par une fenêtre horaire pour les attaques rapides).
- **Pas encore de graphe multi-sauts** (`user ↔ host ↔ src_ip`) ni de canal web `http.csv` (`14,5 Go` sur CERT r4.2).
- **Workflow analyste requis** pour les changements de rôle légitimes (sans confirmation via `confirm_day`, ils restent signalés comme dérives).
- **`TestSigmaAdvanced`** dans `bt-knife/tests/test_modules.py` : 14 tests historiques référencent l'ancienne classe Python `SigmaRule` retirée lors de la migration vers `sigma_rs`.

---

## 6. Références

- Voir [moteur comportementale/RAPPORT_MODELES.md](moteur%20comportementale/RAPPORT_MODELES.md) pour les tableaux complets d'ablation.
- Voir [docs/API_AND_WEB.md](docs/API_AND_WEB.md) pour le détail des endpoints REST et de l'interface Web.
- CMU SEI *CERT Insider Threat Test Dataset r4.2* · Schonlau et al. (2001) · Maxion & Townsend (DSN 2002) · Page (1954, CUSUM) · Vovk et al. (Conformal Prediction) · `OTRF/Security-Datasets` · `logpai/loghub` · `ait-aecid/anomaly-detection-log-datasets`.
