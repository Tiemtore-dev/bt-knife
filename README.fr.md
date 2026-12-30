<div align="center">

[🇬🇧 English](README.md) | **🇫🇷 Français**

# Donzark

**Plateforme Blue Team SOC locale — Threat Intelligence · YARA · Snort/Suricata · Sigma · UEBA / RBA**

[![Release](https://img.shields.io/badge/release-v2.0.0-EF4444.svg)](https://github.com/Tiemtore-dev/bt-knife/releases)
[![CI](https://github.com/Tiemtore-dev/bt-knife/actions/workflows/ci.yml/badge.svg)](https://github.com/Tiemtore-dev/bt-knife/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10--3.12%2B-3776AB.svg)](https://www.python.org/)
[![Rust](https://img.shields.io/badge/Rust-8%20crates%20%287%20PyO3%29-DEA584.svg)](#2-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-2DD4BF.svg)](LICENSE)
[![Sigma Rules](https://img.shields.io/badge/Sigma-4%2C947%20règles-7C3AED.svg)](#1-capacités-de-la-plateforme)
[![YARA Rules](https://img.shields.io/badge/YARA-5%2C030%20règles-6366F1.svg)](#1-capacités-de-la-plateforme)
[![Snort Rules](https://img.shields.io/badge/Snort%20IDS-84%2C622%20règles-E11D48.svg)](#1-capacités-de-la-plateforme)

![Bannière Donzark — Corrélation hybride Sigma + UEBA / RBA](docs/assets/hero-fr.png)

*Plateforme SOC locale d’investigation et de détection réunissant **12 sources Threat Intelligence**, **YARA**, **Snort/Suricata IDS**, l’**export STIX 2.1/MISP**, **7 moteurs natifs Rust PyO3** (+ crate partagée `log_common`) et un **moteur comportemental UEBA + RBA strictement par entité** couplé à des règles Sigma structurées — accessible en CLI, API REST FastAPI et interface Web React/TypeScript.*

> **Note sur le nom :** *Donzark v2.0.0 (anciennement **`bt-knife`***)* — l’API retourne `"tool": "donzark"`, les variables `DONZARK_*` sont prioritaires (repli `BT_KNIFE_*` conservé) et les chemins techniques restent compatibles.

</div>

---

## Table des matières

- [Démarrage rapide](#démarrage-rapide)
- [1. Capacités de la plateforme](#1-capacités-de-la-plateforme)
- [2. Architecture](#2-architecture)
- [3. Installation & compilation multi-OS](#3-installation--compilation-multi-os)
- [4. Utilisation (CLI, API REST & UEBA autonome)](#4-utilisation-cli-api-rest--ueba-autonome)
- [5. Moteur comportemental & benchmarks vérifiés](#5-moteur-comportemental--benchmarks-vérifiés)
- [6. Sécurité & limites honnêtes](#6-sécurité--limites-honnêtes)
- [7. Feuille de route](#7-feuille-de-route)
- [8. Contribution, avertissement légal & licence](#8-contribution-avertissement-légal--licence)
- [9. Références](#9-références)

---

## Démarrage rapide

```bash
git clone https://github.com/Tiemtore-dev/bt-knife.git && cd bt-knife/bt-knife
pip install -e ".[full]" && cp .env.example .env
python main.py update-rules                    # Synchroniser Sigma, YARA et Snort/Suricata
python main.py status                          # Vérifier les clés TI, moteurs & cache
python main.py log /var/log/nginx/access.log   # Premier scan local : Sigma + extraction IOCs
```

Pour lancer **l’interface Web complète + l’API REST FastAPI** (`http://127.0.0.1:8000/`) :

```bash
cd ../bt-knife-web && npm ci && npm run build
cd ../bt-knife && python main.py serve
```

> **Prérequis :** Python **3.10+** (validé localement sur 3.12/3.14), Node.js **18+** (pour l’UI React) et en option **Rust/Cargo + `maturin`** (pour recompiler les moteurs natifs PyO3). Compatible **macOS, Linux et Windows**.

---

## 1. Capacités de la plateforme

| Pilier | Fonctionnalités | Moteur / Sources |
|---|---|---|
| **Threat Intelligence (IOC)** | Enrichissement d’**IPs, domaines, hashes (MD5/SHA-1/SHA-256/SHA-512), CVEs** et listes *bulk* avec *rate limiting*, *retry* exponentiel et cache SQLite/RAM | 12 sources TI : VirusTotal, AbuseIPDB, OTX AlienVault, URLScan.io, ThreatFox, PhishTank, Google Safe Browsing, Hybrid Analysis, MetaDefender, MalwareBazaar, URLhaus, Shodan + NVD/CIRCL |
| **Fichiers & triage malware** | Analyse statique PE, PDF, Office, ZIP, entropie, empreintes, `ssdeep` | **5 030 règles YARA actives** (`yara_rs` / `yara-python`, 14 ignorées) |
| **Réseau & IDS PCAP** | Parse PCAP/PCAPNG, conversations réseau, extraction DNS/HTTP/IOCs, enrichissement TI automatique (IPs & domaines) | **84 622 règles Snort/Suricata actives** synchronisées via `update-rules` (moteur Rust `snort_rs`) |
| **Logs & Sigma structuré** | Extraction haute vitesse `mmap` (`log_analyzer_rs`) sur SSH/PAM, Apache/Nginx, Syslog et EVTX/JSON Windows/Sysmon | **4 947 règles Sigma chargées** (sur 5 043 fichiers YAML) avec **filtrage strict `logsource`** (moteur Rust `sigma_rs`) |
| **UEBA comportemental + RBA** | Un modèle statistique/ML indépendant **par utilisateur** et **par machine** (shrinkage bayésien, paires, Markov, Mahalanobis LedoitWolf, LOF, CUSUM), pondération conforme douce & RBA cumulatif décroissant fusionné avec Sigma | `behavioral_engine/` intégré via `modules/behavioral_analyzer.py` + `POST /api/v1/analyze/behavioral` |
| **Surveillance réseau** | Connexions TCP/UDP actives (`NetMon`), historique logins/web et alertes `Watch` continues (IPs & domaines) | `netmon_analyzer.py`, `watch_mode.py` |
| **Export & rapports** | Partage standardisé et rapports d’analyse | **STIX 2.1, MISP, CSV, JSON, HTML** (`ioc_export_rs`, `core/reporter.py`) |

### Tableau de bord Web

![Tableau de bord bt-knife](docs/dashboard.png)

> *Note : capture réalisée avant l’ajout de l’entrée **Comportement (UEBA)** dans la barre latérale (désormais présente dans `bt-knife-web/src/App.tsx`).*

---

## 2. Architecture

```mermaid
flowchart LR
    A["Ingestion<br/>IP / Domaine / Hash / CVE<br/>Fichier / PCAP / EVTX / Logs"] --> B["Menaces connues<br/>sigma_rs (4 947 règles)<br/>snort_rs · yara_rs · 12 TI"]
    A --> C["UEBA par entité<br/>1 modèle / user · 1 / host<br/>Canal A (endpoint) · B (email)"]
    B --> D["Corroboration & RBA<br/>Risque cumulatif décroissant<br/>corroborated / unknown / known"]
    C --> D
    D --> E["Interfaces<br/>CLI · API REST FastAPI<br/>UI Web React 19 · STIX / MISP"]
```

### Organisation du dépôt

```text
bt-knife/
├── .github/workflows/ci.yml        # Vérification des imports, fumée CLI & intégration optionnelle
├── bt-knife/                       # Cœur Python + API REST FastAPI + 8 crates Rust
│   ├── main.py                     # Point d’entrée CLI (donzark)
│   ├── config.py                   # Chargement configuration / .env
│   ├── Cargo.toml                  # Workspace Rust (7 moteurs PyO3 + log_common partagé)
│   ├── api/                        # API REST v1 (/api/v1/*), auth token/cookie HMAC, CSP stricte
│   │   ├── app.py                  # Application FastAPI + service SPA bt-knife-web/dist
│   │   ├── schemas.py              # Contrats Pydantic v2
│   │   ├── security.py             # Auth, CORS/Origin, TrustedHost, blocage chemins sensibles
│   │   ├── state.py                # EngineRegistry, ScanHistoryStore SQLite, Watch/Job managers
│   │   └── routers/                # system, analyze, files, behavioral, monitoring
│   ├── core/                       # logger.py, reporter.py (terminal/JSON/HTML), utils.py
│   ├── engines/                    # 8 crates Rust : sigma_rs, snort_rs, yara_rs, log_analyzer_rs,
│   │                               #   ioc_export_rs, cache_rs, utils_rs, log_common
│   ├── modules/                    # ip, domain, hash, cve, file, pcap, log, netmon, watch,
│   │                               #   sigma_engine, snort_engine, ioc_exporter, cache_manager,
│   │                               #   behavioral_analyzer.py
│   ├── sources/                    # 12 connecteurs Threat Intelligence + rate limiter / retry / cache
│   ├── scripts/update_rules.py     # Synchronisation sécurisée des règles (Sigma, YARA, Snort/Suricata)
│   ├── sigma_rules/                # 5 043 fichiers Sigma YAML (4 947 chargées avec filtre logsource)
│   ├── rules/                      # 5 044 fichiers YARA (5 030 chargées, 14 ignorées)
│   ├── snort_rules/                # Synchronisées via `update-rules` (84 622 règles ; hors Git)
│   └── README.md                   # Résumé pointant vers le README racine
├── bt-knife-web/                   # Interface Web React 19 / TypeScript 5.8 / Vite 6 / Tailwind v4
├── behavioral_engine/              # Moteur UEBA + RBA, parseur multi-formats, benchmarks & JSON
│   ├── parseur.py                  # Syslog/SSH/PAM, Apache, Windows/Sysmon JSON, LANL, CSV, KV + HMAC
│   ├── baseline_engine.py          # Phase 1 : profil bayésien par entité, paires, Markov, CUSUM
│   ├── ml_engine.py                # Phase 2 : ML individuel (LedoitWolf, LOF, IForest, OCSVM, hybrid log1p)
│   ├── conformal_rba.py            # Calibration conforme douce & RBA cumulatif + métriques SOC
│   ├── cli.py                      # CLI autonome (baseline | ml | corrélation Sigma JSONL)
│   ├── download_datasets.py        # Téléchargement reproductible (HTTPS, SHA-256, anti zip-slip)
│   ├── benchmark*.py               # Bancs d’essai isolés : CERT r4.2, SEA, ADFA-LD, OpenStack, AWSCTD, BGL, Hadoop, OTRF
│   ├── results_*.json              # Résultats bruts vérifiables des expériences
│   └── RAPPORT_MODELES.md          # Rapport de recherche complet et ablations
└── docs/                           # API_AND_WEB.md, assets/hero*.png, logo, graphiques
```

> **Note sur la structure :** la racine sépare le paquet Python/Rust (`bt-knife/`), le frontend React (`bt-knife-web/`), le moteur comportemental (`behavioral_engine/`) et la documentation (`docs/`). Toutes les commandes `python` et `cargo` s’exécutent dans `bt-knife/`. Les packs Snort téléchargés (`bt-knife/snort_rules/*/`) et les datasets lourds (`behavioral_engine/data/`) sont exclus via `.gitignore`.

---

## 3. Installation & compilation multi-OS

### Prérequis
- **Python 3.10+** (CI sur 3.10, 3.11 et 3.12 ; développement local également validé sur 3.14)
- **Node.js 18+ & npm** (pour `bt-knife-web`)
- **Rust (`cargo`)** *(optionnel — requis uniquement pour recompiler les crates natives PyO3)*
- **Windows :** installer *Microsoft C++ Build Tools* avant de compiler Rust ou `yara-python`. Dépendances optionnelles (`scapy`, `yara-python`, `pefile`, `pymupdf`, `oletools`, `python-magic`, `ssdeep`) via `pip install -e ".[full]"`.

### Recompiler `sigma_rs` (commande portable selon la version de Python)

**macOS / Linux :**

```bash
cd bt-knife
PY="${VIRTUAL_ENV:-$PWD/.venv}/bin/python"
RUSTFLAGS="$( [ "$(uname)" = "Darwin" ] && echo '-C link-arg=-undefined -C link-arg=dynamic_lookup' || true )" \
  PYO3_PYTHON="$PY" cargo build --release -p sigma_rs

SP="$("$PY" -c "import site; print(site.getsitepackages()[0])")"
EXT="$("$PY" -c "import sysconfig; print(sysconfig.get_config_var('EXT_SUFFIX'))")"
LIB_EXT=$( [ "$(uname)" = "Darwin" ] && echo "dylib" || echo "so" )
mkdir -p "$SP/sigma_rs"
cp "target/release/libsigma_rs.$LIB_EXT" "$SP/sigma_rs/sigma_rs$EXT"
```

**Windows (PowerShell) ou alternative universelle via `maturin` :**

```powershell
cd bt-knife\engines\sigma_rs
pip install maturin
maturin develop --release
```

---

## 4. Utilisation (CLI, API REST & UEBA autonome)

### 4.1 CLI principale

Options globales (avant la sous-commande) : `-v/--verbose`, `-q/--quiet`, `-f/--format {terminal,json,html}`, `-o/--output <fichier>`, `-t/--timeout <sec>` (défaut `10`), `--export {stix2,misp,csv}`, `--export-file <fichier>`, `--offline`.

| Commande | Rôle | Exemple |
|---|---|---|
| `status` | État des sources TI, clés API & cache | `python main.py status` |
| `ip` | Enrichir une IPv4 (GeoIP, ASN, DNSBL, Tor, TI) | `python main.py ip 185.143.223.1 -f html -o ip.html` |
| `domain` | Analyser un domaine (DNS, WHOIS, SPF/DKIM/DMARC, crt.sh, TI) | `python main.py domain example.com --export stix2` |
| `hash` | Rechercher un hash MD5 / SHA-1 / SHA-256 / SHA-512 | `python main.py hash 44d88612fea8a8f36de82e1278abb02f` |
| `cve` | Rechercher un CVE (NVD + CIRCL, CVSS, CPE/CWE) | `python main.py cve CVE-2021-44228` |
| `file` | Triage statique + empreintes + entropie + YARA | `python main.py file sample.bin --no-upload -f json` |
| `pcap` | Analyser un PCAP/PCAPNG, Snort IDS & TI optionnelle | `python main.py pcap capture.pcap --auto-analyze` |
| `log` | Extraction IOC (`log_analyzer_rs`) + Sigma (`.log`, `.evtx`) | `python main.py log /var/log/nginx/access.log` |
| `bulk` | Enrichissement par lot (IPs, domaines, hashes) | `python main.py bulk iocs.txt --max-iocs 50` |
| `watch` | Surveillance continue d’IPs et domaines | `python main.py watch targets.txt --interval 3600` |
| `netmon` | Connexions TCP/UDP actives, SSH & historique web | `python main.py netmon full --analyze --days 7` |
| `update-rules` | Synchroniser les règles Sigma, YARA & Snort/Suricata | `python main.py update-rules` |
| `serve` | Lancer l’API REST FastAPI + l’UI Web React | `python main.py serve --host 127.0.0.1 --port 8000` |

> Exemple hors-ligne : `python main.py --offline log /var/log/auth.log` (aucun appel réseau sortant). Note : en CLI, `--export` / `--export-file` sont actuellement gérés par `ip` et `domain` ; utilisez l’UI Web ou `POST /api/v1/export` pour tout autre type d’analyse.

### 4.2 API REST FastAPI & endpoints comportementaux

Documentation OpenAPI interactive : `http://127.0.0.1:8000/docs`. Le jeton local est généré dans `bt-knife/.donzark-api.token` (`0600`).

| Méthode | Endpoint | Rôle |
|---|---|---|
| `POST` | `/api/v1/analyze/{ip,domain,hash,cve,bulk}` | Enrichissement Threat Intelligence |
| `POST` | `/api/v1/utils/extract-iocs` | Extraction locale d’IOCs et Base64 (`utils_rs`) |
| `POST` | `/api/v1/analyze/{file,pcap,log}` (+ `/local`) | Scans YARA, Snort IDS et Sigma |
| `POST` | `/api/v1/analyze/behavioral` (+ `/local`) | UEBA + RBA par entité + corroboration `sigma_rs` |
| `POST` | `/api/v1/netmon` · `GET/POST/DELETE /api/v1/watch/tasks` | Connexions actives & surveillance continue |
| `POST` | `/api/v1/export` | Export STIX 2.1, MISP, CSV, JSON, HTML |

Exemple `curl` :

```bash
TOKEN="$(cat bt-knife/.donzark-api.token)"
curl -s -X POST "http://127.0.0.1:8000/api/v1/analyze/behavioral" \
  -H "X-API-Key: $TOKEN" \
  -F "file=@/var/log/auth.log" \
  -F "mode=ml" \
  -F "ml_method=hybrid" \
  -F "train_days=30" \
  -F "run_sigma=true" | jq '.summary, .risk, .incidents[:3]'
```

Voir [docs/API_AND_WEB.md](docs/API_AND_WEB.md) pour la référence complète.

### 4.3 CLI autonome du moteur comportemental

```bash
cd behavioral_engine
export BTK_PSEUDO_KEY="cle-locale-secrete"   # Optionnel : pseudonymisation HMAC-SHA256

# Phase 1 : baseline statistique par entité
python3 cli.py /var/log/auth.log --mode baseline --jours 30 --annee 2026 --out out_base

# Phase 2 : ML individuel (consensus hybrid log1p) + alertes Sigma JSONL
python3 cli.py /var/log/auth.log --mode ml --ml-method hybrid --jours 30 --annee 2026 \
  --sigma-hits alertes_sigma.jsonl --out out_coupled
```

Pour ajouter un format de log inédit, ajoutez une méthode `_parse_<format>(self, line)` dans `behavioral_engine/parseur.py` retournant `{ts, user, host, src_ip, action, outcome, process, ...}`.

### 4.4 Vérifications rapides

```bash
# Vérifier la CLI et le moteur Rust sigma_rs
cd bt-knife && python main.py -h && python main.py status
cargo clippy -p sigma_rs --all-targets -- -D warnings
cargo test -p sigma_rs --lib
```

---

## 5. Moteur comportemental & benchmarks vérifiés

<table>
  <tr>
    <td width="190" align="center">
      <img src="docs/assets/ueba-chameleon.png" width="168" alt="Emblème caméléon UEBA Donzark — révéler les menaces camouflées" />
    </td>
    <td>
      <strong>Révéler les menaces camouflées dans le comportement normal.</strong><br/>
      Chaque modèle suit un protocole strict : <strong>zéro mélange de datasets</strong>, <strong>un modèle indépendant par <code>user:&lt;id&gt;</code> et <code>host:&lt;id&gt;</code></strong>, <strong>témoin aléatoire systématique</strong>, <strong>contre-témoin global <code>IsolationForest</code></strong>, <strong>vérité terrain exacte au jour près</strong> sur CERT r4.2 (<code>answers/r4.2-{1,2,3}/*.csv</code>) et <strong>métriques SOC réelles</strong> (<code>PR-AUC</code>, <code>Precision@K/j</code>, <code>Insider Recall@K/j</code> et <code>MTTD5</code> — <strong>délai médian en jours</strong> avant qu’un insider n’entre dans le Top-5 quotidien, <strong><code>0,0 j</code> signifiant une détection dès le 1er jour de l’attaque</strong>).
    </td>
  </tr>
</table>

![Synthèse des benchmarks vérifiés Donzark](docs/benchmarks_overview.png)

### Résultat phare — Couplage `Sigma + RBA` sur CERT r4.2 (`4,34 M` événements réels, `1 000` utilisateurs, `541` jours)

| Régime SOC | Système | ROC-AUC | **PR-AUC** | P@5/j | Ins@5/j | Ins@10/j | MTTD5 (médiane) |
|---|---|---:|---:|---:|---:|---:|---:|
| **R1 — Zero-day (0 % Sigma)** | Sigma seul | 0,506 | 0,0023 | 0,26 % | 6,9 % | 15,3 % | 15,0 j |
| | **Couplé Sigma + RBA** | **0,848** | **0,1139** | **8,07 %** | **70,8 %** | **77,8 %** | **0,0 j (1er jour)** |
| **R2 — SOC mixte (40 % Sigma, 1 % FP/j)** | Sigma seul | 0,691 | 0,0355 | 5,61 % | 72,2 % | 83,3 % | 4,5 j |
| | Comportement seul (RBA) | 0,848 | 0,1139 | 8,07 % | 70,8 % | 77,8 % | 0,0 j |
| | **Couplé Sigma + RBA** | **0,946** | **0,2836** | **12,15 %** | **88,9 %** | **93,1 %** | **0,0 j (1er jour)** |
| **R3 — Sigma bruité (40 % Sigma, 5 % FP/j)** | Sigma seul | 0,671 | 0,0092 | 1,52 % | 29,2 % | 51,4 % | 12,0 j |
| | **Couplé Sigma + RBA** | **0,881** | **0,1561** | **7,54 %** | **84,7 %** | **88,9 %** | **1,0 j** |

> En **régime R2 mixte**, le couplage **Sigma + RBA** multiplie la **PR-AUC par ×8,0** face à Sigma seul (`0,2836` vs `0,0355`) et par **×2,5** face au comportement seul, détectant **93,1 % des insiders avec un budget de 10 alertes/jour** (`http.csv` 14,5 Go exclu pour contrainte disque).

<details>
<summary><b>📊 Ablations détaillées, autres jeux réels, audit <code>sigma_rs</code> & comparaison littérature</b></summary>

#### A. Ablation CERT r4.2 (`245 292` jours-utilisateurs, `train_days = 120`, 0 incident avant J160)

| Méthode | `AUC_obs` | **`PR-AUC`** | `TPR@1%` | `TPR@5%` | `P@5/j` | `Ins@5/j` | `Ins@10/j` | `MTTD5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Hasard (témoin) | 0,508 | 0,0023 | 0,9 % | 5,2 % | 0,21 % | 5,6 % | 8,3 % | 22,5 j |
| `IsolationForest GLOBAL` (sans identité) | 0,841 | 0,0129 | 9,2 % | 22,0 % | 1,83 % | 29,2 % | 40,3 % | 0,0 j |
| Conformal p-val discrète (Fisher) | 0,898 | 0,0148 | 7,2 % | 40,5 % | 1,68 % | 31,9 % | 55,6 % | 0,0 j |
| `MULTI-CANAL MAX(A,B)` (100 % fit) | **0,930** | 0,1088 | 34,8 % | **58,2 %** | 7,96 % | **73,6 %** | **87,5 %** | **0,0 j** |
| **RBA continu (`γ=0,50`)** | 0,842 | 0,1144 | **36,8 %** | 56,0 % | **8,07 %** | 70,8 % | 77,8 % | **0,0 j** |
| **RBA soft-conforme (`γ=0,60`)** | 0,872 | **0,1175** | 34,0 % | 52,3 % | 7,65 % | 72,2 % | 77,8 % | **0,0 j** |

*(Sur le canal endpoint seul `logon+device+file`, le Canal A atteint **`AUC_ldf = 0,969`**.)*

#### B. Corrections majeures issues de l’analyse d’erreur

1. **Normalisation séparée `user` vs `host`** (Markov réservé aux `user`) : fin de la noyade par machines partagées sur notre simulateur d’entreprise synthétique **`monde_v2`** (rappel **25 % → 89,3 %**).
2. **Tranches horaires adoucies ±1 h + `0,50·moy(top4) + 0,50·max(z)`** : `monde_v2` (groupes de 100 utilisateurs @ 2 FP/j) **89,3 % → 100 %** (`AUC 0,972`).
3. **Excès positifs uniquement (`z+`) + bonus inédit + CUSUM** : ne pénalise plus les utilisateurs calmes sur journées pauvres.
4. **Retrait d’`IForest` de `hybrid` + fusion consensus `log1p`** (`Base + Mahalanobis + LOF + CUSUM`) : CERT 3 sources `AUC 0,968`, graines inédites de test `monde_v2` (`300–302`) **84,5 % @ 0,2 FP/j**.
5. **Architecture multi-canaux** (Canal A endpoint vs Canal B `email.csv` 2,63 M lignes) : CERT 4 sources `TPR@5%` **46,2 % → 58,2 %**.
6. **Pondération conforme douce** `score × (1 - p_conf)` : résout le plafonnement discret `1/(1+n_cal)` (`PR-AUC 0,0148 → 0,1175`, **×9,1** vs `IForest` global).
7. **Correction critique de `sigma_rs`** : `logsource` était parsé puis ignoré à la compilation ; corrigé avec indexation `logsource` stricte et matching JSON structuré dans `bt-knife/engines/sigma_rs/src/lib.rs`.

#### C. Autres jeux réels isolés

| Jeu de données | Meilleure baseline | `IsolationForest` | `Mahalanobis` | **`HYBRIDE log1p`** | Hasard |
|---|---|---|---|---|---|
| **OpenStack** (cloud/VM) | Markov : **1,000** | 0,633 | 0,990 | **1,000 (`100 % @1%`)** | 0,495 |
| **AWSCTD** (malware API) | Markov : 0,892 | 0,600 | **0,996 (`98,2 % @1%`)** | **0,985 (`80 % @1%`)** | 0,491 |
| **BGL** (Blue Gene/L) | OOV : **0,993** | 0,760 | 0,931 | 0,913 | 0,511 |
| **SEA / Schonlau** (Unix) | Naive Bayes : 0,941 | 0,622 | — | **0,944 (`46,3 % @1%`)** | 0,517 |
| **ADFA-LD** (syscalls) | Markov : **0,656** | 0,555 | 0,640 | 0,641 | 0,503 |
| **Hadoop** (`train = 17`) | Unigramme : 0,549 | 0,581 | **0,584** | 0,570 | 0,516 |

#### D. Audit `sigma_rs` sur vraies traces OTRF Windows/Sysmon & Loghub (`3 684` règles chargées)

| Trace | Avant (sans `logsource`, 200 l.) | Après (`logsource` + JSON, complet) |
|---|---|---|
| `mimikatz` (`6 026` evs) | `5 307` hits (`26,5`/l.) | **`36` hits (`0,006`/ev, `98 ms`)** |
| `ntdsutil` (`11 184` evs) | `3 406` hits (`17,0`/l.) | **`255` hits (`0,023`/ev, `239 ms`)** |
| `dcsync` (`869` evs) | `5 505` hits (`27,5`/l.) | **`0` faux positif (`137 ms`)** |
| `psremoting` (`4 284` evs) | bruit massif | **`220` hits (`0,051`/ev, `140 ms`)** |
| `sharpwmi` (`2 343` evs) | bruit massif | **`4` hits (`0,002`/ev, `163 ms`)** |
| `OpenSSH_2k` / `Linux_2k` / `Apache_2k` | — | **`1 257` / `490` / `0` hits (`21–39 ms`)** |

#### E. Positionnement face à la littérature (CERT r4.2)

| Famille de modèles | Paradigme | `http.csv` ? | ROC-AUC | Remarque |
|---|---|---|---:|---|
| `IsolationForest GLOBAL` *(contre-témoin)* | Non supervisé global | Non | `0,841` | `PR-AUC 0,0129` (×9 sous RBA) |
| Baselines plates OCSVM / HMM *(litt.)* | Non supervisé | Variable | `0,83–0,89` | Dépassées par le multi-canal par entité |
| Autoencodeur + IF *(litt.)* | Non supervisé | Oui | `0,887–0,903` | Dépassé sans `http.csv` |
| **Notre `MULTI-CANAL MAX(A,B)`** | **Non supervisé / entité** | **Non** | **`0,930`** | **`PR-AUC 0,1088` · `87,5 %` Ins@10/j · explicable** |
| **Notre Canal A (endpoint pur)** | **Non supervisé / entité** | **Non** | **`0,969`** | Sur les 322 jours `logon/device/file` |
| Transformer Encoder *(ex. UBS, arXiv 2025/26)* | Non supervisé séq. | Oui | `~0,950` | Plus lourd ; exige de longues séquences |
| GNN + Bi-LSTM *(litt.)* | Non supervisé graphe | Oui | `0,95–0,98` | Capte les chemins multi-sauts (roadmap) |
| XGBoost / CatBoost *(litt.)* | **Supervisé** | Oui | `>0,99` | Non comparable (labels requis) |

</details>

*(Les sorties JSON brutes sont versionnées dans `behavioral_engine/results_*.json` ; les jeux lourds `behavioral_engine/data/` sont exclus via `.gitignore`.)*

---

## 6. Sécurité & limites honnêtes

### Mesures de sécurité
- **API locale durcie :** jeton `0600` / cookie de session HMAC `HttpOnly; SameSite=Strict`, `TrustedHostMiddleware`, vérification CORS/Origin stricte, CSP `script-src 'self'`, uploads bornés en streaming (`413`), validation Pydantic v2 (`422`), blocage des chemins sensibles (`.env`, `.pem`, `.ssh`, `/etc/passwd`, etc.).
- **Moteur comportemental :** zéro `pickle`, `eval`, `exec`, `yaml.load` ni `subprocess` ; sauvegarde JSON atomique `0600` ; neutralisation CSV CWE-1236 ; pseudonymisation HMAC-SHA256 optionnelle (`BTK_PSEUDO_KEY`) ; contrôles HTTPS / SHA-256 / anti zip-slip / liens symboliques dans `download_datasets.py`.
- **`sigma_rs` :** regex linéaires (crate Rust `regex`, résistant ReDoS) et filtrage `logsource` strict.

### Limites connues
- **Granularité journalière** sur le profil principal (adapté aux menaces internes, dérives lentes et comptes compromis ; compléter par une fenêtre horaire pour les attaques rapides).
- **Pas encore de graphe multi-sauts** (`user ↔ host ↔ src_ip`) ni de canal web `http.csv` (`14,5 Go` sur CERT r4.2).
- **Validation analyste requise** (`confirm_day`) pour les changements de rôle légitimes.
- **Rendu des alertes Snort :** `snort_engine.py` retourne `"src"` / `"dst"` sans `occurrences`, alors que `PcapPage.tsx` et `core/reporter.py` lisent encore `src_ip`/`dst_ip`/`occurrences`.
- **Portée de `--export` en CLI :** `--export` / `--export-file` ne sont actuellement branchés que sur `ip` et `domain`.

---

## 7. Feuille de route

- [x] **Identité de marque v2 :** logo loup **Donzark** (`docs/assets/donzark-logo.png`, favicon), emblème caméléon UEBA (`docs/assets/ueba-chameleon.png`) et bannières bleu nuit / rouge / sarcelle harmonisées.
- [x] **Surface allégée :** retrait du module Kill Chain (`attack_reconstructor`), de l’analyseur d’email et de l’analyseur d’URL unitaire ; recentrage sur l’enrichissement IP/domaine/hash/CVE, bulk & extraction IOC, scans fichiers/PCAP/logs et UEBA/RBA.
- [ ] **Aplatissement du dépôt (v2) :** renommage technique du dépôt/paquet en `donzark` et suppression de l’imbrication `bt-knife/bt-knife/`.
- [ ] **Capture actualisée `docs/dashboard.png`** affichant la route **Comportement (UEBA)**.
- [ ] **Moteur comportemental :** graphe multi-sauts (`user ↔ host ↔ src_ip`), fenêtre horaire et canal `http.csv` optionnel.
- [ ] **Alignement des clés Snort** dans `PcapPage.tsx` et `core/reporter.py`.

---

## 8. Contribution, avertissement légal & licence

- **Contribution :** les PRs et issues sont les bienvenues sur [GitHub](https://github.com/Tiemtore-dev/bt-knife/issues). Merci d’exécuter `pytest` et `npm run build` avant soumission, et de ne jamais commiter de fichier `.env`, clé API ou jeu de données volumineux.
- **Avertissement d’usage défensif :** cette plateforme est conçue exclusivement pour la **sécurité défensive autorisée, le triage SOC, la réponse à incident et la recherche académique**. N’analysez que des systèmes, journaux et captures réseau dont vous êtes propriétaire ou autorisé à inspecter.
- **Licence :** distribué sous licence [MIT](LICENSE).

---

## 9. Références

- [behavioral_engine/RAPPORT_MODELES.md](behavioral_engine/RAPPORT_MODELES.md) — tableaux complets d’ablation et journal de recherche
- [docs/API_AND_WEB.md](docs/API_AND_WEB.md) — détail des endpoints REST et de l’interface Web
- CMU SEI *CERT Insider Threat Test Dataset r4.2* · Schonlau et al. (2001) · Maxion & Townsend (DSN 2002) · Page (1954, CUSUM) · Vovk et al. (Conformal Prediction) · `SigmaHQ/sigma` · `Yara-Rules/rules` · `OTRF/Security-Datasets` · `logpai/loghub` · `ait-aecid/anomaly-detection-log-datasets`
