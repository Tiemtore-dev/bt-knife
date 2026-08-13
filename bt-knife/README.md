<div align="center">

# 🔪 bt-knife — Blue Team Knife

**Couteau suisse défensif pour l'analyse de menaces**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![Rust](https://img.shields.io/badge/Rust-Engines-orange.svg)](#-moteurs-rust-haute-performance)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-90%2F90%20passing-brightgreen.svg)](#-tests)
[![Sources TI](https://img.shields.io/badge/Sources%20TI-12-orange.svg)](#-sources-de-threat-intelligence)
[![Sigma Rules](https://img.shields.io/badge/Sigma%20Rules-3%2C693-purple.svg)](#-règles-sigma)
[![YARA Rules](https://img.shields.io/badge/YARA%20Rules-2%2C130-blueviolet.svg)](#-règles-yara)
[![Snort Rules](https://img.shields.io/badge/Snort%20IDS-47%2C518%20rules-red.svg)](#-moteur-snortsuricata-ids)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#-support-multi-os)

*bt-knife est un outil CLI Python+Rust modulaire conçu pour les analystes Blue Team. Il interroge 12 sources de Threat Intelligence, analyse des fichiers avec 2 130+ règles YARA, détecte les menaces dans les logs avec 3 693 règles Sigma, et offre un IDS réseau intégré avec 47 518 règles Snort/Suricata — le tout depuis un terminal. Les moteurs de détection sont accélérés par des backends Rust (jusqu'à 21x plus rapide).*

</div>

---

## 📋 Table des matières

- [Fonctionnalités](#-fonctionnalités)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Commandes](#-commandes)
  - [URL](#1-url---analyse-durl)
  - [File](#2-file---analyse-de-fichiers)
  - [IP](#3-ip---analyse-dadresse-ip)
  - [Domain](#4-domain---analyse-de-domaine)
  - [Hash](#5-hash---recherche-de-hash)
  - [PCAP](#6-pcap---analyse-réseau)
  - [Log](#7-log---analyse-de-logs--sigma)
  - [Email](#8-email---analyse-dadresse-email)
  - [CVE](#9-cve---recherche-de-vulnérabilités)
  - [Bulk](#10-bulk---analyse-en-masse)
  - [Watch](#11-watch---surveillance-continue)
  - [Status](#12-status---état-du-système)
  - [Reconstruct](#13-reconstruct---reconstitution-dattaque)
  - [Netmon](#14-netmon---monitoring-réseau--historique)
- [Combiner les commandes](#-combiner-les-commandes)
- [Sources TI](#-sources-de-threat-intelligence)
- [Règles Sigma](#-règles-sigma)
- [Règles YARA](#-règles-yara)
- [Moteurs Rust](#-moteurs-rust-haute-performance)
- [Score de Risque](#-calcul-du-score-de-risque)
- [Support Multi-OS](#-support-multi-os)
- [ML Engine](#-ml-engine)
- [Export IOC](#-export-ioc)
- [Tests](#-tests)
- [Roadmap](#-roadmap)
- [Licence](#-licence)

---

## ✨ Fonctionnalités

| Fonctionnalité | Description |
|---|---|
| 🌐 **Analyse URL** | Vérifie les URLs contre 8+ sources TI + ML (score de phishing) |
| 📁 **Analyse Fichier** | Scan YARA (2 130+ règles), analyse PE/PDF/Office/ZIP, hashes, ssdeep |
| 🌍 **Analyse IP** | Géolocalisation, ASN, blacklists, AbuseIPDB, Shodan, OTX |
| 🔗 **Analyse Domaine** | WHOIS, DNS, âge du domaine, certificats SSL, sources TI |
| 🔑 **Lookup Hash** | Recherche SHA-256/MD5/SHA-1 dans VirusTotal, MalwareBazaar, etc. |
| 📡 **Analyse PCAP** | Parse PCAP/PCAPNG, **conversations réseau** (qui→qui), IDS Snort/Suricata (47 518 règles), extraction IOCs, auto-analyse TI |
| 📝 **Analyse Logs** | Extraction d'IOCs + détection **Sigma (3 693 règles** SigmaHQ) : brute force, web shells, SQLi, PowerShell, privesc, etc. |
| 📧 **Analyse Email** | MX, SPF/DKIM/DMARC (tableau), domaine jetable, HIBP breaches, âge WHOIS |
| 🔍 **Analyse CVE** | NVD + CIRCL, CVSS v3.1 (barre visuelle), **CPE → produits affectés**, CWEs, exploits, références |
| 🛡️ **IDS Réseau** | Moteur Snort/Suricata intégré (47 518 règles Emerging Threats), matching content/pcre/ports/flags sur PCAP |
| 🎯 **Reconstitution d'Attaque** | Corrélation multi-source (PCAP + logs + Sigma + Snort), **MITRE ATT&CK Kill Chain**, timeline chronologique, identification d'acteurs, score de risque, recommandations |
| 🔌 **Monitoring Réseau** | Connexions actives (TCP/UDP), processus/PID, historique logins/SSH, historique web (Chrome/Firefox/Safari/Brave), analyse TI automatique des IPs |
| 📦 **Analyse Bulk** | Analyse en masse depuis un fichier texte (auto-détection du type) |
| 👁️ **Mode Watch** | Surveillance continue avec alertes de changement |
| 📤 **Export IOC** | STIX 2.1, MISP, CSV |
| ⚡ **Rate Limiting** | Fenêtre glissante par source (ex: VT = 4 req/min) |
| 💾 **Cache** | Cache mémoire TTL 5 min — évite les requêtes redondantes |
| 🔄 **Retry** | Backoff exponentiel sur erreurs 429/500/502/503 |

---

## 🏗️ Architecture

```
bt-knife/
├── main.py                  # Point d'entrée CLI (14 commandes)
├── config.py                # Chargement .env + settings
├── pyproject.toml            # Package Python (pip install -e .)
├── Cargo.toml               # Workspace Rust (moteurs haute performance)
│
├── core/
│   ├── logger.py            # Logger Rich avec niveaux
│   ├── reporter.py          # Affichage terminal/JSON/HTML
│   └── utils.py             # Validation IP/URL/domaine, extracteurs IOC
│
├── sources/                 # 12 sources de Threat Intelligence
│   ├── base_source.py       # Classe abstraite (RateLimiter, Cache, Retry)
│   ├── virustotal.py        # VirusTotal (URL, Hash, IP, Domaine)
│   ├── abuseipdb.py         # AbuseIPDB (IP)
│   ├── otx_alienvault.py    # AlienVault OTX (URL, IP, Domaine, Hash)
│   ├── urlscan.py           # URLScan.io (URL, Domaine)
│   ├── threatfox.py         # ThreatFox/abuse.ch (URL, IP, Hash)
│   ├── phishtank.py         # PhishTank (URL)
│   ├── google_safebrowsing.py # Google Safe Browsing (URL)
│   ├── hybrid_analysis.py   # Hybrid Analysis (Hash, URL)
│   ├── metadefender.py      # MetaDefender/OPSWAT (Hash)
│   ├── malware_bazaar.py    # MalwareBazaar (Hash)
│   ├── urlhaus.py           # URLhaus (URL)
│   └── shodan_source.py     # Shodan (IP)
│
├── modules/                 # Modules d'analyse
│   ├── url_analyzer.py      # Analyse URL complète
│   ├── file_analyzer.py     # Analyse fichier (YARA, PE, PDF, Office)
│   ├── ip_analyzer.py       # Analyse IP (TI + géoloc + DNSBL + Tor)
│   ├── domain_analyzer.py   # Analyse domaine
│   ├── hash_lookup.py       # Recherche hash
│   ├── pcap_analyzer.py     # Analyse PCAP (scapy + conversations + IDS)
│   ├── log_analyzer.py      # Analyse logs
│   ├── email_analyzer.py    # Analyse email (MX, SPF, HIBP)
│   ├── cve_lookup.py        # Recherche CVE (NVD, CIRCL, CPE)
│   ├── netmon_analyzer.py   # Monitoring réseau + historique + web
│   ├── sigma_engine.py      # Moteur Sigma (3 693 règles, fallback Rust)
│   ├── snort_engine.py      # Moteur Snort/Suricata (47 518 règles, fallback Rust)
│   ├── attack_reconstructor.py # Reconstitution d'attaque MITRE ATT&CK
│   ├── watch_mode.py        # Surveillance continue
│   └── ioc_exporter.py      # Export STIX2/MISP/CSV
│
├── engines/                 # 🦀 Moteurs Rust (PyO3 + maturin)
│   ├── snort_rs/            # IDS Snort — Aho-Corasick + PCRE + rayon
│   │   ├── Cargo.toml
│   │   └── src/lib.rs       # 609 lignes
│   ├── sigma_rs/            # Détection Sigma — serde_yaml + rayon
│   │   ├── Cargo.toml
│   │   └── src/lib.rs       # 451 lignes
│   └── yara_rs/             # Scanner YARA — wrapper yara-x (VirusTotal)
│       ├── Cargo.toml
│       └── src/lib.rs       # 176 lignes
│
├── ml/                      # Machine Learning
│   └── threat_scorer.py     # Modèle LightGBM (25 features)
│
├── rules/                   # Règles YARA (2 130+ fichiers)
│   └── ... (sous-répertoires par catégorie)
│
├── sigma_rules/             # Règles Sigma (3 693 fichiers YAML — SigmaHQ)
│   ├── linux/               # SSH brute force, privesc, etc.
│   ├── web/                 # Web shells, SQLi, XSS, etc.
│   ├── windows/             # PowerShell, LOLBAS, UAC bypass, etc.
│   └── ... (et beaucoup d'autres catégories)
│
├── snort_rules/             # Règles Snort/Suricata (47 518 — Emerging Threats Open)
│   └── *.rules              # Fichiers .rules par catégorie
│
├── demo/                    # Fichiers de démonstration
│   ├── capture.pcap         # Capture réseau de test
│   └── sample_access.log    # Log Apache de test
│
└── tests/                   # 105 tests (pytest)
    ├── test_core.py         # 29 tests (core, cache, rate limiter, sigma)
    └── test_modules.py      # 61 tests (email, CVE, snort, IOC, CLI, utils)
```

---

## 🚀 Installation

### Prérequis

- **Python 3.10+**
- **pip** ou **pipx**

### Installation rapide

```bash
# Cloner le repository
git clone https://github.com/votre-org/bt-knife.git
cd bt-knife/bt-knife

# Créer un environnement virtuel
python3 -m venv .venv
source .venv/bin/activate

# Installation standard
pip install -e .

# Installation complète (YARA, scapy, pefile, etc.)
pip install -e ".[full]"

# Installation pour développeurs
pip install -e ".[full,dev]"
```

### 🌍 Installation Globale (Accessible partout)

La meilleure méthode pour rendre `bt-knife` accessible depuis n'importe quel dossier de votre système est d'utiliser **`pipx`** (fortement recommandé sur macOS/Linux).

```bash
# Si pipx n'est pas installé :
brew install pipx
pipx ensurepath

# Installer bt-knife globalement depuis le dossier source
cd bt-knife/bt-knife
pipx install .

# Vérifier l'installation
bt-knife --help
```

Une fois installé avec `pipx`, vous pouvez lancer `bt-knife` depuis **n'importe quel répertoire** (par exemple, directement depuis votre dossier Téléchargements pour analyser un fichier suspect).

### Dépendances principales

| Package | Usage |
|---|---|
| `aiohttp` | Requêtes HTTP asynchrones vers les APIs TI |
| `rich` | Interface CLI colorée et tableaux Rich |
| `python-dotenv` | Chargement des clés API depuis `.env` |
| `lightgbm` | Modèle ML de scoring de menaces |
| `dnspython` | Résolution DNS (MX, SPF, DKIM, DMARC) |
| `pyyaml` | Parsing des règles Sigma |
| `scapy` | *(optionnel)* Analyse de paquets PCAP |
| `yara-python` | *(optionnel)* Scan YARA des fichiers |

---

## ⚙️ Configuration

### 1. Créer le fichier `.env`

```bash
cp .env.example .env
```

### 2. Ajouter vos clés API

```env
# ─── Obligatoire ──────────────────────────────────
VIRUSTOTAL_API_KEY=votre_cle_ici

# ─── Recommandé ───────────────────────────────────
ABUSEIPDB_API_KEY=votre_cle_ici
URLSCAN_API_KEY=votre_cle_ici
OTX_API_KEY=votre_cle_ici
GOOGLE_SAFEBROWSING_API_KEY=votre_cle_ici
HYBRID_ANALYSIS_API_KEY=votre_cle_ici
METADEFENDER_API_KEY=votre_cle_ici
SHODAN_API_KEY=votre_cle_ici

# ─── Sans clé (gratuit) ──────────────────────────
# ThreatFox, URLhaus, MalwareBazaar, PhishTank
# → Fonctionnent sans clé API
```

### 3. Vérifier la configuration

```bash
bt-knife status
```

Cela affichera un tableau avec toutes les sources, leur état (✅/❌), et les clés configurées.

---

## 🛠️ Commandes

### ⚙️ Syntaxe générale & Options globales

```bash
bt-knife <commande> <cible> [options]
# ou via python si non installé dans le PATH :
python main.py <commande> <cible> [options]
```

#### 🛠️ Options globales (utilisables avec toutes les commandes)

| Option | Rôle |
|---|---|
| `-v, --verbose` | Mode verbeux (logs de debug) |
| `-q, --quiet` | Mode silencieux (résumé compact uniquement) |
| `-f, --format` | Format de sortie : `terminal` *(défaut)*, `json`, `html` |
| `-o, --output` | Chemin du fichier où enregistrer le rapport |
| `-t, --timeout` | Timeout par source TI en secondes *(défaut: 10)* |
| `--export` | Exporter les IOCs au format : `stix2`, `misp`, `csv` |
| `--export-file` | Chemin du fichier d'export d'IOCs |
| `--offline` | Mode hors-ligne (désactive tous les appels API externes) |

---

### 🛠️ Liste des 14 Commandes

#### 1. 🌐 `url` — Analyse d'URL
Analyse une URL suspecte via 8+ sources TI, scoring Machine Learning et suivi des redirections.

```bash
bt-knife url https://phishing-site.com
bt-knife url https://phishing-site.com --export stix2 --export-file iocs.json
bt-knife url https://phishing-site.com --no-ml --no-redirect
```

#### 2. 📁 `file` — Analyse de Fichier
Calcul des hashes (MD5, SHA1, SHA256, ssdeep), magic bytes, scan YARA (2 130+ règles), et analyse spécifique (exécutables PE, PDF, Office/Macros, ZIP).

```bash
bt-knife file malware.exe
bt-knife file document.pdf --no-upload
bt-knife file payload.doc -f html -o rapport.html
```

#### 3. 🌍 `ip` — Analyse d'Adresse IP
Géolocalisation, ASN, réputation (AbuseIPDB, Shodan, VirusTotal, OTX), détection Tor Exit Node et listes noires DNSBL.

```bash
bt-knife ip 185.143.223.1
bt-knife ip 8.8.8.8 --export csv
```

#### 4. 🏷️ `domain` — Analyse de Domaine
Inspection WHOIS, âge du domaine, enregistrements DNS, certificats SSL, et réputation TI.

```bash
bt-knife domain evil-phishing.com
bt-knife domain suspect.xyz --export misp
```

#### 5. 🔑 `hash` — Lookup de Hash
Recherche un hash MD5, SHA-1 ou SHA-256 dans les bases de malwares (VirusTotal, MalwareBazaar, Hybrid Analysis, MetaDefender, ThreatFox).

```bash
bt-knife hash 44d88612fea8a8f36de82e1278abb02f
bt-knife hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 -f json
```

#### 6. 📡 `pcap` — Analyse Réseau PCAP & IDS Snort
Parse une capture réseau, reconstitue les conversations (qui communique avec qui), applique les **47 518 règles IDS Snort/Suricata**, et auto-analyse les IOCs extraits.

```bash
bt-knife pcap capture.pcap
bt-knife pcap traffic.pcapng --no-auto-analyze
bt-knife pcap capture.pcap --max-iocs 50
```

#### 7. 📝 `log` — Analyse de Logs & Moteur Sigma
Extrait automatiquement les IOCs des logs (Apache, Syslog, Auth, Windows) et applique **3 693 règles Sigma** pour détecter les comportements malveillants.

```bash
bt-knife log /var/log/auth.log
bt-knife log access.log --extract-iocs
bt-knife log windows.log --max-iocs 100
```

#### 8. 📧 `email` — Analyse d'Adresse Email
Vérification des enregistrements MX, SPF, DKIM, DMARC, détection de domaines jetables, breaches connues (HIBP) et âge du domaine.

```bash
bt-knife email suspect@yopmail.com
bt-knife email target@company.com -f json
```

#### 9. 🔍 `cve` — Recherche de Vulnérabilités
Interrogation de NVD (NIST) et CIRCL pour obtenir le score CVSS v3.1, la matrice d'attaque, les CWEs, les produits affectés (CPE) et les exploits connus.

```bash
bt-knife cve CVE-2021-44228
bt-knife cve CVE-2024-3094 -f json
```

#### 10. 📦 `bulk` — Analyse en Masse
Analyse un fichier contenant une liste d'IOCs (un par ligne) avec **auto-détection du type** (IP, URL, Domaine, Hash).

```bash
bt-knife bulk iocs_liste.txt
bt-knife bulk iocs_liste.txt --max-iocs 50 -o resultats.json
```

#### 11. 🎯 `reconstruct` — Reconstitution d'Attaque MITRE ATT&CK
Corrèle les données PCAP, logs, alertes Snort et détections Sigma pour générer la timeline chronologique de l'attaque, identifier les acteurs et mapper le tout sur la matrice MITRE ATT&CK.

```bash
bt-knife reconstruct --pcap capture.pcap --log access.log
bt-knife reconstruct --pcap capture.pcap -f json -o timeline.json
```

#### 12. 🔌 `netmon` — Monitoring Réseau, Logins & Web
Monitore les connexions actives, l'historique des connexions (logins, SSH, Windows Event Logs 4624/4625/4648), l'historique web (Chrome, Firefox, Safari, Brave, Edge) avec analyse TI automatique des IPs.

```bash
# Connexions réseau actives (processus, PIDs, ports)
bt-knife netmon active

# Historique des logins et détection de brute force
bt-knife netmon history --days 30

# Historique de navigation web
bt-knife netmon web --browser all --days 7

# Scan complet + Analyse Threat Intel des IPs
bt-knife netmon full --analyze --max-ips 50
```

#### 13. 👁️ `watch` — Surveillance Continue
Surveille une liste de cibles à intervalles réguliers et alerte en cas de modification de la réputation ou des menaces.

```bash
bt-knife watch targets.txt --interval 3600
bt-knife watch targets.txt --interval 1800 --alert-email SOC@company.com
```

#### 14. 📊 `status` — État du Système
Affiche un tableau récapitulatif de l'état des 12 sources TI, des moteurs Rust/Python et de la configuration des clés API.

```bash
bt-knife status
```

---

## 🔗 Combiner les commandes

### Pipeline PCAP → IOCs → TI → Export

```bash
# 1. Analyser un PCAP et exporter les IOCs en STIX 2.1
python main.py pcap capture.pcap --export stix2 --export-file iocs.stix2.json

# 2. Analyser les IOCs extraits et exporter en CSV
python main.py pcap capture.pcap -f json -o pcap_report.json
```

### Pipeline Fichier → Hash → Sources TI

```bash
# L'analyse de fichier interroge automatiquement les sources avec le hash
python main.py file suspicious.exe -f json -o rapport.json
```

### Pipeline Logs → Sigma + IOCs → Sources TI

```bash
# Les logs sont analysés avec Sigma ET les IOCs extraits sont vérifiés contre les sources TI
python main.py log /var/log/auth.log -f json -o log_analysis.json
```

### Pipeline Bulk → Export MISP

```bash
# Analyse en masse + export
python main.py bulk iocs.txt -o rapport.json
# Puis exporter manuellement si nécessaire
```

### Pipeline Reconstitution — PCAP + Logs → Timeline MITRE ATT&CK

```bash
# Corrélation complète : PCAP (conversations + Snort) + Logs (IOCs + Sigma)
python main.py reconstruct --pcap capture.pcap --log access.log -f json -o attack_report.json
```

---

## 🌐 Sources de Threat Intelligence

| # | Source | URL | IP | Hash | Domaine | Clé requise |
|---|--------|-----|-----|------|---------|-------------|
| 1 | **VirusTotal** | ✅ | ✅ | ✅ | ✅ | ✅ |
| 2 | **URLScan.io** | ✅ | ❌ | ❌ | ✅ | ✅ |
| 3 | **AbuseIPDB** | ❌ | ✅ | ❌ | ❌ | ✅ |
| 4 | **Shodan** | ❌ | ✅ | ❌ | ❌ | ✅ |
| 5 | **OTX AlienVault** | ✅ | ✅ | ✅ | ✅ | ✅ |
| 6 | **ThreatFox** | ✅ | ✅ | ✅ | ❌ | ❌ |
| 7 | **PhishTank** | ✅ | ❌ | ❌ | ❌ | ❌ |
| 8 | **Google Safe Browsing** | ✅ | ❌ | ❌ | ❌ | ✅ |
| 9 | **Hybrid Analysis** | ✅ | ❌ | ✅ | ❌ | ✅ |
| 10 | **MetaDefender** | ❌ | ❌ | ✅ | ❌ | ✅ |
| 11 | **MalwareBazaar** | ❌ | ❌ | ✅ | ❌ | ❌ |
| 12 | **URLhaus** | ✅ | ❌ | ❌ | ❌ | ❌ |

> 💡 Sources **sans clé** (ThreatFox, URLhaus, MalwareBazaar, PhishTank) fonctionnent immédiatement après installation.

---

## 📏 Règles Sigma

bt-knife intègre un moteur Sigma natif avec **3 693 règles** téléchargées depuis [SigmaHQ](https://github.com/SigmaHQ/sigma). Le parser supporte les conditions booléennes complexes (AND/OR/NOT) via un évaluateur sécurisé.

### Sources

- **SigmaHQ** : Repository officiel — `https://github.com/SigmaHQ/sigma/`
- Couvre : Linux, Windows, Web, Cloud, macOS, Network, et plus

### Ajouter une règle personnalisée

Créez un fichier `.yml` dans `sigma_rules/` avec la structure Sigma standard :

```yaml
title: Ma Règle Custom
id: custom-001
level: high
description: Détection de quelque chose
detection:
  selection:
    - "pattern_a"
    - "pattern_b"
  condition: selection
tags:
  - attack.t1234
```

---

## 🛡️ Moteur Snort/Suricata IDS

bt-knife intègre un moteur IDS réseau avec **47 518 règles** [Emerging Threats Open](https://rules.emergingthreats.net/).

### Fonctionnement

- **Intégré dans l'analyse PCAP** : le scan IDS est automatique lors de `python main.py pcap`
- **Matching** : content (ASCII/hex), pcre (regex), ports source/destination, protocole, flags TCP
- **Déduplication** : un SID ne déclenche qu'une seule alerte par flux
- **Impact sur le score** : les alertes de priorité 1 augmentent automatiquement le score de risque

### Affichage

- Tableau d'alertes avec priorité (P1-P4), SID, message, source→destination
- Résumé par catégorie (classtype)
- Métriques : règles chargées, paquets scannés, alertes par priorité

> 💡 **Ajouter vos propres règles** : déposez des fichiers `.rules` au format Snort dans `snort_rules/`

---

## 🔬 Règles YARA

Le répertoire `rules/` contient **2 130+ règles YARA** (source : [YARA-Rules](https://github.com/Yara-Rules/rules)) organisées par catégorie. La compilation est robuste : chaque règle est compilée individuellement, les fichiers invalides sont automatiquement ignorés sans interrompre le scan.

---

## 🦀 Moteurs Rust Haute Performance

bt-knife intègre des moteurs de détection écrits en **Rust** (via [PyO3](https://pyo3.rs/) + [maturin](https://maturin.rs/)), offrant un gain de performance significatif tout en conservant un fallback Python transparent.

### Moteurs disponibles

| Moteur | Crate Rust | Technologie | Benchmark vs Python |
|--------|-----------|-------------|--------------------|
| **snort_rs** | `aho-corasick` + `regex` + `rayon` | Multi-pattern matching parallèle | ~1x load, **3-5x scan** |
| **sigma_rs** | `serde_yaml` + `regex` + `rayon` | Parsing YAML + matching parallèle | **🔥 21.3x plus rapide** |
| **yara_rs** | `yara-x` (VirusTotal) | Scanner YARA natif Rust | Compilation WASM |

### Architecture hybride

Chaque module Python détecte automatiquement la présence du backend Rust :

```python
# Fallback automatique — aucune configuration requise
try:
    import sigma_rs as _sigma_rust
    _USE_RUST_SIGMA = True  # 21x plus rapide
except ImportError:
    _sigma_rust = None
    _USE_RUST_SIGMA = False  # Python pur en fallback
```

### Installation des moteurs Rust

```bash
# Prérequis : Rust 1.70+ et maturin
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
pip install maturin

# Compiler et installer les moteurs
cd engines/snort_rs && maturin develop --release && cd ../..
cd engines/sigma_rs && maturin develop --release && cd ../..
cd engines/yara_rs && maturin develop --release && cd ../..
```

> 💡 **Sans Rust ?** bt-knife fonctionne parfaitement en Python pur. Les moteurs Rust sont un **accélérateur optionnel**.

---

## 📊 Calcul du Score de Risque

bt-knife utilise un système de scoring composite sur une échelle **0.0 → 1.0** à deux niveaux.

### Score par IP (ip_analyzer)

Chaque IP externe est évaluée par :

| Source | Méthode |
|--------|--------|
| **AbuseIPDB** | Confidence score + nombre de reports |
| **Shodan** | Ports ouverts, vulnérabilités |
| **OTX AlienVault** | Pulses associées |
| **ThreatFox** | IOCs associés |
| **DNSBL** | Vérification contre les listes noires DNS |
| **Tor Exit Nodes** | Détection nœud de sortie Tor |

**Calcul du score IP :**

```
score = nombre_sources_positives / nombre_sources_vérifiées
si nœud_tor    → score = max(score, 0.50)
si DNSBL listé → score = max(score, 0.30 × nombre_listes)
score = min(score, 1.0)
```

### Score global NetMon (netmon_analyzer)

Le score global agrège 4 catégories de risque :

| Catégorie | Points |
|-----------|--------|
| **Connexions actives** — process suspect, ports dangereux | CRITICAL +0.30, HIGH +0.15 |
| **Historique** — brute force SSH, login anormal | HIGH +0.20, MEDIUM +0.10 |
| **Web** — URLs suspectes (crack, hack, exploit...) | +0.05 par URL (max 0.20) |
| **Analyse TI** — IPs à risque détectées | MALICIOUS +0.25, HIGH_RISK +0.15, SUSPICIOUS +0.05 |

**Classification finale :**

| Score | Niveau | Emoji |
|-------|--------|-------|
| ≥ 0.80 | `MALICIOUS` | 🔴 |
| ≥ 0.50 | `HIGH_RISK` | 🟠 |
| ≥ 0.25 | `SUSPICIOUS` | ⚠️ |
| < 0.25 | `CLEAN` | ✅ |

---

## 🖥️ Support Multi-OS

bt-knife fonctionne sur **macOS**, **Linux** et **Windows** avec adaptation automatique :

| Fonctionnalité | macOS | Linux | Windows |
|---------------|-------|-------|--------|
| Connexions actives | `psutil` / `lsof` | `psutil` / `ss` | `psutil` / `netstat -ano` |
| Historique logins | `last` + unified log | `last` + `/var/log/auth.log` | `wevtutil` (Event IDs 4624/4625/4648) |
| Historique web | Chrome, Firefox, Safari, Brave | Chrome, Firefox, Brave | Chrome, Firefox, Brave, **Edge** |
| Détection brute force | Journal SSH macOS | `/var/log/auth.log` | Event ID 4625 (login failed) |

> 💡 Sur Windows, l'analyse Event Log détecte automatiquement les **Event IDs de sécurité** :
> - **4624** : Login réussi
> - **4625** : Login échoué (brute force)
> - **4648** : Login RunAs (élévation de privilèges)
> - **4634** : Logoff
> - **4672** : Privilèges spéciaux

---

## 🤖 ML Engine

bt-knife utilise un modèle **LightGBM** entraîné sur 25 features pour le scoring de phishing/malware des URLs :

- Longueur URL, nombre de sous-domaines, caractères spéciaux
- Âge du domaine, entropie du hostname
- Présence de termes suspects (login, secure, bank, etc.)
- Résultats des sources TI (détections, scores)

**Seuil de décision calibré** : `0.4569` (calibration isotonique)

---

## 📤 Export IOC

```bash
# STIX 2.1 (standard OASIS)
python main.py url https://evil.com --export stix2

# MISP (JSON compatible avec les instances MISP)
python main.py ip 1.2.3.4 --export misp --export-file misp_event.json

# CSV (tableur)
python main.py domain evil.com --export csv --export-file rapport.csv
```

---

## 🧪 Tests

```bash
# Installer les dépendances de test
pip install -e ".[dev]"

# Lancer tous les tests
python -m pytest tests/ -v

# Résultat attendu :
# 90 passed (≈55s)
```

**3 suites de tests — 105 tests au total :**

| Suite | Tests | Couverture |
|---|---|---|
| `test_core.py` | 29 | RateLimiter, ResponseCache, SourceResult, SigmaEngine, Utils, Sources |
| `test_modules.py` | 51 | Email (mock API), CVE (mock NVD/CIRCL), IOC Exporter, BaseSource, CLI, Utils avancés |
| `test_modules.py` (Snort) | 10 | Parsing règles, content matching, port/protocol filter, pcre, nocase, chargement Emerging Threats |

---

## 🗺️ Roadmap

### ✅ Réalisé

- [x] **Support Multi-OS** — Windows (Event Log, netstat, Edge), macOS, Linux
- [x] **Moteurs Rust** — snort_rs (Aho-Corasick), sigma_rs (21x faster), yara_rs (yara-x)
- [x] **Monitoring Réseau** — Connexions actives, historique logins/SSH, historique web
- [x] **Analyse TI automatique** — Scoring IP avec AbuseIPDB, Shodan, DNSBL, Tor
- [x] **Reconstitution d'attaque** — Corrélation multi-source MITRE ATT&CK

### Prochaines étapes

- [ ] **Dashboard web** — Interface Streamlit/Gradio pour visualiser les résultats
- [ ] **Dockerisation** — Image Docker prête à l'emploi (libpcap, yara, ssdeep)
- [ ] **Plugin MISP** — Push/pull automatique vers une instance MISP
- [ ] **API REST** — Exposer bt-knife en tant que service HTTP
- [ ] **Enrichissement WHOIS** — Extraction complète des registrants
- [ ] **Module DNS passif** — Historique des résolutions DNS
- [ ] **Analyse d'images** — Détection de captures d'écran de phishing (OCR + ML)
- [ ] **Intégration SOAR** — Playbooks TheHive/Cortex

---

## 📝 Licence

MIT License — voir [LICENSE](LICENSE) pour les détails.

---

<div align="center">

**Fait avec 🛡️ pour les Blue Teamers**

*bt-knife — Parce que la meilleure défense commence par une bonne analyse.*

</div>
