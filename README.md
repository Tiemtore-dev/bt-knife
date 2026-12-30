<div align="center">

**🇬🇧 English** | [🇫🇷 Français](README.fr.md)

# Donzark

**Local-first Blue Team SOC Platform — Threat Intelligence · YARA · Snort/Suricata · Sigma · Behavioral UEBA/RBA**

[![Release](https://img.shields.io/badge/release-v2.0.0-EF4444.svg)](https://github.com/Tiemtore-dev/bt-knife/releases)
[![CI](https://github.com/Tiemtore-dev/bt-knife/actions/workflows/ci.yml/badge.svg)](https://github.com/Tiemtore-dev/bt-knife/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10--3.12%2B-3776AB.svg)](https://www.python.org/)
[![Rust](https://img.shields.io/badge/Rust-8%20Crates%20%287%20PyO3%29-DEA584.svg)](#2-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-2DD4BF.svg)](LICENSE)
[![Sigma Rules](https://img.shields.io/badge/Sigma-4%2C947%20rules-7C3AED.svg)](#1-platform-capabilities)
[![YARA Rules](https://img.shields.io/badge/YARA-5%2C030%20rules-6366F1.svg)](#1-platform-capabilities)
[![Snort Rules](https://img.shields.io/badge/Snort%20IDS-84%2C622%20rules-E11D48.svg)](#1-platform-capabilities)

![Donzark hero banner — Hybrid Sigma + UEBA / RBA Threat Platform](docs/assets/hero.png)

*A unified local-first SOC investigation and threat detection platform combining **12 Threat Intelligence sources**, **YARA**, **Snort/Suricata IDS**, **STIX 2.1/MISP export**, **7 native Rust PyO3 engines** (+ shared `log_common` crate), and a **strictly per-entity UEBA + RBA behavioral engine** correlated with structured Sigma rules — exposed through a CLI, a hardened FastAPI REST API, and a React/TypeScript web console.*

> **Naming note:** *Donzark v2.0.0 (formerly **`bt-knife`***)* — API payloads report `"tool": "donzark"`, `DONZARK_*` environment variables are preferred (with `BT_KNIFE_*` fallback), and technical directory paths stay compatible.

</div>

---

## Table of Contents

- [Quick Start](#quick-start)
- [1. Platform Capabilities](#1-platform-capabilities)
- [2. Architecture](#2-architecture)
- [3. Installation & Cross-Platform Build](#3-installation--cross-platform-build)
- [4. Usage (CLI, REST API & Standalone UEBA)](#4-usage-cli-rest-api--standalone-ueba)
- [5. Behavioral Engine & Verified Benchmarks](#5-behavioral-engine--verified-benchmarks)
- [6. Security & Honest Limitations](#6-security--honest-limitations)
- [7. Roadmap](#7-roadmap)
- [8. Contributing, Disclaimer & License](#8-contributing-disclaimer--license)
- [9. References](#9-references)

---

## Quick Start

```bash
git clone https://github.com/Tiemtore-dev/bt-knife.git && cd bt-knife/bt-knife
pip install -e ".[full]" && cp .env.example .env
python main.py update-rules                    # Sync Sigma, YARA & Snort/Suricata rule packs
python main.py status                          # Verify TI keys, engines & cache
python main.py log /var/log/nginx/access.log   # First local scan with Sigma + IOC extraction
```

To launch the **full Web UI + FastAPI REST API** (`http://127.0.0.1:8000/`):

```bash
cd ../bt-knife-web && npm ci && npm run build
cd ../bt-knife && python main.py serve
```

> **Prerequisites:** Python **3.10+** (validated locally on 3.12/3.14), Node.js **18+** (for the React Web UI), and optionally **Rust/Cargo + `maturin`** (to rebuild the native PyO3 engines). Works on **macOS, Linux, and Windows**.

---

## 1. Platform Capabilities

| Pillar | What it does | Engine / Sources |
|---|---|---|
| **Threat Intelligence (IOC)** | Enrich **IPs, Domains, Hashes (MD5/SHA-1/SHA-256/SHA-512), CVEs**, and bulk indicator lists with rate limiting, exponential backoff, and SQLite/RAM cache | 12 TI sources: VirusTotal, AbuseIPDB, OTX AlienVault, URLScan.io, ThreatFox, PhishTank, Google Safe Browsing, Hybrid Analysis, MetaDefender, MalwareBazaar, URLhaus, Shodan + NVD/CIRCL |
| **Files & Malware Triage** | Static inspection for PE, PDF, Office, and ZIP files, entropy calculation, hashes, `ssdeep` fuzzy hashing | **5,030 active YARA rules** (`yara_rs` / `yara-python`, 14 skipped) |
| **Network & PCAP IDS** | Parse PCAP/PCAPNG captures, reconstruct conversations, extract DNS/HTTP/IOCs, auto-enrich IPs & domains via TI | **84,622 active Snort/Suricata rules** synced via `update-rules` (`snort_rs` Rust engine) |
| **Logs & Structured Sigma** | High-speed `mmap` log scanning (`log_analyzer_rs`) across SSH/PAM, Apache/Nginx, Syslog, and Windows/Sysmon EVTX/JSON | **4,947 loaded Sigma rules** (out of 5,043 YAML files) with **strict `logsource` filtering** (`sigma_rs` Rust engine) |
| **Behavioral UEBA + RBA** | One independent statistical/ML model **per user** and **per host** (bayesian shrinkage, pairs, Markov, LedoitWolf Mahalanobis, LOF, CUSUM), soft conformal weighting & decaying RBA fused with Sigma | `behavioral_engine/` integrated via `modules/behavioral_analyzer.py` + `POST /api/v1/analyze/behavioral` |
| **Network Monitoring** | Active TCP/UDP connections (`NetMon`), login/web history, and continuous `Watch` monitoring (IPs & domains) | `netmon_analyzer.py`, `watch_mode.py` |
| **Export & Reporting** | Standardized sharing and analyst reports | **STIX 2.1, MISP, CSV, JSON, HTML** (`ioc_export_rs`, `core/reporter.py`) |

### Web Dashboard

![bt-knife Web Dashboard](docs/dashboard.png)

> *Note: screenshot captured prior to adding the **Behavioral (UEBA)** sidebar route (now live in `bt-knife-web/src/App.tsx`).*

---

## 2. Architecture

```mermaid
flowchart LR
    A["Ingestion<br/>IP / Domain / Hash / CVE<br/>File / PCAP / EVTX / Logs"] --> B["Known Threats<br/>sigma_rs (4,947 rules)<br/>snort_rs · yara_rs · 12 TI"]
    A --> C["Per-Entity UEBA<br/>1 model / user · 1 / host<br/>Channel A (endpoint) · B (email)"]
    B --> D["Corroboration & RBA<br/>Decaying cumulative risk<br/>corroborated / unknown / known"]
    C --> D
    D --> E["Interfaces<br/>CLI · FastAPI REST API<br/>React 19 Web UI · STIX / MISP"]
```

### Repository Layout

```text
bt-knife/
├── .github/workflows/ci.yml        # Import check, CLI smoke check & optional integration job
├── bt-knife/                       # Core Python package + FastAPI REST API + 8 Rust crates
│   ├── main.py                     # CLI entry point (donzark)
│   ├── config.py                   # Environment / .env configuration loader
│   ├── Cargo.toml                  # Rust workspace (7 PyO3 engines + shared log_common)
│   ├── api/                        # REST API v1 (/api/v1/*), HMAC token/cookie auth, strict CSP
│   │   ├── app.py                  # FastAPI app + serves bt-knife-web/dist SPA
│   │   ├── schemas.py              # Pydantic v2 contracts
│   │   ├── security.py             # Auth, CORS/Origin, TrustedHost, sensitive-path blocking
│   │   ├── state.py                # EngineRegistry, SQLite ScanHistoryStore, Watch/Job managers
│   │   └── routers/                # system, analyze, files, behavioral, monitoring
│   ├── core/                       # logger.py, reporter.py (terminal/JSON/HTML), utils.py
│   ├── engines/                    # 8 Rust crates: sigma_rs, snort_rs, yara_rs, log_analyzer_rs,
│   │                               #   ioc_export_rs, cache_rs, utils_rs, log_common
│   ├── modules/                    # ip, domain, hash, cve, file, pcap, log, netmon, watch,
│   │                               #   sigma_engine, snort_engine, ioc_exporter, cache_manager,
│   │                               #   behavioral_analyzer.py
│   ├── sources/                    # 12 Threat Intelligence connectors + rate limiter / retry / cache
│   ├── scripts/update_rules.py     # Safe GitHub/HTTPS rule sync (Sigma, YARA, Snort/Suricata)
│   ├── sigma_rules/                # 5,043 Sigma YAML files (4,947 loaded with logsource filter)
│   ├── rules/                      # 5,044 YARA files (5,030 loaded, 14 skipped)
│   ├── snort_rules/                # Synced locally via `update-rules` (84,622 rules; gitignored)
│   └── README.md                   # Short pointer to this root README
├── bt-knife-web/                   # React 19 / TypeScript 5.8 / Vite 6 / Tailwind v4 Web UI
├── behavioral_engine/              # UEBA + RBA engine, multi-format parser, benchmarks & JSON results
│   ├── parseur.py                  # Syslog/SSH/PAM, Apache, Windows/Sysmon JSON, LANL, CSV, KV + HMAC
│   ├── baseline_engine.py          # Phase 1: per-entity Bayesian profile, pairs, Markov, CUSUM
│   ├── ml_engine.py                # Phase 2: per-entity ML (LedoitWolf, LOF, IForest, OCSVM, hybrid log1p)
│   ├── conformal_rba.py            # Soft conformal weighting & cumulative decaying RBA + SOC metrics
│   ├── cli.py                      # Standalone CLI (baseline | ml | Sigma JSONL correlation)
│   ├── download_datasets.py        # Reproducible downloader (HTTPS, SHA-256, anti zip-slip)
│   ├── benchmark*.py               # Isolated benchmarks: CERT r4.2, SEA, ADFA-LD, OpenStack, AWSCTD, BGL, Hadoop, OTRF
│   ├── results_*.json              # Verifiable raw experiment outputs
│   └── RAPPORT_MODELES.md          # Full research report & ablation log (FR)
└── docs/                           # API_AND_WEB.md, assets/hero*.png, logo, benchmarks chart
```

> **Note on nesting:** The repository root separates the core Python/Rust package (`bt-knife/`), the React frontend (`bt-knife-web/`), the behavioral engine (`behavioral_engine/`), and documentation (`docs/`). All `python` and `cargo` commands run inside `bt-knife/`. Downloaded Snort packs under `bt-knife/snort_rules/*/` and heavy benchmark datasets under `behavioral_engine/data/` are excluded via `.gitignore`.

---

## 3. Installation & Cross-Platform Build

### Prerequisites
- **Python 3.10+** (CI matrix tests 3.10, 3.11, and 3.12; local development also validated on 3.14)
- **Node.js 18+ & npm** (for `bt-knife-web`)
- **Rust toolchain (`cargo`)** *(optional — needed only to compile the native PyO3 crates)*
- **Windows:** install Microsoft C++ Build Tools before compiling Rust crates or `yara-python`. Optional dependencies (`scapy`, `yara-python`, `pefile`, `pymupdf`, `oletools`, `python-magic`, `ssdeep`) can be installed via `pip install -e ".[full]"`.

### Rebuilding `sigma_rs` (portable across Python versions)

**macOS / Linux:**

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

**Windows (PowerShell) or universal alternative via `maturin`:**

```powershell
cd bt-knife\engines\sigma_rs
pip install maturin
maturin develop --release
```

---

## 4. Usage (CLI, REST API & Standalone UEBA)

### 4.1 Core CLI

Global options (placed before the subcommand): `-v/--verbose`, `-q/--quiet`, `-f/--format {terminal,json,html}`, `-o/--output <file>`, `-t/--timeout <sec>` (default `10`), `--export {stix2,misp,csv}`, `--export-file <file>`, `--offline`.

| Command | Purpose | Example |
|---|---|---|
| `status` | Show TI sources, API keys & cache status | `python main.py status` |
| `ip` | Enrich an IPv4 address (GeoIP, ASN, DNSBL, Tor, TI) | `python main.py ip 185.143.223.1 -f html -o ip.html` |
| `domain` | Analyze a domain (DNS, WHOIS, SPF/DKIM/DMARC, crt.sh, TI) | `python main.py domain example.com --export stix2` |
| `hash` | Lookup MD5 / SHA-1 / SHA-256 / SHA-512 hash across TI | `python main.py hash 44d88612fea8a8f36de82e1278abb02f` |
| `cve` | Lookup CVE details (NVD + CIRCL, CVSS, CPE/CWE) | `python main.py cve CVE-2021-44228` |
| `file` | Static triage + hashes + entropy + YARA scan | `python main.py file sample.bin --no-upload -f json` |
| `pcap` | Parse PCAP/PCAPNG, Snort IDS & optional TI enrichment | `python main.py pcap capture.pcap --auto-analyze` |
| `log` | Extract IOCs (`log_analyzer_rs`) + Sigma scan (`.log`, `.evtx`) | `python main.py log /var/log/nginx/access.log` |
| `bulk` | Batch enrich IPs, domains & hashes from a text file | `python main.py bulk iocs.txt --max-iocs 50` |
| `watch` | Continuously monitor IPs & domains at a fixed interval | `python main.py watch targets.txt --interval 3600` |
| `netmon` | Local active TCP/UDP, login/SSH & browser history | `python main.py netmon full --analyze --days 7` |
| `update-rules` | Sync Sigma, YARA & Snort/Suricata detection rules | `python main.py update-rules` |
| `serve` | Launch FastAPI REST API + React Web UI | `python main.py serve --host 127.0.0.1 --port 8000` |

> Offline local scan example: `python main.py --offline log /var/log/auth.log` (zero external network calls). Note: `--export` / `--export-file` are currently handled by `ip` and `domain` on the CLI; use the Web UI or `POST /api/v1/export` to export any result type.

### 4.2 FastAPI REST API & Behavioral Endpoints

OpenAPI interactive docs: `http://127.0.0.1:8000/docs`. The local API token is generated in `bt-knife/.donzark-api.token` (`0600`).

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/analyze/{ip,domain,hash,cve,bulk}` | Threat Intelligence enrichment |
| `POST` | `/api/v1/utils/extract-iocs` | Local IOC & Base64 extraction (`utils_rs`) |
| `POST` | `/api/v1/analyze/{file,pcap,log}` (+ `/local`) | YARA, Snort IDS, and Sigma scanning |
| `POST` | `/api/v1/analyze/behavioral` (+ `/local`) | Per-entity UEBA + RBA + `sigma_rs` corroboration |
| `POST` | `/api/v1/netmon` · `GET/POST/DELETE /api/v1/watch/tasks` | Live connections & continuous monitoring |
| `POST` | `/api/v1/export` | Export STIX 2.1, MISP, CSV, JSON, HTML |

Example call:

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

See [docs/API_AND_WEB.md](docs/API_AND_WEB.md) for full endpoint documentation.

### 4.3 Standalone Behavioral Engine CLI

```bash
cd behavioral_engine
export BTK_PSEUDO_KEY="local-secret-key"   # Optional: HMAC-SHA256 pseudonymization

# Phase 1: per-entity statistical baseline
python3 cli.py /var/log/auth.log --mode baseline --jours 30 --annee 2026 --out out_base

# Phase 2: per-entity ML (hybrid log1p consensus) + Sigma JSONL hits
python3 cli.py /var/log/auth.log --mode ml --ml-method hybrid --jours 30 --annee 2026 \
  --sigma-hits sigma_alerts.jsonl --out out_coupled
```

To add a new log format, implement `_parse_<format>(self, line)` in `behavioral_engine/parseur.py` returning `{ts, user, host, src_ip, action, outcome, process, ...}`.

### 4.4 Sanity Checks

```bash
# Verify CLI & Rust engine build
cd bt-knife && python main.py -h && python main.py status
cargo clippy -p sigma_rs --all-targets -- -D warnings
cargo test -p sigma_rs --lib
```

---

## 5. Behavioral Engine & Verified Benchmarks

<table>
  <tr>
    <td width="190" align="center">
      <img src="docs/assets/ueba-chameleon.png" width="168" alt="Donzark UEBA chameleon emblem — exposing camouflaged threats" />
    </td>
    <td>
      <strong>Exposing threats camouflaged inside normal behavior.</strong><br/>
      Every model is evaluated under a strict protocol: <strong>zero cross-dataset mixing</strong>, <strong>one independent model per <code>user:&lt;id&gt;</code> and <code>host:&lt;id&gt;</code></strong>, <strong>random baseline always reported</strong>, <strong>global <code>IsolationForest</code> counter-baseline</strong>, <strong>exact event-level ground-truth days</strong> on CERT r4.2 (<code>answers/r4.2-{1,2,3}/*.csv</code>), and <strong>real SOC metrics</strong> (<code>PR-AUC</code>, <code>Precision@K/day</code>, <code>Insider Recall@K/day</code>, and <code>MTTD5</code> — the <strong>median number of days</strong> until an insider enters the daily Top-5 alert queue, where <strong><code>0.0 d</code> means detected on day 1 of the attack</strong>).
    </td>
  </tr>
</table>

![Donzark verified benchmarks overview](docs/benchmarks_overview.png)

### Headline Result — Coupling `Sigma + RBA` on CERT r4.2 (`4.34M` real events, `1,000` users, `541` days)

| SOC Regime | System | ROC-AUC | **PR-AUC** | P@5/d | Ins@5/d | Ins@10/d | MTTD5 (median) |
|---|---|---:|---:|---:|---:|---:|---:|
| **R1 — Zero-day (0% Sigma)** | Sigma only | 0.506 | 0.0023 | 0.26% | 6.9% | 15.3% | 15.0 d |
| | **Coupled Sigma + RBA** | **0.848** | **0.1139** | **8.07%** | **70.8%** | **77.8%** | **0.0 d (day 1)** |
| **R2 — Mixed SOC (40% Sigma, 1% FP/d)** | Sigma only | 0.691 | 0.0355 | 5.61% | 72.2% | 83.3% | 4.5 d |
| | Behavioral only (RBA) | 0.848 | 0.1139 | 8.07% | 70.8% | 77.8% | 0.0 d |
| | **Coupled Sigma + RBA** | **0.946** | **0.2836** | **12.15%** | **88.9%** | **93.1%** | **0.0 d (day 1)** |
| **R3 — Noisy Sigma (40% Sigma, 5% FP/d)** | Sigma only | 0.671 | 0.0092 | 1.52% | 29.2% | 51.4% | 12.0 d |
| | **Coupled Sigma + RBA** | **0.881** | **0.1561** | **7.54%** | **84.7%** | **88.9%** | **1.0 d** |

> In **mixed regime R2**, coupling **Sigma + RBA** multiplies **PR-AUC by ×8.0** vs Sigma alone (`0.2836` vs `0.0355`) and **×2.5** vs Behavioral alone, catching **93.1% of insiders within a 10-alerts/day budget** (note: `http.csv` 14.5 GB was excluded due to local disk constraints).

<details>
<summary><b>📊 Detailed Ablation, Multi-Dataset Results, <code>sigma_rs</code> Audit & Literature Comparison</b></summary>

#### A. CERT r4.2 Per-Entity Ablation (`245,292` user-days, `train_days = 120`, 0 incidents before day 160)

| Method | `AUC_obs` | **`PR-AUC`** | `TPR@1%` | `TPR@5%` | `P@5/d` | `Ins@5/d` | `Ins@10/d` | `MTTD5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Random baseline | 0.508 | 0.0023 | 0.9% | 5.2% | 0.21% | 5.6% | 8.3% | 22.5 d |
| Global `IsolationForest` (no entity ID) | 0.841 | 0.0129 | 9.2% | 22.0% | 1.83% | 29.2% | 40.3% | 0.0 d |
| Discrete Conformal p-value (Fisher) | 0.898 | 0.0148 | 7.2% | 40.5% | 1.68% | 31.9% | 55.6% | 0.0 d |
| `MULTI-CHANNEL MAX(A,B)` (100% fit) | **0.930** | 0.1088 | 34.8% | **58.2%** | 7.96% | **73.6%** | **87.5%** | **0.0 d** |
| **Continuous RBA (`γ=0.50`)** | 0.842 | 0.1144 | **36.8%** | 56.0% | **8.07%** | 70.8% | 77.8% | **0.0 d** |
| **Soft-conformal RBA (`γ=0.60`)** | 0.872 | **0.1175** | 34.0% | 52.3% | 7.65% | 72.2% | 77.8% | **0.0 d** |

*(On the pure endpoint channel `logon+device+file`, Channel A reaches **`AUC_ldf = 0.969`**.)*

#### B. Key Engineering Fixes Identified via Error Analysis

1. **Separated `user` vs `host` normalization** (Markov restricted to `user`): eliminated shared-host drowning on our synthetic enterprise simulator **`monde_v2`** (recall **25% → 89.3%**).
2. **Smoothed ±1 h time buckets + `0.50·mean(top4) + 0.50·max(z)`**: `monde_v2` (100-user groups @ 2 FP/d) **89.3% → 100%** (`AUC 0.972`).
3. **Positive-only excesses (`z+`) + unseen bonus + CUSUM**: stopped penalizing quiet users on sparse days.
4. **Dropped per-user `IForest` from `hybrid` + `log1p` consensus fusion** (`Base + Mahalanobis + LOF + CUSUM`): CERT 3-src `AUC 0.968`, unseen `monde_v2` test seeds `300–302` **84.5% @ 0.2 FP/d**.
5. **Multi-channel split** (Channel A endpoint vs Channel B noisy `email.csv` 2.63M rows): CERT 4-src `TPR@5%` **46.2% → 58.2%**.
6. **Soft conformal weighting** `score × (1 - p_conf)`: resolved discrete `1/(1+n_cal)` tie-breaking collapse (`PR-AUC 0.0148 → 0.1175`, **×9.1** vs global `IForest`).
7. **Critical `sigma_rs` fix**: `logsource` was parsed then ignored during rule compilation; fixed with strict `logsource` indexing + structured JSON field matching in `bt-knife/engines/sigma_rs/src/lib.rs`.

#### C. Other Isolated Real Datasets

| Dataset | Best Baseline | `IsolationForest` | `Mahalanobis` | **`HYBRID log1p`** | Random |
|---|---|---|---|---|---|
| **OpenStack** (cloud/VM) | Markov: **1.000** | 0.633 | 0.990 | **1.000 (`100% @1%`)** | 0.495 |
| **AWSCTD** (malware API) | Markov: 0.892 | 0.600 | **0.996 (`98.2% @1%`)** | **0.985 (`80% @1%`)** | 0.491 |
| **BGL** (Blue Gene/L) | OOV: **0.993** | 0.760 | 0.931 | 0.913 | 0.511 |
| **SEA / Schonlau** (Unix) | Naive Bayes: 0.941 | 0.622 | — | **0.944 (`46.3% @1%`)** | 0.517 |
| **ADFA-LD** (syscalls) | Markov: **0.656** | 0.555 | 0.640 | 0.641 | 0.503 |
| **Hadoop** (`train = 17`) | Unigram: 0.549 | 0.581 | **0.584** | 0.570 | 0.516 |

#### D. `sigma_rs` Audit on Real OTRF Windows/Sysmon & Loghub Traces (`3,684` rules loaded)

| Trace | Before (no `logsource`, 200 lines) | After (fixed `logsource` + JSON, full file) |
|---|---|---|
| `mimikatz` (`6,026` events) | `5,307` hits (`26.5`/line) | **`36` hits (`0.006`/ev, `98 ms`)** |
| `ntdsutil` (`11,184` events) | `3,406` hits (`17.0`/line) | **`255` hits (`0.023`/ev, `239 ms`)** |
| `dcsync` (`869` events) | `5,505` hits (`27.5`/line) | **`0` false positives (`137 ms`)** |
| `psremoting` (`4,284` events) | massive noise | **`220` hits (`0.051`/ev, `140 ms`)** |
| `sharpwmi` (`2,343` events) | massive noise | **`4` hits (`0.002`/ev, `163 ms`)** |
| `OpenSSH_2k` / `Linux_2k` / `Apache_2k` | — | **`1,257` / `490` / `0` hits (`21–39 ms`)** |

#### E. Context vs Published Unsupervised & Supervised Literature (CERT r4.2)

| Model Family | Paradigm | Uses `http.csv`? | ROC-AUC | Notes |
|---|---|---|---:|---|
| Global `IsolationForest` *(counter-baseline)* | Unsupervised global | No | `0.841` | `PR-AUC 0.0129` (×9 lower than RBA) |
| Flat OCSVM / HMM *(literature)* | Unsupervised | Varies | `0.83–0.89` | Outperformed by per-entity multi-channel |
| Autoencoder + IF *(literature)* | Unsupervised | Yes | `0.887–0.903` | Outperformed without `http.csv` |
| **Our `MULTI-CHANNEL MAX(A,B)`** | **Unsupervised / entity** | **No** | **`0.930`** | **`PR-AUC 0.1088` · `87.5%` Ins@10/d · explainable** |
| **Our Channel A (endpoint only)** | **Unsupervised / entity** | **No** | **`0.969`** | Across 322 `logon/device/file` days |
| Transformer Encoder *(e.g. UBS, arXiv 2025/26)* | Unsupervised seq. | Yes | `~0.950` | Heavier; needs long training sequences |
| GNN + Bi-LSTM *(literature)* | Unsupervised graph | Yes | `0.95–0.98` | Captures multi-hop paths (roadmap item) |
| XGBoost / CatBoost *(literature)* | **Supervised** | Yes | `>0.99` | Not comparable: requires labeled attacks |

</details>

*(Raw JSON outputs are committed in `behavioral_engine/results_*.json`; heavy datasets under `behavioral_engine/data/` are excluded via `.gitignore`.)*

---

## 6. Security & Honest Limitations

### Security Controls
- **Hardened local API:** `0600` token / HMAC `HttpOnly; SameSite=Strict` session cookie, `TrustedHostMiddleware`, strict CORS/Origin check, CSP `script-src 'self'`, bounded streaming uploads (`413`), Pydantic v2 validation (`422`), sensitive-path blocking (`.env`, `.pem`, `.ssh`, `/etc/passwd`, etc.).
- **Behavioral engine:** zero `pickle`, `eval`, `exec`, `yaml.load`, or `subprocess`; bounded atomic JSON `0600` saves; CWE-1236 CSV neutralization; optional HMAC-SHA256 pseudonymization (`BTK_PSEUDO_KEY`); HTTPS / SHA-256 / zip-slip / symlink checks in `download_datasets.py`.
- **`sigma_rs`:** linear-time Rust `regex` crate (ReDoS-resistant) and strict `logsource` filtering.

### Known Limitations
- **Daily granularity** on the main behavioral profile (strong for insider threats, slow drift & account takeover; pair with an hourly window for fast intrusions).
- **No multi-hop graph** (`user ↔ host ↔ src_ip`) and no `http.csv` channel (`14.5 GB` on CERT r4.2) yet.
- **Analyst feedback required** (`confirm_day`) for legitimate role changes; otherwise they remain flagged as drift.
- **Snort alert rendering:** `snort_engine.py` returns `"src"` / `"dst"` strings without `occurrences`, while `PcapPage.tsx` and `core/reporter.py` still read `src_ip`/`dst_ip`/`occurrences`.
- **CLI `--export` scope:** `--export` / `--export-file` are currently wired only on `ip` and `domain`.

---

## 7. Roadmap

- [x] **Brand identity v2:** **Donzark** wolf logo (`docs/assets/donzark-logo.png`, favicon), UEBA chameleon emblem (`docs/assets/ueba-chameleon.png`), and harmonized midnight-navy / crimson / teal hero banners.
- [x] **Streamlined surface:** removed legacy Kill Chain (`attack_reconstructor`), email analyzer, and standalone URL analyzer; kept focused IP/domain/hash/CVE enrichment, bulk & IOC extraction, file/PCAP/log scanning, and behavioral UEBA/RBA.
- [ ] **Repository flattening (v2):** rename GitHub repo / Python package to `donzark` and remove `bt-knife/bt-knife/` nesting (`core/`, `web/`, `behavioral_engine/`).
- [ ] **Refresh `docs/dashboard.png`** showing the live **Behavioral (UEBA)** sidebar route.
- [ ] **Behavioral engine:** multi-hop entity graph (`user ↔ host ↔ src_ip`), hourly detection window, optional `http.csv` channel.
- [ ] **Fix Snort alert keys** in `PcapPage.tsx` and `core/reporter.py`.

---

## 8. Contributing, Disclaimer & License

- **Contributing:** PRs and issues are welcome on [GitHub](https://github.com/Tiemtore-dev/bt-knife/issues). Please run `pytest` and `npm run build` before submitting changes, and never commit `.env` files, API keys, or datasets.
- **Defensive-use disclaimer:** This platform is designed exclusively for **authorized defensive security, SOC triage, incident response, and academic research**. Only analyze systems, logs, and network captures you own or have explicit permission to inspect.
- **License:** Distributed under the [MIT License](LICENSE).

---

## 9. References

- [behavioral_engine/RAPPORT_MODELES.md](behavioral_engine/RAPPORT_MODELES.md) — full ablation tables and research log (FR)
- [docs/API_AND_WEB.md](docs/API_AND_WEB.md) — REST API and Web UI architecture
- CMU SEI *CERT Insider Threat Test Dataset r4.2* · Schonlau et al. (2001) · Maxion & Townsend (DSN 2002) · Page (1954, CUSUM) · Vovk et al. (Conformal Prediction) · `SigmaHQ/sigma` · `Yara-Rules/rules` · `OTRF/Security-Datasets` · `logpai/loghub` · `ait-aecid/anomaly-detection-log-datasets`
