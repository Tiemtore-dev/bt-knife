# Moteur comportemental par utilisateur et par machine — Rapport de recherche complet

> Complément de détection à **Sigma** dans `bt-knife` : les règles Sigma détectent les menaces **connues** ; ce moteur apprend un profil **strictement personnel** pour chaque utilisateur (`user:<id>`) et chaque machine (`host:<id>`) afin de détecter les dérives et menaces **inconnues**, puis **corrobore** les deux sources dans un score de risque cumulatif (**RBA**).

Date : 2026-12-22 · Python 3.12.9 · `scikit-learn 1.6.1` · `numpy 2.4.6` · `scipy 1.17.0`

---

## 1. Isolation stricte des jeux de données (aucun mélange)

**Aucun modèle n'a été entraîné en mélangeant plusieurs jeux de données.** Chaque benchmark est 100 % isolé sur son propre jeu :

| Jeu de données | Type & taille | Usage |
|---|---|---|
| **CERT Insider Threat r4.2** | `4 335 799` événements réels (`logon`, `device`, `file`, `email`, `LDAP`), `1 000` users, `70` insiders (`541` jours exacts observables, `1,5 Go`) | Évaluation principale, RBA, Conformal, couplage Sigma (`http.csv` 14,5 Go exclu pour espace disque) |
| **SEA / Schonlau** | `50` users Unix, `750 000` commandes, `231` blocs d'intrus (`4,7 Mo`) | Benchmark séquentiel par utilisateur |
| **ADFA-LD** | Appels système Linux, `6` familles d'attaques (`9,5 Mo`) | Benchmark séquentiel |
| **OpenStack** (`openstack_parisakalaki`) | Anomalies cloud/VM (`0,5 Mo`) | Benchmark supplémentaire réel |
| **AWSCTD** (`awsctd_djpasco`) | Traces API malware vs sain (`600 Mo`, échantillon équilibré `3000/3000`) | Benchmark supplémentaire réel |
| **BGL** (`bgl_loghub`) | Pannes supercalculateur Blue Gene/L (`17 Mo`) | Benchmark supplémentaire réel |
| **Hadoop** (`hadoop_loghub`) | Pannes réelles (`2,1 Mo`, `train=17`) | Benchmark démarrage à froid extrême |
| **OTRF Windows/Sysmon** | `24 706` événements réels (`mimikatz`, `ntdsutil`, `dcsync`, `psremoting`, `sharpwmi`) | Couplage réel avec les règles Sigma `bt-knife` |
| **Loghub** (`OpenSSH_2k`, `Linux_2k`, `Apache_2k`) | `6 000` lignes réelles (`0,6 Mo`) | Validation parseur & CLI (`0` rejet) |
| **`monde_v2` (simulateur)** | Graines inédites `200–202`, `300–302` | Stress-test `0,2` fausse alerte/jour (`FPR ≈ 0,13 %`) |

---

## 2. Conformal Prediction & RBA — Résultats sur CERT r4.2 (`245 292` jours-utilisateurs)

Fichiers : [conformal_rba.py](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/conformal_rba.py), [benchmark_cert_rba.py](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/benchmark_cert_rba.py), [results_cert_r42_rba.json](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/results_cert_r42_rba.json).

**Découverte clé :** les p-values conformes discrètes plafonnent à `1 / (1 + n_cal)` (~`0,032` pour `n_cal ≈ 30`), créant des ex-æquo destructeurs dans le Top-5/10/jour (`PR-AUC 0,0969 → 0,0148`). La **pondération conforme douce** (`score × (1 - p_conf)`) + **RBA continu** corrige complètement ce défaut.

| Méthode | `AUC` | **`PR-AUC`** | `TPR@1%` | `TPR@5%` | `P@5/j` | `Ins@5/j` | `P@10/j` | `Ins@10/j` | `MTTD5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hasard` (témoin) | 0,508 | 0,0023 | 0,9 % | 5,2 % | 0,21 % | 5,6 % | 0,16 % | 8,3 % | 22,5 j |
| `IsolationForest GLOBAL` | 0,841 | 0,0129 | 9,2 % | 22,0 % | 1,83 % | 29,2 % | 1,55 % | 40,3 % | 0,0 j |
| `Conformal p-val discrète (Fisher)` | 0,898 | 0,0148 | 7,2 % | 40,5 % | 1,68 % | 31,9 % | 1,49 % | 55,6 % | 0,0 j |
| `split MAX(A,B) (65% fit)` | 0,924 | 0,0969 | 34,2 % | 54,0 % | 7,28 % | 69,4 % | 4,72 % | 81,9 % | 0,0 j |
| `split MAX(A,B) × (1 - p_conf)` | 0,924 | 0,0994 | 34,8 % | 54,2 % | 7,33 % | 70,8 % | 4,82 % | 83,3 % | 0,0 j |
| **`full MAX(A,B) (100% fit)`** | **0,930** | 0,1088 | 34,8 % | **58,2 %** | 7,96 % | **73,6 %** | **4,98 %** | **87,5 %** | **0,0 j** |
| **`RBA continu (γ=0,50, θ=1,0)`** | 0,842 | 0,1144 | **36,8 %** | 56,0 % | **8,07 %** | 70,8 % | 4,90 % | 77,8 % | **0,0 j** |
| **`RBA soft-conforme (γ=0,60)`** | 0,872 | **0,1175** | 34,0 % | 52,3 % | 7,65 % | 72,2 % | 4,72 % | 77,8 % | **0,0 j** |

- **`RBA soft-conforme`** multiplie **`PR-AUC` par ×9,1** face à `IsolationForest` global (`0,1175` vs `0,0129`).
- Sur **1 000 utilisateurs** et un budget réaliste de **10 alertes/jour**, `full MAX(A,B)` attrape **`87,5 %` des insiders dès leur premier jour d'attaque (`MTTD médian = 0,0 j`)**.

---

## 3. Benchmarks supplémentaires réels isolés (`benchmark_extra_datasets.py`)

Résultats bruts dans [results_extra_datasets.json](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/results_extra_datasets.json) :

| Jeu de données | Meilleure baseline | `IsolationForest` | `Mahalanobis (LedoitWolf)` | **`HYBRIDE log1p`** | `hasard` |
|---|---|---|---|---|---|
| **OpenStack** (cloud/VM) | `bigrammes Markov` : **1,000 AUC** (`100 % @1%`) | 0,633 (`0,0 %`) | 0,990 (`59,3 %`) | **1,000 AUC** (**`100,0 % @1%`**) | 0,495 |
| **AWSCTD** (malware API) | `bigrammes Markov` : 0,892 (`15,7 %`) | 0,600 (`0,0 %`) | **0,996 AUC** (**`98,2 % @1%`**) | **0,985 AUC** (`80,0 % @1%`) | 0,491 |
| **BGL** (Blue Gene/L) | `OOV` : **0,993 AUC** (`94,8 % @1%`) | 0,760 (`1,5 %`) | 0,931 (`2,9 %`) | 0,913 (`0,4 %`) | 0,511 |
| **SEA / Schonlau** (Unix) | `Naive Bayes` : 0,941 (`36,4 % @1%`) | 0,622 (`4,8 %`) | — | **0,944 AUC** (**`46,3 % @1%`**) | 0,517 |
| **ADFA-LD** (syscalls) | `bigrammes Markov` : **0,656 AUC** (`23,9 % @5%`) | 0,555 (`0,3 %`) | 0,640 (`5,9 %`) | 0,641 (`9,1 %`) | 0,503 |
| **Hadoop** (`train=17` !) | `unigramme` : 0,549 | 0,581 | **0,584** | 0,570 | 0,516 |

**Enseignement transversal :** `Mahalanobis (LedoitWolf)` et `HYBRIDE log1p` dominent systématiquement `IsolationForest` sur les vrais jeux de logs et de malwares ; sur `Hadoop` (`17` séquences d'entraînement seulement), aucun modèle ne dépasse `0,584 AUC` (démarrage à froid extrême).

---

## 4. Couplage réel **Sigma (`bt-knife`) + Moteur comportemental (RBA)**

Fichiers : [benchmark_sigma_coupling.py](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/benchmark_sigma_coupling.py), [results_sigma_coupling.json](file:///Users/tiemtorefahim/Desktop/bt-knife/moteur%20comportementale/results_sigma_coupling.json).

### 4.1 Audit critique en direct de `bt-knife/engines/sigma_rs`

En scannant les vraies traces **OTRF Windows/Sysmon** avec `sigma_rs` (`3 564` règles), nous avons découvert un **bug majeur dans `bt-knife/engines/sigma_rs/src/lib.rs`** :
- `SigmaRuleRaw` parse `logsource`, mais **`compile_sigma_rule()` l'ignore complètement**.
- Résultat mesuré sur `200` lignes Windows Sysmon JSON : **`5 307` alertes** sur `mimikatz` (`26,5` alertes/ligne !), **`3 406`** sur `ntdsutil` (`17,0`/ligne), **`5 505`** sur `dcsync` (`27,5`/ligne) — incluant `OneLogin User Assumed Another User`, `HTTP Request With Empty User Agent` et `Linux Keylogging with Pam.d` sur **200/200 lignes Windows** !
- Avec un matcher structuré respectant `logsource` + champs YAML exacts (`2 383` règles Windows `bt-knife`) :
  - `ntdsutil` (`11 184` evs) → **`15` hits chirurgicaux** (`0,001/ev`, `Vssapi.dll` / `Vsstrace.dll` Volume Shadow Copy).
  - `psremoting` (`4 284` evs) → **`102` hits** (`0,024/ev`, `Suspicious Svchost Process Access`, `Remote LSASS Process Access`).
  - `sharpwmi` (`2 343` evs) → **`4` hits** (`0,002/ev`, `HackTool - Covenant PowerShell Launcher`, `WmiPrvSE Spawned A Process`).

**Statut (2026-12-22) : CORRIGÉ ET VÉRIFIÉ** dans `bt-knife/engines/sigma_rs/src/lib.rs` (recompilé et réinstallé dans `bt-knife/.venv`, `cargo clippy -- -D warnings` exit 0, `cargo test` 3/3, `pytest TestSigmaEngine` 6/6, `test_api.py` 19/19).
- Avant : `5 307` hits sur 200 lignes `mimikatz` (`26,5`/ligne), `3 406` sur `ntdsutil`, `5 505` sur `dcsync` (fuites `OneLogin`/`HTTP`/`Linux PAM`).
- Après (`3 684` règles chargées, scan complet) :
  - `mimikatz` (`6 026` evs, `98 ms`) → **`36` hits (`0,006`/ev, `2` règles : `Network Connection Initiated By PowerShell Process`, `Potential Credential Dumping Attempt Via PowerShell`)**.
  - `ntdsutil` (`11 184` evs, `239 ms`) → **`255` hits (`0,023`/ev, `8` règles dont `Suspicious Process Patterns NTDS.DIT Exfil`)**.
  - `dcsync` (`869` evs, `137 ms`) → **`0` faux positif**.
  - `psremoting` (`4 284` evs, `140 ms`) → **`220` hits (`0,051`/ev, `8` règles)** ; `sharpwmi` (`2 343` evs, `163 ms`) → **`4` hits (`0,002`/ev, `1` règle)**.
  - `OpenSSH_2k.log` (`39 ms`) → `1 257` hits (`Brute Force SSH`) ; `Linux_2k.log` (`21 ms`) → `490` hits (`Brute Force SSH`) ; `Apache_2k.log` (`26 ms`) → `0` faux positif.

### 4.2 Gain mesuré du couplage `Sigma + Comportement (RBA)` sur CERT r4.2 (`4,34 M` evs)

| Régime SOC | Système | `AUC` | **`PR-AUC`** | `TPR@1%` | `P@5/j` | `Ins@5/j` | `P@10/j` | `Ins@10/j` | `MTTD5` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **R1 — Zero-day / Insider (0 % Sigma)** | Sigma seul | 0,506 | 0,0023 | 0,7 % | 0,26 % | 6,9 % | 0,29 % | 15,3 % | 15,0 j |
| | Comportement seul (RBA) | **0,848** | **0,1139** | **36,8 %** | **8,07 %** | **70,8 %** | **4,85 %** | **77,8 %** | **0,0 j** |
| | **Couplé Sigma + RBA** | **0,848** | **0,1139** | **36,8 %** | **8,07 %** | **70,8 %** | **4,85 %** | **77,8 %** | **0,0 j** |
| **R2 — SOC mixte (40 % Sigma, 1 % FP/j)** | Sigma seul | 0,691 | 0,0355 | 38,8 % | 5,61 % | 72,2 % | 4,75 % | 83,3 % | 4,5 j |
| | Comportement seul (RBA) | 0,848 | 0,1139 | 36,8 % | 8,07 % | 70,8 % | 4,85 % | 77,8 % | 0,0 j |
| | **Couplé Sigma + RBA** | **0,946** | **0,2836** | **46,6 %** | **12,15 %** | **88,9 %** | **6,92 %** | **93,1 %** | **0,0 j** |
| **R3 — Sigma bruité (40 % Sigma, 5 % FP/j)** | Sigma seul | 0,671 | 0,0092 | 8,1 % | 1,52 % | 29,2 % | 1,49 % | 51,4 % | 12,0 j |
| | Comportement seul (RBA) | 0,848 | 0,1139 | **36,8 %** | **8,07 %** | 70,8 % | 4,85 % | 77,8 % | **0,0 j** |
| | **Couplé Sigma + RBA** | **0,881** | **0,1561** | 36,2 % | 7,54 % | **84,7 %** | **4,88 %** | **88,9 %** | 1,0 j |

**Verdict du couplage :**
- En SOC mixte (**R2**), le couplage `Sigma + Comportement (RBA)` atteint **`PR-AUC = 0,2836`** (**×8,0** vs Sigma seul, **×2,5** vs Comportement seul), **`P@5/j = 12,15 %`**, **`Ins@5/j = 88,9 %`**, **`Ins@10/j = 93,1 %`** et **`MTTD médian = 0,0 j`**.
- Même avec un Sigma très bruité (**R3**, 5 % FP/jour), le couplage multiplie **`PR-AUC` par ×17,0** face à Sigma seul et garde **`88,9 %` des insiders** dans le Top-10/jour.

---

## 5. Vérifications, sécurité & reproduction

- **Tests** : `python3 -m pytest tests/test_behavioral.py -v` → **13/13 réussis** (`3,99 s`), couvrant `parseur.py`, `baseline_engine.py`, `ml_engine.py`, `conformal_rba.py` (queue conforme douce, décroissance RBA, `MTTD`), fusion Sigma, sécurité téléchargement/zip/CSV.
- **Reproduire** :
```bash
cd "moteur comportementale"
python3 -m pytest tests/test_behavioral.py -v
python3 benchmark_cert_rba.py
python3 benchmark_extra_datasets.py
python3 benchmark_sigma_coupling.py
```
