# Vérifications de livraison du 30 décembre 2026

Révision de départ `103f34d653d6f1620f8c733a4fd95c242f6e0dd6`, sur macOS arm64 avec Node 22.14.0, Vite 6.4.6 et Python 3.14.8.

| ID | Exigence | Preuve | Statut |
| --- | --- | --- | --- |
| REQ-001 | Compiler le front-end avant le redémarrage | `npm run build` a compilé TypeScript et produit `donzark-web/dist`, code de sortie 0. Le premier lancement de Vite a été arrêté avant ce build. | VERIFIED |
| REQ-002 | Relancer le front-end | `npm run dev -- --strictPort` après le build. HTTP 200 et ouverture de la page UEBA dans Brave à `127.0.0.1:5173`. Même parcours sur le build servi par FastAPI à `127.0.0.1:8000`. | VERIFIED |
| REQ-003 | Comparer le README GitHub au projet et corriger les écarts | Le blob GitHub `7fd1c3253461c8bad5024aeabc55e2f65d379828` était identique au README local avant modification. `git ls-remote --tags origin` a retourné `v1.0.0`. Les liens relatifs et ancres des deux README, le workflow CI et les méthodes NetMon et Watch dans `/openapi.json` ont été vérifiés. La CLI a accepté `-f json` avant `file` et a analysé hors ligne un fichier synthétique avec `--no-upload`. | VERIFIED |
| REQ-004 | Remplacer la capture du README | Image `docs/dashboard.png` de 1440 × 900, produite avec Playwright 1.57 sur Vite après le préchargement local. Les deux README pointent vers cette image. Inspection visuelle du menu UEBA et comparaison de l’image installée avec la capture. | VERIFIED |
| REQ-005 | Adopter une licence qui réserve l’usage commercial | Texte PolyForm Noncommercial 1.0.0 comparé à la source officielle. `uv build` a produit une archive source et un wheel avec le texte attendu. Le wheel déclare `License-Expression: PolyForm-Noncommercial-1.0.0`. Les README mentionnent les droits déjà accordés sous MIT et les licences des composants tiers. | VERIFIED |

## Sources et décisions

- Le build Vite précède le serveur. Dans le démarrage rapide, `&&` conditionne le lancement de FastAPI à la réussite du build, et le sous-shell préserve le répertoire courant. L’ordre des options CLI suit la déclaration des sous-commandes dans `main.py`. [CLI Vite 6](https://v6.vite.dev/guide/cli), [manuel Bash](https://www.gnu.org/software/bash/manual/bash.pdf), [référence argparse](https://docs.python.org/3.14/library/argparse.html#sub-commands)
- La capture utilise les actifs relatifs du dépôt. Playwright attend le tableau de bord et vérifie que l’historique est vide avant la capture. [README GitHub](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes), [captures Playwright](https://playwright.dev/docs/screenshots)
- PolyForm réserve les usages commerciaux aux conditions de la licence. Le paquet Python utilise l’identifiant SPDX et embarque la copie locale du texte, avec un minimum setuptools compatible PEP 639. Le build a utilisé setuptools 84.2.1. [PolyForm 1.0.0](https://github.com/polyformproject/polyform-licenses/blob/1.0.0/PolyForm-Noncommercial-1.0.0.md), [SPDX](https://spdx.org/licenses/PolyForm-Noncommercial-1.0.0.html), [PEP 639](https://peps.python.org/pep-0639/), [historique setuptools](https://setuptools.pypa.io/en/stable/history.html#v77-0-3)

## Seconde passe de sécurité

| ID | Élément examiné | Résultat |
| --- | --- | --- |
| SEC-001 | Capture du tableau de bord et données locales | Serveurs liés à `127.0.0.1`. Historique vide vérifié avant la capture. Les libellés des sources affichent leur disponibilité. Inspection visuelle et contrôle PNG sans métadonnées textuelles ou EXIF. |
| SEC-002 | Fichiers distribués | Contrôle des deux archives Python. Aucun `.env` ni fichier `.token` dans les archives. Le texte de licence embarqué est identique à celui de la racine. |

Aucun constat confirmé dans le périmètre examiné. La comparaison GitHub a été effectuée en lecture seule. Les corrections sont présentes dans le dépôt local.

## Retrait de la feuille de route, commandes Donzark et publication

- Le paquet Python installe les commandes déclarées dans `[project.scripts]`. Les aides utilisent les noms définis par `argparse`. Les exemples de la documentation suivent les commandes installées. [Spécification PyPA](https://packaging.python.org/en/latest/specifications/entry-points/#use-for-scripts), [argparse](https://docs.python.org/3.14/library/argparse.html#prog)
- Les commandes de compilation installent les extensions Rust dans l’environnement virtuel actif. [Documentation Maturin](https://www.maturin.rs/local_development.html)
- La publication vise `origin/main` via un push standard, suivi d’une vérification des fichiers publiés. [Documentation GitHub](https://docs.github.com/en/get-started/using-git/pushing-commits-to-a-remote-repository)

| ID | Exigence | Preuve locale | Statut |
| --- | --- | --- | --- |
| REQ-006 | Retirer la feuille de route des deux README | Sections, entrées du sommaire et dernière référence supprimées. Les liens relatifs et ancres de `README.md`, `README.fr.md` et `donzark/README.md` ont été vérifiés. | VERIFIED |
| REQ-007 | Installer et utiliser les noms Donzark | Le wheel déclare exclusivement `donzark` et `donzark-api`. Les deux commandes et leurs aides fonctionnent dans un venv propre. Le rapport JSON d’un fichier synthétique analysé hors ligne indique `donzark` et `2.0.0`. L’import de `scripts.update_rules` a été vérifié depuis l’extérieur du dépôt. | VERIFIED |
| REQ-008 | Documenter la compilation chez l’utilisateur | Les six extensions utilisées ont été compilées et importées dans un venv Python 3.14.8 sur macOS arm64 avec `maturin develop --release --locked`. `yara-python` 4.5.4 a chargé ses règles dans une analyse locale. `npm run build` a réussi avec Vite 6.4.6. L’alias `donzark-api` a servi ce build et répondu à `/api/v1/health`. Les extraits Bash et PowerShell ont été contrôlés syntaxiquement. | VERIFIED |

Le test du module Rust YARA facultatif, qui ne fait pas partie du parcours d’analyse actuel, a compilé le module puis rencontré une erreur d’alignement Mach-O au chargement sur macOS. La procédure d’installation utilise `yara-python` et les six extensions importées par la CLI et l’API. Les commandes PowerShell ont été vérifiées syntaxiquement sur macOS. La compilation a été exécutée sur macOS arm64.

La seconde passe a vérifié les modules installés, les deux points d’entrée, les fichiers de licence et la cohérence des commandes documentées. Le test de l’API a utilisé exclusivement l’interface locale et l’analyse a utilisé un fichier synthétique en mode hors ligne. Le paquet et les fichiers préparés pour le push ont été contrôlés pour exclure la configuration locale, les jetons et les binaires compilés. Aucun constat confirmé dans le périmètre examiné après correction de l’empaquetage du module `scripts`.

## Installation automatisée et démarrage Web

- L’installateur utilise `venv` et lance les commandes par listes d’arguments. Maturin construit les six extensions dans l’environnement du projet. Les exécutables Python et Maturin sont résolus dans `Scripts` sous Windows et `bin` sous macOS et Linux. [Python venv](https://docs.python.org/3.10/library/venv.html), [Python subprocess](https://docs.python.org/3.10/library/subprocess.html), [Maturin](https://www.maturin.rs/local_development.html)
- Les commandes du serveur vérifient les sources Web avant de lancer Uvicorn. Le build utilise le verrou npm et le script Vite du projet. Le mode hors ligne utilise le cache npm, et le verrou local évite de lancer deux compilations concurrentes. [npm ci](https://docs.npmjs.com/cli/v10/commands/npm-ci/), [configuration npm](https://docs.npmjs.com/cli/v10/using-npm/config/), [Vite 6](https://v6.vite.dev/guide/build), [fcntl](https://docs.python.org/3.10/library/fcntl.html#fcntl.flock), [msvcrt](https://docs.python.org/3.10/library/msvcrt.html#msvcrt.locking)

| ID | Exigence | Preuve | Statut |
| --- | --- | --- | --- |
| REQ-009 | Installer et compiler avec un seul script | `python setup_donzark.py` a créé un venv dans une copie propre dont le chemin contient des espaces, compilé les six extensions avec Maturin et produit `dist/` avec npm et Vite. Une deuxième exécution a réutilisé le venv et le build Web. Les imports YARA et PCAP ont été contrôlés. | VERIFIED |
| REQ-010 | Compiler l’interface au démarrage selon l’état du build | `setup_donzark.py --serve`, `donzark-api --reload` et `donzark --offline serve` ont répondu en HTTP 200. Les essais couvrent le build absent, la modification des sources, le cache chaud sans Node sur le PATH, le remplacement du verrou npm et l’utilisation d’un dossier précompilé. Une erreur TypeScript a bloqué le démarrage et conservé le build précédent. | VERIFIED |
| REQ-011 | Documenter les deux commandes | Les README et le guide Web documentent les prérequis, l’installation et le démarrage. Les liens et ancres ont été contrôlés. | VERIFIED |
| REQ-012 | Exécuter le script sur les plateformes cibles | Installation et lancement vérifiés sur macOS arm64 avec Python 3.12.9, Node.js 22.14.0 et npm 10.9.2. Les branches Windows suivent les conventions `venv`, les exécutables `.exe`, le lanceur `npm.cmd` et le verrou `msvcrt`. Aucun environnement Windows ou Linux n’était disponible pour un essai natif. | UNVERIFIED |

La seconde passe a contrôlé la résolution des exécutables, les arguments des sous-processus et le verrou local. Le lanceur npm Windows est invoqué avec des arguments constants ou générés par l’installateur. Les chemins de l’utilisateur sont transmis comme répertoires de travail. Les compilations concurrentes sont refusées proprement, le build est préparé dans un répertoire temporaire et le dossier précédent est préservé en cas d’échec. Les contrôles ont utilisé un dépôt jetable, des ports locaux et un cache npm local. Aucun constat de sécurité confirmé dans ce périmètre.

## Installation CLI et clés Threat Intelligence

- L’option `--cli-only` réutilise la même installation Python et Rust. `argparse` la rend incompatible avec `--serve`. L’exécutable du venv peut être lancé directement sur chaque système. [argparse](https://docs.python.org/3.10/library/argparse.html#mutual-exclusion), [venv](https://docs.python.org/3.10/library/venv.html#how-venvs-work)
- Le fichier `donzark/.env` alimente les connecteurs sans écraser les variables déjà définies. Les connecteurs abuse.ch réutilisent les en-têtes d’authentification existants et leur disponibilité tient compte de la clé, conformément aux exigences de leurs API. [python-dotenv](https://bbc2.github.io/python-dotenv/#getting-started), [ThreatFox](https://threatfox.abuse.ch/api/), [URLhaus](https://urlhaus.abuse.ch/api/), [MalwareBazaar](https://bazaar.abuse.ch/api/)

| ID | Exigence | Preuve | Statut |
| --- | --- | --- | --- |
| REQ-013 | Installer et utiliser la CLI seule | Sur macOS arm64 avec Python 3.12.9, `setup_donzark.py --cli-only` a compilé les six extensions dans une copie neuve. Le PATH de test excluait Node et npm. Aucun `node_modules`, `dist` ni état Web n’a été créé. `donzark --offline log` a produit un rapport Sigma sur un fichier synthétique. Le mode Web standard a été revérifié. | VERIFIED |
| REQ-014 | Documenter et charger les clés propres à chaque utilisateur | Les deux README et le guide Web référencent `donzark/.env.example`. Les ancres et liens ont été vérifiés. Les clés factices ont rendu disponibles les connecteurs configurés dans `donzark status`. Les connecteurs testés sans clé étaient signalés comme désactivés. | VERIFIED |

Seconde passe effectuée avec des clés factices et des fichiers jetables. La sortie de statut, le journal d’analyse et le rapport JSON ne contiennent pas les valeurs testées. `git check-ignore` confirme l’exclusion de `donzark/.env`. Aucun fournisseur externe n’a été interrogé pour la vérification et aucun constat de sécurité n’est confirmé dans le périmètre examiné.
