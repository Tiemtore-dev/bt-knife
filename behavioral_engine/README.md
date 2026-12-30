# Profils comportementaux par utilisateur et par machine

Méthodologie, historique d'expérimentation et limites du moteur UEBA de **bt-knife** (décembre 2026).

> **Note de lecture (document d'archive historique — phase 0).** Ce fichier documente la **première itération** du prototype (simulations, commits Git, HDFS, SEA). Depuis, le moteur a évolué en architecture multi-canaux (**Baseline bayésienne + ML individuel `hybrid log1p` + Conformal Prediction douce + RBA couplé à `sigma_rs`**) et a été validé sur des **jeux de données réels étiquetés strictement isolés** : **CERT r4.2 (`4,34 M` événements)**, **OpenStack**, **AWSCTD**, **BGL**, **SEA/Schonlau**, **ADFA-LD**, **Hadoop**, **OTRF** et **Loghub**.
>
> - Pour les **résultats actuels vérifiés et tableaux d'ablation** : voir [`RAPPORT_MODELES.md`](RAPPORT_MODELES.md).
> - Pour la **documentation complète de la plateforme** : voir [`../README.md`](../README.md) (EN) ou [`../README.fr.md`](../README.fr.md) (FR).

---

## 1. En bref

**Objectif.** Apprendre un profil **personnel** (un par utilisateur, un par machine) à partir de tout ce que les journaux fournissent (heures, correspondants, échecs, volume, durées de session, etc.), puis signaler les écarts et les dérives, avec une explication par alerte.

**Ce qui a été construit.**

| Brique | Fichier | Rôle |
|---|---|---|
| Parseur | `parseur.py` | Lit syslog/auth.log, Windows (Security, Sysmon), Apache/Nginx, CSV, JSON, clé=valeur, LANL ; replis par gabarits ; rejets journalisés |
| Moteur | `moteur.py` | Profils par entité, calibrage, score, quarantaine, contrôle des profils, regroupement en incidents |
| Bancs d'essai | `test_*.py`, `sea_*.py`, … | Expériences décrites ci-dessous |

**Ce qui est démontré, et ce qui ne l'est pas.**

- Démontré sur données réelles : le parseur (comptages indépendants), la règle « un jour suspect n'enrichit pas le profil » (jeu SEA, reproduction d'un résultat publié), l'intérêt d'un cumul de preuves sur des intrusions durables (historiques de commits).
- Démontré sur données **simulées** uniquement : la détection utilisateur/machine de bout en bout.
- Non démontré : tout ce qui concerne de vrais journaux d'authentification étiquetés (LANL, CERT, ou journaux internes).

---

## 2. Règles d'évaluation (le cœur de la méthode)

Ces règles ont été fixées en cours de route, souvent après avoir été prises en défaut. Une idée n'est retenue que si elle les satisfait.

1. **Un témoin au hasard est toujours affiché.** Sur des fenêtres d'incident longues, le hasard « détecte » jusqu'à 46 % des cas.
2. **Comparaison à fausses alertes égales.** Chaque méthode a son seuil réglé pour produire le même nombre de fausses alertes (par exemple 2 par jour), sinon les chiffres ne sont pas comparables.
3. **Une base simple est toujours testée** (compteurs min/max, règle « lien jamais vu »). Un modèle qui ne la bat pas n'a pas sa place.
4. **Confirmation sur des données non vues.** Les choix de conception faits en regardant un jeu sont rejugés sur d'autres projets, d'autres tirages ou d'autres graines.
5. **Reproduire avant d'innover.** Un résultat publié est reproduit avant de prétendre le dépasser.
6. **Les choix faits après avoir vu les résultats sont signalés** (« après coup »).
7. **Attribution stricte** en simulation : une alerte ne compte comme détection que sur l'entité réellement concernée.
8. **Les rétractations sont écrites** (section 6).

---

## 3. Chronologie des expériences

### 3.1 Journaux de blocs HDFS : un modèle profond est-il nécessaire ?

- **Question.** Un LSTM de type DeepLog bat-il des méthodes simples ?
- **Données.** Sessions HDFS prétraitées du dépôt `wuyifan18/DeepLog` (4 855 sessions d'entraînement normales, environ 553 000 sessions de test normales, environ 16 800 anormales).
- **Méthodes.** Événement jamais vu, bornes min/max des compteurs, Isolation Forest, n-grammes, LSTM écrit en numpy (séquences de clés seulement, une couche).

| Méthode | Précision | Rappel | F1 |
|---|---|---|---|
| Compteurs min/max par événement | 97,5 % | 99,8 % | **98,6 %** |
| LSTM + marqueur de fin, g=5 | 85-86 % | 99,7-99,9 % | 92 % |
| LSTM, g=9 | 93-95 % | 58-62 % | 72-74 % |
| Événement jamais vu | 97,1 % | 47,0 % | 63,3 % |
| N-grammes, g=9 | 21,6 % | 63,3 % | 32 % |
| Isolation Forest (non réglé) | 4,7 % | 58,6 % | 8,7 % |

- **Décision.** Ne pas partir sur un modèle profond. Mon LSTM est une version simplifiée, donc le résultat ne condamne pas DeepLog ; il rappelle que compter suffit souvent sur HDFS, ce que confirme la littérature (Yu et al., ICSE 2024).

### 3.2 Empoisonnement d'un profil qui apprend (simulation)

- **Question.** La règle « écarter du profil les valeurs signalées, sauf confirmation d'un analyste » protège-t-elle ?
- **Simulation.** 500 comptes, 120 jours, volume quotidien en échelle logarithmique, attaquants de plusieurs types. Mesure : volume volé sans alerte, en jours de volume normal.

| Attaque | Apprend tout | Quarantaine | Quarantaine + plafond |
|---|---|---|---|
| Saut brutal ×10 | 892 | **0** | **0** |
| Hausse de 2 % par jour | 370 | 364 | **50** |
| Reste juste sous le seuil | illimité | illimité | 246 |

- **Constat.** La quarantaine bloque les attaques brutales mais pas la « grenouille ébouillantée » : une valeur sous le seuil n'est jamais signalée, donc apprise, et le seuil monte avec elle. Le plafond ancré limite le gain de l'attaquant sans l'annuler (idée proche de Kloft et Laskov, 2012).
- **Coût.** Si l'analyste ne répond pas après un vrai changement de rôle, la médiane passe de 3 à 28 alertes (quarantaine) ou 59 (avec plafond).

### 3.3 Les profils extraient-ils de vraies caractéristiques ? (historiques de commits)

- **Données.** Historiques git publics (Django, CPython) : l'auteur joue l'utilisateur, l'heure, le jour, la taille et les zones touchées sont les caractéristiques. Les identités n'ont servi qu'en local et ne sont jamais affichées.
- **Résultats.** Identifier l'auteur de 20 commits : 43 % avec les quatre caractéristiques, contre 5 % au hasard (19 auteurs). Stabilité (cosinus entre 70 % d'apprentissage et 30 % de test) entre 0,79 et 0,98.
- **Constat décisif.** Un profil **figé** produit **78 %** de fausses alertes sur les blocs futurs du vrai auteur. Un profil **glissant** tombe à 7,5 % de fausses alertes (67 % de détection d'un autre auteur, sur 8 comptes seulement). Un profil doit donc évoluer, ce qui ramène au problème d'empoisonnement.

### 3.4 Cumul de preuves (CUSUM) contre intrusions durables

- **Idée.** Additionner les petits excès (méthode de Page, 1954) pour voir les dérives lentes, en ajoutant un plafond ancré et la quarantaine.
- **Bancs.** Simulation ; volumes hebdomadaires réels (120 auteurs) ; puis banc de prise de contrôle de compte sur Django et CPython avec attaques injectées.
- **Confirmation sur 4 projets neufs** (SymPy, pandas, scikit-learn, NumPy ; 37 comptes ; 10 % de fausses alertes) :

| Détection | Point, profil figé | Quarantaine seule | **CUSUM, profil figé** |
|---|---|---|---|
| Prise de contrôle totale | 79 % | 78 % | **92 %** |
| 30 % d'activité étrangère | 28 % | 23 % | **52 %** |
| 10 % d'activité étrangère | 14 % | 15 % | **25 %** |
| Montée lente | 72 % | 39 % | **77 %** |
| Imitateur | 24 % | 19 % | **46 %** |

  Écart moyen avec la quarantaine seule : **+24 points** (intervalle à 95 % : 16 à 33).
- **Idées abandonnées ici.** Une « ancre retardée » (aucun gain) et la combinaison point + CUSUM (moins bonne que le CUSUM seul).
- **Limite.** Ces conclusions valent pour des attaques **durables** mesurées par compte. Elles ne se sont pas généralisées (voir 3.5).

### 3.5 Jeu Schonlau/SEA : un benchmark étiqueté et un résultat publié

- **Données.** 50 utilisateurs Unix, 231 blocs d'intrus étiquetés (jeu public classique).
- **Résultat surprenant.** Le cumul de preuves, gagnant en 3.4, **s'effondre** ici (2 % de détection à 1 % de fausses alertes) : les intrusions sont de courts blocs, et le cumul continue d'alerter après leur passage.
- **Résultat qui tient.** La quarantaine fait passer la détection (1 % de fausses alertes) de 30 % à **50 %** ; apprendre tout la fait tomber à 24 %.
- **Caractéristiques plus riches.** Ajouter les enchaînements de commandes apporte peu une fois la quarantaine en place (53 % contre 50 %). Mon hypothèse « de meilleures caractéristiques valent mieux qu'un modèle plus complexe » n'est que faiblement confirmée.
- **Reproduction de Maxion et Townsend (DSN 2002).** Bayésien naïf soi/non-soi, pseudo-compte 0,01.

| Configuration | Article | Ma reproduction |
|---|---|---|
| Sans mise à jour, à 4,6 % de fausses alertes | 66,2 % | 68,4 % |
| Avec mise à jour | 61,5 % à 1,3 % | 61,9 % à 1,4 % |

  **Réserve.** L'article ne précise ni le calcul du seuil ni la règle de mise à jour : j'ai essayé 12 variantes et cité celle qui tombe le plus près (seuil par utilisateur = moyenne + 3 écarts-types des scores d'entraînement, profil « soi » seul mis à jour).
- **Leçon.** Mes premiers 56 % venaient d'un seuil mal posé. **Calibrer le seuil pèse autant que choisir le modèle.**

### 3.6 Passage au profil utilisateur + machine (simulation)

- **Entreprise simulée.** 150 utilisateurs, 60 machines, 60 jours, avec incidents injectés : compte volé, attaque discrète (mêmes heures, une machine nouvelle), rafale d'échecs, dérive lente, changement de rôle légitime.
- **Constats.** Un profil personnel bat nettement un modèle global (Isolation Forest sur les mêmes jours), mais ce modèle ne voyait pas l'identité des machines. Une règle triviale « lien jamais vu » fait souvent aussi bien, et le cumul de dérive dégradait le classement : il est resté en simple information.

### 3.7 Le parseur, éprouvé sur de vrais journaux

- **Données réelles.** `OpenSSH_2k`, `Linux_2k`, `Apache_2k` (loghub) ; 320 000 événements Windows et Sysmon (OTRF Security-Datasets).
- **Vérifications indépendantes.** Les 532 échecs SSH attendus sont tous extraits ; les champs Windows contrôlés (utilisateur, machine, adresse source, processus) sont exacts.
- **Défauts trouvés par les vrais journaux, puis corrigés.** Format d'erreurs Apache rejeté ; événements Sysmon mal compris ; champs Windows jetés au lieu d'être appris ; lignes syslog sans programme rejetées.
- **Principe.** Aucune ligne n'est jetée en silence : les rejets vont dans `rejets.log`.

### 3.8 Moteur « tous champs » et roasting

- **Bout en bout.** Entreprise simulée → vraies lignes au format auth.log → parseur → moteur (durées de session reconstruites par appariement ouverture/fermeture).
- **Vrai journal Linux.** Le compte `root` subissait une force brute pendant l'apprentissage : le moteur a appris que **99 % d'échecs, c'est normal**. D'où le contrôle des profils.
- **Roasting (section 6)** : notation stricte, nouveaux tirages (graines 30 à 33), ajouts testés un par un.

---

## 4. Architecture finale

```
ligne brute → événement normalisé → résumé journalier → profil → mesure d'écart → classement
  (parseur.py)                       (moteur.py)
```

1. **Lecture.** Chaque ligne est testée contre les formats connus. Un message syslog inconnu devient un gabarit (à la manière de Drain).
2. **Normalisation.** Dictionnaire commun : `ts`, `user` (minuscules, sans domaine), `host`, `src_ip`, `action`, `outcome` (1 succès, 0 échec), `auth_type`, `process`, `duration`. Les champs inconnus sont conservés.
3. **Durées.** Ouverture et fermeture de session reliées par (machine, identifiant de session).
4. **Double comptage.** Chaque événement alimente l'utilisateur (la machine est son correspondant) et la machine (l'utilisateur est son correspondant).
5. **Résumé journalier d'une entité.** Compteurs par champ catégoriel, histogramme des heures lissé sur ±1 h, durées en `log(1+x)`, volume et échecs en `log(1+x)`.
6. **Découverte des champs.** Le moteur décide seul si un champ est catégoriel, numérique, ou un identifiant unique à ignorer (liste dans `champs.txt`).
7. **Profil.** Somme des résumés de la période d'apprentissage (30 jours par défaut), avec oubli exponentiel.
8. **Détection, sans réseau de neurones :**
   - catégories : « surprise » moyenne `-log p`, avec a priori de population pour les valeurs jamais vues ;
   - nombres : écart à la médiane en unités robustes (MAD) ;
   - volume et échecs : écart à la médiane des jours précédents ;
   - **nouveauté** : rareté des correspondants jamais vus.
9. **Calibrage « un jour retiré à la fois ».** Chaque mesure devient un z-score par rapport à ce qui est normal **pour cette entité**.
10. **Score du jour** = somme des deux plus grands z-scores. **Priorité** = maximum entre le score et la nouveauté, chacun rapporté à son 99e centile.
11. **Quarantaine.** Un jour jugé normal enrichit le profil. Un jour suspect est écarté, sauf confirmation (`--confirmes`).
12. **Contrôle des profils.** L'apprentissage est comparé à la population (échecs, part de nuit, correspondants, volume) ; deux écarts au-delà de z = 3 déclenchent « apprentissage douteux ».
13. **Incidents.** Les alertes d'une machine sont rattachées à l'utilisateur qui l'a utilisée ce jour-là.

**Stockage.** Tout vit **en mémoire** pendant l'exécution. `profils.json` n'est qu'un résumé lisible : l'état complet n'est pas sauvegardé.

**Pourquoi pas de modèle appris ?** Environ 30 jours de données par entité : les fréquences et médianes marchent immédiatement et expliquent chaque alerte. Ce choix n'est pas comparé à un réseau de graphes ou un Transformer.

---

## 5. Résultats finaux (entreprise simulée, notation stricte)

Graines **30 à 33** (non utilisées pour mettre au point le moteur), 2 fausses alertes par jour :

| Incident | Moteur hybride | Score seul | Nouveauté seule | Règle « lien jamais vu » | Hasard |
|---|---|---|---|---|---|
| Compte volé | 100 % | 100 % | 100 % | 100 % | 6 % |
| Attaque discrète | 81 % | 81 % | 84 % | 88 % | 12 % |
| Rafale d'échecs | 88 % | 88 % | 12 % | 9 % | 0 % |
| Dérive lente | 84 % | 34 % | 94 % | 78 % | 9 % |
| Sessions très longues | 81 % | 100 % | 0 % | 3 % | 3 % |
| Déjà compromis à l'apprentissage | 0 % | 0 % | 0 % | 17 % | 46 % |

- Le moteur ne **bat pas** la règle simple sur les attaques discrètes. Sa valeur : **aucun type d'attaque n'est raté**, alors que chaque signal seul en rate un.
- Un changement de rôle légitime est toujours signalé (100 %) : la confirmation par l'analyste reste nécessaire.
- **Contrôle des profils :** 71 % des comptes déjà compromis signalés, 0 % de fausses alertes sur les autres utilisateurs ; en moyenne 0,25 machine signalée à tort par tirage.
- **Champs inutiles :** avec 8 champs aléatoires ajoutés, les résultats sont identiques.
- **Regroupement :** 1,7 faux incident par jour contre 2,0 fausses alertes ; le gain est modeste.

---

## 6. Erreurs, rétractations et choix après coup

| Quoi | Ce qui s'est passé |
|---|---|
| Comptage min/max contre LSTM | Mon LSTM est simplifié ; le résultat n'est pas une preuve contre DeepLog |
| « Profil + cumul = meilleur algorithme » | Vrai sur intrusions durables (3.4), **faux sur SEA** (3.5) : rétracté comme conclusion générale |
| 56 % puis 61,9 % sur SEA | Seuil mal posé ; corrigé en reproduisant l'article (variante choisie parmi 12) |
| Sessions longues « 100 % » et règle « 92 % » | Notation trop généreuse ; en notation stricte : 81 % et 3 % |
| Score hybride | Conçu après avoir vu les résultats de la simulation ; confirmé sur de nouveaux tirages |
| Seuil de signalement des profils z > 4 | Trop strict (33 % des comptes compromis signalés) ; passé à z > 3 après un premier jeu, **puis validé sur 4 tirages neufs** (71 %) |
| Prior de pairs pour les nouveaux liens | Aucun gain mesuré ; laissé désactivé par défaut |
| Ancre retardée, bigrammes, Isolation Forest, One-Class SVM, LOF | Essayés, abandonnés (sans gain ou moins bons) |
| Bugs du parseur | Révélés par de vrais journaux (3.7) |

---

## 7. Limites

- **Pas de validation sur de vrais journaux d'authentification étiquetés.** La simulation est écrite par moi : elle favorise ce que j'ai prévu d'y mettre.
- Les attaquants simulés ne s'adaptent pas au moteur (hors section 3.2).
- Aucun **ordre d'événements** dans une journée ; chaque champ est jugé séparément, sans corrélation.
- Granularité d'**un jour** : pas de détection en temps réel.
- **Démarrage à froid** : 5 jours minimum par entité. Un apprentissage pollué est appris comme normal ; le contrôle des profils n'en rattrape qu'une partie.
- État non sauvegardé ; passage à l'échelle de type LANL complet non testé (le script charge tout en mémoire).
- Le moteur n'a été exécuté sur des données réelles que pour le parseur et un cas d'usage (`Linux_2k`), sans étiquettes.
- **Données personnelles.** Les historiques git contiennent des identités ; elles n'ont servi qu'en local comme identifiants. Pour des journaux d'entreprise, pseudonymiser avant analyse.

---

## 8. Reproduire

Prérequis : Python 3, `numpy`, `scikit-learn`, `git`.

```bash
# Journaux réels pour le parseur
curl -O https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
python3 parseur.py OpenSSH_2k.log --annee 2025        # evenements.jsonl, rejets.log

# Moteur sur vos propres journaux
python3 moteur.py auth.log --jours 30 --annee 2026    # profils.json, alertes.csv, incidents.csv, champs.txt

# Évaluation sévère sur l'entreprise simulée
python3 test_critique.py 30        # puis 31, 32, 33 (et « bruit » en second argument)
python3 test_critique.py agreger
```

Sources de données utilisées : `logpai/loghub`, `OTRF/Security-Datasets`, `wuyifan18/DeepLog` (sessions HDFS), `coulls/masquerade` (jeu SEA), historiques git de projets open source.

---

## 9. Fichiers

| Fichier | Contenu |
|---|---|
| `parseur.py`, `moteur.py` | Produit final |
| `test_critique.py` | Évaluation sévère (notation stricte, témoin, profils compromis, bruit) |
| `test_moteur.py`, `test_profils_machines.py`, `profils.py` | Simulation d'entreprise et première version du moteur |
| `sea_masquerade.py`, `sea_suite.py`, `reproduction_maxion.py` | Jeu SEA et reproduction de Maxion et Townsend |
| `banc_essai.py`, `analyse.py`, `confirmation.py` | Prise de contrôle de compte sur commits ; confirmation sur projets neufs |
| `test_profils_reels.py`, `test_trois_gardes_reel.py`, `algo_trois_gardes.py` | Profils et cumul sur commits ou simulation |
| `test_empoisonnement.py`, `test_logs_hdfs.py` | Empoisonnement (simulation) et jeu HDFS |

---

## 10. Références

- Du, Li, Zheng, Srikumar. *DeepLog*, CCS 2017 ; He et al. *Drain*, ICWS 2017.
- Schonlau et al. *Computer Intrusion: Detecting Masquerades*, Statistical Science, 2001.
- Maxion, Townsend. *Masquerade Detection Using Truncated Command Lines*, DSN 2002.
- Rubinstein et al. *ANTIDOTE*, IMC 2009 ; Kloft, Laskov. *Security Analysis of Online Centroid Anomaly Detection*, JMLR 13, 2012.
- Yu et al. *Deep Learning or Classical Machine Learning? An Empirical Study on Log-Based Anomaly Detection*, ICSE 2024.
- *Friction Control for Risk-Based Authentication: The Price of the Guarantee in Poisoned Events*, arXiv 2612.09077.
- Page, E. S. *Continuous Inspection Schemes*, Biometrika, 1954.
