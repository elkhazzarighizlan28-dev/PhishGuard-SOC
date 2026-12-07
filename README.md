# 🛡️ PhishGuard SOC

[![CI](https://github.com/elkhazzarighizlan28-dev/PhishGuard-SOC/actions/workflows/ci.yml/badge.svg)](https://github.com/elkhazzarighizlan28-dev/PhishGuard-SOC/actions/workflows/ci.yml)

Application web de **détection et d'investigation d'e-mails de phishing**, avec un mini **SOC** (gestion d'incidents, journal d'audit infalsifiable, rapports), déployable avec **Docker** derrière un **WAF ModSecurity**, et vérifiée par une chaîne **CI/CD** (tests, scan **Trivy**).

> Projet réalisé dans un cadre pédagogique. Il illustre une démarche DevSecOps de bout en bout : développement, tests, conteneurisation, analyse de sécurité et durcissement.

<!-- Ajouter les captures dans docs/screenshots/ puis décommenter -->
<!--
![Analyse d'un e-mail](docs/screenshots/analyse.png)
![SOC Dashboard](docs/screenshots/dashboard.png)
-->

---

## Sommaire

1. [Fonctionnalités](#fonctionnalités)
2. [Architecture](#architecture)
3. [Lancer avec Docker](#lancer-avec-docker)
4. [Lancer sans Docker](#lancer-sans-docker)
5. [Comptes et rôles](#comptes-et-rôles)
6. [Sécurité](#sécurité)
7. [CI/CD](#cicd)
8. [Évaluation du moteur de détection](#évaluation-du-moteur-de-détection)
9. [Limites connues](#limites-connues)
10. [Structure du dépôt](#structure-du-dépôt)

---

## Fonctionnalités

### Analyse d'e-mails (`.eml`)

| Module | Ce qui est détecté |
|---|---|
| **Authentification** | Résultats SPF / DKIM / DMARC, pris en compte uniquement s'ils proviennent d'un `authserv-id` de confiance configuré |
| **Expéditeur** | Usurpation de marque dans le nom affiché, similarité de domaine, `Reply-To` différent de `From` |
| **Liens** | URL basées sur une adresse IP, liens HTTP non chiffrés, liens défangés dans les rapports |
| **Pièces jointes** | Extensions dangereuses (`.exe`, `.js`, `.vbs`, …), documents avec macros (`.docm`, `.xlsm`), **double extension** (`facture.pdf.exe`), incohérence type MIME / extension, empreinte SHA-256 |
| **Langage** | Vocabulaire d'urgence |
| **Indicateurs** | Extraction d'IOC, analyse des en-têtes `Received`, correspondance MITRE ATT&CK |

Le résultat est un **score de risque sur 100** et un niveau : `LOW` (< 20), `MEDIUM` (≥ 20), `HIGH` (≥ 40), `CRITICAL` (≥ 70), avec la liste détaillée des constats.

### Mini SOC

- Enregistrement d'une analyse comme **incident**
- Statuts, **notes** et **tags**
- **Journal d'audit** chaîné par hachage : toute modification d'une entrée passée est détectable
- Tendances et rapports **JSON** / **PDF**
- Aucun fichier d'e-mail n'est conservé sur le serveur

### Authentification et rôles

Connexion obligatoire, trois rôles, comptes gérés en ligne de commande (voir [Comptes et rôles](#comptes-et-rôles)).

---

## Architecture

```mermaid
flowchart LR
    U[Navigateur] -->|HTTP(S)| W[WAF<br/>ModSecurity + OWASP CRS]
    W -->|réseau Docker interne| S[Streamlit<br/>interface + moteur de détection]
    S --> D[(SQLite<br/>volume Docker)]
```

- Le **WAF** est le seul service exposé (`127.0.0.1:8080` par défaut).
- L'application Streamlit n'est **pas publiée** sur l'hôte : elle n'est joignable que par le WAF.
- Streamlit joue à la fois le rôle de frontend et de backend : le code de `src/` est le backend (détection, authentification, incidents, rapports).
- Les données (comptes, incidents, audit) sont dans une base **SQLite** stockée dans le volume `phishguard-data`.

---

## Lancer avec Docker

Prérequis : Docker et Docker Compose.

```bash
git clone https://github.com/elkhazzarighizlan28-dev/PhishGuard-SOC.git
cd PhishGuard-SOC
docker compose up --build -d
docker compose ps
```

L'application est disponible sur **http://localhost:8080** (accessible uniquement depuis la machine).

Créer le premier compte administrateur (le mot de passe est demandé deux fois, 12 caractères minimum) :

```bash
docker compose exec phishguard python -m src.manage_users create admin --role admin
```

Pour activer la prise en compte de SPF/DKIM/DMARC :

```bash
PHISHGUARD_TRUSTED_AUTHSERV_IDS=mx.votre-entreprise.com docker compose up -d
```

Arrêter sans perdre les données : `docker compose down` (le volume est conservé).

---

## Lancer sans Docker

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m src.manage_users create admin --role admin
streamlit run app.py
```

Dans ce mode, la base est `data/incidents.db` (locale) : elle est distincte de celle du conteneur.

Tests :

```bash
pytest -q
```

---

## Comptes et rôles

| Rôle | Droits |
|---|---|
| `viewer` | Consulter le SOC Dashboard (lecture seule) |
| `analyst` | Analyser des e-mails, enregistrer des incidents, changer les statuts, ajouter notes et tags |
| `admin` | Tout ce qui précède, plus la gestion des comptes (CLI) |

```bash
python -m src.manage_users create alice --role analyst
python -m src.manage_users list
```

(Avec Docker : préfixer par `docker compose exec phishguard`.)

---

## Sécurité

**Application**

- Mots de passe hachés avec **scrypt** (sel aléatoire, comparaison à temps constant), 12 caractères minimum
- Verrouillage du compte après 5 échecs (15 minutes)
- Message d'erreur unique : on ne peut pas savoir si un identifiant existe
- Session expirée après 30 minutes d'inactivité ; compte et rôle relus depuis la base à chaque affichage
- Liens défangés dans les rapports, aucun e-mail conservé sur le serveur
- Journal d'audit chaîné par hachage, avec l'identité de l'auteur de chaque action

**Conteneurs**

- Image basée sur `python:3.14-slim`, mises à jour de sécurité Debian appliquées au build
- Application exécutée par un utilisateur **non root**
- `pip` désinstallé de l'image finale (non nécessaire à l'exécution)
- `cap_drop: ALL` sur le conteneur applicatif
- Port de l'application non publié ; WAF lié à `127.0.0.1`

**WAF**

- ModSecurity + **OWASP Core Rule Set** en mode blocage (`MODSEC_RULE_ENGINE: "On"`)
- Les méthodes `PUT` et `DELETE` sont autorisées, car Streamlit les utilise pour l'envoi de fichiers
- Vérification manuelle : une injection SQL et une tentative de traversée de répertoire reçoivent un `403`

> Remarque : l'option `no-new-privileges` n'est pas utilisée, car elle empêche le démarrage des conteneurs avec Docker installé via snap.

---

## CI/CD

Le workflow GitHub Actions (`.github/workflows/ci.yml`) s'exécute à chaque *push* sur `main` et à chaque *pull request* :

| Job | Rôle |
|---|---|
| `tests` | Installe les dépendances et lance `pytest` |
| `docker` | Construit l'image et vérifie qu'elle démarre (`/_stcore/health`) |
| `security` | **Trivy** : analyse de l'image (vulnérabilités `HIGH`/`CRITICAL` corrigeables) et du dépôt (secrets, mauvaises configurations) ; le job échoue si un problème est trouvé |

**Dependabot** propose chaque semaine les mises à jour des dépendances Python, des actions GitHub et de l'image Docker.

Un premier passage de Trivy avait signalé 6 vulnérabilités `HIGH` (paquet Debian `libzstd1` et dépendances embarquées dans `pip`). Elles ont été corrigées en appliquant les mises à jour Debian et en retirant `pip` de l'image finale.

---

## Évaluation du moteur de détection

Un jeu de test **synthétique** de 100 e-mails (50 phishing, 50 légitimes) est généré par script. Tous les domaines utilisés sont réservés à la documentation (`example.com/.net/.org`) et toutes les adresses IP appartiennent aux plages TEST-NET : aucun contenu dangereux.

```bash
python -m scripts.generate_dataset
python -m scripts.evaluate dataset
```

Le jeu contient volontairement des cas difficiles (phishing sans lien ni pièce jointe, e-mail légitime urgent, liste de diffusion avec `Reply-To` différent).

Résultats (« alerte » = score supérieur ou égal au seuil) :

| Seuil de score | Détection | Faux positifs | Précision |
|---|---|---|---|
| 20 (`MEDIUM`) | 80 % | 14 % | 85,1 % |
| 30 | 76 % | 0 % | 100 % |
| 40 (`HIGH`) | 48 % | 0 % | 100 % |
| 70 (`CRITICAL`) | 28 % | 0 % | 100 % |

**Comment lire ces chiffres**

- Ce jeu de test est **synthétique** et a été écrit en même temps que les règles du moteur. Il mesure si les règles fonctionnent sur les scénarios prévus, pas la performance sur du phishing réel.
- Les chiffres ne doivent pas être présentés comme un taux de détection en conditions réelles.
- Les faux positifs au seuil 20 viennent d'e-mails légitimes avec un `Reply-To` différent (listes de diffusion).

---

## Limites connues

- **Phishing sans signal technique** : un message d'ingénierie sociale pur (demande de virement sans lien ni pièce jointe) ou un lien vers un domaine sans signal évident n'est pas détecté par les règles actuelles.
- **Liste de marques limitée** : l'usurpation de marque repose sur une liste fixe ; les marques absentes de la liste ne sont pas reconnues.
- **Pas de réputation externe** : aucun service de renseignement sur les menaces n'est interrogé pour les URL, domaines ou IP.
- **WAF** : il filtre les requêtes HTTP mais n'inspecte pas le contenu des messages WebSocket de Streamlit ; il complète l'authentification et la validation des entrées, il ne les remplace pas.
- **HTTPS** : non inclus. Avant toute exposition sur Internet, placer un reverse proxy HTTPS (par exemple Caddy) devant le WAF. Les identifiants transitent en clair sur HTTP.
- **Pas d'interface d'administration** : les comptes se gèrent en ligne de commande.
- **Analyse d'e-mails réels** : analyser des e-mails de phishing réels dans un environnement isolé et ne jamais ouvrir leurs pièces jointes.

---

## Structure du dépôt

```text
.
├── app.py                  # Page d'analyse (point d'entrée Streamlit)
├── pages/                  # SOC Dashboard
├── src/                    # Backend : détection, authentification, incidents, rapports
├── samples/                # E-mails d'exemple
├── tests/                  # Tests automatiques (pytest)
├── scripts/                # Génération du jeu de test et évaluation
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── .github/
    ├── workflows/ci.yml    # Tests, build Docker, Trivy
    └── dependabot.yml
```

---

## Auteure

Ghizlan El Khazzari — [@elkhazzarighizlan28-dev](https://github.com/elkhazzarighizlan28-dev)