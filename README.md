# CyberShield AI

Laboratoire de cybersécurité associant une infrastructure réseau, la supervision des événements de sécurité et une première approche de priorisation des alertes.

Ce projet personnel est développé progressivement dans le cadre de mon parcours en cybersécurité, sur l’année 2026–2027. Il vise à construire un assistant SOC qui aide l’analyste à sélectionner les événements à examiner, tout en conservant une validation humaine pour les décisions sensibles.

## Objectifs

- Assurer la prise de relais entre deux pare-feu pfSense.
- Séparer les usages du laboratoire dans plusieurs réseaux.
- Centraliser et analyser des événements Linux et Windows avec Wazuh.
- Tester la détection de changements sur des fichiers et d’échecs d’authentification.
- Collecter les alertes, leur attribuer une priorité et présenter les résultats dans un tableau de bord.
- Expérimenter la détection d’anomalies avec Isolation Forest.

## Architecture du laboratoire

![Architecture du laboratoire CyberShield AI](architecture.png) 

Le laboratoire fonctionne avec des machines virtuelles VMware Workstation.

| Composant | Rôle dans le projet |
| --- | --- |
| Deux pare-feu pfSense | Filtrage, routage et haute disponibilité avec CARP, pfsync et XMLRPC |
| Wazuh | Supervision, surveillance de l’intégrité des fichiers et analyse des événements de sécurité |
| Windows Server | Contrôleur de domaine Active Directory, gestion des identités et source de journaux de sécurité |
| CyberShield AI sur Ubuntu | Collecte des alertes, traitement Python et visualisation des résultats |
| Kali Linux | Réalisation des tests de sécurité dans le laboratoire |
| Splunk | Installation d’un outil complémentaire d’analyse de journaux ; son exploitation n’est pas détaillée à ce stade |

Les interfaces pfSense distinguent les réseaux **WAN, ADMIN, DATA, IOT, SERVER et SYNCHRO**. La liaison SYNCHRO est dédiée aux échanges entre les deux pare-feu.

## Réalisations

### Haute disponibilité pfSense

- Configuration d’un pare-feu principal et d’un secondaire.
- Mise en place de cinq adresses IP virtuelles CARP.
- Synchronisation des états des connexions avec pfsync.
- Transmission des éléments de configuration sélectionnés avec XMLRPC, du principal vers le secondaire.
- Configuration des règles de filtrage sur la liaison SYNCHRO.
- Utilisation de la VIP WAN pour les règles de NAT sortant des réseaux ADMIN et SERVER.
- Test de désactivation contrôlée de CARP, puis test d’arrêt complet du principal.

Le secondaire a pris le relais pendant les tests. Aucune durée de basculement ni absence totale de perte de paquets n’est revendiquée.

### Supervision avec Wazuh

- Installation des composants centraux de Wazuh.
- Surveillance d’un dossier de test avec le module File Integrity Monitoring (FIM).
- Tests de création, de modification et de suppression d’un fichier.
- Activation du mode whodata avec auditd pour examiner l’utilisateur et le processus associés aux changements.

### Windows Server et Active Directory

- Configuration du serveur SRV-DC01 et du domaine `cybershield.test`.
- Organisation des utilisateurs, groupes, postes et serveurs dans l’annuaire.
- Configuration des catégories d’audit utiles à la supervision.
- Recherche des événements liés au compte de test `user1` dans Wazuh.
- Analyse d’échecs d’authentification Kerberos et NTLM.

### Tests de sécurité

Les tests sont réalisés sur les machines de mon laboratoire. Ils comprennent une reconnaissance des services joignables depuis Kali et des essais d’authentification SMB et RDP.

Les traces sont rapprochées à partir de l’horodatage, du compte cible, de l’adresse source et du protocole. Les messages d’un outil de test ne suffisent pas, à eux seuls, à confirmer la collecte ou la détection d’un événement dans Wazuh.

## Collecte et priorisation des alertes

Une première collecte sur une fenêtre de 48 heures a produit **5 746 alertes**.

| Source | Nombre d’alertes |
| --- | ---: |
| Windows-Server | 5 017 |
| wazuh | 671 |
| Cybershield-ai | 58 |
| **Total** | **5 746** |

Le traitement par règles a classé **125 alertes dans la catégorie Critique**. Un tableau de bord HTML présente la répartition des alertes, leur évolution temporelle et une sélection des quinze alertes les plus prioritaires. Ce Top 15 est un extrait du classement, et non le total des alertes collectées.

Une étape distincte expérimente **Isolation Forest** pour signaler des événements atypiques. La priorité calculée par règles et le résultat du modèle sont deux informations différentes : une anomalie n’est pas automatiquement une attaque confirmée.

### Scripts Python

Les quatre scripts sont disponibles dans le dossier `scripts` :

| Script | Fonction |
| --- | --- |
| `collect_alerts.py` | Collecter les alertes depuis l’indexer Wazuh et les enregistrer en CSV |
| `score_alerts.py` | Attribuer une priorité selon la gravité, les échecs répétés et les tags MITRE ATT&CK |
| `build_dashboard.py` | Générer un tableau de bord HTML à partir des alertes priorisées |
| `isolation_forest.py` | Expérimenter la détection d’anomalies avec Isolation Forest |

### Installation

Les commandes suivantes sont à exécuter sur Ubuntu, depuis la racine du dépôt.

Créer un environnement Python et installer les dépendances :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pandas requests numpy scikit-learn
```

Si le module `venv` est absent :

```bash
sudo apt install python3-venv
```

### Connexion à Wazuh

Configurer l’adresse de l’indexer et les identifiants d’un compte autorisé à lire les alertes :

```bash
export WAZUH_INDEXER="https://IP_DU_WAZUH:9200"
export WAZUH_USER="UTILISATEUR_WAZUH"
read -rsp "Mot de passe Wazuh : " WAZUH_PASSWORD
echo
export WAZUH_PASSWORD
```

Remplacer les valeurs d’exemple par celles du laboratoire. Le mot de passe saisi reste masqué et ne doit pas être ajouté au dépôt.

Dans sa version actuelle, le collecteur désactive la vérification du certificat TLS pour le laboratoire. Une utilisation hors laboratoire nécessite de configurer la vérification du certificat.

### Exécution

Collecter les alertes des dernières 48 heures :

```bash
python scripts/collect_alerts.py --heures 48 --sortie alerts.csv
```

Calculer leur priorité :

```bash
python scripts/score_alerts.py --entree alerts.csv --sortie alerts_scored.csv
```

Générer le tableau de bord :

```bash
python scripts/build_dashboard.py --entree alerts_scored.csv --sortie dashboard.html
```

Ouvrir ensuite `dashboard.html` dans un navigateur. Ce tableau de bord présente le classement par règles.

Exécuter séparément la détection d’anomalies :

```bash
python scripts/isolation_forest.py --entree alerts_scored.csv --sortie alerts_ia.csv
```

Le modèle est entraîné et appliqué sur les données du même fichier. Le paramètre de contamination vaut `0.02` par défaut et sert à fixer le seuil de détection ; il ne mesure pas la proportion réelle d’attaques.

Le score d’anomalie est relatif au lot analysé et ne représente pas une probabilité d’attaque. Les résultats nécessitent une analyse humaine.

Les fichiers CSV produits peuvent contenir des informations du laboratoire : comptes, adresses IP et événements de sécurité. Ils ne sont pas destinés à être publiés tels quels.

## Difficultés rencontrées

Certains échecs d’authentification étaient visibles dans le journal Sécurité de Windows mais introuvables dans la vue Wazuh consultée au moment du test.

Le diagnostic distingue plusieurs étapes : production de l’événement par Windows, collecte par l’agent, analyse par Wazuh et recherche dans le tableau de bord. La présence d’autres alertes Windows confirme une collecte effective, sans démontrer que chaque événement attendu est disponible.

La cause exacte de l’absence de certains événements dans la vue initiale reste à établir. Ce point fait partie des vérifications à poursuivre.

## Limites actuelles

- Les deux pare-feu sont hébergés sur le même PC physique : ils ne protègent pas contre une panne de cet hôte.
- Les tests reposent sur un environnement de laboratoire et un jeu de données limité.
- Les scores et les premiers résultats du modèle nécessitent une évaluation des faux positifs et des événements manqués.


## Suite du projet

- Fiabiliser et vérifier la collecte des journaux Windows.
- Compléter les tests de segmentation et de filtrage réseau.
- Maintenir la documentation et améliorer la robustesse des quatre scripts Python.
- Évaluer séparément le classement par règles et la détection d’anomalies.
- Étudier la réintégration des résultats dans Wazuh.
- Expérimenter des réponses contrôlées avec validation humaine.

## Documentation
Le rapport présente l’architecture, les configurations, les tests et les résultats du laboratoire.

[Consulter le rapport complet CyberShield AI](CyberShield_AI_Final.pdf)


## Auteur

**Ben Abdelamine ABDILLAH**  
Projet personnel CyberShield AI — 2026–2027.
