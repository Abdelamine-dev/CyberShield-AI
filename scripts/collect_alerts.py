#!/usr/bin/env python3
"""
CyberShield AI - Etape 1 : collecte des alertes Wazuh.

Les alertes sont stockees dans l'indexer Wazuh (index wazuh-alerts-*, port 9200).
Ce script les interroge, les aplatit en tableau (DataFrame) et les sauvegarde en CSV.

Utilisation :
    export WAZUH_INDEXER="https://IP_DU_WAZUH:9200"
    export WAZUH_USER="admin"
    export WAZUH_PASSWORD="mot_de_passe_admin_wazuh"
    python3 collect_alerts.py --heures 24 --sortie alerts.csv
"""
import argparse
import os
import sys

import pandas as pd
import requests
import urllib3

# Lab : certificat auto-signe de Wazuh. En production on utiliserait verify=<ca.pem>.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def recuperer_alertes(url, user, mdp, heures, taille_max):
    """Interroge l'indexer et renvoie la liste brute des alertes."""
    requete = {
        "size": 1000,
        "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}],
        "query": {"range": {"@timestamp": {"gte": f"now-{heures}h"}}},
    }
    alertes, dernier_tri = [], None
    while len(alertes) < taille_max:
        if dernier_tri:
            requete["search_after"] = dernier_tri
        r = requests.post(
            f"{url}/wazuh-alerts-*/_search",
            json=requete, auth=(user, mdp), verify=False, timeout=30,
        )
        r.raise_for_status()
        lot = r.json()["hits"]["hits"]
        if not lot:
            break
        alertes.extend(h["_source"] for h in lot)
        dernier_tri = lot[-1]["sort"]
    return alertes


def aplatir(alertes):
    """Garde uniquement les champs utiles a l'IA (1 ligne = 1 alerte)."""
    lignes = []
    for a in alertes:
        regle = a.get("rule", {})
        data = a.get("data", {})
        win = data.get("win", {}).get("eventdata", {})
        lignes.append({
            "timestamp": a.get("@timestamp"),
            "agent": a.get("agent", {}).get("name"),
            "agent_ip": a.get("agent", {}).get("ip"),
            "rule_id": regle.get("id"),
            "niveau": regle.get("level"),
            "description": regle.get("description"),
            "groupes": ",".join(regle.get("groups", [])),
            "mitre_id": ",".join(regle.get("mitre", {}).get("id", [])),
            "mitre_tactique": ",".join(regle.get("mitre", {}).get("tactic", [])),
            "src_ip": data.get("srcip") or win.get("ipAddress"),
            "user": data.get("dstuser") or win.get("targetUserName"),
            "fichier": a.get("syscheck", {}).get("path"),
            "evenement_fim": a.get("syscheck", {}).get("event"),
        })
    df = pd.DataFrame(lignes)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


def main():
    p = argparse.ArgumentParser(description="Collecte des alertes Wazuh")
    p.add_argument("--heures", type=int, default=24, help="fenetre de temps")
    p.add_argument("--max", type=int, default=50000, help="nombre max d'alertes")
    p.add_argument("--sortie", default="alerts.csv")
    args = p.parse_args()

    try:
        url = os.environ["WAZUH_INDEXER"].rstrip("/")
        user = os.environ["WAZUH_USER"]
        mdp = os.environ["WAZUH_PASSWORD"]
    except KeyError as e:
        sys.exit(f"Variable d'environnement manquante : {e}")

    alertes = recuperer_alertes(url, user, mdp, args.heures, args.max)
    df = aplatir(alertes)
    if df.empty:
        sys.exit("Aucune alerte trouvee sur cette periode.")

    df.to_csv(args.sortie, index=False)
    print(f"{len(df)} alertes sauvegardees dans {args.sortie}\n")
    print("Alertes par machine :")
    print(df["agent"].value_counts().to_string(), "\n")
    print("Top 5 des regles :")
    print(df["description"].value_counts().head(5).to_string())


if __name__ == "__main__":
    main()
