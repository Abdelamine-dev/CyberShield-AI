#!/usr/bin/env python3
"""
CyberShield AI - Etape 2 : score de priorite des alertes.

Prend en entree le CSV genere par collect_alerts.py et calcule, pour
chaque alerte, un score de priorite base sur 3 criteres :
  1. Le niveau de gravite deja donne par Wazuh (rule.level)
  2. La repetition d'echecs (force brute) : nb d'echecs du meme
     utilisateur / de la meme IP source dans une fenetre de 10 minutes
  3. La presence d'un tag MITRE ATT&CK (technique connue d'attaque)

Utilisation :
    python3 score_alerts.py --entree alerts.csv --sortie alerts_scored.csv
"""
import argparse

import pandas as pd

# Mots-cles qui indiquent un echec d'authentification dans la description Wazuh
MOTS_CLES_ECHEC = ["failure", "failed", "echec", "bad password", "invalid"]

# Fenetre de temps (en minutes) pour detecter une rafale d'echecs (force brute)
FENETRE_MINUTES = 10
# Nombre d'echecs dans cette fenetre a partir duquel on considere que c'est une force brute
SEUIL_FORCE_BRUTE = 5


def est_un_echec(description):
    """Renvoie True si la description de la regle Wazuh ressemble a un echec d'authentification."""
    if not isinstance(description, str):
        return False
    d = description.lower()
    return any(mot in d for mot in MOTS_CLES_ECHEC)


def compter_echecs_recents(df):
    """
    Pour chaque alerte d'echec, compte combien d'autres echecs de la MEME
    cle (utilisateur si connu, sinon IP source) se sont produits dans les
    10 minutes precedentes. C'est ce qui permet de reperer une force brute :
    un seul echec est normal, 50 echecs en 2 minutes ne le sont pas.
    """
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["cle_source"] = df["user"].fillna(df["src_ip"]).fillna("inconnu")
    compteurs = [0] * len(df)

    # on ne regarde que les lignes qui sont des echecs
    echecs = df[df["est_echec"]]
    for cle, groupe in echecs.groupby("cle_source"):
        temps = groupe["timestamp"].values
        indices = groupe.index.to_numpy()
        for i, t in zip(indices, temps):
            fenetre_debut = t - pd.Timedelta(minutes=FENETRE_MINUTES)
            nb = ((temps >= fenetre_debut) & (temps <= t)).sum()
            compteurs[i] = int(nb)

    df["echecs_recents"] = compteurs
    return df


def calculer_score(df):
    """Combine les 3 criteres en un score de priorite unique (0 a 100+)."""
    df["est_echec"] = df["description"].apply(est_un_echec)
    df = compter_echecs_recents(df)

    # 1. Score de base : le niveau Wazuh (0-16 en general) ramene sur une
    #    echelle de 0 a 60 pour laisser de la place aux bonus.
    score_niveau = df["niveau"].fillna(0).astype(float) * (60 / 16)

    # 2. Bonus force brute : +8 points par echec recent au-dela du seuil,
    #    plafonne a 40 points pour eviter qu'une alerte n'explose le score.
    bonus_force_brute = ((df["echecs_recents"] - SEUIL_FORCE_BRUTE).clip(lower=0) * 8).clip(upper=40)

    # 3. Bonus MITRE : une alerte deja reconnue comme une technique d'attaque
    #    connue (ex: T1098 Account Manipulation) merite d'etre remontee.
    bonus_mitre = df["mitre_id"].fillna("").astype(str).str.len().gt(0) * 15

    df["score_priorite"] = (score_niveau + bonus_force_brute + bonus_mitre).round(1)

    # Categorie lisible pour le rapport / dashboard
    def categorie(score):
        if score >= 80:
            return "Critique"
        if score >= 50:
            return "Eleve"
        if score >= 20:
            return "Moyen"
        return "Faible"

    df["categorie_priorite"] = df["score_priorite"].apply(categorie)
    return df


def main():
    p = argparse.ArgumentParser(description="Calcule un score de priorite pour les alertes Wazuh")
    p.add_argument("--entree", default="alerts.csv")
    p.add_argument("--sortie", default="alerts_scored.csv")
    args = p.parse_args()

    df = pd.read_csv(args.entree, parse_dates=["timestamp"])
    df = calculer_score(df)
    df = df.sort_values("score_priorite", ascending=False)

    df.to_csv(args.sortie, index=False)
    print(f"{len(df)} alertes scorees, sauvegardees dans {args.sortie}\n")

    print("Repartition par categorie :")
    print(df["categorie_priorite"].value_counts().to_string(), "\n")

    print("Top 10 des alertes les plus prioritaires :")
    colonnes = ["timestamp", "agent", "user", "src_ip", "description", "score_priorite", "categorie_priorite"]
    print(df[colonnes].head(10).to_string(index=False))


if __name__ == "__main__":
    main()
