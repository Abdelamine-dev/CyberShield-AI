#!/usr/bin/env python3
"""
CyberShield AI - Etape 4 : detection d'anomalie par Machine Learning (Isolation Forest).

Contrairement a score_alerts.py (qui applique des regles qu'on a ecrites
nous-memes), ce script laisse un modele de Machine Learning apprendre
TOUT SEUL ce qui est "normal" dans les donnees, et signale ce qui s'en
ecarte - meme des schemas qu'on n'aurait pas explicitement prevus avec
des regles.

Principe de l'Isolation Forest (image simple) :
    Imagine qu'on doive isoler chaque alerte des autres en lui posant
    une suite de questions simples ("son niveau est-il > 8 ?", "s'est-elle
    produite apres minuit ?"...). Une alerte "normale", qui ressemble a
    plein d'autres, a besoin de beaucoup de questions avant d'etre isolee
    toute seule. Une alerte "bizarre", qui ne ressemble a (presque)
    aucune autre, est isolee en tres peu de questions. Le modele construit
    des centaines d'arbres de questions aleatoires et mesure, pour
    chaque alerte, le nombre moyen de questions necessaires : moins il y
    en a, plus l'alerte est consideree comme une anomalie.

Utilisation :
    pip install scikit-learn --break-system-packages   (si pas deja installe)
    python3 isolation_forest.py --entree alerts_scored.csv --sortie alerts_ia.csv
"""
import argparse

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

MOTS_CLES_ECHEC = ["failure", "failed", "echec", "bad password", "invalid"]
FENETRE_MINUTES = 10


def est_un_echec(description):
    if not isinstance(description, str):
        return False
    d = description.lower()
    return any(mot in d for mot in MOTS_CLES_ECHEC)


def compter_echecs_recents(df):
    """Meme logique que dans score_alerts.py : nb d'echecs de la meme source dans les 10 dernieres minutes."""
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["cle_source"] = df["user"].fillna(df.get("src_ip")).fillna("inconnu")
    compteurs = [0] * len(df)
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


def construire_features(df):
    """Construit le tableau de caracteristiques numeriques que le modele va analyser."""
    df["est_echec"] = df["description"].apply(est_un_echec)
    df = compter_echecs_recents(df)
    df["heure_jour"] = df["timestamp"].dt.hour
    df["a_tag_mitre"] = df["mitre_id"].fillna("").astype(str).str.len().gt(0).astype(int)
    df["est_echec_num"] = df["est_echec"].astype(int)

    colonnes_features = ["niveau", "heure_jour", "echecs_recents", "a_tag_mitre", "est_echec_num"]
    X = df[colonnes_features].fillna(0)
    return df, X


def main():
    p = argparse.ArgumentParser(description="Detection d'anomalie des alertes par Isolation Forest")
    p.add_argument("--entree", default="alerts_scored.csv")
    p.add_argument("--sortie", default="alerts_ia.csv")
    p.add_argument("--contamination", type=float, default=0.02,
                   help="proportion d'alertes attendue comme anormale (0.02 = 2 pourcent)")
    args = p.parse_args()

    df = pd.read_csv(args.entree, parse_dates=["timestamp"])
    df, X = construire_features(df)

    modele = IsolationForest(
        n_estimators=200,       # nombre d'arbres de decision aleatoires construits
        contamination=args.contamination,  # proportion d'anomalies attendue
        random_state=42,        # graine fixe : resultats reproductibles d'une execution a l'autre
    )
    modele.fit(X)

    # score_samples : plus la valeur est basse, plus l'alerte est isolee facilement -> plus elle est anormale.
    # On l'inverse et on la ramene sur une echelle 0-100 pour qu'elle soit lisible comme un score de priorite.
    scores_bruts = modele.score_samples(X)
    df["anomalie_score_ia"] = (100 * (scores_bruts.max() - scores_bruts) / (scores_bruts.max() - scores_bruts.min())).round(1)
    df["anomalie_ia"] = np.where(modele.predict(X) == -1, "Anomalie", "Normal")

    df = df.sort_values("anomalie_score_ia", ascending=False)
    df.to_csv(args.sortie, index=False)

    nb_anomalies = (df["anomalie_ia"] == "Anomalie").sum()
    print(f"{len(df)} alertes analysees, {nb_anomalies} signalees comme anomalies par le modele.\n")

    print("Top 10 des alertes les plus anormales selon l'IA :")
    colonnes = ["timestamp", "agent", "user", "src_ip", "description", "anomalie_score_ia", "anomalie_ia"]
    colonnes = [c for c in colonnes if c in df.columns]
    print(df[colonnes].head(10).to_string(index=False))

    # Si le fichier d'entree contenait deja la categorie du score a regles, on compare les deux approches.
    if "categorie_priorite" in df.columns:
        print("\nComparaison avec le score a regles (categorie_priorite) :")
        print(pd.crosstab(df["categorie_priorite"], df["anomalie_ia"]).to_string())


if __name__ == "__main__":
    main()
