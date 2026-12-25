#!/usr/bin/env python3
"""
CyberShield AI - Etape 3 : dashboard visuel des alertes scorees.

Lit le CSV produit par score_alerts.py et genere une page HTML
autonome (aucune librairie externe, fonctionne hors-ligne) avec :
  - un graphique en barres : nombre d'alertes par categorie de priorite
  - un graphique en barres : nombre d'alertes par machine (agent)
  - une courbe : nombre d'alertes Critique/Eleve par heure dans le temps
  - un tableau des 15 alertes les plus prioritaires

Utilisation :
    python3 build_dashboard.py --entree alerts_scored.csv --sortie dashboard.html
"""
import argparse
import html

import pandas as pd

COULEURS = {
    "Critique": "#b00020",
    "Eleve": "#e07b00",
    "Moyen": "#c9a227",
    "Faible": "#4a7a4a",
}
ORDRE_CATEGORIES = ["Critique", "Eleve", "Moyen", "Faible"]


def barre_horizontale(label, valeur, valeur_max, couleur):
    """Construit une ligne de graphique en barres horizontales en pur HTML/CSS."""
    largeur_pct = 0 if valeur_max == 0 else round(100 * valeur / valeur_max, 1)
    return f"""
    <div class="barre-ligne">
      <span class="barre-label">{html.escape(str(label))}</span>
      <div class="barre-fond">
        <div class="barre-remplie" style="width:{largeur_pct}%; background:{couleur};"></div>
      </div>
      <span class="barre-valeur">{valeur}</span>
    </div>"""


def courbe_svg(series, couleur, largeur=760, hauteur=160):
    """Construit une courbe SVG simple (polyline) a partir d'une liste de valeurs."""
    if not series or max(series) == 0:
        return f'<svg width="{largeur}" height="{hauteur}"></svg>'
    marge = 20
    maxi = max(series)
    n = len(series)
    pas_x = (largeur - 2 * marge) / max(n - 1, 1)
    points = []
    for i, v in enumerate(series):
        x = marge + i * pas_x
        y = hauteur - marge - (v / maxi) * (hauteur - 2 * marge)
        points.append(f"{x:.1f},{y:.1f}")
    polyline = " ".join(points)
    cercles = "".join(
        f'<circle cx="{p.split(",")[0]}" cy="{p.split(",")[1]}" r="3" fill="{couleur}"/>'
        for p in points
    )
    return f"""
    <svg width="{largeur}" height="{hauteur}" style="background:#fafafa;border:1px solid #ddd;">
      <polyline points="{polyline}" fill="none" stroke="{couleur}" stroke-width="2"/>
      {cercles}
    </svg>"""


def texte_ou_vide(valeur):
    """Evite d'afficher 'nan' dans le tableau quand une case est vide."""
    if pd.isna(valeur):
        return "-"
    return str(valeur)


def ligne_tableau(row):
    return f"""<tr>
      <td>{html.escape(texte_ou_vide(row['timestamp']))}</td>
      <td>{html.escape(texte_ou_vide(row['agent']))}</td>
      <td>{html.escape(texte_ou_vide(row['user']))}</td>
      <td>{html.escape(texte_ou_vide(row['src_ip']))}</td>
      <td>{html.escape(texte_ou_vide(row['description']))}</td>
      <td style="font-weight:bold;">{row['score_priorite']}</td>
      <td><span class="badge" style="background:{COULEURS.get(row['categorie_priorite'],'#999')}">{html.escape(str(row['categorie_priorite']))}</span></td>
    </tr>"""


def main():
    p = argparse.ArgumentParser(description="Genere un dashboard HTML a partir des alertes scorees")
    p.add_argument("--entree", default="alerts_scored.csv")
    p.add_argument("--sortie", default="dashboard.html")
    args = p.parse_args()

    df = pd.read_csv(args.entree, parse_dates=["timestamp"])

    # --- Graphique 1 : repartition par categorie ---
    compte_cat = df["categorie_priorite"].value_counts().reindex(ORDRE_CATEGORIES).fillna(0).astype(int)
    max_cat = compte_cat.max()
    html_barres_cat = "".join(
        barre_horizontale(cat, compte_cat[cat], max_cat, COULEURS[cat]) for cat in ORDRE_CATEGORIES
    )

    # --- Graphique 2 : repartition par agent ---
    compte_agent = df["agent"].value_counts().head(8)
    max_agent = compte_agent.max() if not compte_agent.empty else 0
    html_barres_agent = "".join(
        barre_horizontale(agent, n, max_agent, "#2f5fa8") for agent, n in compte_agent.items()
    )

    # --- Graphique 3 : evolution dans le temps (alertes Critique + Eleve, par heure) ---
    df_grave = df[df["categorie_priorite"].isin(["Critique", "Eleve"])].copy()
    svg_courbe = "<p>Pas assez de donnees pour tracer une courbe.</p>"
    if not df_grave.empty:
        df_grave["heure"] = df_grave["timestamp"].dt.floor("h")
        serie = df_grave.groupby("heure").size().sort_index()
        svg_courbe = courbe_svg(list(serie.values), "#b00020")
        bornes = f"<p class='legende-temps'>De {serie.index.min()} a {serie.index.max()} (par heure)</p>"
        svg_courbe = svg_courbe + bornes

    # --- Tableau : top 15 alertes prioritaires ---
    top15 = df.sort_values("score_priorite", ascending=False).head(15)
    lignes_tableau = "".join(ligne_tableau(r) for _, r in top15.iterrows())

    total = len(df)
    nb_critique = int(compte_cat.get("Critique", 0))

    page = f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>CyberShield AI - Dashboard des alertes</title>
<style>
  body {{ font-family: Arial, Helvetica, sans-serif; margin: 0; padding: 24px; background:#f3f3f3; color:#222; }}
  h1 {{ margin-bottom:4px; }}
  .sous-titre {{ color:#555; margin-top:0; }}
  .cartes {{ display:flex; gap:16px; margin: 20px 0; flex-wrap:wrap; }}
  .carte {{ background:white; border:1px solid #ddd; border-radius:8px; padding:16px 20px; min-width:150px; }}
  .carte .chiffre {{ font-size:28px; font-weight:bold; }}
  .section {{ background:white; border:1px solid #ddd; border-radius:8px; padding:20px; margin-bottom:20px; }}
  .barre-ligne {{ display:flex; align-items:center; gap:10px; margin:8px 0; }}
  .barre-label {{ width:150px; font-size:14px; }}
  .barre-fond {{ flex:1; background:#eee; border-radius:4px; height:18px; overflow:hidden; }}
  .barre-remplie {{ height:100%; }}
  .barre-valeur {{ width:50px; text-align:right; font-size:13px; color:#555; }}
  table {{ border-collapse: collapse; width:100%; font-size:13px; }}
  th, td {{ border-bottom:1px solid #eee; padding:6px 8px; text-align:left; }}
  th {{ background:#fafafa; }}
  .badge {{ color:white; padding:2px 8px; border-radius:10px; font-size:12px; }}
  .legende-temps {{ font-size:12px; color:#777; }}
</style>
</head>
<body>
  <h1>CyberShield AI - Dashboard des alertes</h1>
  <p class="sous-titre">Genere a partir de {total} alertes collectees depuis Wazuh et scorees par le script score_alerts.py</p>

  <div class="cartes">
    <div class="carte"><div class="chiffre">{total}</div>Alertes totales</div>
    <div class="carte" style="border-left:4px solid {COULEURS['Critique']}"><div class="chiffre">{nb_critique}</div>Critiques</div>
    <div class="carte" style="border-left:4px solid {COULEURS['Eleve']}"><div class="chiffre">{int(compte_cat.get('Eleve',0))}</div>Elevees</div>
    <div class="carte" style="border-left:4px solid {COULEURS['Moyen']}"><div class="chiffre">{int(compte_cat.get('Moyen',0))}</div>Moyennes</div>
    <div class="carte" style="border-left:4px solid {COULEURS['Faible']}"><div class="chiffre">{int(compte_cat.get('Faible',0))}</div>Faibles</div>
  </div>

  <div class="section">
    <h2>Repartition des alertes par categorie de priorite</h2>
    {html_barres_cat}
  </div>

  <div class="section">
    <h2>Repartition des alertes par machine</h2>
    {html_barres_agent}
  </div>

  <div class="section">
    <h2>Evolution des alertes graves (Critique + Eleve) dans le temps</h2>
    {svg_courbe}
  </div>

  <div class="section">
    <h2>Top 15 des alertes les plus prioritaires</h2>
    <table>
      <tr><th>Horodatage</th><th>Machine</th><th>Utilisateur</th><th>IP source</th><th>Description</th><th>Score</th><th>Categorie</th></tr>
      {lignes_tableau}
    </table>
  </div>
</body>
</html>"""

    with open(args.sortie, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"Dashboard genere : {args.sortie}")


if __name__ == "__main__":
    main()
