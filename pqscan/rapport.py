"""Rapport texte lisible, en français, à partir du résultat de scoring.construire_resultat()."""

import shutil
import textwrap

from . import config, scoring

STATUTS = {   # libellé affiché, code couleur ANSI
    "ok": ("OK", "32"),
    "attention": ("À SURVEILLER", "33"),
    "echec": ("À CORRIGER", "31"),
    "info": ("INFO", "36"),
    "non_teste": ("NON TESTÉ", "90"),
}
COULEURS_NOTE = {"A+": "32", "A": "32", "B": "32", "C": "33", "D": "33", "E": "31", "F": "31"}
LARGEUR_STATUT = 15


class _Style:
    def __init__(self, couleur):
        self.couleur = couleur

    def __call__(self, texte, code):
        return f"\033[{code}m{texte}\033[0m" if self.couleur and code else texte

    def gras(self, texte):
        return self(texte, "1")


def _largeur():
    return max(60, min(100, shutil.get_terminal_size((100, 24)).columns))


def _paragraphe(texte, retrait, largeur):
    return textwrap.fill(texte, width=largeur, initial_indent=retrait, subsequent_indent=retrait,
                         break_long_words=False, break_on_hyphens=False)


def _bloc(texte, retrait):
    """Texte multiligne (configuration à copier) indenté tel quel."""
    return "\n".join(retrait + ligne if ligne else "" for ligne in texte.splitlines())


def _correctif(c, retrait, st):
    lignes = [retrait + st.gras("Correctif : " + c["titre"])]
    if c.get("prerequis"):
        lignes.append(retrait + "Prérequis : " + c["prerequis"])
    if c.get("fichier"):
        lignes.append(retrait + "Fichier : " + c["fichier"])
    if c.get("config") and "\n" not in c["config"] and not c.get("fichier"):
        lignes.append(_paragraphe(c["config"], retrait + "    ", _largeur()))   # recommandation en prose
    elif c.get("config"):
        lignes.append(_bloc(c["config"], retrait + "    "))
    if c.get("verifier"):
        lignes.append(retrait + "Vérifier :")
        lignes.append(_bloc(c["verifier"], retrait + "    "))
    if c.get("note"):
        lignes.append(retrait + "Note : " + c["note"])
    return "\n".join(lignes)


def rendre(res, detail=False, couleur=False, outils=None):
    """Renvoie le rapport texte complet (chaîne)."""
    st = _Style(couleur)
    W = _largeur()
    sortie = []
    ajouter = sortie.append

    ajouter(st.gras(f"pq-scan {res.get('version', config.VERSION)} — diagnostic post-quantique de {res['domaine']}"))
    meta = [res.get("date_fr") or res.get("date_utc")]
    if res.get("duree_ms") is not None:
        meta.append(f"{res['duree_ms'] / 1000:.1f} s".replace(".", ","))
    meta.append(res["grille"]["libelle"])
    if outils and outils.get("openssl_version"):
        meta.append(f"OpenSSL {outils['openssl_version']}")
    ajouter(" · ".join(m for m in meta if m))
    ajouter("")
    note = res["note"]
    if note:
        ajouter(f"  Note : {st(st.gras(note), COULEURS_NOTE.get(note, ''))}   (score {res['score']}/100)")
    else:
        ajouter("  Note : non attribuée (aucun test noté parmi les modules demandés)")
    ajouter("")
    ajouter(_paragraphe(res["resume"], "", W))

    retrait_detail = " " * (2 + LARGEUR_STATUT + 1)
    largeur_detail = max(40, W)
    par_categorie = {}
    for t in res["tests"]:
        par_categorie.setdefault(t["categorie_id"], []).append(t)
    for cat, tests in par_categorie.items():
        p = res["protocoles"].get(cat) or {}
        ajouter("")
        tete = p.get("titre") or tests[0]["categorie"]
        if p.get("teste"):
            tete += f" · {p['score']}/100 ({p['note']}) · {p['poids']} % de la note"
        else:
            tete += " · non noté"
        ajouter(st.gras(tete))
        for t in tests:
            if t["id"] == "web_hote":
                ajouter(_paragraphe(t["detail"], "  ", W))
                continue
            lib, code = STATUTS[t["statut"]]
            etiquette = st(f"[{lib}]".ljust(LARGEUR_STATUT), code)
            ligne = t["titre"] + (f" : {t['valeur']}" if t.get("valeur") else "")
            premiere, *suite = textwrap.wrap(ligne, width=W - len(retrait_detail), break_on_hyphens=False) or [""]
            ajouter(f"  {etiquette} {premiere}")
            for s in suite:
                ajouter(retrait_detail + s)
            montrer = detail or t["statut"] in ("attention", "echec", "non_teste")
            if montrer and t.get("detail"):
                ajouter(_paragraphe(t["detail"], retrait_detail, largeur_detail))
            if t.get("conseil") and (detail or t["statut"] in ("attention", "echec")):
                ajouter(_paragraphe("→ " + t["conseil"], retrait_detail, largeur_detail))
            if detail and t.get("correctifs"):
                ajouter(_correctif(t["correctifs"][0], retrait_detail, st))

    if res.get("plafonds"):
        ajouter("")
        ajouter(st.gras("Plafonds de note appliqués"))
        for p in res["plafonds"]:
            ajouter(_paragraphe(f"- note maximale {p['note_max']} : {p['raison']}", "  ", W))

    # Seules les actions issues des tests ; les rappels génériques restent dans la sortie --json.
    generiques = {r for r, _ in scoring.RISQUES_GENERIQUES}
    actions = [r for r in res.get("risques") or [] if r["risque"] not in generiques]
    if actions:
        ajouter("")
        ajouter(st.gras("Actions prioritaires"))
        for i, r in enumerate(actions, 1):
            ajouter(textwrap.fill(r["action"], width=W, initial_indent=f"  {i}. ", subsequent_indent="     ",
                                  break_long_words=False, break_on_hyphens=False))
            ajouter(_paragraphe("Risque : " + r["risque"], "     ", W))

    ajouter("")
    if not detail:
        ajouter("Détails, correctifs prêts à copier : pq-scan --detail " + res["domaine"] + " · données : --json")
    ajouter(f"Méthode et grille de notation : {config.METHODE_URL}")
    ajouter(f"Diagnostic en ligne gratuit : {config.DIAG_URL}")
    return "\n".join(sortie)
