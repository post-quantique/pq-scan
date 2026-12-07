"""Ligne de commande : pq-scan exemple.fr [--json] [--modules web,ssh,messagerie,dns] [--timeout 5]

Codes de sortie : 0 diagnostic réalisé, 2 domaine invalide ou injoignable, 3 prérequis manquant (OpenSSL 3.5, dig).
"""

import argparse
import json
import os
import sys

from . import config, prerequis, rapport, scanner, scoring
from .domaine import DomaineInvalide, normaliser_domaine

ALIAS_MODULES = {"https": "web", "tls": "web", "mail": "messagerie", "smtp": "messagerie", "mx": "messagerie",
                 "dnssec": "dns"}

AIDE = """Diagnostic post-quantique passif d'un domaine : échange de clés hybride X25519MLKEM768 (TLS 1.3),
versions de TLS, certificat et autorité émettrice, SSH, messagerie entrante (STARTTLS) et DNSSEC.
Note de A+ à F selon la grille publique de post-quantique.fr."""

EPILOGUE = f"""exemples :
  pq-scan exemple.fr
  pq-scan --modules web,ssh exemple.fr
  pq-scan --json exemple.fr > resultat.json
  pq-scan --openssl /usr/local/bin/openssl exemple.fr

prérequis : OpenSSL 3.5 ou plus récent (ML-KEM) et dig.
variables d'environnement : {prerequis.ENV_OPENSSL}, {prerequis.ENV_CAFILE}, {prerequis.ENV_DIG}, NO_COLOR.
méthode : {config.METHODE_URL}"""


def _serialiser(o):
    if hasattr(o, "__dataclass_fields__"):
        d = {k: getattr(o, k) for k in o.__dataclass_fields__}
        d["certificats"] = len(d.get("certificats") or [])
        return d
    if hasattr(o, "isoformat"):
        return o.isoformat()
    return str(o)


def _modules(texte):
    res = []
    for m in (x.strip().lower() for x in texte.split(",")):
        if not m:
            continue
        m = ALIAS_MODULES.get(m, m)
        if m not in scanner.MODULES_TOUS:
            raise argparse.ArgumentTypeError(
                f"module inconnu « {m} » (modules disponibles : {', '.join(scanner.MODULES_TOUS)})")
        if m not in res:
            res.append(m)
    if not res:
        raise argparse.ArgumentTypeError("indiquez au moins un module")
    return tuple(res)


def _secondes(mini, maxi):
    def conv(texte):
        try:
            v = float(texte.replace(",", "."))
        except ValueError:
            raise argparse.ArgumentTypeError(f"nombre de secondes attendu : {texte}") from None
        if not mini <= v <= maxi:
            raise argparse.ArgumentTypeError(f"valeur attendue entre {mini:g} et {maxi:g} secondes")
        return v
    return conv


class _Formateur(argparse.RawDescriptionHelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions, groups, "utilisation : " if prefix is None else prefix)


# Messages d'erreur d'argparse (non traduits par Python) les plus courants.
_TRADUCTIONS = (
    ("the following arguments are required", "argument obligatoire manquant"),
    ("unrecognized arguments", "arguments non reconnus"),
    ("expected one argument", "une valeur est attendue"),
    ("ambiguous option", "option ambiguë"),
    ("could match", "peut désigner"),
)


class _Analyseur(argparse.ArgumentParser):
    def error(self, message):
        for en, fr in _TRADUCTIONS:
            message = message.replace(en, fr)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog} : erreur : {message}\n")


def analyseur():
    p = _Analyseur(prog="pq-scan", description=AIDE, epilog=EPILOGUE, formatter_class=_Formateur, add_help=False)
    p._positionals.title = "argument"
    p._optionals.title = "options"
    p.add_argument("-h", "--help", action="help", help="affiche cette aide et quitte")
    p.add_argument("domaine", help="nom de domaine à tester (par exemple : exemple.fr)")
    p.add_argument("--json", action="store_true", help="affiche le résultat complet en JSON")
    p.add_argument("--brut", action="store_true", help="affiche les données brutes des sondes en JSON")
    p.add_argument("--detail", action="store_true", help="affiche le détail de chaque test et les correctifs")
    p.add_argument("--modules", type=_modules, default=scanner.MODULES_TOUS, metavar="LISTE",
                   help="modules à lancer, séparés par des virgules (défaut : web,ssh,messagerie,dns)")
    p.add_argument("--timeout", type=_secondes(1, 60), default=config.PROBE_TIMEOUT, metavar="S",
                   help=f"délai par sonde en secondes (défaut : {config.PROBE_TIMEOUT:g})")
    p.add_argument("--budget", type=_secondes(5, 300), default=config.SCAN_BUDGET, metavar="S",
                   help=f"durée maximale du diagnostic en secondes (défaut : {config.SCAN_BUDGET:g})")
    p.add_argument("--openssl", metavar="CHEMIN",
                   help=f"binaire OpenSSL >= 3.5 à utiliser (sinon {prerequis.ENV_OPENSSL}, puis le PATH)")
    p.add_argument("--cafile", metavar="CHEMIN", help="magasin de certificats racines (PEM)")
    p.add_argument("--dig", metavar="CHEMIN", help="binaire dig à utiliser")
    p.add_argument("--sans-couleur", action="store_true", help="désactive les couleurs")
    p.add_argument("--version", action="version", version=f"pq-scan {config.VERSION}",
                   help="affiche la version et quitte")
    return p


def _erreur(message, en_json, code):
    if en_json:
        print(json.dumps({"erreur": message}, ensure_ascii=False, indent=2))
    else:
        print(f"pq-scan : {message}", file=sys.stderr)
    return code


def main(argv=None):
    try:
        return _main(argv)
    except BrokenPipeError:      # sortie coupée (par exemple `pq-scan exemple.fr | head`)
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        return 1


def _main(argv=None):
    a = analyseur().parse_args(argv)
    en_json = a.json or a.brut
    try:
        domaine = normaliser_domaine(a.domaine)
    except DomaineInvalide as e:
        return _erreur(str(e), en_json, 2)
    try:
        outils = prerequis.preparer(openssl=a.openssl, cafile=a.cafile, dig=a.dig)
    except prerequis.PrerequisManquant as e:
        return _erreur(str(e), en_json, 3)
    config.PROBE_TIMEOUT = a.timeout
    config.SCAN_BUDGET = max(a.budget, a.timeout)

    if not en_json and sys.stderr.isatty():
        print(f"Diagnostic de {domaine} en cours ({config.SCAN_BUDGET:g} s au plus)…", file=sys.stderr)
    try:
        brut = scanner.diagnostiquer(domaine, modules=a.modules)
    except scanner.ScanImpossible as e:
        return _erreur(str(e), en_json, 2)
    except KeyboardInterrupt:
        return _erreur("diagnostic interrompu.", en_json, 130)

    if a.brut:
        print(json.dumps(brut, ensure_ascii=False, indent=2, default=_serialiser))
        return 0
    res = scoring.construire_resultat(brut)
    if a.json:
        res["outils"] = outils
        print(json.dumps(res, ensure_ascii=False, indent=2, default=_serialiser))
        return 0
    couleur = sys.stdout.isatty() and not a.sans_couleur and not os.environ.get("NO_COLOR")
    print(rapport.rendre(res, detail=a.detail, couleur=couleur, outils=outils))
    return 0


if __name__ == "__main__":
    sys.exit(main())
