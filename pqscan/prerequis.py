"""Détection des outils externes : OpenSSL >= 3.5 (ML-KEM), dig et magasin de certificats racines.

Ordre de recherche d'OpenSSL : option --openssl, variable PQ_SCAN_OPENSSL, puis `openssl` dans le PATH
et quelques emplacements usuels (Homebrew). Le premier binaire en version 3.5 ou plus est retenu.
"""

import os
import re
import shutil
import ssl
import subprocess

from . import config

OPENSSL_MIN = (3, 5)
ENV_OPENSSL = "PQ_SCAN_OPENSSL"
ENV_CAFILE = "PQ_SCAN_CAFILE"
ENV_DIG = "PQ_SCAN_DIG"

CANDIDATS_OPENSSL = (
    "openssl", "openssl3", "openssl-3.5",
    "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",   # Homebrew (macOS)
)
CANDIDATS_CAFILE = (
    "/etc/ssl/certs/ca-certificates.crt",   # Debian, Ubuntu, Alpine, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",     # Fedora, RHEL
    "/etc/ssl/ca-bundle.pem",               # openSUSE
    "/etc/ssl/cert.pem",                    # macOS, BSD
)

POURQUOI = ("pq-scan a besoin d'OpenSSL 3.5 ou plus récent : c'est la première version capable de négocier "
            "l'échange de clés hybride post-quantique X25519MLKEM768 (ML-KEM-768 + X25519). Avec une version plus "
            "ancienne, la mesure serait fausse : tous les serveurs paraîtraient « classiques ».")
COMMENT = ("Installez OpenSSL 3.5 ou plus récent (par exemple Debian 13, Alpine 3.22, Homebrew `openssl@3`, ou une "
           "compilation depuis openssl.org), puis indiquez son chemin :\n"
           "  pq-scan --openssl /chemin/vers/openssl exemple.fr\n"
           f"  ou : export {ENV_OPENSSL}=/chemin/vers/openssl")


class PrerequisManquant(Exception):
    """Outil externe absent ou trop ancien. Message en français destiné à l'utilisateur."""


_RE_VERSION = re.compile(r"OpenSSL (\d+)\.(\d+)\.(\d+)")


def analyser_version_openssl(sortie):
    """'OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)' -> (3, 5, 10).

    Si la bibliothèque chargée diffère du binaire, c'est sa version (la dernière citée) qui compte.
    LibreSSL ou sortie illisible -> None.
    """
    s = (sortie or "").strip()
    if not s.startswith("OpenSSL "):
        return None
    versions = _RE_VERSION.findall(s)
    return tuple(int(x) for x in versions[-1]) if versions else None


def texte_version(v):
    return ".".join(str(x) for x in v) if v else "inconnue"


def _executable(nom):
    """Chemin d'un exécutable : nom simple cherché dans le PATH, ou chemin explicite."""
    if not nom:
        return None
    nom = os.path.expanduser(nom)
    if os.sep in nom or (os.altsep and os.altsep in nom):
        return nom if os.path.isfile(nom) and os.access(nom, os.X_OK) else None
    return shutil.which(nom)


def version_openssl(chemin):
    """Renvoie (version, texte brut) de `openssl version` ; (None, texte) si illisible."""
    try:
        p = subprocess.run([chemin, "version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return None, str(e)
    sortie = (p.stdout or p.stderr or "").strip()
    return analyser_version_openssl(sortie), sortie


def trouver_openssl(explicite=None):
    """Chemin d'un OpenSSL >= 3.5, ou PrerequisManquant avec l'explication."""
    demande = explicite or os.environ.get(ENV_OPENSSL)
    if demande:
        chemin = _executable(demande)
        if not chemin:
            raise PrerequisManquant(f"OpenSSL introuvable à l'emplacement indiqué : {demande}\n\n{COMMENT}")
        v, brut = version_openssl(chemin)
        if not v or v < OPENSSL_MIN:
            raise PrerequisManquant(f"{chemin} n'est pas OpenSSL 3.5 ou plus récent "
                                    f"(« {brut.splitlines()[0] if brut else 'version illisible'} »).\n\n"
                                    f"{POURQUOI}\n\n{COMMENT}")
        return chemin
    vus, deja = [], set()
    for nom in CANDIDATS_OPENSSL:
        chemin = _executable(nom)
        if not chemin or os.path.realpath(chemin) in deja:
            continue
        deja.add(os.path.realpath(chemin))
        v, brut = version_openssl(chemin)
        if v and v >= OPENSSL_MIN:
            return chemin
        vus.append(f"  - {chemin} : {brut.splitlines()[0] if brut else 'version illisible'}")
    trouves = ("OpenSSL trouvé(s), mais trop ancien(s) :\n" + "\n".join(vus)) if vus else "Aucun OpenSSL trouvé."
    raise PrerequisManquant(f"{trouves}\n\n{POURQUOI}\n\n{COMMENT}")


def trouver_cafile(explicite=None):
    """Magasin de certificats racines utilisé pour vérifier la chaîne (None : défaut d'OpenSSL)."""
    demande = explicite or os.environ.get(ENV_CAFILE)
    if demande:
        demande = os.path.expanduser(demande)
        if not os.path.isfile(demande):
            raise PrerequisManquant(f"Magasin de certificats introuvable : {demande}")
        return demande
    for c in CANDIDATS_CAFILE:
        if os.path.isfile(c):
            return c
    defaut = ssl.get_default_verify_paths().cafile
    return defaut if defaut and os.path.isfile(defaut) else None


def trouver_dig(explicite=None):
    demande = explicite or os.environ.get(ENV_DIG) or "dig"
    chemin = _executable(demande)
    if not chemin:
        raise PrerequisManquant(
            "dig est introuvable. pq-scan l'utilise pour les résolutions DNS (adresses, MX, DNSSEC).\n"
            "Installez-le : paquet dnsutils ou bind9-dnsutils (Debian, Ubuntu), bind-utils (Fedora, RHEL), "
            f"bind-tools (Alpine, Arch) ; il est fourni avec macOS. Chemin explicite : export {ENV_DIG}=/chemin/vers/dig")
    return chemin


def preparer(openssl=None, cafile=None, dig=None):
    """Détecte les outils et les enregistre dans config. Lève PrerequisManquant."""
    config.OPENSSL = trouver_openssl(openssl)
    config.CAFILE = trouver_cafile(cafile)
    config.DIG = trouver_dig(dig)
    return {"openssl": config.OPENSSL, "openssl_version": texte_version(version_openssl(config.OPENSSL)[0]),
            "cafile": config.CAFILE, "dig": config.DIG}
