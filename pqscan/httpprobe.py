"""Requête HTTPS minimale (GET /, en-têtes seulement) pour HSTS, redirections et indices de CDN.

Utilise le module ssl de Python (OpenSSL système) : suffisant pour lire des en-têtes HTTP.
La connexion part toujours vers une adresse déjà vérifiée (épinglage contre le DNS rebinding).
"""

import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from . import config


def _contexte():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # la validité du certificat est évaluée à part, avec OpenSSL 3.5
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return ctx


def analyser_reponse(brut):
    """Analyse une réponse HTTP/1.x (en-têtes) : (statut, {en-tête minuscule: valeur})."""
    tete = brut.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    lignes = tete.split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lignes[0] if lignes else "")
    statut = int(m.group(1)) if m else None
    entetes = {}
    for l in lignes[1:]:
        if ":" not in l:
            continue
        k, v = l.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        entetes[k] = (entetes[k] + ", " + v) if k in entetes and k != "set-cookie" else v
    return statut, entetes


def requete(ip, hote, chemin="/", timeout=None):
    """GET https://hote/chemin vers ip:443. Renvoie {statut, entetes, erreur}."""
    t = config.PROBE_TIMEOUT if timeout is None else max(0.5, timeout)
    fin = time.monotonic() + t
    res = {"statut": None, "entetes": {}, "erreur": None}
    try:
        brut_sock = socket.create_connection((ip, 443), timeout=t)
    except OSError as e:
        res["erreur"] = "connexion impossible" if not isinstance(e, (socket.timeout, TimeoutError)) else "délai dépassé"
        return res
    try:
        s = _contexte().wrap_socket(brut_sock, server_hostname=hote)
        req = (f"GET {chemin} HTTP/1.1\r\nHost: {hote}\r\nUser-Agent: {config.USER_AGENT}\r\n"
               "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Language: fr-FR,fr;q=0.9\r\n"
               "Connection: close\r\n\r\n")
        s.sendall(req.encode("ascii", "ignore"))
        brut = b""
        while b"\r\n\r\n" not in brut and len(brut) < 65536:
            s.settimeout(max(0.2, fin - time.monotonic()))
            morceau = s.recv(8192)
            if not morceau:
                break
            brut += morceau
        res["statut"], res["entetes"] = analyser_reponse(brut)
        if res["statut"] is None:
            res["erreur"] = "réponse HTTP illisible"
        s.close()
    except (socket.timeout, TimeoutError):
        res["erreur"] = "délai dépassé"
    except (OSError, ssl.SSLError) as e:
        res["erreur"] = "échec TLS ou HTTP" if isinstance(e, ssl.SSLError) else "connexion interrompue"
    finally:
        try:
            brut_sock.close()
        except OSError:
            pass
    return res


def requete_http(ip, hote, chemin="/", timeout=None):
    """GET http://hote/chemin vers ip:80 (repli quand HTTPS ne répond pas). Renvoie {statut, entetes, erreur}."""
    t = config.PROBE_TIMEOUT if timeout is None else max(0.5, timeout)
    fin = time.monotonic() + t
    res = {"statut": None, "entetes": {}, "erreur": None}
    try:
        s = socket.create_connection((ip, 80), timeout=t)
    except OSError as e:
        res["erreur"] = "délai dépassé" if isinstance(e, (socket.timeout, TimeoutError)) else "connexion impossible"
        return res
    try:
        s.sendall((f"GET {chemin} HTTP/1.1\r\nHost: {hote}\r\nUser-Agent: {config.USER_AGENT}\r\n"
                   "Accept: text/html,*/*;q=0.8\r\nConnection: close\r\n\r\n").encode("ascii", "ignore"))
        brut = b""
        while b"\r\n\r\n" not in brut and len(brut) < 65536:
            s.settimeout(max(0.2, fin - time.monotonic()))
            morceau = s.recv(8192)
            if not morceau:
                break
            brut += morceau
        res["statut"], res["entetes"] = analyser_reponse(brut)
        if res["statut"] is None:
            res["erreur"] = "réponse HTTP illisible"
    except (socket.timeout, TimeoutError):
        res["erreur"] = "délai dépassé"
    except OSError:
        res["erreur"] = "connexion interrompue"
    finally:
        try:
            s.close()
        except OSError:
            pass
    return res


# Redirection vers un autre domaine : acceptée seulement vers le site principal évident de la même organisation
# (même « marque » dans le nom : exemplegroup.com -> exemple.group, mon-service.fr -> mon-service.gouv.fr).
_SLD_GENERIQUES = {"gouv.fr", "com.fr", "asso.fr", "nom.fr", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp",
                   "com.br", "co.nz", "com.cn", "com.tr"}
_MOTS_GENERIQUES = {"www", "fr", "com", "net", "org", "eu", "io", "group", "groupe", "gouv", "info", "site", "web",
                    "les", "the", "et", "and", "france", "banque", "service", "services", "public", "mon", "ma", "mes",
                    "online", "shop", "digital", "global", "international", "corporate", "official", "home", "app",
                    "portail", "accueil", "assurance", "assurances", "media", "news", "cloud"}


def domaine_enregistrable(hote):
    labels = hote.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _SLD_GENERIQUES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def jetons_marque(hote):
    j = set()
    for label in domaine_enregistrable(hote).split("."):
        if label not in _MOTS_GENERIQUES and len(label) >= 2:
            j.add(label)
        j |= {p for p in label.split("-") if p not in _MOTS_GENERIQUES and len(p) >= 4}
    return j


def marque_commune(a, b):
    """True si deux noms d'hôte portent la même marque (comparaison des étiquettes significatives)."""
    for x in jetons_marque(a):
        for y in jetons_marque(b):
            if x == y or (len(x) >= 4 and len(y) >= 4 and (x in y or y in x)):
                return True
    return False


def analyser_hsts(valeur):
    """'max-age=31536000; includeSubDomains; preload' -> dict."""
    if not valeur:
        return None
    v = valeur.split(",")[0]  # en-têtes dupliqués fusionnés : on garde le premier
    m = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
    return {"max_age": int(m.group(1)) if m else None,
            "sous_domaines": bool(re.search(r"includesubdomains", v, re.I)),
            "preload": bool(re.search(r"preload", v, re.I)),
            "brut": valeur[:200]}


def meme_site(hote, base):
    b = base[4:] if base.startswith("www.") else base
    return hote == b or hote.endswith("." + b)


def cible_redirection(url_courante, location):
    """Résout un en-tête Location ; renvoie (schéma, hôte, port, chemin) ou None."""
    try:
        cible = urlsplit(urljoin(url_courante, location.strip()))
    except ValueError:
        return None
    if not cible.hostname:
        return None
    try:
        port = cible.port
    except ValueError:
        return None
    chemin = cible.path or "/"
    if cible.query:
        chemin += "?" + cible.query
    return cible.scheme.lower(), cible.hostname.lower().rstrip("."), port, chemin


def indices_frontal(entetes, cnames):
    """Devine le CDN / frontal à partir des en-têtes HTTP et de la chaîne CNAME (indicatif)."""
    e = {k: v.lower() for k, v in (entetes or {}).items()}
    serveur = e.get("server", "")
    c = " ".join(cnames or [])
    if "cf-ray" in e or serveur.startswith("cloudflare"):
        return "Cloudflare"
    if any(k.startswith("x-akamai") for k in e) or "akamaighost" in serveur or "akamai" in serveur \
            or re.search(r"akamai(edge|hd|technologies)?\.net|edgekey\.net|edgesuite\.net", c):
        return "Akamai"
    if "x-amz-cf-id" in e or "cloudfront" in serveur or "cloudfront.net" in c:
        return "Amazon CloudFront"
    if "fastly" in e.get("x-served-by", "") or "fastly" in serveur or "fastly.net" in c or "x-fastly-request-id" in e:
        return "Fastly"
    if "x-azure-ref" in e or "azurefd.net" in c or "azureedge.net" in c or "trafficmanager.net" in c:
        return "Microsoft Azure"
    if "x-iinfo" in e or "incapsula" in c or "imperva" in c or "incap_ses" in e.get("set-cookie", ""):
        return "Imperva"
    if serveur.startswith("gws") or serveur.startswith("google") or "googlehosted.com" in c or "x-goog-" in " ".join(e):
        return "Google"
    if "x-cdn" in e and "ovh" in e["x-cdn"] or "ovh" in serveur or "ovh.net" in c:
        return "OVHcloud"
    if "bunnycdn" in serveur or "b-cdn.net" in c:
        return "Bunny CDN"
    if "x-sucuri-id" in e:
        return "Sucuri"
    if "x-served-by" in e and "cache-" in e["x-served-by"]:
        return "Fastly"
    if "f5" in serveur or "bigip" in serveur or "bigipserver" in e.get("set-cookie", ""):
        return "F5 BIG-IP"
    if "x-vercel-id" in e or "vercel" in serveur:
        return "Vercel"
    if "netlify" in serveur:
        return "Netlify"
    return None
