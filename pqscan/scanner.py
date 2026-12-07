"""Orchestration d'un diagnostic : résolution, navigation HTTPS, sondes TLS, SSH, messagerie, DNSSEC.

Tous les tests sont passifs : chacun équivaut à une ou quelques connexions client ordinaires,
avec un délai de 5 s par sonde et un budget global de 25 s (réglables, voir config).
"""

import time
from concurrent.futures import ThreadPoolExecutor

from . import config, dnsutil, httpprobe, sshprobe, smtpprobe, tlsprobe

MODULES_TOUS = ("web", "ssh", "messagerie", "dns")

GROUPES_NAVIGATEUR = tlsprobe.GROUPES_NAVIGATEUR    # comme Chrome/Firefox récents
GROUPES_CLASSIQUES = "X25519:secp256r1:secp384r1:secp521r1:X448:ffdhe2048:ffdhe3072"

SONDES_WEB = {
    "navigateur": dict(groupes=GROUPES_NAVIGATEUR, montrer_chaine=True),
    "pq": dict(groupes="X25519MLKEM768", options=["-tls1_3"]),
    "classique": dict(groupes=GROUPES_CLASSIQUES),
    "p384mlkem": dict(groupes="SecP384r1MLKEM1024", options=["-tls1_3"]),
    "p256mlkem": dict(groupes="SecP256r1MLKEM768", options=["-tls1_3"]),
    "tls11": dict(options=["-tls1_1", "-cipher", "ALL:@SECLEVEL=0"]),
    "tls10": dict(options=["-tls1", "-cipher", "ALL:@SECLEVEL=0"]),
}

BUDGET_NAVIGATION = 8.0


class ScanImpossible(Exception):
    """Le diagnostic ne peut pas être lancé (domaine sans adresse, etc.). Message en français."""


def _choisir_ip(res):
    return (res["ipv4"] or res["ipv6"] or [None])[0]


def _resoudre(nom):
    """Résout le nom. Renvoie (ip_choisie, resolution) ; ip None si pas d'adresse."""
    r = dnsutil.resoudre(nom)
    return _choisir_ip(r), r


def _reste(deadline):
    return deadline - time.monotonic()


def naviguer(domaine, hote, ip, deadline):
    """Trouve l'hôte réellement atteint par un navigateur : suit jusqu'à 5 redirections depuis https://<hôte>/
    (et depuis http:// si HTTPS ne répond pas), dans le même site, ou vers le site principal évident de la même
    organisation. L'hôte final est celui vers lequel la dernière redirection HTTPS mène, même si sa propre réponse
    HTTP échoue (pare-feu applicatif, délai) : les poignées de main TLS n'en dépendent pas.
    """
    fin = min(deadline, time.monotonic() + BUDGET_NAVIGATION)
    nav = {"chaine": [], "hote_final": hote, "ip_final": ip, "statut_final": None, "entetes": {},
           "hsts": {}, "redir_externe": None, "redir_inter_domaines": None, "redir_http": False, "erreur": None,
           "cnames": {}, "repondu": False}
    schema, chemin = "https", "/"
    for saut in range(6):   # requête initiale + 5 redirections au plus
        reste = fin - time.monotonic()
        if reste < 0.5:
            break
        if schema == "https":
            nav["hote_final"], nav["ip_final"] = hote, ip
            nav["statut_final"], nav["entetes"] = None, {}
            r = httpprobe.requete(ip, hote, chemin, timeout=min(4.0, reste))
        else:
            r = httpprobe.requete_http(ip, hote, chemin, timeout=min(4.0, reste))
        nav["chaine"].append({"url": f"{schema}://{hote}{chemin[:200]}", "statut": r["statut"], "erreur": r["erreur"]})
        if r["statut"] is None:
            nav["erreur"] = r["erreur"]
            if saut == 0 and schema == "https":
                schema = "http"   # HTTPS muet sur l'hôte saisi : on tente http://, comme un navigateur
                continue
            break
        nav["repondu"] = True
        if schema == "https":
            nav["statut_final"], nav["entetes"] = r["statut"], r["entetes"]
            sts = r["entetes"].get("strict-transport-security")
            if sts and hote not in nav["hsts"]:
                nav["hsts"][hote] = sts
        loc = r["entetes"].get("location")
        if r["statut"] not in (301, 302, 303, 307, 308) or not loc:
            break
        cible = httpprobe.cible_redirection(f"{schema}://{hote}{chemin}", loc)
        if not cible:
            break
        schema2, h2, port, chemin2 = cible
        if schema2 not in ("http", "https") or port not in (None, 443 if schema2 == "https" else 80):
            break
        if schema == "https" and schema2 == "http":
            nav["redir_http"] = True
            break
        if not httpprobe.meme_site(h2, domaine):
            if not httpprobe.marque_commune(domaine, h2):
                nav["redir_externe"] = h2
                break
            nav["redir_inter_domaines"] = {"depuis": hote, "vers": h2}
        if h2 != hote:
            ip2, res2 = _resoudre(h2)
            if not ip2:
                break
            nav["cnames"][h2] = res2["cnames"]
            hote, ip = h2, ip2
        schema, chemin = schema2, chemin2
    return nav


def resume_chaine(nav):
    """['https://exemple.fr/ (301)', 'https://www.exemple.fr/ (sans réponse HTTP)'] -> texte court."""
    morceaux = []
    for c in nav.get("chaine") or []:
        etat = str(c["statut"]) if c["statut"] else "sans réponse HTTP"
        morceaux.append(f"{c['url']} ({etat})")
    return " → ".join(morceaux)


def _sonde(ip, hote, params, deadline):
    reste = _reste(deadline) - 0.2
    if reste < 0.8:
        return tlsprobe.PoigneeDeMain(etat="non_teste")
    return tlsprobe.sclient(ip, 443, hote, timeout=min(config.PROBE_TIMEOUT, reste), **params)


def diagnostiquer(domaine, modules=MODULES_TOUS, parallelisme_web=None, budget=None):
    """Lance le diagnostic complet et renvoie les données brutes (voir scoring.construire_resultat)."""
    t0 = time.monotonic()
    deadline = t0 + (budget or config.SCAN_BUDGET)
    par_web = parallelisme_web or config.WEB_PROBE_PARALLELISM
    brut = {"domaine": domaine, "modules": list(modules), "date": time.time(), "repli_www": None}

    ip0, res0 = _resoudre(domaine)
    hote0 = domaine
    if not ip0 and not domaine.startswith("www."):
        ip_www, res_www = _resoudre("www." + domaine)
        if ip_www:
            hote0, ip0, res0 = "www." + domaine, ip_www, res_www
            brut["repli_www"] = "absence d'adresse"
    if not ip0:
        if res0.get("erreur"):
            raise ScanImpossible(f"La résolution DNS de {domaine} a échoué. Vérifiez la connexion réseau et "
                                 "réessayez dans un instant.")
        raise ScanImpossible(f"{domaine} ne pointe vers aucune adresse (ni {domaine}, ni www.{domaine}). "
                             "Vérifiez l'orthographe du domaine.")
    brut["dns"] = res0

    with ThreadPoolExecutor(max_workers=3) as annexes, ThreadPoolExecutor(max_workers=par_web) as web:
        f_ssh = annexes.submit(sshprobe.sonde_ssh, ip0, 22, min(config.PROBE_TIMEOUT, _reste(deadline))) \
            if "ssh" in modules else None
        # Messagerie et DNSSEC portent sur le domaine enregistré (www.exemple.fr -> exemple.fr).
        base = domaine[4:] if domaine.startswith("www.") and domaine.count(".") >= 2 else domaine
        f_mail = annexes.submit(smtpprobe.sonde_messagerie, base, deadline) if "messagerie" in modules else None
        f_dns = annexes.submit(dnsutil.dnssec, base) if "dns" in modules else None

        if "web" in modules:
            nav = naviguer(domaine, hote0, ip0, deadline)
            # Ni HTTPS ni HTTP ne répondent sur l'hôte saisi : on essaie www, comme le ferait un visiteur.
            if not nav["repondu"] and nav["hote_final"] == hote0 and not hote0.startswith("www."):
                ip_www, res_www = _resoudre("www." + domaine)
                if ip_www:
                    nav_www = naviguer(domaine, "www." + domaine, ip_www, deadline)
                    if nav_www["repondu"]:
                        brut["repli_www"] = "apex injoignable en HTTPS"
                        brut["apex_injoignable"] = {"hote": hote0, "ip": ip0, "erreur": nav["erreur"]}
                        hote0, ip0, nav = "www." + domaine, ip_www, nav_www
            brut["navigation"] = nav
            brut["chaine_redirections"] = nav["chaine"]
            H, ipH = nav["hote_final"], nav["ip_final"]
            brut["hote_mesure"], brut["ip_mesuree"] = H, ipH
            brut["hote_initial"], brut["ip_initiale"] = hote0, ip0
            futs = {k: web.submit(_sonde, ipH, H, p, deadline) for k, p in SONDES_WEB.items()}
            if H != hote0:
                futs["redir_navigateur"] = web.submit(_sonde, ip0, hote0, {"groupes": GROUPES_NAVIGATEUR}, deadline)
            sondes = {k: f.result() for k, f in futs.items()}
            brut["web"] = sondes
            chaine = sondes["navigateur"].certificats or []
            brut["cert"] = tlsprobe.analyser_certificat(chaine[0]) if chaine else None
            brut["cert_ac"] = tlsprobe.analyser_certificat(chaine[1]) if len(chaine) > 1 else None
            cnames = list(brut["dns"].get("cnames") or []) + nav["cnames"].get(H, [])
            brut["frontal"] = httpprobe.indices_frontal(nav["entetes"], cnames)

        brut["ssh"] = f_ssh.result() if f_ssh else None
        brut["ssh_ip"] = ip0
        brut["messagerie"] = f_mail.result() if f_mail else None
        brut["dnssec"] = f_dns.result() if f_dns else None

    brut["duree_ms"] = int((time.monotonic() - t0) * 1000)
    return brut
