"""Sonde messagerie : MX principal, port 25, STARTTLS et groupe d'échange de clés (OpenSSL >= 3.5).

Beaucoup de réseaux (fournisseurs d'accès grand public, hébergeurs cloud) bloquent le port 25 sortant, et
beaucoup de serveurs de messagerie refusent les adresses IP résidentielles (listes Spamhaus PBL). Dans ces
cas, on renvoie « non testé » avec la raison exacte, jamais un faux résultat.
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor

from . import config, dnsutil, tlsprobe


def lire_banniere_smtp(ip, timeout):
    """Connexion TCP au port 25, lecture de la bannière, QUIT. Renvoie (etat, code, texte)."""
    try:
        s = socket.create_connection((ip, 25), timeout=min(timeout, 5.0))
    except ConnectionRefusedError:
        return "ferme", None, None
    except (socket.timeout, TimeoutError):
        return "filtre", None, None
    except OSError as e:
        return "filtre" if "unreachable" in str(e).lower() else "erreur", None, str(e)
    fin = time.monotonic() + timeout
    buf = b""
    try:
        while True:
            s.settimeout(max(0.2, fin - time.monotonic()))
            morceau = s.recv(4096)
            if not morceau:
                break
            buf += morceau
            lignes = buf.split(b"\r\n")
            # Dernière ligne d'une réponse multiligne : « 220 » suivi d'une espace.
            if any(len(l) >= 4 and l[:3].isdigit() and l[3:4] == b" " for l in lignes):
                break
            if len(buf) > 8192:
                break
        try:
            s.sendall(b"QUIT\r\n")
        except OSError:
            pass
    except (socket.timeout, TimeoutError):
        if not buf:
            return "muet", None, None
    except OSError as e:
        return "erreur", None, str(e)
    finally:
        try:
            s.close()
        except OSError:
            pass
    texte = buf.decode("utf-8", "replace").strip()
    code = int(texte[:3]) if texte[:3].isdigit() else None
    return "ouvert", code, texte[:300]


def sonde_messagerie(domaine, deadline):
    """Renvoie un dict décrivant l'état de la messagerie entrante du domaine."""
    res = {"mx": [], "mx_principal": None, "ip": None, "etat": None, "raison": None,
           "banniere": None, "navigateur": None, "pq_seul": None, "certificat": None}
    liste = dnsutil.mx(domaine)
    if liste is None:
        res["etat"], res["raison"] = "non_teste", "La résolution DNS des MX a échoué."
        return res
    res["mx"] = [{"preference": p, "hote": h} for p, h in liste]
    if not liste:
        res["etat"] = "sans_mx"
        return res
    if len(liste) == 1 and liste[0][1] == "":
        res["etat"] = "mx_nul"
        return res
    principal = liste[0][1]
    res["mx_principal"] = principal
    r = dnsutil.resoudre(principal)
    ips = r["ipv4"] or r["ipv6"]
    if not ips:
        res["etat"], res["raison"] = "non_teste", f"Le MX {principal} ne résout vers aucune adresse."
        return res
    ip = ips[0]
    res["ip"] = ip
    reste = deadline - time.monotonic()
    if reste < 3:
        res["etat"], res["raison"] = "non_teste", "Temps de diagnostic épuisé avant le test de la messagerie."
        return res
    # Les serveurs de messagerie retardent souvent leur bannière de plusieurs secondes : la lecture de la
    # bannière et les deux poignées de main STARTTLS sont lancées en parallèle (3 connexions au plus).
    delai = min(config.PROBE_TIMEOUT + 3, reste)
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_ban = pool.submit(lire_banniere_smtp, ip, min(config.PROBE_TIMEOUT + 2, reste))
        f_nav = pool.submit(tlsprobe.sclient, ip, 25, principal, groupes=tlsprobe.GROUPES_NAVIGATEUR,
                            starttls="smtp", ehlo=config.EHLO_NAME, timeout=delai, montrer_chaine=True)
        f_pq = pool.submit(tlsprobe.sclient, ip, 25, principal, groupes="X25519MLKEM768", options=["-tls1_3"],
                           starttls="smtp", ehlo=config.EHLO_NAME, timeout=delai)
        etat, code, texte = f_ban.result()
        nav, pq_seul = f_nav.result(), f_pq.result()
    res["banniere"] = texte
    if etat in ("filtre", "muet") and not nav.reussie:
        res["etat"] = "non_teste"
        res["raison"] = ("Le port 25 du serveur de messagerie n'a pas répondu dans le délai depuis ce poste. "
                         "Le port 25 sortant est souvent bloqué par les fournisseurs d'accès et les hébergeurs "
                         "cloud ; le filtrage peut aussi venir du destinataire : impossible de conclure.")
        return res
    if etat == "ferme":
        res["etat"], res["raison"] = "non_teste", f"Le port 25 de {principal} refuse la connexion."
        return res
    if code is not None and code >= 400:
        res["etat"] = "non_teste"
        res["raison"] = ("Le serveur de messagerie refuse les connexions depuis l'adresse IP de ce poste "
                         f"(réponse « {texte.splitlines()[0][:120]} »). Les adresses résidentielles figurent "
                         "souvent sur des listes de blocage (Spamhaus PBL) : test non réalisé.")
        return res
    res["navigateur"] = nav
    if not nav.reussie:
        if nav.alerte == "STARTTLS absent":
            res["etat"] = "sans_starttls"
        elif nav.etat == "refus":
            res["etat"] = "echec_tls"
            res["raison"] = nav.alerte
        else:
            res["etat"] = "non_teste"
            res["raison"] = "La négociation STARTTLS n'a pas abouti dans le délai."
        return res
    if nav.certificats:
        res["certificat"] = tlsprobe.analyser_certificat(nav.certificats[0])
    if nav.groupe not in tlsprobe.GROUPES_PQ:
        res["pq_seul"] = pq_seul
    res["etat"] = "teste"
    return res
