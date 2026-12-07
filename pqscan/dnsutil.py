"""Requêtes DNS via dig : adresses, MX, DNSSEC. Analyseurs séparés pour les tests unitaires."""

import ipaddress
import re
import subprocess

from . import config

ALGOS_DNSSEC = {
    1: ("RSAMD5", "RSA"), 3: ("DSA", "DSA"), 5: ("RSASHA1", "RSA"), 6: ("DSA-NSEC3-SHA1", "DSA"),
    7: ("RSASHA1-NSEC3-SHA1", "RSA"), 8: ("RSASHA256", "RSA"), 10: ("RSASHA512", "RSA"),
    12: ("ECC-GOST", "GOST"), 13: ("ECDSAP256SHA256", "ECDSA P-256"), 14: ("ECDSAP384SHA384", "ECDSA P-384"),
    15: ("ED25519", "Ed25519"), 16: ("ED448", "Ed448"),
}


def _dig(args, timeout=4.0, serveur=None):
    cmd = [config.DIG, "+time=2", "+tries=1"]
    if serveur:
        cmd.append("@" + serveur)
    cmd += list(args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None
    if p.returncode != 0:
        return None
    return p.stdout


def analyser_short(sortie):
    """Analyse une sortie `dig +short A/AAAA` : renvoie (ips, cnames)."""
    ips, cnames = [], []
    for ligne in (sortie or "").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith(";"):
            continue
        try:
            ips.append(str(ipaddress.ip_address(ligne)))
        except ValueError:
            if ligne.endswith("."):
                cnames.append(ligne.rstrip(".").lower())
    return ips, cnames


def resoudre(nom, timeout=4.0):
    """Résout A et AAAA. Renvoie {"ipv4": [...], "ipv6": [...], "cnames": [...], "erreur": bool}."""
    r = {"ipv4": [], "ipv6": [], "cnames": [], "erreur": False}
    for rr, cle in (("A", "ipv4"), ("AAAA", "ipv6")):
        out = _dig(["+short", nom, rr], timeout=timeout)
        if out is None:
            r["erreur"] = True
            continue
        ips, cnames = analyser_short(out)
        version = 4 if rr == "A" else 6
        r[cle] = [ip for ip in ips if ipaddress.ip_address(ip).version == version]
        for c in cnames:
            if c not in r["cnames"]:
                r["cnames"].append(c)
    return r


def analyser_mx(sortie):
    """Analyse `dig +short MX` : liste triée [(préférence, hôte)] ; [(0, '')] pour un MX nul (RFC 7505)."""
    mx = []
    for ligne in (sortie or "").splitlines():
        parts = ligne.split()
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        hote = parts[1].rstrip(".").lower()
        mx.append((int(parts[0]), hote))
    mx.sort(key=lambda t: t[0])
    return mx


def mx(domaine, timeout=4.0):
    out = _dig(["+short", domaine, "MX"], timeout=timeout)
    if out is None:
        return None
    return analyser_mx(out)


_RR = re.compile(r"^(\S+)\s+\d+\s+IN\s+(\S+)\s+(.*)$")


def analyser_rr(sortie):
    """Analyse une sortie dig complète : [(propriétaire, type, données)] pour les sections réponse/autorité."""
    rrs = []
    for ligne in (sortie or "").splitlines():
        if not ligne or ligne.startswith(";"):
            continue
        m = _RR.match(ligne.strip())
        if m:
            rrs.append((m.group(1).rstrip(".").lower(), m.group(2).upper(), m.group(3).strip()))
    return rrs


def analyser_drapeaux(sortie):
    m = re.search(r";; flags:([^;]*);", sortie or "")
    return set(m.group(1).split()) if m else set()


def analyser_dnskey(rrs):
    """[(flags, algo)] depuis les RR DNSKEY."""
    cles = []
    for _, typ, data in rrs:
        if typ == "DNSKEY":
            p = data.split()
            if len(p) >= 3 and p[0].isdigit() and p[2].isdigit():
                cles.append((int(p[0]), int(p[2])))
    return cles


def analyser_ds(rrs):
    """[(keytag, algo, type_condensat)] depuis les RR DS."""
    ds = []
    for _, typ, data in rrs:
        if typ == "DS":
            p = data.split()
            if len(p) >= 3 and all(x.isdigit() for x in p[:3]):
                ds.append((int(p[0]), int(p[1]), int(p[2])))
    return ds


def trouver_zone(nom, serveur):
    """Remonte les étiquettes jusqu'à trouver un SOA dont le propriétaire est le nom testé."""
    labels = nom.split(".")
    for i in range(0, max(1, len(labels) - 1)):
        candidat = ".".join(labels[i:])
        out = _dig(["+noall", "+answer", candidat, "SOA"], serveur=serveur)
        if out is None:
            return None
        for proprio, typ, _ in analyser_rr(out):
            if typ == "SOA" and proprio == candidat:
                return candidat
    return None


def dnssec(domaine):
    """État DNSSEC de la zone du domaine : signée ou non, algorithmes, validation par le résolveur.

    Interroge les résolveurs publics de config.DNSSEC_RESOLVERS ; si aucun ne répond, « erreur » est renseigné
    et le résultat ne doit pas être interprété (jamais « non signée » par défaut).
    """
    res = {"zone": None, "signee": False, "ds": [], "dnskey": [], "valide": False, "erreur": None, "resolveur": None}
    for serveur in config.DNSSEC_RESOLVERS:
        zone = trouver_zone(domaine, serveur)
        if zone is None:
            continue
        res["zone"] = zone
        out_ds = _dig(["+dnssec", zone, "DS"], serveur=serveur)
        out_key = _dig(["+dnssec", zone, "DNSKEY"], serveur=serveur)
        if out_ds is None or out_key is None:
            res["erreur"] = "Résolveur injoignable"
            continue
        res["resolveur"] = serveur
        res["erreur"] = None
        res["ds"] = analyser_ds(analyser_rr(out_ds))
        res["dnskey"] = analyser_dnskey(analyser_rr(out_key))
        res["signee"] = bool(res["ds"]) and bool(res["dnskey"])
        res["valide"] = "ad" in analyser_drapeaux(out_key)
        return res
    if res["zone"] is None:
        res["erreur"] = ("Zone DNS introuvable, ou résolveurs " + ", ".join(config.DNSSEC_RESOLVERS) +
                         " injoignables depuis ce poste")
    return res
