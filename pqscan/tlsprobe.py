"""Sondes TLS via la CLI OpenSSL >= 3.5 (`openssl s_client`) et analyse des certificats.

Chaque sonde équivaut à une connexion client normale : poignée de main, puis fermeture immédiate.
Le groupe retenu est lu dans le ServerHello réellement reçu (pas déduit de la liste annoncée).
"""

import ipaddress
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import config

# Groupes hybrides post-quantiques (RFC 10024) et anciens codes Kyber de pré-normalisation.
GROUPES_PQ = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
GROUPES_PQ_ANCIENS = {"X25519Kyber768Draft00", "X25519Kyber768"}
# Offre d'un navigateur récent (Chrome, Edge, Firefox, Safari) : parts de clé X25519MLKEM768 et X25519.
GROUPES_NAVIGATEUR = "*X25519MLKEM768:*X25519:secp256r1:secp384r1"

NOMS_GROUPES = {
    "prime256v1": "P-256", "secp256r1": "P-256", "P-256": "P-256",
    "secp384r1": "P-384", "P-384": "P-384", "secp521r1": "P-521", "P-521": "P-521",
    "X25519": "X25519", "X448": "X448",
}


@dataclass
class PoigneeDeMain:
    etat: str                       # ok | refus | injoignable | timeout | erreur
    protocole: str = None           # TLSv1.3, TLSv1.2...
    groupe: str = None              # groupe d'échange de clés retenu par le serveur
    chiffrement: str = None
    verif_code: int = None
    verif_message: str = None
    signature_pair: str = None
    certificats: list = field(default_factory=list)
    alerte: str = None
    duree_ms: int = 0

    @property
    def reussie(self):
        return self.etat == "ok"


_RE_NEW = re.compile(r"^New, (TLSv1(?:\.[0-3])?|SSLv3|\(NONE\)), Cipher is (\S+)", re.M)
_RE_GROUPE = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.M)
_RE_TEMP = re.compile(r"^(?:Peer|Server) Temp Key: ([^\n]+)", re.M)
_RE_VERIF = re.compile(r"Verify return code: (\d+) \(([^)]*)\)")
_RE_SIG = re.compile(r"^Peer signature type: (\S+)", re.M)
_RE_PEM = re.compile(r"-----BEGIN CERTIFICATE-----\s.*?-----END CERTIFICATE-----", re.S)
_RE_ALERTE = re.compile(r"(?:alert|error:[0-9A-F]+:SSL routines:[^:]*:)\s*([a-z0-9 _]+?)(?::|$)", re.M)


def analyser_temp_key(texte):
    """'X25519, 253 bits' -> X25519 ; 'ECDH, prime256v1, 256 bits' -> P-256 ; 'DH, 2048 bits' -> DH-2048."""
    parts = [p.strip() for p in texte.split(",")]
    if not parts:
        return None
    if parts[0] == "ECDH" and len(parts) >= 2:
        return NOMS_GROUPES.get(parts[1], parts[1])
    if parts[0] == "DH" and len(parts) >= 2:
        return "DH-" + parts[1].split()[0]
    return NOMS_GROUPES.get(parts[0], parts[0])


def analyser_sclient(sortie, code_retour=0):
    """Transforme la sortie texte de s_client en PoigneeDeMain."""
    s = sortie or ""
    connecte = "CONNECTED(" in s
    m = _RE_NEW.search(s)
    ok = bool(m) and m.group(1) != "(NONE)" and m.group(2) != "(NONE)"
    if ok:
        r = PoigneeDeMain(etat="ok", protocole=m.group(1), chiffrement=m.group(2))
    elif connecte:
        r = PoigneeDeMain(etat="refus")
    elif re.search(r"connect:errno=|Connection refused|No route to host|Network is unreachable|connect error", s):
        r = PoigneeDeMain(etat="injoignable")
    else:
        r = PoigneeDeMain(etat="erreur")
    g = _RE_GROUPE.search(s)
    if g:
        r.groupe = g.group(1)
    else:
        t = _RE_TEMP.search(s)
        if t:
            r.groupe = analyser_temp_key(t.group(1))
    v = list(_RE_VERIF.finditer(s))
    if v:
        r.verif_code, r.verif_message = int(v[-1].group(1)), v[-1].group(2)
    sig = _RE_SIG.search(s)
    if sig:
        r.signature_pair = sig.group(1)
    r.certificats = _RE_PEM.findall(s)
    if not ok and "Didn't find STARTTLS" in s:
        r.alerte = "STARTTLS absent"
    elif not ok:
        for ligne in s.splitlines():
            if "alert" in ligne or "SSL routines" in ligne or "no protocols available" in ligne:
                a = re.search(r"(tlsv1 alert [a-z ]+|sslv3 alert [a-z ]+|ssl/tls alert [a-z ]+|no protocols available|"
                              r"unsupported protocol|wrong version number|no suitable [a-z ]+|unexpected eof while reading|"
                              r"no shared [a-z ]+|handshake failure)", ligne)
                if a:
                    r.alerte = a.group(1).strip()
                    break
    return r


def format_connect(ip, port):
    return f"[{ip}]:{port}" if ipaddress.ip_address(ip).version == 6 else f"{ip}:{port}"


def sclient(ip, port, sni, groupes=None, options=(), starttls=None, ehlo=None, timeout=None, montrer_chaine=False):
    """Lance une poignée de main s_client vers ip:port (adresse épinglée, SNI = sni)."""
    t = config.PROBE_TIMEOUT if timeout is None else max(0.5, timeout)
    cmd = [config.OPENSSL, "s_client", "-connect", format_connect(ip, port), "-servername", sni,
           "-verify_hostname", sni, "-nocommands"]
    if config.CAFILE:
        cmd += ["-CAfile", config.CAFILE]
    if groupes:
        cmd += ["-groups", groupes]
    if starttls:
        cmd += ["-starttls", starttls]
        if ehlo:
            cmd += ["-name", ehlo]
    if montrer_chaine:
        cmd.append("-showcerts")
    cmd += list(options)
    debut = time.monotonic()
    try:
        p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=t)
        sortie = p.stdout.decode("utf-8", "replace")
        r = analyser_sclient(sortie, p.returncode)
    except subprocess.TimeoutExpired as e:
        sortie = (e.output or b"").decode("utf-8", "replace") if isinstance(e.output, bytes) else (e.output or "")
        r = analyser_sclient(sortie)
        if not r.reussie:
            r.etat = "timeout"
    except OSError as e:
        r = PoigneeDeMain(etat="erreur", alerte=str(e))
    r.duree_ms = int((time.monotonic() - debut) * 1000)
    return r


# ---------------------------------------------------------------------------
# Certificats
# ---------------------------------------------------------------------------
_MOIS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def analyser_date_openssl(texte):
    """'Feb  5 12:00:00 2027 GMT' -> datetime UTC."""
    p = texte.split()
    if len(p) < 4 or p[0] not in _MOIS:
        return None
    try:
        h, mi, se = (int(x) for x in p[2].split(":"))
        return datetime(int(p[3]), _MOIS[p[0]], int(p[1]), h, mi, se, tzinfo=timezone.utc)
    except ValueError:
        return None


def analyser_texte_x509(texte):
    """Analyse la sortie de `openssl x509 -noout -text`."""
    info = {"algo": None, "bits": None, "courbe": None, "type": "inconnu", "libelle": "inconnu",
            "sujet": None, "emetteur": None, "fin": None, "debut": None, "signature": None, "san": []}
    m = re.search(r"Public Key Algorithm: (\S+)", texte)
    if m:
        info["algo"] = m.group(1)
    m = re.search(r"Public-Key: \((\d+) bit\)", texte)
    if m:
        info["bits"] = int(m.group(1))
    m = re.search(r"NIST CURVE: (\S+)", texte) or re.search(r"ASN1 OID: (\S+)", texte)
    if m:
        info["courbe"] = NOMS_GROUPES.get(m.group(1), m.group(1))
    m = re.search(r"^\s*Subject: (.*)$", texte, re.M)
    if m:
        info["sujet"] = m.group(1).strip()
    m = re.search(r"^\s*Issuer: (.*)$", texte, re.M)
    if m:
        info["emetteur"] = m.group(1).strip()
    m = re.search(r"Not After\s*: (.+)", texte)
    if m:
        info["fin"] = analyser_date_openssl(m.group(1))
    m = re.search(r"Not Before\s*: (.+)", texte)
    if m:
        info["debut"] = analyser_date_openssl(m.group(1))
    m = re.search(r"Signature Algorithm: (\S+)", texte)
    if m:
        info["signature"] = m.group(1)
    info["san"] = re.findall(r"DNS:([^,\s]+)", texte)[:50]

    algo = (info["algo"] or "")
    a = algo.lower()
    if a in ("rsaencryption", "rsassapss"):
        info["type"] = "RSA"
        info["libelle"] = f"RSA-{info['bits']}" if info["bits"] else "RSA"
    elif a == "id-ecpublickey":
        info["type"] = "ECDSA"
        info["libelle"] = f"ECDSA {info['courbe']}" if info["courbe"] else "ECDSA"
    elif a in ("ed25519", "ed448"):
        info["type"] = "EdDSA"
        info["libelle"] = "Ed25519" if a == "ed25519" else "Ed448"
    elif "ml-dsa" in a or "mldsa" in a or "slh-dsa" in a or "slhdsa" in a:
        info["type"] = "PQ"
        info["libelle"] = algo
    elif algo:
        info["libelle"] = algo
    return info


def analyser_certificat(pem):
    try:
        p = subprocess.run([config.OPENSSL, "x509", "-noout", "-text"], input=pem.encode(),
                           capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return analyser_texte_x509(p.stdout.decode("utf-8", "replace"))


def nom_court(dn):
    """Extrait un nom lisible d'un DN OpenSSL : 'C=US, O=Let's Encrypt, CN=E6' -> "Let's Encrypt E6"."""
    if not dn:
        return None
    cn = re.search(r"CN\s*=\s*([^,]+)", dn)
    o = re.search(r"\bO\s*=\s*([^,]+)", dn)
    cn = cn.group(1).strip() if cn else None
    o = o.group(1).strip() if o else None
    if cn and o:
        premier = o.split()[0].lower()
        # CN court et peu parlant (« E6 », « WE1 », « R11 ») : on préfixe l'organisation.
        return cn if (premier in cn.lower() or len(cn) > 12) else f"{o} {cn}"
    return cn or o or dn
