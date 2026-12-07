"""Sonde SSH passive : bannière + SSH_MSG_KEXINIT du serveur (en clair), sans authentification.

Équivaut au début d'une connexion `ssh` ordinaire (ou à `ssh-keyscan`) : on lit la bannière,
on envoie notre identification, on lit la liste des algorithmes du serveur, puis on ferme.
"""

import re
import socket
import struct
import time

from . import config

SSH_MSG_KEXINIT = 20

KEX_PQ = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (RFC 10042, défaut d'OpenSSH 10)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + P-256",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + P-384",
    "sntrup761x25519-sha512": "NTRU Prime + X25519 (OpenSSH 9.0 à 9.9)",
    "sntrup761x25519-sha512@openssh.com": "NTRU Prime + X25519 (OpenSSH 9.0 à 9.9)",
}
KEX_PQ_MLKEM = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
KEX_PQ_ANCIENS_PREFIXES = ("x25519-kyber", "ecdh-nistp256-kyber", "ecdh-nistp384-kyber", "ecdh-nistp521-kyber",
                           "kyber-", "x25519-frodokem", "sntrup4591761")
# Pseudo-algorithmes (extensions de protocole), à ignorer dans l'analyse.
KEX_PSEUDO_PREFIXES = ("ext-info-", "kex-strict-", "kex-guess")

CHAMPS_KEXINIT = (
    "kex", "hostkey", "chiffrement_c2s", "chiffrement_s2c", "mac_c2s", "mac_s2c",
    "compression_c2s", "compression_s2c", "langues_c2s", "langues_s2c",
)


class ErreurSSH(Exception):
    pass


def lire_name_list(buf, off):
    if off + 4 > len(buf):
        raise ErreurSSH("name-list tronquée")
    (n,) = struct.unpack(">I", buf[off:off + 4])
    off += 4
    if n > 65535 or off + n > len(buf):
        raise ErreurSSH("name-list invalide")
    brut = buf[off:off + n].decode("ascii", "replace")
    return ([x for x in brut.split(",") if x] if brut else []), off + n


def analyser_kexinit(payload):
    """Analyse la charge utile d'un SSH_MSG_KEXINIT (RFC 4253 §7.1)."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ErreurSSH("le premier paquet n'est pas un KEXINIT")
    off = 1 + 16  # type + cookie
    res = {}
    for champ in CHAMPS_KEXINIT:
        res[champ], off = lire_name_list(payload, off)
    return res


def analyser_paquet(buf):
    """Extrait la charge utile d'un paquet binaire SSH non chiffré. Renvoie (payload, octets_consommés) ou None."""
    if len(buf) < 5:
        return None
    longueur, bourrage = struct.unpack(">IB", buf[:5])
    if longueur < 5 or longueur > 35000:
        raise ErreurSSH("longueur de paquet invalide")
    if len(buf) < 4 + longueur:
        return None
    payload = buf[5:4 + longueur - bourrage]
    return payload, 4 + longueur


def analyser_banniere(ligne):
    """'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13' -> dict(protocole, logiciel, commentaire, openssh)."""
    res = {"brute": ligne, "protocole": None, "logiciel": None, "commentaire": None, "openssh": None}
    if not ligne.startswith("SSH-"):
        return res
    corps, _, commentaire = ligne.partition(" ")
    parts = corps.split("-", 2)
    if len(parts) == 3:
        res["protocole"], res["logiciel"] = parts[1], parts[2]
    res["commentaire"] = commentaire or None
    if res["logiciel"] and res["logiciel"].startswith("OpenSSH_"):
        m = re.match(r"OpenSSH_(\d+)\.(\d+)", res["logiciel"])
        if m:
            res["openssh"] = (int(m.group(1)), int(m.group(2)))
    return res


def classer_kex(kex):
    """Classe la liste d'échange de clés annoncée par le serveur."""
    reels = [k for k in kex if not k.startswith(KEX_PSEUDO_PREFIXES)]
    mlkem = [k for k in reels if k in KEX_PQ_MLKEM]
    ntru = [k for k in reels if k.startswith("sntrup761x25519")]
    anciens = [k for k in reels if k.startswith(KEX_PQ_ANCIENS_PREFIXES)]
    if mlkem:
        niveau = "mlkem"
    elif ntru:
        niveau = "ntru"
    elif anciens:
        niveau = "ancien"
    else:
        niveau = "classique"
    return {"niveau": niveau, "pq": mlkem + ntru, "pq_anciens": anciens,
            "classiques": [k for k in reels if k not in mlkem + ntru + anciens],
            "strict_kex": any(k.startswith("kex-strict-s") for k in kex)}


def sonde_ssh(ip, port=22, timeout=None):
    """Renvoie {etat: ouvert|ferme|filtre|non_ssh|erreur, banniere, kexinit, erreur, duree_ms}."""
    t = config.PROBE_TIMEOUT if timeout is None else max(0.5, timeout)
    debut = time.monotonic()
    res = {"etat": None, "banniere": None, "kexinit": None, "erreur": None, "duree_ms": 0}
    fin = debut + t
    try:
        s = socket.create_connection((ip, port), timeout=min(t, 4.0))
    except ConnectionRefusedError:
        res["etat"] = "ferme"
        return _fin(res, debut)
    except (socket.timeout, TimeoutError):
        res["etat"] = "filtre"
        return _fin(res, debut)
    except OSError as e:
        res["etat"] = "filtre" if "unreachable" in str(e).lower() else "erreur"
        res["erreur"] = str(e)
        return _fin(res, debut)
    try:
        buf = b""
        ligne = None
        # Bannière : RFC 4253 autorise des lignes avant « SSH- » ; on en lit au plus 8 Ko.
        while ligne is None:
            s.settimeout(max(0.2, fin - time.monotonic()))
            morceau = s.recv(4096)
            if not morceau:
                break
            buf += morceau
            while b"\n" in buf:
                l, _, buf = buf.partition(b"\n")
                l = l.rstrip(b"\r").decode("utf-8", "replace")
                if l.startswith("SSH-"):
                    ligne = l[:255]
                    break
            if len(buf) > 8192:
                break
        if ligne is None:
            res["etat"] = "non_ssh"
            return _fin(res, debut)
        res["banniere"] = analyser_banniere(ligne)
        res["etat"] = "ouvert"
        s.sendall(config.SSH_CLIENT_ID)
        paquet = None
        while paquet is None:
            paquet = analyser_paquet(buf)
            if paquet is not None:
                break
            s.settimeout(max(0.2, fin - time.monotonic()))
            morceau = s.recv(8192)
            if not morceau:
                break
            buf += morceau
            if len(buf) > 40000:
                raise ErreurSSH("réponse trop longue")
        if paquet is None:
            res["erreur"] = "KEXINIT non reçu"
        else:
            res["kexinit"] = analyser_kexinit(paquet[0])
    except (socket.timeout, TimeoutError):
        res["erreur"] = "délai dépassé pendant la lecture"
    except (OSError, ErreurSSH) as e:
        res["erreur"] = str(e)
    finally:
        try:
            s.close()
        except OSError:
            pass
    return _fin(res, debut)


def _fin(res, debut):
    res["duree_ms"] = int((time.monotonic() - debut) * 1000)
    return res
