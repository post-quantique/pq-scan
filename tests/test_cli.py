"""Tests de la ligne de commande : détection d'OpenSSL, options, rapport texte et JSON.

Aucun test ne fait de connexion réseau : les données des sondes sont simulées.
"""

import json
import os
import stat
import time
from datetime import datetime, timedelta, timezone

import pytest

from pqscan import cli, prerequis, rapport, scoring, sshprobe
from pqscan.tlsprobe import PoigneeDeMain


# ---------------------------------------------------------------------------
# Prérequis
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("sortie, attendu", [
    ("OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)", (3, 5, 10)),
    ("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", (3, 0, 13)),
    ("OpenSSL 3.6.0 1 Oct 2025", (3, 6, 0)),
    ("OpenSSL 4.0.0 14 Apr 2026", (4, 0, 0)),
    ("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.0.13 30 Jan 2024)", (3, 0, 13)),   # la bibliothèque compte
    ("LibreSSL 3.3.6", None),
    ("", None),
])
def test_version_openssl(sortie, attendu):
    assert prerequis.analyser_version_openssl(sortie) == attendu


def _faux_openssl(dossier, version):
    chemin = dossier / "openssl"
    chemin.write_text(f"#!/bin/sh\necho '{version}'\n")
    chemin.chmod(chemin.stat().st_mode | stat.S_IXUSR)
    return str(chemin)


@pytest.mark.skipif(os.name != "posix", reason="script shell")
def test_openssl_explicite(tmp_path):
    ok = _faux_openssl(tmp_path, "OpenSSL 3.5.4 30 Sep 2025")
    assert prerequis.trouver_openssl(ok) == ok


@pytest.mark.skipif(os.name != "posix", reason="script shell")
def test_openssl_trop_ancien(tmp_path, monkeypatch):
    vieux = _faux_openssl(tmp_path, "OpenSSL 3.0.13 30 Jan 2024")
    with pytest.raises(prerequis.PrerequisManquant) as e:
        prerequis.trouver_openssl(vieux)
    assert "3.5" in str(e.value) and "X25519MLKEM768" in str(e.value)
    monkeypatch.setenv(prerequis.ENV_OPENSSL, vieux)          # même contrôle par variable d'environnement
    with pytest.raises(prerequis.PrerequisManquant):
        prerequis.trouver_openssl()


def test_openssl_introuvable(tmp_path):
    with pytest.raises(prerequis.PrerequisManquant) as e:
        prerequis.trouver_openssl(str(tmp_path / "absent"))
    assert "introuvable" in str(e.value)


# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
def test_modules():
    assert cli._modules("web,ssh") == ("web", "ssh")
    assert cli._modules("mail, dnssec,web,web") == ("messagerie", "dns", "web")
    with pytest.raises(Exception):
        cli._modules("web,inconnu")


def test_domaine_invalide(capsys):
    assert cli.main(["--json", "exemple.fr/chemin"]) == 2
    assert "erreur" in json.loads(capsys.readouterr().out)


# ---------------------------------------------------------------------------
# Notation et rendu à partir de données simulées
# ---------------------------------------------------------------------------
def _ok(groupe, protocole="TLSv1.3"):
    return PoigneeDeMain(etat="ok", protocole=protocole, groupe=groupe, verif_code=0, verif_message="ok")


def _brut_classique():
    """Site en TLS 1.3 sans hybride, certificat et AC en P-256, SSH en NTRU Prime, DNSSEC en P-256."""
    maintenant = datetime.now(timezone.utc)
    refus = PoigneeDeMain(etat="refus")
    return {
        "domaine": "exemple.fr", "modules": ["web", "ssh", "messagerie", "dns"], "date": time.time(),
        "repli_www": None, "dns": {"ipv4": ["203.0.113.10"], "ipv6": [], "cnames": [], "erreur": False},
        "navigation": {"chaine": [{"url": "https://exemple.fr/", "statut": 200, "erreur": None}],
                       "hote_final": "exemple.fr", "ip_final": "203.0.113.10", "statut_final": 200,
                       "entetes": {"server": "nginx/1.24.0"}, "hsts": {}, "redir_externe": None,
                       "redir_inter_domaines": None, "redir_http": False, "erreur": None, "cnames": {},
                       "repondu": True},
        "chaine_redirections": [{"url": "https://exemple.fr/", "statut": 200, "erreur": None}],
        "hote_mesure": "exemple.fr", "ip_mesuree": "203.0.113.10",
        "hote_initial": "exemple.fr", "ip_initiale": "203.0.113.10",
        "web": {"navigateur": _ok("X25519"), "pq": refus, "classique": _ok("X25519"), "p384mlkem": refus,
                "p256mlkem": refus, "tls11": refus, "tls10": refus},
        "cert": {"libelle": "ECDSA P-256", "type": "ECDSA", "bits": 256, "courbe": "P-256", "san": ["exemple.fr"],
                 "fin": maintenant + timedelta(days=60), "debut": maintenant - timedelta(days=30),
                 "sujet": "CN=exemple.fr", "emetteur": "C=FR, O=Exemple AC, CN=E1"},
        "cert_ac": {"libelle": "ECDSA P-256", "type": "ECDSA", "bits": 256, "courbe": "P-256",
                    "sujet": "C=FR, O=Exemple AC, CN=E1"},
        "frontal": None,
        "ssh": {"etat": "ouvert", "banniere": sshprobe.analyser_banniere("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"),
                "kexinit": {"kex": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
                            "hostkey": ["ssh-ed25519", "rsa-sha2-512"]}, "erreur": None, "duree_ms": 10},
        "ssh_ip": "203.0.113.10",
        "messagerie": {"mx": [{"preference": 10, "hote": "mx.exemple.fr"}], "mx_principal": "mx.exemple.fr",
                       "ip": "203.0.113.20", "etat": "non_teste", "raison": "Port 25 filtré.", "banniere": None,
                       "navigateur": None, "pq_seul": None, "certificat": None},
        "dnssec": {"zone": "exemple.fr", "signee": True, "ds": [(2371, 13, 2)], "dnskey": [(257, 13)],
                   "valide": True, "erreur": None, "resolveur": "1.1.1.1"},
        "duree_ms": 4200,
    }


def test_resultat_sans_hybride():
    res = scoring.construire_resultat(_brut_classique())
    par_id = {t["id"]: t for t in res["tests"]}
    assert par_id["web_pq_hybride"]["statut"] == "echec"
    assert par_id["web_pq_navigateur"]["valeur"] == "X25519"
    assert par_id["web_cert_cle"]["statut"] == "attention"
    assert par_id["web_cert_ac"]["statut"] == "attention"                   # AC P-256 (Chrome, 15 mars 2027)
    assert par_id["ssh_kex"]["valeur"] == "sntrup761x25519-sha512"
    assert par_id["mail_starttls_pq"]["statut"] == "non_teste"
    assert par_id["dns_dnssec"]["valeur"] == "ECDSAP256SHA256 (13)"
    assert res["note"] == "C"                                               # plafond : pas d'hybride
    assert any("post-quantique" in p["raison"] for p in res["plafonds"])
    json.dumps(res, default=cli._serialiser)                                # sérialisable


def test_rendu_texte():
    res = scoring.construire_resultat(_brut_classique())
    texte = rapport.rendre(res, detail=False, couleur=False)
    assert "Note : C" in texte
    assert "[À CORRIGER]" in texte and "[À SURVEILLER]" in texte
    assert "ECDSA P-256" in texte
    assert "\033[" not in texte                                             # pas de couleur demandée
    complet = rapport.rendre(res, detail=True, couleur=True)
    assert "ssl_ecdh_curve X25519MLKEM768" in complet                       # correctif nginx détecté


def test_rendu_site_injoignable():
    b = _brut_classique()
    b["web"] = {k: PoigneeDeMain(etat="timeout") for k in b["web"]}
    res = scoring.construire_resultat(b)
    assert res["note"] == "F"
    assert "[À CORRIGER]" in rapport.rendre(res)


def test_rendu_sans_module_web():
    b = _brut_classique()
    b["modules"] = ["ssh", "dns"]
    for cle in ("web", "navigation", "cert", "cert_ac"):
        b.pop(cle)
    b["messagerie"] = None
    res = scoring.construire_resultat(b)
    assert "non testé" in res["resume"]
    assert "Site web (HTTPS) ·" not in rapport.rendre(res)                  # pas de section web


def test_brut_serialisable():
    json.dumps(_brut_classique(), default=cli._serialiser)


def test_sans_test_note():
    """Modules choisis sans service mesurable (ici : pas de MX) : pas de note plutôt qu'un faux F."""
    b = _brut_classique()
    b["modules"] = ["messagerie"]
    for cle in ("web", "navigation", "cert", "cert_ac", "ssh", "dnssec"):
        b.pop(cle)
    b["messagerie"] = {"mx": [], "mx_principal": None, "ip": None, "etat": "sans_mx", "raison": None,
                       "banniere": None, "navigateur": None, "pq_seul": None, "certificat": None}
    res = scoring.construire_resultat(b)
    assert res["note"] is None and res["score"] is None
    assert "non attribuée" in rapport.rendre(res)
