"""Tests unitaires : validation des saisies, analyseurs SSH / TLS / DNS / HTTP, correctifs, notation.

Lancer depuis la racine du dépôt : python3 -m pytest -q
Aucun test ne fait de connexion réseau.
"""

import struct
import unittest

from pqscan import correctifs, dnsutil, httpprobe, scoring, sshprobe, tlsprobe
from pqscan.domaine import DomaineInvalide, normaliser_domaine


class TestDomaine(unittest.TestCase):
    def test_valides(self):
        self.assertEqual(normaliser_domaine("Exemple.FR"), "exemple.fr")
        self.assertEqual(normaliser_domaine("  https://www.exemple.fr/ "), "www.exemple.fr")
        self.assertEqual(normaliser_domaine("http://exemple.fr"), "exemple.fr")
        self.assertEqual(normaliser_domaine("exemple.fr."), "exemple.fr")
        self.assertEqual(normaliser_domaine("élysée.fr"), "xn--lyse-9oad.fr")
        self.assertEqual(normaliser_domaine("site.exemple"), "site.exemple")
        # Noms internes acceptés : l'outil tourne sur le poste de l'utilisateur (DNS interne, split-horizon).
        self.assertEqual(normaliser_domaine("intranet.lan"), "intranet.lan")

    def test_refus(self):
        for s in ["", "   ", "exemple", "10.1.2.3", "8.8.8.8", "[::1]", "::1", "0x7f000001", "exemple.fr:8443",
                  "https://exemple.fr/chemin", "exemple.fr/admin", "user@exemple.fr", "exemple.fr?x=1",
                  "exemple.fr#a", "-exemple.fr", "exemple-.fr", "ex ample.fr", "localhost", "app.localhost",
                  "www.example", "test.invalid", "a" * 64 + ".fr", "exemple.123", "exemple.fr\nHost: x",
                  "foo.onion", "1.0.0.127.in-addr.arpa", "exemple..fr", "ftp://exemple.fr", "a_b.exemple.fr",
                  ("a." * 130) + "fr"]:
            with self.assertRaises(DomaineInvalide, msg=repr(s)):
                normaliser_domaine(s)

    def test_type(self):
        with self.assertRaises(DomaineInvalide):
            normaliser_domaine(None)


def _name_list(noms):
    b = ",".join(noms).encode()
    return struct.pack(">I", len(b)) + b


def _kexinit(kex, hostkey):
    p = bytes([20]) + b"\x11" * 16 + _name_list(kex) + _name_list(hostkey)
    for _ in range(8):
        p += _name_list(["aes256-gcm@openssh.com"] if _ < 2 else ["none"] if _ < 6 else [])
    return p + b"\x00" + b"\x00\x00\x00\x00"


class TestSSH(unittest.TestCase):
    def test_kexinit(self):
        payload = _kexinit(["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256",
                            "ext-info-s", "kex-strict-s-v00@openssh.com"], ["ssh-ed25519", "ecdsa-sha2-nistp256"])
        bourrage = 4
        paquet = struct.pack(">IB", len(payload) + bourrage + 1, bourrage) + payload + b"\x00" * bourrage
        pl, n = sshprobe.analyser_paquet(paquet + b"reste")
        self.assertEqual(n, len(paquet))
        k = sshprobe.analyser_kexinit(pl)
        self.assertEqual(k["hostkey"], ["ssh-ed25519", "ecdsa-sha2-nistp256"])
        c = sshprobe.classer_kex(k["kex"])
        self.assertEqual(c["niveau"], "mlkem")
        self.assertTrue(c["strict_kex"])
        self.assertNotIn("ext-info-s", c["classiques"])

    def test_paquet_incomplet(self):
        self.assertIsNone(sshprobe.analyser_paquet(b"\x00\x00"))
        self.assertIsNone(sshprobe.analyser_paquet(struct.pack(">IB", 100, 4) + b"abc"))
        with self.assertRaises(sshprobe.ErreurSSH):
            sshprobe.analyser_paquet(struct.pack(">IB", 10 ** 6, 4))

    def test_classement(self):
        self.assertEqual(sshprobe.classer_kex(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"])["niveau"], "ntru")
        self.assertEqual(sshprobe.classer_kex(["curve25519-sha256", "diffie-hellman-group14-sha256"])["niveau"], "classique")
        self.assertEqual(sshprobe.classer_kex(["x25519-kyber-512r3-sha256-d00@amazon.com"])["niveau"], "ancien")

    def test_banniere(self):
        b = sshprobe.analyser_banniere("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
        self.assertEqual(b["openssh"], (9, 6))
        self.assertEqual(b["commentaire"], "Ubuntu-3ubuntu13.5")
        self.assertIsNone(sshprobe.analyser_banniere("HTTP/1.1 400")["logiciel"])

    def test_kexinit_invalide(self):
        with self.assertRaises(sshprobe.ErreurSSH):
            sshprobe.analyser_kexinit(b"\x15" + b"\x00" * 30)
        with self.assertRaises(sshprobe.ErreurSSH):
            sshprobe.analyser_kexinit(bytes([20]) + b"\x00" * 16 + struct.pack(">I", 999))


SORTIE_PQ = """Connecting to 203.0.113.10
CONNECTED(00000003)
---
Certificate chain
 0 s:CN=www.exemple.fr
-----BEGIN CERTIFICATE-----
MIIBfake
-----END CERTIFICATE-----
 1 s:CN=Inter
-----BEGIN CERTIFICATE-----
MIIBfake2
-----END CERTIFICATE-----
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""

SORTIE_ECHEC = """Connecting to 203.0.113.10
80CB364DF7780000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:918:SSL alert number 70
CONNECTED(00000003)
---
no peer certificate available
---
New, (NONE), Cipher is (NONE)
"""


class TestTLS(unittest.TestCase):
    def test_pq(self):
        r = tlsprobe.analyser_sclient(SORTIE_PQ)
        self.assertTrue(r.reussie)
        self.assertEqual((r.protocole, r.groupe, r.verif_code), ("TLSv1.3", "X25519MLKEM768", 0))
        self.assertEqual(len(r.certificats), 2)

    def test_echec(self):
        r = tlsprobe.analyser_sclient(SORTIE_ECHEC)
        self.assertEqual(r.etat, "refus")
        self.assertEqual(r.alerte, "tlsv1 alert protocol version")

    def test_injoignable(self):
        r = tlsprobe.analyser_sclient("error:8000006F:system library:BIO_connect:Connection refused\nconnect:errno=111")
        self.assertEqual(r.etat, "injoignable")

    def test_temp_key(self):
        self.assertEqual(tlsprobe.analyser_temp_key("X25519, 253 bits"), "X25519")
        self.assertEqual(tlsprobe.analyser_temp_key("ECDH, prime256v1, 256 bits"), "P-256")
        self.assertEqual(tlsprobe.analyser_temp_key("DH, 2048 bits"), "DH-2048")
        r = tlsprobe.analyser_sclient("CONNECTED(00000003)\nPeer Temp Key: ECDH, secp384r1, 384 bits\n"
                                      "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n")
        self.assertEqual((r.protocole, r.groupe), ("TLSv1.2", "P-384"))

    def test_starttls_absent(self):
        r = tlsprobe.analyser_sclient("CONNECTED(00000003)\nDidn't find STARTTLS in server response, trying anyway...\n"
                                      "New, (NONE), Cipher is (NONE)\n")
        self.assertEqual(r.alerte, "STARTTLS absent")

    def test_x509(self):
        texte = """        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C=US, O=Let's Encrypt, CN=E7
        Validity
            Not Before: Dec  6 10:00:00 2026 GMT
            Not After : Mar  6 10:00:00 2027 GMT
        Subject: CN=exemple.fr
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
            X509v3 Subject Alternative Name:
                DNS:exemple.fr, DNS:www.exemple.fr"""
        c = tlsprobe.analyser_texte_x509(texte)
        self.assertEqual(c["libelle"], "ECDSA P-256")
        self.assertEqual(c["fin"].year, 2027)
        self.assertEqual(c["san"], ["exemple.fr", "www.exemple.fr"])
        rsa = tlsprobe.analyser_texte_x509("Public Key Algorithm: rsaEncryption\n Public-Key: (2048 bit)")
        self.assertEqual(rsa["libelle"], "RSA-2048")
        pq = tlsprobe.analyser_texte_x509("Public Key Algorithm: ML-DSA-65")
        self.assertEqual(pq["type"], "PQ")

    def test_nom_court(self):
        self.assertEqual(tlsprobe.nom_court("C=US, O=Let's Encrypt, CN=E7"), "Let's Encrypt E7")
        self.assertEqual(tlsprobe.nom_court("C=US, O=Google Trust Services, CN=WE1"), "Google Trust Services WE1")
        self.assertEqual(tlsprobe.nom_court("C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36"),
                         "Sectigo Public Server Authentication CA DV E36")


class TestDNS(unittest.TestCase):
    def test_short(self):
        ips, cn = dnsutil.analyser_short("www.exemple.fr.edgekey.net.\ne1.a.akamaiedge.net.\n23.1.2.3\n2a02::1\n")
        self.assertEqual(ips, ["23.1.2.3", "2a02::1"])
        self.assertEqual(cn, ["www.exemple.fr.edgekey.net", "e1.a.akamaiedge.net"])

    def test_mx(self):
        self.assertEqual(dnsutil.analyser_mx("20 mx2.exemple.fr.\n10 mx1.exemple.fr.\n"),
                         [(10, "mx1.exemple.fr"), (20, "mx2.exemple.fr")])
        self.assertEqual(dnsutil.analyser_mx("0 .\n"), [(0, "")])

    def test_dnssec(self):
        sortie = """; <<>> DiG
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2
exemple.fr.		3600	IN	DNSKEY	257 3 13 QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB QUFBQQ==
exemple.fr.		3600	IN	DNSKEY	256 3 13 QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC QkJCQg==
exemple.fr.		3600	IN	RRSIG	DNSKEY 13 2 3600 20261231 20261201 2371 exemple.fr. abc
"""
        rr = dnsutil.analyser_rr(sortie)
        self.assertEqual(dnsutil.analyser_dnskey(rr), [(257, 13), (256, 13)])
        self.assertIn("ad", dnsutil.analyser_drapeaux(sortie))
        ds = dnsutil.analyser_ds(dnsutil.analyser_rr("exemple.fr. 86400 IN DS 2371 13 2 32996839A6D8"))
        self.assertEqual(ds, [(2371, 13, 2)])


class TestHTTP(unittest.TestCase):
    def test_reponse(self):
        st, e = httpprobe.analyser_reponse(b"HTTP/1.1 301 Moved\r\nLocation: https://www.exemple.fr/\r\n"
                                           b"Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n\r\nbody")
        self.assertEqual(st, 301)
        h = httpprobe.analyser_hsts(e["strict-transport-security"])
        self.assertEqual((h["max_age"], h["sous_domaines"], h["preload"]), (63072000, True, True))

    def test_redirection(self):
        self.assertEqual(httpprobe.cible_redirection("https://exemple.fr/", "https://www.exemple.fr/fr/"),
                         ("https", "www.exemple.fr", None, "/fr/"))
        self.assertEqual(httpprobe.cible_redirection("https://exemple.fr/", "/accueil?x=1"),
                         ("https", "exemple.fr", None, "/accueil?x=1"))
        self.assertTrue(httpprobe.meme_site("www.exemple.fr", "exemple.fr"))
        self.assertTrue(httpprobe.meme_site("exemple.fr", "www.exemple.fr"))
        self.assertFalse(httpprobe.meme_site("exemple.fr.evil.com", "exemple.fr"))
        self.assertFalse(httpprobe.meme_site("autre.fr", "exemple.fr"))

    def test_frontal(self):
        self.assertEqual(httpprobe.indices_frontal({"cf-ray": "x", "server": "cloudflare"}, []), "Cloudflare")
        self.assertEqual(httpprobe.indices_frontal({"server": "nginx"}, ["e1.a.akamaiedge.net"]), "Akamai")
        self.assertIsNone(httpprobe.indices_frontal({"server": "nginx"}, []))

class TestCorrectifs(unittest.TestCase):
    def test_detection(self):
        self.assertEqual(correctifs.detecter_web({"server": "nginx/1.24.0"}, None)["nom"], "nginx")
        self.assertEqual(correctifs.detecter_web({"server": "Apache/2.4.58 (Ubuntu)"}, None)["version"], "2.4.58")
        self.assertTrue(correctifs.detecter_web({}, "Cloudflare")["cdn"])
        self.assertEqual(correctifs.detecter_smtp("x.mail.protection.outlook.com", "")["nom"], "Microsoft 365")
        self.assertEqual(correctifs.detecter_smtp("mx.exemple.fr", "220 mx.exemple.fr ESMTP Postfix")["nom"], "Postfix")

    def test_correctifs(self):
        c = correctifs.correctifs_web({"nom": "nginx", "version": None, "cdn": False}, "exemple.fr")
        self.assertTrue(c[0]["detecte"])
        self.assertIn("ssl_ecdh_curve X25519MLKEM768", c[0]["config"])
        self.assertIn("exemple.fr:443", c[0]["verifier"])
        ssh = correctifs.correctifs_ssh({"nom": "OpenSSH", "version": "9.6"}, "exemple.fr")
        self.assertIn("mettre à jour", ssh[0]["titre"])
        self.assertIn("mlkem768x25519-sha256", correctifs.correctifs_ssh(None, "x.fr")[0]["config"])
        pf = correctifs.correctifs_smtp({"nom": "Postfix", "heberge": False}, "mx.exemple.fr")[0]
        self.assertIn("postconf -X tls_eecdh_auto_curves tls_ffdhe_auto_groups", pf["config"])


def _t(tid, statut, fraction=None):
    return scoring._test(tid, statut, "d", fraction=fraction)


class TestNotation(unittest.TestCase):
    def _web_parfait(self):
        return [_t("web_pq_hybride", "ok"), _t("web_pq_navigateur", "ok"), _t("web_tls13", "ok"),
                _t("web_tls_anciens", "ok"), _t("web_cert_validite", "ok"), _t("web_cert_cle", "info", 1.0),
                _t("web_cert_ac", "ok"), _t("web_hsts", "ok")]

    def test_parfait(self):
        tests = self._web_parfait()
        self.assertEqual(scoring.calculer_score(tests), 100)
        self.assertEqual(scoring.calculer_note(100, tests, True), "A+")

    def test_non_mesure_exclu(self):
        tests = self._web_parfait() + [_t("ssh_kex", "info"), _t("mail_starttls_pq", "non_teste")]
        self.assertEqual(scoring.calculer_score(tests), 100)

    def test_ponderation_protocoles(self):
        tests = self._web_parfait() + [_t("ssh_kex", "echec")]
        self.assertEqual(scoring.calculer_score(tests), round(100 * 70 / 85))

    def test_plafond_certificat(self):
        """Leçon de l'audit : un certificat non concordant ne peut pas obtenir A."""
        tests = self._web_parfait()
        tests[4] = _t("web_cert_validite", "echec")
        score = scoring.calculer_score(tests)
        self.assertGreaterEqual(score, 85)
        self.assertEqual(scoring.calculer_note(score, tests, True), "C")

    def test_plafond_sans_pq(self):
        tests = self._web_parfait()
        tests[0] = _t("web_pq_hybride", "echec")
        tests[1] = _t("web_pq_navigateur", "echec")
        self.assertEqual(scoring.calculer_score(tests), 53)
        self.assertEqual(scoring.calculer_note(scoring.calculer_score(tests), tests, True), "C")
        self.assertEqual(scoring.calculer_note(99, tests, True), "C")

    def test_injoignable(self):
        self.assertEqual(scoring.calculer_note(100, [], False), "F")

    def test_risques(self):
        tests = self._web_parfait()
        tests[0] = _t("web_pq_hybride", "echec")
        r = scoring.risques_actions(tests)
        self.assertEqual(len(r), 3)
        self.assertIn("déchiffrés demain", r[0]["risque"])

    def test_grille_publiee(self):
        for p, info in scoring.METHODOLOGIE["protocoles"].items():
            self.assertEqual(sum(c["poids"] for c in info["criteres"].values()), 100, p)
        self.assertEqual(sum(scoring.PROTOCOLES.values()), 100)


if __name__ == "__main__":
    unittest.main()
