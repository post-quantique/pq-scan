"""Régression : l'hôte mesuré est l'hôte final atteint par un navigateur.

Cas type : exemple.fr répond « 301 -> https://www.exemple.fr/ », mais www.exemple.fr ne répond pas à notre requête
HTTP (pare-feu applicatif). La mesure TLS doit quand même porter sur www.exemple.fr.
Aucun test ne fait de connexion réseau : requêtes et résolutions sont simulées.
"""

import time
import unittest
from unittest import mock

from pqscan import httpprobe, scanner

# Adresses de documentation (RFC 5737).
IPS = {"exemple.fr": "203.0.113.16", "www.exemple.fr": "203.0.113.17", "exemplegroup.com": "203.0.113.12",
       "exemple.group": "203.0.113.13", "ministere-exemple.fr": "203.0.113.14", "autre.gouv.fr": "203.0.113.15"}


def reponse(statut=None, location=None, erreur=None, entetes=None):
    e = dict(entetes or {})
    if location:
        e["location"] = location
    return {"statut": statut, "entetes": e, "erreur": erreur if statut is None else None}


class TestNavigation(unittest.TestCase):
    def naviguer(self, domaine, https, http=None):
        """https / http : {hôte: réponse} simulées."""
        http = http or {}

        def resoudre(nom):
            return IPS.get(nom), {"ipv4": [IPS[nom]] if nom in IPS else [], "ipv6": [], "cnames": []}

        with mock.patch.object(httpprobe, "requete",
                               lambda ip, h, c="/", timeout=None: https.get(h, reponse(erreur="délai dépassé"))), \
                mock.patch.object(httpprobe, "requete_http",
                                  lambda ip, h, c="/", timeout=None: http.get(h, reponse(erreur="connexion impossible"))), \
                mock.patch.object(scanner, "_resoudre", resoudre):
            return scanner.naviguer(domaine, domaine, IPS[domaine], time.monotonic() + 30)

    def test_apex_redirige_vers_www_muet(self):
        nav = self.naviguer("exemple.fr", {"exemple.fr": reponse(301, "https://www.exemple.fr/"),
                                           "www.exemple.fr": reponse(erreur="délai dépassé")})
        self.assertEqual(nav["hote_final"], "www.exemple.fr")
        self.assertEqual(nav["ip_final"], IPS["www.exemple.fr"])
        self.assertIsNone(nav["statut_final"])          # HSTS non vérifiable, TLS mesuré sur www
        self.assertEqual([c["url"] for c in nav["chaine"]], ["https://exemple.fr/", "https://www.exemple.fr/"])

    def test_apex_redirige_vers_www_repond(self):
        nav = self.naviguer("exemple.fr", {
            "exemple.fr": reponse(301, "https://www.exemple.fr/fr/"),
            "www.exemple.fr": reponse(200, entetes={"strict-transport-security": "max-age=31536000"})})
        self.assertEqual(nav["hote_final"], "www.exemple.fr")
        self.assertEqual(nav["statut_final"], 200)
        self.assertIn("www.exemple.fr", nav["hsts"])

    def test_https_muet_repli_http(self):
        nav = self.naviguer("exemple.fr", {"www.exemple.fr": reponse(200)},
                            http={"exemple.fr": reponse(301, "https://www.exemple.fr/")})
        self.assertEqual(nav["hote_final"], "www.exemple.fr")
        self.assertEqual(nav["chaine"][1]["url"], "http://exemple.fr/")

    def test_autre_domaine_meme_marque(self):
        nav = self.naviguer("exemplegroup.com", {"exemplegroup.com": reponse(301, "https://exemple.group/"),
                                                 "exemple.group": reponse(200)})
        self.assertEqual(nav["hote_final"], "exemple.group")
        self.assertEqual(nav["redir_inter_domaines"]["vers"], "exemple.group")

    def test_autre_domaine_sans_lien(self):
        nav = self.naviguer("ministere-exemple.fr", {"ministere-exemple.fr": reponse(301, "https://autre.gouv.fr/")})
        self.assertEqual(nav["hote_final"], "ministere-exemple.fr")
        self.assertEqual(nav["redir_externe"], "autre.gouv.fr")

    def test_retrogradation_http(self):
        nav = self.naviguer("exemple.fr", {"exemple.fr": reponse(301, "http://exemple.fr/")})
        self.assertTrue(nav["redir_http"])
        self.assertEqual(nav["hote_final"], "exemple.fr")

    def test_limite_cinq_redirections(self):
        boucle = {"exemple.fr": reponse(302, "https://www.exemple.fr/"),
                  "www.exemple.fr": reponse(302, "https://exemple.fr/")}
        nav = self.naviguer("exemple.fr", boucle)
        self.assertEqual(len(nav["chaine"]), 6)

    def test_marque(self):
        self.assertTrue(httpprobe.marque_commune("mon-entreprise.fr", "mon-entreprise.gouv.fr"))
        self.assertTrue(httpprobe.marque_commune("exemplegroup.com", "exemple.group"))
        self.assertFalse(httpprobe.marque_commune("ministere-exemple.fr", "autre.gouv.fr"))
        self.assertFalse(httpprobe.marque_commune("ab.fr", "abcdef.fr"))            # jeton trop court
        self.assertFalse(httpprobe.marque_commune("banque-exemple.fr", "labanqueautre.fr"))   # mot générique


if __name__ == "__main__":
    unittest.main()
