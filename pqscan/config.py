"""Réglages de pq-scan.

Les chemins des outils externes (openssl, dig, magasin de certificats) sont détectés au démarrage
par pqscan.prerequis puis enregistrés ici ; la ligne de commande peut aussi surcharger les délais.
"""

import os

VERSION = "1.0.0"

# Outils externes : renseignés par prerequis.preparer() avant le diagnostic.
OPENSSL = None      # binaire OpenSSL >= 3.5 (ML-KEM)
CAFILE = None       # magasin de certificats racines (None : magasin par défaut d'OpenSSL)
DIG = None          # dig (paquet dnsutils / bind-utils / bind-tools)

# DNSSEC : le résolveur local (par exemple le stub systemd-resolved) ne relaie pas toujours DS et DNSKEY ;
# on interroge donc directement des résolveurs publics validants.
DNSSEC_RESOLVERS = [s.strip() for s in os.environ.get("PQ_SCAN_RESOLVEURS", "1.1.1.1,9.9.9.9").split(",")
                    if s.strip()]

# Délais (secondes) : 5 s par sonde, 25 s pour l'ensemble du diagnostic.
PROBE_TIMEOUT = 5.0
SCAN_BUDGET = 25.0
WEB_PROBE_PARALLELISM = 4      # connexions TLS simultanées au plus vers un même hôte

# URL publiques
SITE_URL = "https://post-quantique.fr"
DIAG_URL = SITE_URL + "/diagnostic-post-quantique/"
METHODE_URL = SITE_URL + "/barometre-post-quantique/#methode"
CONTACT_EMAIL = "contact@post-quantique.fr"

# Identité du client de test, visible dans les journaux des serveurs testés.
USER_AGENT = f"Mozilla/5.0 (compatible; pq-scan/{VERSION}; +{DIAG_URL})"
SSH_CLIENT_ID = f"SSH-2.0-pqscan_{VERSION}\r\n".encode("ascii")   # RFC 4253 : pas de « - » dans la version
EHLO_NAME = "pq-scan.invalid"   # nom annoncé en EHLO (domaine réservé, RFC 2606)
