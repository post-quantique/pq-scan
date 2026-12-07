"""Détection du logiciel (en-tête Server, frontal CDN, bannières SSH et SMTP) et correctifs prêts à copier.

Chaque correctif : logiciel, titre, prérequis, configuration à copier, commande « vérifier ».
Sources : documentation officielle de chaque logiciel (Postfix : postconf(5), paramètres
tls_eecdh_auto_curves, tls_ffdhe_auto_groups et tls_config_file, vérifiés le 6 décembre 2026).
"""

import re

CDN = {"Cloudflare", "Akamai", "Amazon CloudFront", "Fastly", "Microsoft Azure", "Imperva", "Google",
       "Bunny CDN", "Sucuri", "Vercel", "Netlify"}

S_CLIENT = ("openssl s_client -connect {h}:443 -servername {h} -groups X25519MLKEM768 </dev/null 2>&1 "
            "| grep -E 'Negotiated TLS1.3 group|^Protocol'")
NOTE_CLIENT = "La commande de vérification demande un client OpenSSL ≥ 3.5 (`openssl version`)."


def detecter_web(entetes, frontal):
    """Renvoie {'nom', 'version', 'source'} ou None."""
    if frontal in CDN:
        return {"nom": frontal, "version": None, "source": "en-têtes HTTP et DNS (CDN)", "cdn": True}
    serveur = (entetes or {}).get("server", "")
    s = serveur.lower()
    m = re.search(r"/([0-9][0-9.]*)", serveur)
    version = m.group(1) if m else None
    for motif, nom in (("openresty", "nginx"), ("tengine", "nginx"), ("nginx", "nginx"), ("apache", "Apache"),
                       ("microsoft-iis", "IIS"), ("caddy", "Caddy"), ("haproxy", "HAProxy"),
                       ("litespeed", "LiteSpeed"), ("envoy", "Envoy")):
        if motif in s:
            return {"nom": nom, "version": version if nom != "nginx" or "openresty" not in s else None,
                    "source": f"en-tête Server « {serveur[:60]} »", "cdn": False}
    return None


def detecter_ssh(banniere):
    if not banniere or not banniere.get("logiciel"):
        return None
    log = banniere["logiciel"]
    if log.startswith("OpenSSH_"):
        v = banniere.get("openssh")
        return {"nom": "OpenSSH", "version": f"{v[0]}.{v[1]}" if v else None, "source": "bannière SSH"}
    if "dropbear" in log.lower():
        return {"nom": "Dropbear", "version": None, "source": "bannière SSH"}
    return {"nom": log[:40], "version": None, "source": "bannière SSH"}


def detecter_smtp(mx_hote, banniere):
    h = (mx_hote or "").lower()
    b = (banniere or "").lower()
    for motif, nom in (("mail.protection.outlook.com", "Microsoft 365"), ("google.com", "Google Workspace"),
                       ("googlemail.com", "Google Workspace"), ("ovh.net", "OVHcloud"),
                       ("cf-emailsecurity.net", "Cloudflare Email Security"), ("pphosted.com", "Proofpoint"),
                       ("mimecast", "Mimecast"), ("gandi.net", "Gandi"), ("orange.fr", "Orange")):
        if motif in h:
            return {"nom": nom, "source": "nom du MX", "heberge": True}
    for motif, nom in (("postfix", "Postfix"), ("exim", "Exim"), ("microsoft esmtp", "Microsoft Exchange"),
                       ("sendmail", "Sendmail"), ("opensmtpd", "OpenSMTPD"), ("haraka", "Haraka")):
        if motif in b:
            return {"nom": nom, "source": "bannière SMTP", "heberge": False}
    return None


# ---------------------------------------------------------------------------
# Correctifs TLS web
# ---------------------------------------------------------------------------
def _web(nom, h):
    v = S_CLIENT.format(h=h)
    if nom == "nginx":
        return {"logiciel": "nginx", "titre": "nginx : activer l'échange hybride X25519MLKEM768",
                "prerequis": "nginx lié à OpenSSL ≥ 3.5. Vérifier : `nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'`.",
                "fichier": "/etc/nginx/nginx.conf, bloc http { } (ou chaque bloc server { } sur le port 443)",
                "config": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;",
                "verifier": f"nginx -t && systemctl reload nginx\n{v}",
                "note": "Avec OpenSSL 3.5, la valeur par défaut `ssl_ecdh_curve auto` inclut déjà l'hybride : le "
                        "problème vient souvent d'une ligne `ssl_ecdh_curve` qui impose une liste classique."}
    if nom == "Apache":
        return {"logiciel": "Apache", "titre": "Apache httpd (mod_ssl) : activer l'échange hybride",
                "prerequis": "Apache 2.4 avec mod_ssl lié à OpenSSL ≥ 3.5. La version apparaît au démarrage : "
                             "`grep -o 'OpenSSL/[0-9.]*' /var/log/apache2/error.log | tail -1` (Debian, Ubuntu) "
                             "ou /var/log/httpd/error_log (RHEL).",
                "fichier": "VirtualHost *:443 ou fichier ssl.conf",
                "config": "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
                          "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1",
                "verifier": f"apachectl configtest && systemctl reload apache2\n{v}", "note": None}
    if nom == "HAProxy":
        return {"logiciel": "HAProxy", "titre": "HAProxy : activer l'échange hybride",
                "prerequis": "HAProxy lié à OpenSSL ≥ 3.5 ou AWS-LC. Vérifier : `haproxy -vv | grep -iE 'openssl|aws-lc'`.",
                "fichier": "/etc/haproxy/haproxy.cfg, section global (ou option `curves` d'une ligne bind)",
                "config": "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384\n"
                          "    ssl-default-bind-options ssl-min-ver TLSv1.2\n\n"
                          "# ou par écoute :\n# bind :443 ssl crt /etc/haproxy/certs/ curves X25519MLKEM768:X25519:P-256:P-384",
                "verifier": f"haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy\n{v}", "note": None}
    if nom == "Caddy":
        return {"logiciel": "Caddy", "titre": "Caddy : l'hybride est actif par défaut (Go ≥ 1.24)",
                "prerequis": "Caddy compilé avec Go ≥ 1.24. Vérifier : `caddy version` et `caddy build-info | grep -m1 '^go'`.",
                "fichier": "Caddyfile",
                "config": "# Rien à ajouter avec Go ≥ 1.24 : X25519MLKEM768 est proposé par défaut.\n"
                          "# Si votre Caddyfile restreint les courbes, supprimez la ligne :\n"
                          "#     tls {\n#         curves ...\n#     }",
                "verifier": f"caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy\n{v}", "note": None}
    if nom == "IIS":
        return {"logiciel": "IIS / Windows (Schannel)", "titre": "Windows Server : activer ML-KEM dans Schannel",
                "prerequis": "Windows Server 2025 avec KB5099536 (juillet 2026) ou ultérieure ; Windows 11 24H2/25H2 "
                             "avec KB5089573. L'hybride n'est pas activé par défaut. Windows Server 2019 et 2022 : pas "
                             "de ML-KEM dans Schannel, placez un frontal (CDN, ou nginx/HAProxy avec OpenSSL 3.5).",
                "fichier": "PowerShell en administrateur (ou stratégie de groupe équivalente)",
                "config": 'Enable-TlsEccCurve -Name "X25519_MLKEM768"\n# puis redémarrez le serveur pour appliquer',
                "verifier": f"Get-TlsEccCurve\n# depuis un poste Linux :\n{v}", "note": None}
    return None


def _cdn(nom, h):
    textes = {
        "Cloudflare": ("Cloudflare propose l'échange hybride aux visiteurs pour tous les sites depuis 2022. S'il "
                       "n'apparaît pas ici, le domaine n'est probablement pas proxifié (nuage gris) ou un autre "
                       "frontal répond. Le lien Cloudflare → serveur d'origine se règle sur l'origine."),
        "Akamai": ("Akamai active X25519MLKEM768 par défaut entre le visiteur et l'edge (Standard et Enhanced TLS, "
                   "depuis août 2026). Le lien edge → origine demande d'activer le comportement « PQC to Origin » "
                   "dans Property Manager."),
        "Microsoft Azure": ("Microsoft a annoncé le 9 novembre 2026 le déploiement progressif de X25519MLKEM768 sur "
                            "App Service et Azure Functions. Pour Front Door et les autres services, demandez la "
                            "feuille de route à Microsoft."),
    }
    return {"logiciel": nom, "titre": f"{nom} : le réglage se fait chez le fournisseur",
            "prerequis": None, "fichier": None,
            "config": textes.get(nom, f"L'échange de clés visiteur → {nom} dépend de la politique TLS du "
                                      "fournisseur : demandez sa feuille de route post-quantique et l'option à activer."),
            "verifier": S_CLIENT.format(h=h),
            "note": "Derrière un CDN, le lien CDN → serveur d'origine reste à protéger : origine en OpenSSL ≥ 3.5 "
                    "(nginx, HAProxy…) ou tunnel du fournisseur."}


def correctifs_web(detecte, h):
    """Correctif du logiciel détecté en premier, puis ceux des autres logiciels courants."""
    res = []
    if detecte and detecte.get("cdn"):
        res.append(dict(_cdn(detecte["nom"], h), detecte=True))
    elif detecte:
        c = _web(detecte["nom"], h)
        if c:
            res.append(dict(c, detecte=True))
    for nom in ("nginx", "Apache", "HAProxy", "Caddy", "IIS"):
        if not any(x["logiciel"].startswith(nom) for x in res):
            res.append(dict(_web(nom, h), detecte=False))
    return res


# ---------------------------------------------------------------------------
# OpenSSH
# ---------------------------------------------------------------------------
def correctifs_ssh(detecte, h):
    v = detecte.get("version") if detecte else None
    try:
        majeur, mineur = (int(x) for x in v.split(".")) if v else (None, None)
    except ValueError:
        majeur, mineur = None, None
    verif = (f"sshd -t && systemctl reload ssh    # « sshd » sur RHEL\nssh -Q kex | grep mlkem\n"
             f"ssh -v -o BatchMode=yes {h} exit 2>&1 | grep 'kex: algorithm'")
    if majeur is not None and (majeur, mineur) < (9, 9):
        return [{"logiciel": "OpenSSH", "detecte": True,
                 "titre": f"OpenSSH {v} : mettre à jour (mlkem768x25519-sha256 arrive en 9.9, par défaut en 10.0)",
                 "prerequis": "Mise à jour du paquet openssh-server (ou rétroportage de votre distribution).",
                 "fichier": "/etc/ssh/sshd_config ou /etc/ssh/sshd_config.d/pq.conf",
                 "config": "# En attendant la mise à jour (OpenSSH ≥ 8.5) : hybride NTRU Prime\n"
                           "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org",
                 "verifier": verif, "note": None}]
    return [{"logiciel": "OpenSSH", "detecte": bool(detecte and detecte["nom"] == "OpenSSH"),
             "titre": "OpenSSH : proposer mlkem768x25519-sha256 (RFC 10042)",
             "prerequis": "OpenSSH ≥ 9.9 (par défaut à partir de 10.0). Version : `ssh -V` sur le serveur.",
             "fichier": "/etc/ssh/sshd_config ou /etc/ssh/sshd_config.d/pq.conf",
             "config": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                       "curve25519-sha256,curve25519-sha256@libssh.org",
             "verifier": verif,
             "note": "Avec OpenSSH 10, supprimez simplement toute ligne KexAlgorithms qui imposerait une liste classique."}]


# ---------------------------------------------------------------------------
# Messagerie
# ---------------------------------------------------------------------------
def correctifs_smtp(detecte, mx):
    verif = (f"openssl s_client -starttls smtp -connect {mx}:25 -groups X25519MLKEM768 </dev/null 2>&1 "
             "| grep 'Negotiated TLS1.3 group'")
    if detecte and detecte.get("heberge"):
        return [{"logiciel": detecte["nom"], "detecte": True,
                 "titre": f"Messagerie hébergée ({detecte['nom']}) : le réglage dépend du fournisseur",
                 "prerequis": None, "fichier": None,
                 "config": "Demandez au fournisseur sa feuille de route pour l'échange de clés hybride ML-KEM sur "
                           "STARTTLS (port 25) et pour ses certificats.",
                 "verifier": verif, "note": None}]
    postfix = {"logiciel": "Postfix", "detecte": bool(detecte and detecte["nom"] == "Postfix"),
               "titre": "Postfix ≥ 3.10 avec OpenSSL ≥ 3.5 : revenir aux valeurs par défaut",
               "prerequis": "Postfix ≥ 3.10 compilé avec OpenSSL ≥ 3.5 : X25519MLKEM768 fait alors partie des "
                            "groupes par défaut (documentation postconf(5), tls_eecdh_auto_curves). Versions : "
                            "`postconf mail_version` et `postconf -d tls_eecdh_auto_curves`.",
               "fichier": "/etc/postfix/main.cf",
               "config": "# Supprimer les surcharges qui figent une liste classique (recommandé par Postfix) :\n"
                         "postconf -X tls_eecdh_auto_curves tls_ffdhe_auto_groups\npostfix reload\n\n"
                         "# Contrôle fin (Postfix ≥ 3.9) : laisser OpenSSL 3.5 choisir via un fichier dédié\n"
                         "# main.cf\n#   tls_config_file = ${config_directory}/openssl.cnf\n"
                         "#   tls_config_name = postfix\n#   tls_eecdh_auto_curves =\n#   tls_ffdhe_auto_groups =\n"
                         "# openssl.cnf\n#   postfix = postfix_settings\n#   [postfix_settings]\n"
                         "#   ssl_conf = postfix_ssl_settings\n#   [postfix_ssl_settings]\n"
                         "#   system_default = baseline_postfix_settings\n#   [baseline_postfix_settings]\n"
                         "#   Groups = ?X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1",
               "verifier": f"postconf -n | grep -E 'tls_eecdh_auto_curves|tls_ffdhe_auto_groups'\n{verif}",
               "note": "Côté client, Postfix ne génère la part de clé hybride que si le serveur la demande, pour "
                       "éviter les incompatibilités avec les gros ClientHello."}
    autres = {"logiciel": "Exim, Dovecot, autres", "detecte": bool(detecte and detecte["nom"] != "Postfix"),
              "titre": "Autres serveurs liés à OpenSSL : ne pas restreindre les groupes",
              "prerequis": "Serveur lié à OpenSSL ≥ 3.5.",
              "fichier": None,
              "config": "Avec OpenSSL 3.5, les groupes par défaut incluent X25519MLKEM768. Vérifiez qu'aucune "
                        "option de configuration (liste de courbes ou de groupes) n'impose une liste classique.",
              "verifier": verif, "note": None}
    return [postfix, autres] if not autres["detecte"] else [autres, postfix]


# ---------------------------------------------------------------------------
# DNSSEC
# ---------------------------------------------------------------------------
def correctifs_dns(zone):
    note = ("Aucun algorithme DNSSEC post-quantique n'est normalisé. L'objectif est l'agilité : une politique de "
            "clés automatisée permet, le moment venu, un roulement d'algorithme sans interruption. P-384 évite les "
            "courbes de 256 bits mises sous surveillance en décembre 2026. Publiez ensuite le DS chez le bureau "
            "d'enregistrement.")
    verif = f"dig +dnssec {zone} DNSKEY +short\ndelv @9.9.9.9 {zone} SOA    # attendu : « ; fully validated »"
    return [
        {"logiciel": "BIND", "detecte": False, "titre": "BIND ≥ 9.18 : signature automatique (dnssec-policy)",
         "prerequis": "BIND ≥ 9.18 (`named -v`).", "fichier": "named.conf",
         "config": ('dnssec-policy "agile" {\n    keys { csk lifetime unlimited algorithm ecdsap384sha384; };\n};\n'
                    f'zone "{zone}" {{\n    type primary;\n    file "/var/lib/bind/db.{zone}";\n'
                    '    dnssec-policy "agile";\n    inline-signing yes;\n};'),
         "verifier": f"named-checkconf && rndc reconfig\n{verif}", "note": note},
        {"logiciel": "Knot DNS", "detecte": False, "titre": "Knot DNS 3.x : signature automatique",
         "prerequis": "Knot DNS ≥ 3.0 (`knotd -V`).", "fichier": "knot.conf",
         "config": ("policy:\n  - id: agile\n    algorithm: ecdsap384sha384\n\nzone:\n"
                    f"  - domain: {zone}\n    dnssec-signing: on\n    dnssec-policy: agile"),
         "verifier": f"knotc conf-check && knotc reload\n{verif}", "note": note},
    ]
