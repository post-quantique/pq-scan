"""Construction des tests, note et score à partir des données brutes du scanner.

Même grille que le diagnostic en ligne de post-quantique.fr (voir GRILLE et METHODOLOGIE) :
- chaque test a un poids ; le score est la moyenne pondérée des tests effectivement réalisés ;
- un test « info » ou « non testé » ne compte pas ; un port fermé n'est pas pénalisé ;
- le certificat est forcément classique (aucune AC publique ne délivre de certificat post-quantique
  en décembre 2026) : il n'est jamais noté comme un échec pour cette raison ;
- sans échange de clés post-quantique sur le site web, la note ne peut pas dépasser C.
"""

from datetime import datetime, timezone

from . import config, tlsprobe, sshprobe, dnsutil

# ---------------------------------------------------------------------------
# Catalogue des tests
# ---------------------------------------------------------------------------
CATEGORIES = {
    "web": "Site web (HTTPS)",
    "ssh": "SSH (port 22)",
    "messagerie": "Messagerie (MX, port 25)",
    "dns": "DNS",
}

REF = {
    "rfc10024": "https://www.rfc-editor.org/rfc/rfc10024",
    "rfc8446": "https://www.rfc-editor.org/rfc/rfc8446",
    "rfc8996": "https://www.rfc-editor.org/rfc/rfc8996",
    "rfc6797": "https://www.rfc-editor.org/rfc/rfc6797",
    "rfc8624": "https://www.rfc-editor.org/rfc/rfc8624",
    "anssi_faq": "https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/",
    "cf_roadmap": "https://blog.cloudflare.com/post-quantum-roadmap/",
    "le_algos": "https://letsencrypt.org/2026/12/03/crypto-algorithms",
    "chrome_p256": "https://www.theregister.com/security/2026/12/04/google-mozilla-kicking-out-p-256-in-wake-of-mystery-cryptographic-algo-weakness/5314707",
    "cabf_sc081": "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/",
    "openssh_pq": "https://www.openssh.com/pq.html",
    "guide_pqc": config.SITE_URL + "/cryptographie-post-quantique/",
}

# Grille de notation publique et versionnée. Toute modification des poids => nouvelle version.
GRILLE = {
    "version": "1.0.1",
    "date": "2026-12",
    "libelle": "grille v1.0.1 — 2026-12",
    "url": config.SITE_URL + "/diagnostic-post-quantique/methode/",
}
# Poids de chaque protocole dans la note globale (renormalisés sur les protocoles réellement testés).
PROTOCOLES = {"web": 70, "ssh": 15, "messagerie": 10, "dns": 5}

# id: (catégorie, titre, poids dans le protocole (somme 100 par protocole), référence, libellé court)
CATALOGUE = {
    "web_hote": ("web", "Hôte mesuré", 0, None, "hôte mesuré"),
    "web_joignable": ("web", "Service HTTPS joignable", 100, REF["rfc8446"], "site HTTPS injoignable"),
    "web_pq_hybride": ("web", "Échange de clés hybride post-quantique (X25519MLKEM768)", 35, REF["rfc10024"],
                       "échange de clés post-quantique du site"),
    "web_pq_navigateur": ("web", "Groupe retenu face à un navigateur moderne", 12, REF["anssi_faq"],
                          "groupe retenu face aux navigateurs"),
    "web_tls13": ("web", "TLS 1.3", 15, REF["rfc8446"], "TLS 1.3"),
    "web_pq_variantes": ("web", "Autres hybrides : SecP256r1MLKEM768 et SecP384r1MLKEM1024", 0, REF["rfc10024"],
                         "hybrides P-256 / P-384"),
    "web_repli_classique": ("web", "Repli classique (anti-downgrade)", 0, REF["cf_roadmap"], "repli classique"),
    "web_tls_anciens": ("web", "TLS 1.0 et TLS 1.1 désactivés", 10, REF["rfc8996"], "TLS 1.0 / 1.1 encore actifs"),
    "web_cert_validite": ("web", "Certificat : validité, nom et échéance", 12, REF["cabf_sc081"],
                          "validité du certificat"),
    "web_cert_cle": ("web", "Certificat : algorithme de la clé", 6, REF["le_algos"], "clé du certificat"),
    "web_cert_ac": ("web", "Autorité émettrice : clé de l'AC", 4, REF["chrome_p256"], "clé P-256 de l'autorité émettrice"),
    "web_hsts": ("web", "HSTS (HTTPS imposé au navigateur)", 6, REF["rfc6797"], "HSTS"),
    "ssh_kex": ("ssh", "SSH : échange de clés post-quantique", 100, REF["openssh_pq"], "échange de clés SSH"),
    "ssh_cle_hote": ("ssh", "SSH : clés d'hôte", 0, REF["openssh_pq"], "clés d'hôte SSH"),
    "mail_starttls_pq": ("messagerie", "Messagerie entrante : STARTTLS post-quantique", 100, REF["guide_pqc"],
                         "messagerie entrante"),
    "dns_dnssec": ("dns", "DNSSEC : signature de la zone", 100, REF["rfc8624"], "DNSSEC"),
}

SEUILS = [("A", 85), ("B", 70), ("C", 50), ("D", 35), ("E", 20)]
LIBELLES_STATUT = {"ok": "Conforme", "attention": "À surveiller", "echec": "À corriger", "info": "Info",
                   "non_teste": "Non testé"}

MOIS_FR = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
           "novembre", "décembre"]


def date_fr(dt):
    return f"{dt.day}{'er' if dt.day == 1 else ''} {MOIS_FR[dt.month - 1]} {dt.year}"


def _test(tid, statut, detail, conseil=None, fraction=None, valeur=None):
    cat, titre, poids, ref, _ = CATALOGUE[tid]
    if statut in ("info", "non_teste"):
        fraction = None if fraction is None or statut == "non_teste" else fraction
    elif fraction is None:
        fraction = {"ok": 1.0, "attention": 0.5, "echec": 0.0}[statut]
    return {
        "id": tid, "categorie": CATEGORIES[cat], "categorie_id": cat, "titre": titre, "statut": statut,
        "statut_libelle": LIBELLES_STATUT[statut], "detail": detail, "conseil": conseil, "reference_url": ref,
        "valeur": valeur, "poids": poids if (poids and fraction is not None) else 0,
        "_fraction": fraction,
    }


def _jours(n):
    return f"{n} jour" + ("s" if abs(n) > 1 else "")


def _ok(h):
    return h is not None and h.reussie


# ---------------------------------------------------------------------------
# Web
# ---------------------------------------------------------------------------
def _tests_web(b):
    tests = []
    w = b.get("web") or {}
    H = b.get("hote_mesure") or b["domaine"]
    nav = b.get("navigation") or {}
    navg = w.get("navigateur")
    pq = w.get("pq")
    clas = w.get("classique")

    # Hôte mesuré (info) : l'hôte final atteint par un navigateur, et la chaîne de redirections
    morceaux = [f"Tests réalisés sur {H} ({b.get('ip_mesuree')}), l'hôte réellement atteint par un visiteur."]
    if b.get("repli_www") == "absence d'adresse":
        morceaux.append(f"{b['domaine']} n'a pas d'adresse IP : les tests portent sur www.{b['domaine']}.")
    elif b.get("repli_www"):
        morceaux.append(f"{b['domaine']} ne répond ni en HTTPS ni en HTTP : les tests portent sur www.{b['domaine']}, "
                        "comme pour un visiteur.")
    if len(nav.get("chaine") or []) > 1:
        from .scanner import resume_chaine
        morceaux.append("Redirections suivies : " + resume_chaine(nav) + ".")
    hote0 = b.get("hote_initial")
    if hote0 and hote0 != H:
        r0 = w.get("redir_navigateur")
        g0 = r0.groupe if _ok(r0) else None
        if g0:
            morceaux.append(f"Sur l'hôte saisi ({hote0}), le serveur retient {g0}"
                            + (" (échange post-quantique)." if g0 in tlsprobe.GROUPES_PQ else " (échange classique)."))
    if nav.get("redir_inter_domaines"):
        morceaux.append(f"La redirection mène vers {nav['redir_inter_domaines']['vers']}, retenu comme site principal "
                        "de la même organisation.")
    if nav.get("redir_externe"):
        morceaux.append(f"La page d'accueil redirige vers un autre domaine ({nav['redir_externe']}), non testé ici.")
    if b.get("frontal"):
        morceaux.append(f"Frontal détecté (indicatif) : {b['frontal']}. Avec un CDN, le résultat décrit le lien "
                        "visiteur → CDN ; le lien CDN → serveur d'origine n'est pas visible de l'extérieur.")
    tests.append(_test("web_hote", "info", " ".join(morceaux), valeur=H))

    joignable = any(_ok(w.get(k)) for k in ("navigateur", "classique", "pq", "tls11", "tls10"))
    if not joignable:
        raison = navg.etat if navg else "inconnu"
        detail = {
            "injoignable": f"Le port 443 de {H} refuse la connexion.",
            "timeout": f"{H} n'a pas répondu sur le port 443 dans le délai de {config.PROBE_TIMEOUT:g} secondes.",
            "refus": f"{H} accepte la connexion sur le port 443 mais aucune poignée de main TLS n'a abouti.",
        }.get(raison, f"Aucune poignée de main TLS n'a abouti avec {H}.")
        tests.append(_test("web_joignable", "echec", detail,
                           "Vérifiez que le site est servi en HTTPS (port 443). Si le service est volontairement "
                           "fermé, ce diagnostic ne s'applique qu'au SSH, à la messagerie et au DNS.", valeur=raison))
        return tests, False

    ref = navg if _ok(navg) else clas
    proto = ref.protocole if ref else None
    tls13 = proto == "TLSv1.3"

    # 1. Échange hybride X25519MLKEM768 proposé seul
    if _ok(pq) and pq.groupe == "X25519MLKEM768":
        tests.append(_test("web_pq_hybride", "ok",
                           f"{H} accepte l'échange de clés hybride X25519MLKEM768 (ML-KEM-768 + X25519, RFC 10024) en "
                           "TLS 1.3. Une session enregistrée aujourd'hui ne pourra pas être déchiffrée plus tard par "
                           "un ordinateur quantique (« récolter maintenant, déchiffrer plus tard »).",
                           "Rien à faire. Gardez la bibliothèque TLS à jour (OpenSSL 3.5 LTS ou plus récent) et "
                           "vérifiez après chaque changement de configuration que l'hybride reste actif.",
                           valeur="X25519MLKEM768"))
    elif pq is not None and pq.etat in ("timeout", "erreur", "non_teste") and tls13:
        tests.append(_test("web_pq_hybride", "non_teste",
                           "La sonde post-quantique n'a pas abouti dans le délai : résultat indéterminé.",
                           "Relancez le diagnostic dans une heure."))
    else:
        if tls13:
            detail = (f"{H} refuse un client qui ne propose que X25519MLKEM768 : l'échange de clés reste purement "
                      "classique. Les échanges chiffrés captés aujourd'hui pourraient être déchiffrés par un futur "
                      "ordinateur quantique (« récolter maintenant, déchiffrer plus tard »).")
        else:
            detail = (f"L'échange de clés hybride post-quantique n'existe qu'en TLS 1.3, que {H} ne propose pas "
                      f"(protocole négocié : {proto or 'inconnu'}).")
        tests.append(_test("web_pq_hybride", "echec", detail,
                           "Passez le serveur TLS (ou le CDN, le répartiteur de charge frontal) sur une pile qui "
                           "gère ML-KEM : OpenSSL 3.5 ou plus récent, BoringSSL, Go 1.24+, Java 27, Windows Server "
                           "2025 (KB5099536, option à activer). Avec nginx et OpenSSL 3.5, l'hybride est actif par "
                           "défaut tant que `ssl_ecdh_curve` n'impose pas une liste classique ; par exemple "
                           "`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`.",
                           valeur="non"))

    # 2. Groupe retenu face à un navigateur moderne
    if _ok(navg):
        g = navg.groupe or "inconnu"
        if g in tlsprobe.GROUPES_PQ:
            tests.append(_test("web_pq_navigateur", "ok",
                               f"Face à un client qui propose X25519MLKEM768 et X25519 (comme Chrome, Edge, Firefox "
                               f"ou Safari récents), le serveur retient {g} : vos visiteurs bénéficient de l'échange "
                               "post-quantique.", "Rien à faire.", valeur=g))
        elif _ok(pq) and pq.groupe == "X25519MLKEM768":
            tests.append(_test("web_pq_navigateur", "attention",
                               f"Le serveur sait faire X25519MLKEM768, mais quand un navigateur propose aussi des "
                               f"groupes classiques, il retient {g}. En pratique, vos visiteurs restent en échange "
                               "classique.",
                               "Placez X25519MLKEM768 en tête de la liste des groupes du serveur (nginx : "
                               "`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`).", fraction=0.3, valeur=g))
        else:
            tests.append(_test("web_pq_navigateur", "echec",
                               f"Un navigateur moderne, qui propose pourtant X25519MLKEM768, obtient un échange de clés "
                               f"classique ({g}).",
                               "Activez l'échange hybride (voir le test précédent) : les navigateurs le proposent "
                               "déjà par défaut, il n'y a rien à changer côté visiteurs.", valeur=g))
    else:
        tests.append(_test("web_pq_navigateur", "non_teste",
                           "La connexion de type navigateur n'a pas abouti dans le délai."))

    # 3. TLS 1.3
    if tls13:
        tests.append(_test("web_tls13", "ok", "TLS 1.3 est négocié avec un navigateur moderne.", None, valeur="TLSv1.3"))
    else:
        tests.append(_test("web_tls13", "echec",
                           f"Le serveur ne négocie que {proto or 'une version inconnue'}. TLS 1.3 est le prérequis de "
                           "l'échange de clés post-quantique.",
                           "Activez TLS 1.3 (par exemple `ssl_protocols TLSv1.2 TLSv1.3;` avec nginx, "
                           "`SSLProtocol -all +TLSv1.2 +TLSv1.3` avec Apache).", valeur=proto))

    # 4. Variantes hybrides NIST
    acceptes = [n for k, n in (("p256mlkem", "SecP256r1MLKEM768"), ("p384mlkem", "SecP384r1MLKEM1024"))
                if _ok(w.get(k)) and w[k].groupe == n]
    if acceptes:
        tests.append(_test("web_pq_variantes", "ok",
                           f"Également accepté(s) : {', '.join(acceptes)}. SecP384r1MLKEM1024 associe ML-KEM-1024 à la "
                           "courbe P-384 : une option utile si les courbes de 256 bits (P-256, X25519) devaient être "
                           "affaiblies.", None, valeur=", ".join(acceptes)))
    elif tls13:
        tests.append(_test("web_pq_variantes", "info",
                           "Ni SecP256r1MLKEM768 ni SecP384r1MLKEM1024 ne sont acceptés. Sans incidence pour les "
                           "navigateurs, qui utilisent X25519MLKEM768.",
                           "Optionnel : ajoutez SecP384r1MLKEM1024 à la liste des groupes (OpenSSL 3.5) pour les "
                           "clients sous profil CNSA 2.0, ou par prudence si la famille X25519 devait être affaiblie.",
                           valeur="aucun"))

    # 5. Repli classique (anti-downgrade)
    if _ok(clas):
        tests.append(_test("web_repli_classique", "info",
                           f"Le serveur accepte aussi un client purement classique (groupe {clas.groupe or 'inconnu'}). "
                           "C'est normal aujourd'hui pour rester compatible avec les clients anciens. Ce point "
                           "deviendra un risque de repli forcé (downgrade) lorsqu'un attaquant pourra casser "
                           "l'échange classique : il faudra alors refuser le classique.",
                           "Rien à faire à court terme. Recensez les clients qui ne savent pas faire l'hybride "
                           "(API, partenaires, équipements) pour préparer, le moment venu, l'abandon du classique.",
                           valeur="accepté"))
    elif clas is not None and clas.etat == "refus" and _ok(pq):
        tests.append(_test("web_repli_classique", "ok",
                           "Le serveur refuse les clients purement classiques : seule une poignée de main hybride "
                           "post-quantique est acceptée. Politique stricte, rare aujourd'hui.",
                           "Vérifiez que vos clients anciens (API, partenaires, outils internes) ne sont pas bloqués.",
                           valeur="refusé"))

    # 6. TLS 1.0 / 1.1
    t10, t11 = w.get("tls10"), w.get("tls11")
    actives = [n for n, h in (("TLS 1.0", t10), ("TLS 1.1", t11)) if _ok(h)]
    if actives:
        tests.append(_test("web_tls_anciens", "echec",
                           f"Le serveur accepte encore {' et '.join(actives)}. Ces versions sont dépréciées depuis 2021 "
                           "(RFC 8996) et ne permettent aucun échange post-quantique.",
                           "Désactivez TLS 1.0 et 1.1 (`ssl_protocols TLSv1.2 TLSv1.3;` avec nginx).",
                           valeur=", ".join(actives)))
    elif all(h is not None and h.etat in ("refus", "injoignable") for h in (t10, t11)):
        tests.append(_test("web_tls_anciens", "ok", "TLS 1.0 et TLS 1.1 sont refusés.", None, valeur="refusés"))
    else:
        tests.append(_test("web_tls_anciens", "non_teste", "Résultat indéterminé (délai dépassé)."))

    # 7-9. Certificat
    tests += _tests_certificat(b, H)

    # 10. HSTS
    tests.append(_test_hsts(b, H))
    return tests, True


def _tests_certificat(b, H):
    tests = []
    c = b.get("cert")
    navg = (b.get("web") or {}).get("navigateur")
    if not c:
        tests.append(_test("web_cert_cle", "non_teste", "Certificat non récupéré."))
        return tests
    lib, typ, bits, courbe = c["libelle"], c["type"], c.get("bits"), c.get("courbe")
    pas_pq = ("Aucune autorité publique ne délivre encore de certificat post-quantique (décembre 2026) : un "
              "certificat classique est normal et n'est pas une faute.")
    futur = "Les certificats post-quantiques (Merkle Tree Certificates) sont attendus à partir de 2027."
    if typ == "PQ":
        tests.append(_test("web_cert_cle", "ok", f"Certificat post-quantique ({lib}).", None, valeur=lib))
    elif typ == "ECDSA" and courbe == "P-256":
        tests.append(_test("web_cert_cle", "attention",
                           f"Certificat ECDSA P-256. {pas_pq} La courbe P-256 est en revanche à surveiller : l'avis de "
                           "la NSA de décembre 2026 ne retient que P-384 et P-521, et plusieurs indices désignent les "
                           "courbes de 256 bits comme cible des faiblesses annoncées début décembre (non confirmé "
                           "officiellement).",
                           "Au prochain renouvellement, préférez ECDSA P-384 (ou RSA-3072), comme le recommande "
                           f"Let's Encrypt depuis le 3 décembre 2026. {futur}", fraction=0.6, valeur=lib))
    elif typ == "EdDSA":
        tests.append(_test("web_cert_cle", "attention",
                           f"Certificat {lib}. {pas_pq} Ed25519 repose sur une courbe de 256 bits (famille "
                           "Curve25519), à surveiller comme P-256 depuis l'alerte de décembre 2026.",
                           f"Au prochain renouvellement, préférez ECDSA P-384. {futur}", fraction=0.6, valeur=lib))
    elif typ == "ECDSA" and courbe in ("P-384", "P-521"):
        tests.append(_test("web_cert_cle", "info",
                           f"Certificat ECDSA {courbe}. {pas_pq} C'est le meilleur choix classique disponible "
                           "aujourd'hui, aligné sur l'avis de la NSA de décembre 2026 (P-384, P-521).",
                           f"Rien à faire avant l'arrivée des certificats post-quantiques. {futur}",
                           fraction=1.0, valeur=lib))
    elif typ == "RSA" and bits and bits >= 3072:
        tests.append(_test("web_cert_cle", "info",
                           f"Certificat {lib}. {pas_pq} RSA-3072 et plus est l'un des meilleurs choix classiques "
                           "disponibles aujourd'hui.",
                           f"Rien à faire avant l'arrivée des certificats post-quantiques. {futur}",
                           fraction=1.0, valeur=lib))
    elif typ == "RSA" and bits and bits >= 2048:
        tests.append(_test("web_cert_cle", "info",
                           f"Certificat {lib}. {pas_pq} RSA-2048 n'est pas visé par l'alerte de décembre 2026, mais "
                           "le NIST prévoit de déprécier ce niveau de sécurité après 2030.",
                           f"Au prochain renouvellement, passez à RSA-3072 ou ECDSA P-384. {futur}",
                           fraction=0.8, valeur=lib))
    elif typ == "RSA":
        tests.append(_test("web_cert_cle", "echec", f"Certificat {lib} : clé trop courte, refusée par les "
                           "navigateurs modernes.", "Réémettez le certificat avec une clé RSA-3072 ou ECDSA P-384.",
                           valeur=lib))
    else:
        tests.append(_test("web_cert_cle", "info", f"Certificat {lib}.", None, valeur=lib))

    # Autorité émettrice
    ac = b.get("cert_ac")
    if ac:
        nom = tlsprobe.nom_court(ac.get("sujet")) or "AC inconnue"
        if ac["type"] == "ECDSA" and ac.get("courbe") == "P-256":
            tests.append(_test("web_cert_ac", "attention",
                               f"Le certificat est émis par « {nom} », dont la clé est ECDSA P-256. Chrome a annoncé "
                               "le 3 décembre 2026 la fin de la confiance dans les clés d'autorité de certification "
                               "P-256 au 15 mars 2027 (autorités publiques) : cette AC est a priori concernée.",
                               "Vérifiez auprès de votre autorité de certification (ou de votre CDN) le calendrier de "
                               "réémission sous une AC P-384 ou RSA avant le 15 mars 2027, et automatisez le "
                               "renouvellement (ACME).", fraction=0.4, valeur=f"{nom} ({ac['libelle']})"))
        else:
            tests.append(_test("web_cert_ac", "ok",
                               f"Le certificat est émis par « {nom} » (clé {ac['libelle']}), non concernée par la fin "
                               "de confiance de Chrome dans les clés d'AC P-256 (15 mars 2027).", None,
                               valeur=f"{nom} ({ac['libelle']})"))
    else:
        tests.append(_test("web_cert_ac", "non_teste",
                           "Le serveur n'a pas envoyé de certificat intermédiaire : clé de l'AC non vérifiable.",
                           "Configurez le serveur pour envoyer la chaîne complète (certificat + intermédiaire)."))

    # Validité
    code = navg.verif_code if navg else None
    msg = navg.verif_message if navg else None
    fin = c.get("fin")
    maintenant = datetime.now(timezone.utc)
    reste = int((fin - maintenant).total_seconds() // 86400) if fin else None
    duree = int((fin - c["debut"]).total_seconds() // 86400) if fin and c.get("debut") else None
    echeance = (f"expire le {date_fr(fin)} (dans {_jours(reste)})" if reste is not None and reste >= 0 else
                f"a expiré le {date_fr(fin)}" if fin else "échéance inconnue")
    acme = ("Automatisez le renouvellement (ACME) : la durée maximale des certificats publics passe à 100 jours "
            "le 15 mars 2027, puis à 47 jours le 15 mars 2029.")
    if code == 10 or (reste is not None and reste < 0):
        tests.append(_test("web_cert_validite", "echec", f"Le certificat {echeance}.", acme, valeur="expiré"))
    elif code == 62:
        noms = ", ".join(c.get("san", [])[:5]) or "inconnus"
        tests.append(_test("web_cert_validite", "echec", f"Le certificat ne couvre pas {H} (noms couverts : {noms}).",
                           "Réémettez un certificat qui inclut ce nom.", valeur="nom non couvert"))
    elif code in (18, 19):
        tests.append(_test("web_cert_validite", "echec", "Certificat autosigné : non reconnu par les navigateurs.",
                           "Utilisez un certificat d'une autorité publique (par exemple Let's Encrypt, gratuit).",
                           valeur="autosigné"))
    elif code in (20, 21):
        tests.append(_test("web_cert_validite", "attention",
                           f"Chaîne incomplète : le serveur n'envoie pas le certificat intermédiaire. Certains clients "
                           f"échoueront. Le certificat {echeance}.",
                           "Configurez la chaîne complète (fichier « fullchain »).", valeur="chaîne incomplète"))
    elif code == 0:
        if reste is not None and reste < 15:
            tests.append(_test("web_cert_validite", "attention", f"Certificat valide, mais il {echeance}.", acme,
                               valeur=f"{reste} j"))
        else:
            d = f" Durée de vie : {duree} jours." if duree else ""
            tests.append(_test("web_cert_validite", "ok",
                               f"Certificat valide pour {H} (chaîne reconnue) ; il {echeance}.{d}", acme,
                               valeur=f"{reste} j" if reste is not None else "valide"))
    else:
        tests.append(_test("web_cert_validite", "echec" if code is not None else "non_teste",
                           f"Certificat non reconnu : {msg or 'vérification impossible'} (code {code}).",
                           "Vérifiez la chaîne de certification et le nom couvert.", valeur=msg))
    return tests


def _test_hsts(b, H):
    nav = b.get("navigation") or {}
    if nav.get("redir_http"):
        return _test("web_hsts", "echec",
                     "La page d'accueil redirige vers une adresse en HTTP non chiffré.",
                     "Servez tout le site en HTTPS, puis activez HSTS.", valeur="redirection HTTP")
    if nav.get("statut_final") is None:
        return _test("web_hsts", "non_teste", f"{H} n'a pas renvoyé de réponse HTTP exploitable à notre requête "
                     "(pare-feu applicatif ou délai) : HSTS non vérifiable. Les tests TLS ne sont pas concernés.")
    from .httpprobe import analyser_hsts
    h = analyser_hsts((nav.get("hsts") or {}).get(H))
    conseil = ("Ajoutez `Strict-Transport-Security: max-age=31536000; includeSubDomains` une fois tout le site "
               "servi en HTTPS.")
    if not h or h["max_age"] is None:
        return _test("web_hsts", "attention",
                     "Le serveur n'envoie pas d'en-tête Strict-Transport-Security : un premier accès en HTTP peut "
                     "être intercepté ou rétrogradé.", conseil, fraction=0.0, valeur="absent")
    jours = h["max_age"] // 86400
    opts = (", sous-domaines inclus" if h["sous_domaines"] else "") + (", preload" if h["preload"] else "")
    if h["max_age"] >= 180 * 86400:
        return _test("web_hsts", "ok", f"HSTS actif (max-age de {_jours(jours)}{opts}).", None,
                     valeur=f"{jours} j")
    if h["max_age"] == 0:
        return _test("web_hsts", "attention", "En-tête HSTS présent avec max-age=0 : HSTS est désactivé.", conseil,
                     fraction=0.0, valeur="0")
    return _test("web_hsts", "attention", f"HSTS actif mais court (max-age de {_jours(jours)}{opts}).",
                 "Portez max-age à au moins 6 mois (idéalement 1 an).", fraction=0.5, valeur=f"{jours} j")


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------
def _tests_ssh(b):
    s = b.get("ssh")
    if s is None:
        return []
    ip = b.get("ssh_ip")
    hote = b.get("hote_initial") or b["domaine"]
    if s["etat"] in ("ferme", "filtre", "erreur"):
        return [_test("ssh_kex", "info",
                      f"Le port 22 de {hote} ({ip}) est fermé ou filtré : aucun service SSH exposé à cette adresse.",
                      "Rien à faire. Vos serveurs SSH publiés sous d'autres noms (bastion, sftp…) ne sont pas "
                      "couverts par ce test.", valeur="fermé")]
    if s["etat"] == "non_ssh":
        return [_test("ssh_kex", "info", "Le port 22 répond, mais pas avec le protocole SSH.", None, valeur="autre")]
    ban = s.get("banniere") or {}
    logiciel = ban.get("logiciel") or "logiciel inconnu"
    k = s.get("kexinit")
    if not k:
        return [_test("ssh_kex", "non_teste",
                      f"Un serveur SSH répond ({logiciel}) mais la liste de ses algorithmes n'a pas pu être lue "
                      f"({s.get('erreur') or 'erreur'}).", None, valeur=logiciel)]
    c = sshprobe.classer_kex(k["kex"])
    tests = []
    if c["niveau"] == "mlkem":
        tests.append(_test("ssh_kex", "ok",
                           f"Le serveur SSH ({logiciel}) propose {', '.join(c['pq'])}. Une connexion depuis un client "
                           "OpenSSH 10 est protégée par un échange de clés hybride post-quantique.",
                           "Rien à faire.", valeur=c["pq"][0]))
    elif c["niveau"] == "ntru":
        tests.append(_test("ssh_kex", "ok",
                           f"Le serveur SSH ({logiciel}) propose sntrup761x25519-sha512 (hybride NTRU Prime + X25519, "
                           "défaut d'OpenSSH depuis la version 9.0) : les sessions sont protégées, mais pas avec "
                           "l'algorithme normalisé ML-KEM.",
                           "Passez à OpenSSH 10 (ou au moins 9.9) pour proposer mlkem768x25519-sha256 (RFC 10042).",
                           fraction=0.85, valeur="sntrup761x25519-sha512"))
    elif c["niveau"] == "ancien":
        tests.append(_test("ssh_kex", "attention",
                           f"Le serveur SSH ({logiciel}) ne propose qu'un échange Kyber de pré-normalisation "
                           f"({', '.join(c['pq_anciens'])}), non interopérable avec ML-KEM final.",
                           "Mettez à jour vers OpenSSH 10 (mlkem768x25519-sha256 par défaut).", fraction=0.4,
                           valeur=c["pq_anciens"][0]))
    else:
        cl = ", ".join(c["classiques"][:4]) + ("…" if len(c["classiques"]) > 4 else "")
        tests.append(_test("ssh_kex", "echec",
                           f"Le serveur SSH ({logiciel}) ne propose que des échanges de clés classiques ({cl}). Depuis "
                           "OpenSSH 10.1, les clients affichent un avertissement pour ce type de connexion.",
                           "Mettez à jour OpenSSH (10.0 ou plus récent : mlkem768x25519-sha256 par défaut). Sur "
                           "OpenSSH 9.9 : `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                           "curve25519-sha256`.", valeur="classique"))
    hk = k["hostkey"]
    notes = []
    courbes = [x for x in ("ecdsa-sha2-nistp256", "ssh-ed25519") if x in hk]
    if courbes:
        notes.append(f"À surveiller : {' et '.join(courbes)} reposent sur des courbes de 256 bits, visées par "
                     "l'alerte de décembre 2026")
    if "ssh-rsa" in hk and not any(x.startswith("rsa-sha2") for x in hk):
        notes.append("ssh-rsa seul impose des signatures SHA-1, obsolètes")
    tests.append(_test("ssh_cle_hote", "info",
                       f"Clés d'hôte proposées : {', '.join(hk) or 'aucune'}. Toutes sont classiques : aucune clé "
                       "d'hôte post-quantique n'est encore disponible dans OpenSSH." +
                       (" " + ". ".join(notes) + "." if notes else ""),
                       "Préparez la rotation des clés d'hôte (inventaire, known_hosts, certificats SSH) : c'est ce "
                       "qui rendra rapide, le moment venu, le passage à des signatures post-quantiques.",
                       valeur=", ".join(hk[:3])))
    return tests


# ---------------------------------------------------------------------------
# Messagerie
# ---------------------------------------------------------------------------
def _tests_messagerie(b):
    m = b.get("messagerie")
    if m is None:
        return []
    etat = m["etat"]
    mx = m.get("mx_principal")
    if etat == "sans_mx":
        return [_test("mail_starttls_pq", "info", "Aucun enregistrement MX : le domaine ne semble pas recevoir de "
                      "courrier.", None, valeur="aucun MX")]
    if etat == "mx_nul":
        return [_test("mail_starttls_pq", "info", "MX nul (RFC 7505) : le domaine déclare ne pas recevoir de "
                      "courrier.", None, valeur="MX nul")]
    if etat == "non_teste":
        return [_test("mail_starttls_pq", "non_teste",
                      (f"MX principal : {mx}. " if mx else "") + (m.get("raison") or "Test non réalisé."),
                      "Relancez le test depuis un réseau qui autorise le port 25 sortant (par exemple un serveur "
                      "hébergé).", valeur=mx)]
    if etat == "sans_starttls":
        return [_test("mail_starttls_pq", "echec",
                      f"Le MX principal {mx} n'annonce pas STARTTLS : le courrier entrant peut circuler en clair.",
                      "Activez STARTTLS sur le serveur de messagerie (et publiez une politique MTA-STS).", valeur=mx)]
    if etat == "echec_tls":
        return [_test("mail_starttls_pq", "echec",
                      f"Le MX principal {mx} annonce STARTTLS mais la négociation TLS échoue ({m.get('raison') or 'erreur'}).",
                      "Vérifiez la configuration TLS du serveur de messagerie.", valeur=mx)]
    nav = m["navigateur"]
    cert = m.get("certificat")
    cert_txt = f" Certificat du MX : {cert['libelle']}." if cert else ""
    g = nav.groupe or "inconnu"
    if g in tlsprobe.GROUPES_PQ:
        return [_test("mail_starttls_pq", "ok",
                      f"Le MX principal {mx} accepte STARTTLS ({nav.protocole}) et retient {g} : le courrier entrant "
                      f"est protégé par un échange de clés hybride post-quantique jusqu'à ce serveur.{cert_txt}",
                      "Rien à faire.", valeur=g)]
    pq = m.get("pq_seul")
    if _ok(pq) and pq.groupe in tlsprobe.GROUPES_PQ:
        return [_test("mail_starttls_pq", "attention",
                      f"Le MX principal {mx} sait faire {pq.groupe}, mais retient {g} quand le client propose aussi "
                      f"des groupes classiques.{cert_txt}",
                      "Placez X25519MLKEM768 en tête de la liste des groupes du serveur de messagerie.",
                      fraction=0.6, valeur=g)]
    return [_test("mail_starttls_pq", "attention",
                  f"Le MX principal {mx} chiffre en STARTTLS ({nav.protocole}, groupe {g}) mais sans échange "
                  f"post-quantique.{cert_txt} Si votre messagerie est hébergée (Microsoft 365, Google Workspace, "
                  "OVHcloud…), l'évolution dépend de votre fournisseur.",
                  "Un serveur de messagerie lié à OpenSSL 3.5 (Postfix, Exim…) peut proposer X25519MLKEM768 : "
                  "vérifiez la liste des groupes configurée.", fraction=0.3, valeur=g)]


# ---------------------------------------------------------------------------
# DNSSEC
# ---------------------------------------------------------------------------
def _tests_dns(b):
    d = b.get("dnssec")
    if d is None:
        return []
    if d.get("erreur"):
        return [_test("dns_dnssec", "non_teste", f"DNSSEC non vérifiable : {d['erreur'][0].lower()}{d['erreur'][1:]}.")]
    zone = d["zone"]
    agilite = "Aucun algorithme DNSSEC post-quantique n'est encore normalisé (seulement des brouillons à l'IETF)."
    if not d["signee"]:
        if d["dnskey"] and not d["ds"]:
            return [_test("dns_dnssec", "attention",
                          f"La zone {zone} publie des clés DNSSEC mais aucun DS chez le parent : la signature n'est "
                          f"pas reliée à la chaîne de confiance. {agilite}",
                          "Publiez l'enregistrement DS chez votre bureau d'enregistrement.", fraction=0.2,
                          valeur="sans DS")]
        return [_test("dns_dnssec", "attention",
                      f"La zone {zone} n'est pas signée (DNSSEC absent) : les réponses DNS ne sont pas authentifiées. "
                      f"{agilite} Critère d'hygiène, de faible poids dans la note (5 %).",
                      "Signez la zone avec une politique de clés automatisée : c'est elle qui permettra, le moment "
                      "venu, un roulement vers un algorithme post-quantique.", fraction=0.0, valeur="non signée")]
    algos = sorted({a for _, a in d["dnskey"]} | {a for _, a, _ in d["ds"]})
    noms = [f"{dnsutil.ALGOS_DNSSEC.get(a, ('algorithme ' + str(a), ''))[0]} ({a})" for a in algos]
    detail = (f"La zone {zone} est signée ({', '.join(noms)})" +
              (", chaîne de confiance validée" if d["valide"] else ", mais la validation par un résolveur échoue") +
              f". Tous les algorithmes DNSSEC actuels sont classiques. {agilite}")
    if any(a in (1, 3, 5, 6, 7, 12) for a in algos):
        return [_test("dns_dnssec", "attention", detail + " La zone utilise un algorithme obsolète (SHA-1, DSA ou GOST).",
                      "Passez à l'algorithme 14 (ECDSAP384SHA384) ou 8 (RSASHA256) lors du prochain roulement.",
                      fraction=0.5, valeur=", ".join(noms))]
    if not d["valide"]:
        return [_test("dns_dnssec", "attention", detail, "Vérifiez la chaîne DS / DNSKEY (par exemple avec `delv`).",
                      fraction=0.3, valeur=", ".join(noms))]
    if any(a in (13, 15) for a in algos):
        return [_test("dns_dnssec", "attention",
                      detail + " ECDSA P-256 (13) et Ed25519 (15) reposent sur des courbes de 256 bits, à surveiller "
                      "depuis l'alerte de décembre 2026.",
                      "Rien d'urgent. Au prochain roulement, envisagez ECDSAP384SHA384 (14).", fraction=0.8,
                      valeur=", ".join(noms))]
    return [_test("dns_dnssec", "ok", detail, "Rien à faire à court terme ; suivez les travaux IETF.",
                  valeur=", ".join(noms))]


# ---------------------------------------------------------------------------
# Note, plafonds, résumé
# ---------------------------------------------------------------------------
def scores_protocoles(tests):
    """Score de chaque protocole (0-100) : moyenne pondérée des critères mesurés de ce protocole."""
    res = {}
    for proto, poids in PROTOCOLES.items():
        mesures = [t for t in tests if t["categorie_id"] == proto and t["poids"] and t["_fraction"] is not None]
        den = sum(t["poids"] for t in mesures)
        res[proto] = {
            "titre": CATEGORIES[proto], "poids": poids, "teste": bool(den),
            "score": round(100 * sum(t["poids"] * t["_fraction"] for t in mesures) / den) if den else None,
            "_exact": (sum(t["poids"] * t["_fraction"] for t in mesures) / den) if den else None,
        }
    return res


def calculer_score(tests):
    """Note globale : moyenne des protocoles testés, pondérée par PROTOCOLES (non mesuré ≠ 0)."""
    p = scores_protocoles(tests)
    den = sum(v["poids"] for v in p.values() if v["teste"])
    return round(100 * sum(v["poids"] * v["_exact"] for v in p.values() if v["teste"]) / den) if den else 0


def lettre(score):
    return next((n for n, s in SEUILS if score >= s), "F")


ORDRE_NOTES = ["A+", "A", "B", "C", "D", "E", "F"]


def plafonds(tests, web_joignable):
    """Plafonds de note : un défaut bloquant ne peut pas être compensé par le reste."""
    par_id = {t["id"]: t for t in tests}
    res = []
    if not web_joignable:
        res.append({"note_max": "F", "raison": "Aucun service HTTPS joignable sur le port 443."})
        return res
    cv = par_id.get("web_cert_validite", {})
    if cv.get("statut") == "echec":
        res.append({"note_max": "C", "raison": "Certificat non reconnu, expiré ou ne couvrant pas le nom testé "
                                               "(un navigateur affiche une alerte)."})
    elif cv.get("statut") == "attention" and cv.get("valeur") == "chaîne incomplète":
        res.append({"note_max": "B", "raison": "Chaîne de certification incomplète."})
    if par_id.get("web_pq_hybride", {}).get("statut") == "echec":
        res.append({"note_max": "C", "raison": "Aucun échange de clés post-quantique sur le site web."})
    if par_id.get("web_tls13", {}).get("statut") == "echec":
        res.append({"note_max": "D", "raison": "TLS 1.3 absent."})
    return res


def calculer_note(score, tests, web_joignable):
    par_id = {t["id"]: t for t in tests}
    pq_nav = par_id.get("web_pq_navigateur", {}).get("statut") == "ok"
    echecs = any(t["statut"] == "echec" for t in tests)
    note = "A+" if (score >= 95 and pq_nav and not echecs) else lettre(score)
    for p in plafonds(tests, web_joignable):
        if ORDRE_NOTES.index(p["note_max"]) > ORDRE_NOTES.index(note):
            note = p["note_max"]
    return note


def _resume(b, tests, note, web_joignable):
    H = b.get("hote_mesure") or b["domaine"]
    par_id = {t["id"]: t for t in tests}
    if "web" not in b.get("modules", []):
        tete = "Site web non testé (module « web » non demandé) : note calculée sur les seuls modules testés."
    elif not web_joignable:
        tete = f"Aucun service HTTPS n'a répondu sur {H} : le site web n'a pas pu être évalué."
    elif par_id.get("web_pq_navigateur", {}).get("statut") == "ok":
        tete = f"{H} négocie un échange de clés hybride post-quantique (X25519MLKEM768) avec un navigateur moderne."
    elif par_id.get("web_pq_hybride", {}).get("statut") == "ok":
        tete = (f"{H} sait négocier un échange de clés post-quantique, mais un navigateur moderne obtient encore un "
                "échange classique.")
    else:
        tete = (f"{H} ne propose pas encore d'échange de clés post-quantique : les échanges captés aujourd'hui "
                "pourraient être déchiffrés demain.")
    courts = {k: v[4] for k, v in CATALOGUE.items()}
    a_corriger = [courts[t["id"]] for t in tests if t["statut"] == "echec" and t["id"] not in
                  ("web_pq_hybride", "web_pq_navigateur", "web_joignable")]
    a_surveiller = [courts[t["id"]] for t in tests if t["statut"] == "attention"]
    phrases = [tete]
    if a_corriger:
        phrases.append("À corriger : " + ", ".join(a_corriger) + ".")
    if a_surveiller:
        phrases.append("À surveiller : " + ", ".join(a_surveiller) + ".")
    if not a_corriger and not a_surveiller and web_joignable:
        phrases.append("Aucun autre point à corriger sur les éléments testés.")
    return " ".join(phrases)


# Risques et actions prioritaires, en langage non technique
RISQUES = {
    "web_joignable": ("Le site ne répond pas en HTTPS : il n'a pas pu être évalué.",
                      "Servir le site en HTTPS (port 443)."),
    "web_pq_hybride": ("Les échanges avec votre site peuvent être enregistrés aujourd'hui et déchiffrés demain "
                       "(« récolter maintenant, déchiffrer plus tard »).",
                       "Activer l'échange de clés hybride X25519MLKEM768 sur le serveur ou le CDN frontal."),
    "web_pq_navigateur": ("Vos visiteurs restent en échange classique alors que le serveur sait faire mieux.",
                          "Placer X25519MLKEM768 en tête des groupes du serveur."),
    "web_tls13": ("Sans TLS 1.3, aucun échange post-quantique n'est possible.", "Activer TLS 1.3."),
    "web_tls_anciens": ("TLS 1.0 et 1.1 sont encore acceptés : protocoles dépréciés depuis 2021.",
                        "Désactiver TLS 1.0 et TLS 1.1."),
    "web_cert_validite": ("Le certificat pose problème (non reconnu, nom non couvert, expiration proche ou chaîne "
                          "incomplète).", "Réémettre un certificat valide et automatiser son renouvellement (ACME)."),
    "web_cert_ac": ("Votre autorité de certification utilise une clé P-256, visée par la fin de confiance de Chrome "
                    "au 15 mars 2027.", "Obtenir de l'AC ou du CDN un plan de réémission avant le 15 mars 2027."),
    "web_cert_cle": ("Le certificat repose sur une courbe de 256 bits, sous surveillance depuis décembre 2026.",
                     "Passer à ECDSA P-384 ou RSA-3072 au prochain renouvellement."),
    "web_hsts": ("Le navigateur n'est pas tenu d'utiliser HTTPS (HSTS absent ou court) : un premier accès reste "
                 "exposé.", "Activer HSTS avec une durée d'un an."),
    "ssh_kex": ("Les sessions d'administration SSH ne sont pas protégées par un échange post-quantique.",
                "Mettre à jour OpenSSH (10.0 ou plus) ou activer mlkem768x25519-sha256."),
    "mail_starttls_pq": ("Le courrier entrant n'est pas protégé par un échange de clés post-quantique.",
                         "Passer le serveur de messagerie sur OpenSSL 3.5, ou obtenir la feuille de route du fournisseur."),
    "dns_dnssec": ("Les réponses DNS de la zone ne sont pas (ou mal) authentifiées par DNSSEC.",
                   "Signer la zone avec une politique de clés automatisée."),
}
RISQUES_GENERIQUES = [
    ("Ce diagnostic ne voit que la façade publique : API, VPN, PKI et logiciels internes restent à inventorier.",
     "Lancer un inventaire cryptographique (CBOM) du périmètre interne."),
    ("L'authentification (certificats) restera classique jusqu'à l'arrivée des certificats post-quantiques, "
     "attendus en 2027.", "Automatiser les certificats (ACME) pour les adopter dès leur disponibilité."),
    ("Les échéances se resserrent : ANSSI (systèmes sensibles d'ici fin 2030), Chrome (15 mars 2027).",
     "Inscrire la migration post-quantique dans la feuille de route 2027."),
]


def risques_actions(tests, n=3):
    """Les n risques et actions prioritaires, classés par points perdus dans la note globale."""
    perdus = []
    for t in tests:
        if t["statut"] in ("echec", "attention") and t["id"] in RISQUES:
            poids = PROTOCOLES[t["categorie_id"]] * (t["poids"] or 1) * (1 - (t["_fraction"] or 0))
            perdus.append((poids, t["id"]))
    perdus.sort(reverse=True)
    res = [RISQUES[i] for _, i in perdus[:n]]
    for g in RISQUES_GENERIQUES:
        if len(res) >= n:
            break
        res.append(g)
    return [{"risque": r, "action": a} for r, a in res]


def _logiciels(b):
    from . import correctifs as cx
    nav = b.get("navigation") or {}
    ssh = b.get("ssh") or {}
    m = b.get("messagerie") or {}
    return {
        "web": cx.detecter_web(nav.get("entetes"), b.get("frontal")) if "web" in b.get("modules", []) else None,
        "ssh": cx.detecter_ssh(ssh.get("banniere")) if ssh.get("etat") == "ouvert" else None,
        "messagerie": cx.detecter_smtp(m.get("mx_principal"), m.get("banniere")) if m.get("mx_principal") else None,
    }


def _ajouter_correctifs(b, tests, logiciels):
    from . import correctifs as cx
    H = b.get("hote_mesure") or b["domaine"]
    web_ids = {"web_pq_hybride", "web_pq_navigateur", "web_tls13", "web_tls_anciens"}
    for t in tests:
        if t["statut"] not in ("echec", "attention"):
            continue
        if t["id"] in web_ids:
            t["correctifs"] = cx.correctifs_web(logiciels.get("web"), H)
        elif t["id"] == "ssh_kex":
            t["correctifs"] = cx.correctifs_ssh(logiciels.get("ssh"), b.get("hote_initial") or b["domaine"])
        elif t["id"] == "mail_starttls_pq":
            mx = (b.get("messagerie") or {}).get("mx_principal") or ("mx." + b["domaine"])
            t["correctifs"] = cx.correctifs_smtp(logiciels.get("messagerie"), mx)
        elif t["id"] == "dns_dnssec":
            t["correctifs"] = cx.correctifs_dns((b.get("dnssec") or {}).get("zone") or b["domaine"])


def construire_resultat(b):
    """Données brutes du scanner -> réponse JSON publique."""
    tests, web_joignable = (_tests_web(b) if "web" in b.get("modules", []) else ([], True))
    tests += _tests_ssh(b) + _tests_messagerie(b) + _tests_dns(b)
    if not web_joignable:
        tests = [t for t in tests if not (t["categorie_id"] == "web" and t["id"] not in ("web_hote", "web_joignable"))]
    score = calculer_score(tests)
    note = calculer_note(score, tests, web_joignable)
    logiciels = _logiciels(b)
    _ajouter_correctifs(b, tests, logiciels)
    date = datetime.fromtimestamp(b["date"], timezone.utc)
    date_iso = date.strftime("%Y-%m-%dT%H:%M:%SZ")
    protos = scores_protocoles(tests)
    for v in protos.values():
        v.pop("_exact", None)
        v["note"] = lettre(v["score"]) if v["teste"] else None
    if not any(v["teste"] for v in protos.values()):
        score, note = None, None   # aucun test noté (modules choisis sans service mesurable) : pas de note
    publics = [{k: v for k, v in t.items() if not k.startswith("_")} for t in tests]
    return {
        "domaine": b["domaine"],
        "hote_mesure": b.get("hote_mesure"),
        "hote_initial": b.get("hote_initial"),
        "chaine_redirections": [{"url": c["url"], "statut": c["statut"]} for c in b.get("chaine_redirections") or []],
        "date_utc": date_iso,
        "date_fr": date_fr(date) + date.strftime(" à %H:%M UTC"),
        "duree_ms": b.get("duree_ms"),
        "note": note,
        "score": score,
        "grille": dict(GRILLE),
        "protocoles": protos,
        "plafonds": plafonds(tests, web_joignable),
        "resume": _resume(b, tests, note, web_joignable),
        "logiciels": logiciels,
        "tests": publics,
        "risques": risques_actions(tests),
        "methodologie_url": GRILLE["url"],
        "diagnostic_en_ligne": config.DIAG_URL,
        "outil": "pq-scan",
        "version": config.VERSION,
    }


# ---------------------------------------------------------------------------
# Grille publiée
# ---------------------------------------------------------------------------
FRACTIONS = {
    "web_pq_navigateur": "hybride accepté mais non retenu face à un navigateur : 30 %",
    "web_cert_validite": "expiration sous 15 jours ou chaîne incomplète : 50 % ; non reconnu, expiré ou nom non "
                         "couvert : 0 % et note plafonnée à C",
    "web_cert_cle": "P-384, P-521, RSA ≥ 3072 : 100 % ; RSA-2048 : 80 % ; P-256 ou Ed25519 : 60 % ; RSA < 2048 : 0 %",
    "web_cert_ac": "autorité émettrice à clé P-256 : 40 %",
    "web_hsts": "max-age inférieur à 6 mois : 50 % ; absent : 0 %",
    "ssh_kex": "ML-KEM : 100 % ; sntrup761x25519 (NTRU Prime) : 85 % ; Kyber de pré-normalisation : 40 % ; "
               "classique : 0 %",
    "mail_starttls_pq": "hybride retenu : 100 % ; hybride accepté mais non retenu : 60 % ; STARTTLS classique : 30 % ; "
                        "pas de STARTTLS : 0 %",
    "dns_dnssec": "signée et validée (RSA, P-384) : 100 % ; P-256 ou Ed25519 : 80 % ; algorithme obsolète : 50 % ; "
                  "validation en échec : 30 % ; clés sans DS : 20 % ; non signée : 0 %",
}

NE_MESURE_PAS = [
    "Les API internes, VPN, PKI, logiciels embarqués et équipements industriels : seule la façade publique est visible.",
    "Le lien entre un CDN et votre serveur d'origine : il n'est pas observable de l'extérieur.",
    "Les serveurs SSH publiés sous d'autres noms que le domaine saisi (bastion, sftp…).",
    "La signature post-quantique des certificats : aucune autorité publique n'en délivre en décembre 2026 ; ce point "
    "n'est donc ni noté ni pénalisé.",
    "La qualité de vos procédures (inventaire, crypto-agilité, gestion des clés), qui fait l'essentiel d'une migration.",
]

JOURNAL_GRILLE = [
    ("1.0", "2026-12", "Première version publique : quatre protocoles (web 70, SSH 15, messagerie 10, DNSSEC 5), "
                       "plafonds de note (certificat non reconnu ou non concordant, absence d'échange post-quantique, "
                       "absence de TLS 1.3)."),
    ("1.0.1", "2026-12-06", "Correctif de mesure, poids inchangés : les tests web portent toujours sur l'hôte final "
                            "atteint par un navigateur (jusqu'à cinq redirections, repli http:// si HTTPS ne répond "
                            "pas), même quand cet hôte ne répond pas à la requête HTTP ; la chaîne de redirections et "
                            "le résultat de l'hôte saisi sont affichés."),
]

METHODOLOGIE = {
    "grille": GRILLE,
    "principe": ("Chaque test équivaut à une connexion client ordinaire (navigateur, client SSH ou serveur de "
                 "messagerie) : aucune intrusion, aucune charge. Délai de 5 secondes par sonde, 25 secondes au total. "
                 "Le groupe d'échange de clés est lu dans la réponse réelle du serveur (ServerHello), avec OpenSSL 3.5."),
    "calcul": ("Chaque protocole reçoit un score de 0 à 100 : moyenne pondérée de ses critères mesurés. La note "
               "globale est la moyenne des protocoles testés, pondérée par leur poids. Un critère non mesuré n'est "
               "pas compté zéro : il est exclu du calcul (« non mesuré ≠ 0 »). Un port fermé n'est pas pénalisé."),
    "certificats": ("Aucune autorité publique ne délivre de certificat post-quantique en décembre 2026 : un certificat "
                    "classique n'est jamais compté comme un échec pour cette raison. Les clés P-256 et Ed25519 sont "
                    "« à surveiller » (avis NSA de décembre 2026, indices convergents sur les courbes de 256 bits)."),
    "notes": {"A+": "score ≥ 95, échange post-quantique négocié avec un navigateur et aucun point « à corriger »",
              "A": "score ≥ 85", "B": "score ≥ 70", "C": "score ≥ 50", "D": "score ≥ 35", "E": "score ≥ 20",
              "F": "score < 20, ou site HTTPS injoignable"},
    "plafonds": [
        "Certificat non reconnu, expiré ou ne couvrant pas le nom testé : note maximale C.",
        "Chaîne de certification incomplète : note maximale B.",
        "Aucun échange de clés post-quantique sur le site web : note maximale C.",
        "TLS 1.3 absent : note maximale D.",
        "Site HTTPS injoignable : F.",
    ],
    "protocoles": {p: {"titre": CATEGORIES[p], "poids": w,
                       "criteres": {k: {"titre": v[1], "poids": v[2], "fractions": FRACTIONS.get(k)}
                                    for k, v in CATALOGUE.items() if v[0] == p and k not in ("web_hote", "web_joignable")}}
                   for p, w in PROTOCOLES.items()},
    "statuts": LIBELLES_STATUT,
    "ne_mesure_pas": NE_MESURE_PAS,
    "journal": [{"version": v, "date": d, "changements": c} for v, d, c in JOURNAL_GRILLE],
    "contester": f"Une note vous semble fausse ? Écrivez à {config.CONTACT_EMAIL} avec la sortie de "
                 "`pq-scan --json` : chaque contestation reçoit une réponse argumentée, et la grille est corrigée "
                 "si besoin.",
}

