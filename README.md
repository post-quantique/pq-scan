# pq-scan

**Diagnostic post-quantique passif d'un domaine, en ligne de commande.**

`pq-scan exemple.fr` vérifie en quelques secondes si un site négocie l'échange de clés hybride
post-quantique **X25519MLKEM768** avec un navigateur moderne, puis passe en revue les versions de TLS,
le certificat et son autorité émettrice, le SSH, la messagerie entrante (STARTTLS) et DNSSEC.
Le résultat est une note de **A+ à F**, calculée avec la même grille publique que le
[diagnostic en ligne de post-quantique.fr](https://post-quantique.fr/diagnostic-post-quantique/).

- Aucune dépendance Python (bibliothèque standard uniquement), Python 3.10 ou plus récent.
- Mesure réelle : le groupe d'échange de clés est lu dans la réponse du serveur (ServerHello), avec OpenSSL 3.5.
- Tests passifs : uniquement des connexions client ordinaires, comme un navigateur, un client SSH ou un serveur
  de messagerie.

## Pourquoi

Chrome, Edge, Firefox et Safari proposent désormais **X25519MLKEM768** par défaut : un échange de clés
hybride qui combine ML-KEM-768 (l'algorithme post-quantique normalisé par le NIST, FIPS 203) et X25519.
Mais l'échange n'est post-quantique que si **le serveur** l'accepte ; sinon, le navigateur se replie en
silence sur un échange classique.

Or une session TLS enregistrée aujourd'hui pourra être déchiffrée le jour où un ordinateur quantique
suffisamment puissant cassera l'échange classique : c'est la menace **« récolter maintenant, déchiffrer plus
tard »** (*harvest now, decrypt later*). Les données qui doivent rester confidentielles plusieurs années sont
donc exposées dès maintenant. Activer l'hybride côté serveur ne coûte presque rien (OpenSSL 3.5, BoringSSL,
Go 1.24+, la plupart des CDN) : encore faut-il savoir où l'on en est. C'est le rôle de `pq-scan`.

## Ce qui est testé

| Module (`--modules`) | Poids | Tests |
|---|---|---|
| `web` | 70 % | hybride X25519MLKEM768 accepté ; groupe retenu face à une offre de type navigateur (X25519MLKEM768 + X25519) ; TLS 1.3 ; TLS 1.0 et 1.1 refusés ; variantes SecP256r1MLKEM768 et SecP384r1MLKEM1024 (info) ; repli classique (info) ; validité du certificat ; algorithme de la clé du certificat ; clé de l'autorité émettrice ; HSTS |
| `ssh` | 15 % | algorithmes d'échange de clés annoncés par le serveur (mlkem768x25519-sha256, sntrup761x25519-sha512…) ; clés d'hôte (info) |
| `messagerie` | 10 % | MX principal : STARTTLS sur le port 25 et groupe d'échange de clés retenu |
| `dns` | 5 % | DNSSEC : zone signée, chaîne de confiance, algorithmes |

Le site testé est celui qu'atteint réellement un visiteur : `pq-scan` suit jusqu'à cinq redirections
(par exemple `exemple.fr` vers `www.exemple.fr`) et affiche la chaîne suivie.

Point d'attention sur les courbes de 256 bits : un certificat ou une autorité de certification en
**ECDSA P-256** est signalé « à surveiller » (fin de confiance annoncée par Chrome pour les clés d'autorité
P-256 au 15 mars 2027) ; ECDSA P-384 ou RSA-3072 sont les meilleurs choix classiques actuels.
Aucune autorité publique ne délivre encore de certificat post-quantique : un certificat classique n'est
jamais compté comme une faute pour cette raison.

## Installation

### Prérequis

1. **Python 3.10** ou plus récent.
2. **OpenSSL 3.5** ou plus récent (le binaire `openssl`). C'est la première version capable de négocier
   X25519MLKEM768 ; avec une version plus ancienne, tous les serveurs paraîtraient « classiques ».
   `pq-scan` vérifie la version au démarrage et refuse de mesurer avec un OpenSSL trop ancien.
3. **dig** (paquet `dnsutils` ou `bind9-dnsutils` sous Debian et Ubuntu, `bind-utils` sous Fedora et RHEL,
   `bind-tools` sous Alpine et Arch ; fourni avec macOS).

Vérifiez votre OpenSSL :

```sh
openssl version        # il faut OpenSSL 3.5.0 ou plus récent
```

### Obtenir OpenSSL 3.5

- **Debian 13, Alpine 3.22** et distributions récentes : la version fournie convient.
- **macOS** : `brew install openssl@3` (détecté automatiquement dans `/opt/homebrew/opt/openssl@3`
  ou `/usr/local/opt/openssl@3`).
- **Ailleurs** (par exemple Ubuntu 24.04, fourni avec OpenSSL 3.0) : compilez une version 3.5.x téléchargée
  depuis [openssl.org](https://openssl.org/source/), sans toucher à l'OpenSSL du système :

  ```sh
  tar xf openssl-3.5.*.tar.gz && cd openssl-3.5.*/
  ./Configure no-shared --prefix="$HOME/.local/openssl-3.5" --openssldir="$HOME/.local/openssl-3.5/ssl"
  make -j"$(nproc)" && make install_sw
  export PQ_SCAN_OPENSSL="$HOME/.local/openssl-3.5/bin/openssl"
  ```

Ordre de recherche d'OpenSSL : option `--openssl`, variable `PQ_SCAN_OPENSSL`, puis `openssl` dans le `PATH`
et les emplacements Homebrew. Le magasin de certificats racines du système est détecté automatiquement
(`--cafile` ou `PQ_SCAN_CAFILE` pour en imposer un).

### Installer pq-scan

```sh
git clone https://github.com/post-quantique/pq-scan.git && cd pq-scan
pipx install .            # ou : python3 -m pip install .
pq-scan --version
```

Sans installation, depuis le dossier du dépôt : `python3 -m pqscan exemple.fr`.

## Utilisation

```sh
pq-scan exemple.fr                        # rapport lisible
pq-scan --detail exemple.fr               # détail de chaque test et correctifs prêts à copier
pq-scan --json exemple.fr                 # résultat complet en JSON (note, tests, correctifs)
pq-scan --brut exemple.fr                 # données brutes des sondes en JSON
pq-scan --modules web,ssh exemple.fr      # seulement certains modules (web, ssh, messagerie, dns)
pq-scan --timeout 8 --budget 40 exemple.fr
pq-scan --openssl /chemin/vers/openssl exemple.fr
python3 -m pqscan exemple.fr              # équivalent sans le script pq-scan
```

| Option | Rôle |
|---|---|
| `--json` | résultat complet en JSON |
| `--brut` | données brutes des sondes en JSON |
| `--detail` | détail de chaque test, conseils et correctifs (nginx, Apache, HAProxy, Caddy, IIS, OpenSSH, Postfix, BIND, Knot…) |
| `--modules LISTE` | modules à lancer, séparés par des virgules (défaut : `web,ssh,messagerie,dns`) |
| `--timeout S` | délai par sonde, en secondes (défaut : 5) |
| `--budget S` | durée maximale du diagnostic, en secondes (défaut : 25) |
| `--openssl CHEMIN` | binaire OpenSSL 3.5+ à utiliser |
| `--cafile CHEMIN` | magasin de certificats racines (PEM) |
| `--dig CHEMIN` | binaire dig à utiliser |
| `--sans-couleur` | désactive les couleurs (la variable `NO_COLOR` est aussi respectée) |

Variables d'environnement : `PQ_SCAN_OPENSSL`, `PQ_SCAN_CAFILE`, `PQ_SCAN_DIG`, et `PQ_SCAN_RESOLVEURS`
(résolveurs DNSSEC, par défaut `1.1.1.1,9.9.9.9`).

Codes de sortie : `0` diagnostic réalisé, `2` domaine invalide ou sans adresse, `3` prérequis manquant
(OpenSSL 3.5, dig).

### Exemple

Diagnostic de notre propre site, le 7 décembre 2026 (adresse IP remplacée par une adresse de documentation) :

```text
$ pq-scan post-quantique.fr
pq-scan 1.0.0 — diagnostic post-quantique de post-quantique.fr
7 décembre 2026 à 20:23 UTC · 6,3 s · grille v1.0.1 — 2026-12 · OpenSSL 3.5.10

  Note : A   (score 92/100)

post-quantique.fr négocie un échange de clés hybride post-quantique (X25519MLKEM768) avec un
navigateur moderne. À surveiller : messagerie entrante.

Site web (HTTPS) · 100/100 (A) · 70 % de la note
  Tests réalisés sur post-quantique.fr (203.0.113.10), l'hôte réellement atteint par un visiteur.
  [OK]            Échange de clés hybride post-quantique (X25519MLKEM768) : X25519MLKEM768
  [OK]            Groupe retenu face à un navigateur moderne : X25519MLKEM768
  [OK]            TLS 1.3 : TLSv1.3
  [INFO]          Autres hybrides : SecP256r1MLKEM768 et SecP384r1MLKEM1024 : aucun
  [INFO]          Repli classique (anti-downgrade) : accepté
  [OK]            TLS 1.0 et TLS 1.1 désactivés : refusés
  [INFO]          Certificat : algorithme de la clé : ECDSA P-384
  [OK]            Autorité émettrice : clé de l'AC : Let's Encrypt YE2 (ECDSA P-384)
  [OK]            Certificat : validité, nom et échéance : 88 j
  [OK]            HSTS (HTTPS imposé au navigateur) : 730 j

SSH (port 22) · non noté
  [INFO]          SSH : échange de clés post-quantique : fermé

Messagerie (MX, port 25) · 30/100 (E) · 10 % de la note
  [À SURVEILLER]  Messagerie entrante : STARTTLS post-quantique : X25519
                  Le MX principal mx0.mail.ovh.net chiffre en STARTTLS (TLSv1.3, groupe X25519) mais
                  sans échange post-quantique. Certificat du MX : RSA-4096. Si votre messagerie est
                  hébergée (Microsoft 365, Google Workspace, OVHcloud…), l'évolution dépend de votre
                  fournisseur.
                  → Un serveur de messagerie lié à OpenSSL 3.5 (Postfix, Exim…) peut proposer
                  X25519MLKEM768 : vérifiez la liste des groupes configurée.

DNS · 100/100 (A) · 5 % de la note
  [OK]            DNSSEC : signature de la zone : RSASHA256 (8)

Actions prioritaires
  1. Passer le serveur de messagerie sur OpenSSL 3.5, ou obtenir la feuille de route du fournisseur.
     Risque : Le courrier entrant n'est pas protégé par un échange de clés post-quantique.

Détails, correctifs prêts à copier : pq-scan --detail post-quantique.fr · données : --json
Méthode et grille de notation : https://post-quantique.fr/barometre-post-quantique/#methode
Diagnostic en ligne gratuit : https://post-quantique.fr/diagnostic-post-quantique/
```

Notre messagerie est hébergée : l'hybride post-quantique sur STARTTLS dépend du fournisseur, d'où le point
« à surveiller ». Le même jour, `pq-scan cbom.fr` obtient A+ (100/100).

Avec un OpenSSL trop ancien, le diagnostic n'est pas lancé :

```text
$ pq-scan exemple.fr
pq-scan : OpenSSL trouvé(s), mais trop ancien(s) :
  - /usr/bin/openssl : OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)

pq-scan a besoin d'OpenSSL 3.5 ou plus récent : c'est la première version capable de négocier l'échange
de clés hybride post-quantique X25519MLKEM768 (ML-KEM-768 + X25519). Avec une version plus ancienne,
la mesure serait fausse : tous les serveurs paraîtraient « classiques ».
[…]
```

## Lire la note

Chaque test reçoit un statut : **OK**, **À SURVEILLER**, **À CORRIGER**, **INFO** (non noté) ou
**NON TESTÉ** (non noté). Chaque module reçoit un score de 0 à 100, moyenne pondérée de ses tests mesurés ;
la note globale est la moyenne des modules testés, pondérée par leur poids (web 70, SSH 15, messagerie 10,
DNS 5). Un test non mesuré n'est pas compté zéro, et un port fermé n'est pas pénalisé.

| Note | Condition |
|---|---|
| **A+** | score ≥ 95, échange post-quantique retenu face à un navigateur et aucun point « à corriger » |
| **A** | score ≥ 85 |
| **B** | score ≥ 70 |
| **C** | score ≥ 50 |
| **D** | score ≥ 35 |
| **E** | score ≥ 20 |
| **F** | score < 20, ou site HTTPS injoignable |

Plafonds : un défaut bloquant ne peut pas être compensé par le reste du score.

- Aucun échange de clés post-quantique sur le site web : note maximale **C**.
- Certificat non reconnu, expiré ou ne couvrant pas le nom testé : note maximale **C**.
- Chaîne de certification incomplète : note maximale **B**.
- TLS 1.3 absent : note maximale **D**.

En pratique : un site sans X25519MLKEM768 ne dépasse pas C, quel que soit le reste de sa configuration.
La grille complète (poids de chaque test, barèmes partiels, journal des versions) est publiée :
[méthode du diagnostic](https://post-quantique.fr/barometre-post-quantique/#methode).
`pq-scan` applique la grille v1.0.1, celle du diagnostic en ligne.

## Limites

- **Passif et poli.** Une dizaine de connexions client ordinaires (poignées de main TLS, lecture de la
  bannière SSH et de la liste d'algorithmes, EHLO et STARTTLS), sans authentification, sans charge ni
  intrusion. Délai de 5 secondes par sonde, 25 secondes au total. L'outil s'annonce (`User-Agent: pq-scan`,
  identifiant SSH `pqscan`, EHLO `pq-scan.invalid`). Ne testez que des domaines que vous administrez ou que
  vous êtes autorisé à tester.
- **Un seul point de vue** : votre réseau. Un CDN, un équilibrage géographique ou anycast peut répondre
  différemment ailleurs. Beaucoup de fournisseurs d'accès et d'hébergeurs cloud bloquent le port 25 sortant,
  et beaucoup de serveurs de messagerie refusent les adresses IP résidentielles : la messagerie apparaît
  alors « non testé », jamais comme un faux résultat.
- **Une photo du jour.** Le résultat reflète la configuration au moment du test ; il change à chaque mise
  à jour du serveur, du CDN ou du certificat.
- **La façade publique seulement.** Ni les API internes, ni les VPN, ni la PKI, ni le lien entre un CDN et
  votre serveur d'origine ne sont visibles de l'extérieur. Le SSH est testé sur l'adresse du domaine
  seulement (pas vos bastions publiés sous d'autres noms), la messagerie sur le MX principal seulement.
- **DNSSEC** est vérifié auprès de résolveurs publics validants (1.1.1.1 et 9.9.9.9 par défaut) ; s'ils sont
  injoignables depuis votre réseau, le test est marqué « non testé ».

## Diagnostic en ligne et méthode

- Diagnostic en ligne gratuit, sans installation :
  [post-quantique.fr/diagnostic-post-quantique](https://post-quantique.fr/diagnostic-post-quantique/)
- Méthode et grille de notation :
  [post-quantique.fr/barometre-post-quantique/#methode](https://post-quantique.fr/barometre-post-quantique/#methode)

Une note vous semble fausse ? Écrivez-nous avec la sortie de `pq-scan --json` : chaque contestation reçoit
une réponse argumentée, et la grille est corrigée si besoin.

## Développement

```sh
python3 -m pip install pytest
python3 -m pytest -q
```

Les tests unitaires ne font aucune connexion réseau (analyseurs TLS, SSH, DNS et HTTP, notation, rendu du
rapport, détection d'OpenSSL).

## À propos

Maintenu par post-quantique.fr — diagnostic et migration post-quantique (contact@post-quantique.fr)

Licence MIT, voir [LICENSE](LICENSE).

## English summary

`pq-scan` is a passive command-line scanner that checks whether a domain negotiates the hybrid post-quantum
key exchange X25519MLKEM768 (which Chrome, Firefox and Safari now offer by default), and also reviews TLS
versions, the certificate and issuing CA key, SSH key exchange, inbound mail STARTTLS and DNSSEC. It outputs
an A+ to F grade using the public methodology of post-quantique.fr. It needs Python 3.10+, OpenSSL 3.5+ and
`dig`, has no Python dependencies, and is MIT-licensed. Usage: `pq-scan example.com` or
`pq-scan --json example.com`.
