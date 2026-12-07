"""pq-scan : diagnostic post-quantique passif d'un domaine (TLS, SSH, messagerie, DNSSEC).

Maintenu par post-quantique.fr. Même grille de notation que le diagnostic en ligne :
https://post-quantique.fr/diagnostic-post-quantique/
"""

from .config import VERSION

__version__ = VERSION
__all__ = ["VERSION", "__version__"]
