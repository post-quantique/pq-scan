"""Validation et normalisation du nom de domaine saisi."""

import ipaddress
import re


class DomaineInvalide(ValueError):
    """Saisie refusée : message en français destiné à l'utilisateur."""


_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_CARACTERES_INTERDITS = set("/?#@:\\[]{}|^`<>\"' \t\r\n%,;=&*+$!~()")
# Suffixes réservés qui ne désignent jamais un service joignable (RFC 2606, 6761, 7686).
_SUFFIXES_RESERVES = {"localhost", "example", "invalid", "onion", "arpa", "alt"}

MSG_FORMAT = "Indiquez seulement un nom de domaine, sans chemin, port ni paramètre (par exemple : exemple.fr)."


def normaliser_domaine(brut):
    """Renvoie le nom de domaine en ASCII minuscule (IDN convertis en punycode) ou lève DomaineInvalide.

    Tolère un préfixe http(s):// et une barre oblique finale (copier-coller depuis le navigateur),
    refuse tout le reste : chemins, ports, identifiants, adresses IP.
    """
    if not isinstance(brut, str):
        raise DomaineInvalide("Indiquez un nom de domaine (par exemple : exemple.fr).")
    s = brut.strip()
    if not s:
        raise DomaineInvalide("Indiquez un nom de domaine (par exemple : exemple.fr).")
    if len(s) > 300:
        raise DomaineInvalide("Ce nom de domaine est trop long.")
    bas = s.lower()
    for prefixe in ("https://", "http://"):
        if bas.startswith(prefixe):
            s = s[len(prefixe):]
            break
    if s.endswith("/"):
        s = s[:-1]
    if not s or any(c in _CARACTERES_INTERDITS for c in s):
        raise DomaineInvalide(MSG_FORMAT)
    if s.endswith("."):
        s = s[:-1]
    if _ressemble_ip(s):
        raise DomaineInvalide("Les adresses IP ne sont pas acceptées : indiquez un nom de domaine.")
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            raise DomaineInvalide("Ce nom de domaine international n'est pas valide.") from None
    s = s.lower()
    if len(s) > 253:
        raise DomaineInvalide("Ce nom de domaine est trop long.")
    labels = s.split(".")
    if len(labels) < 2:
        raise DomaineInvalide("Indiquez un nom de domaine complet, avec son extension (par exemple : exemple.fr).")
    for label in labels:
        if not _LABEL.match(label):
            raise DomaineInvalide("Ce nom de domaine contient des caractères non autorisés.")
    if not _TLD.match(labels[-1]):
        raise DomaineInvalide("L'extension de ce nom de domaine n'est pas valide.")
    if labels[-1] in _SUFFIXES_RESERVES:
        raise DomaineInvalide("Ce nom de domaine est réservé et ne peut pas être testé.")
    return s


def _ressemble_ip(s):
    if re.fullmatch(r"[0-9.]+", s) or re.fullmatch(r"0x[0-9a-f.x]+", s, re.I):
        return True
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False
