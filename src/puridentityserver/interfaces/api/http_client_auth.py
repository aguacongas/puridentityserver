"""Extraction des identifiants client de l'en-tête ``Authorization: Basic``.

Partagée par les endpoints acceptant l'authentification client par en-tête
(RFC 7617) : ``/token``, le backchannel authentication endpoint (CIBA §7.1)
et l'évaluation AuthZEN (§11.2). Le couple extrait est décodé en
``application/x-www-form-urlencoded`` (RFC 6749 §2.3.1).
"""

from __future__ import annotations

import base64
from urllib.parse import unquote_plus

from fastapi import Request


def parse_basic_auth(request: Request) -> tuple[str, str]:
    """Identifiants client depuis l'en-tête ``Authorization: Basic`` (RFC 7617).

    Le ``username`` et le ``password`` de l'en-tête sont décodés en
    ``application/x-www-form-urlencoded`` (RFC 6749 §2.3.1) : le client
    encode son ``client_id`` et son ``client_secret`` avant l'encodage
    Base64 (``+`` vaut espace, ``%XX`` un octet), le serveur doit donc
    décoder — un secret contenant ``+`` ou ``=`` ne correspondrait pas
    autrement à son exemplaire stocké.

    Retourne ``(client_id, client_secret)`` ; paires vides si l'en-tête est
    absent ou illisible (la décision revient à l'authentification déclarée
    du client).
    """
    authorization = request.headers.get("Authorization", "")
    if not authorization.lower().startswith("basic "):
        return "", ""
    try:
        decoded = base64.b64decode(authorization.split(None, 1)[1], validate=True).decode("utf-8")
    except ValueError:
        return "", ""
    username, separator, password = decoded.partition(":")
    if not separator:
        return "", ""
    return unquote_plus(username), unquote_plus(password)
