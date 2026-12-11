"""Validation des URL sortantes (garde anti-SSRF commune, issue #347).

Même flux de contrôle pour tous les fetchers sortants du dépôt
(``request_uri``, status list, fédération, livraison push SSF) : schéma
autorisé, aucun identifiant dans l'URL, puis — sauf ouverture explicite
des cibles locales — hôte dont **toutes** les adresses résolues sont
publiques. Le contrôle se rejoue à chaque appel : l'adresse résolue peut
changer entre-temps (TOCTOU DNS).

Le prédicat d'adresse est injectable : la fédération conserve son
heuristique manuelle (``is_public_ip``) sans que son comportement ne
change, tandis que les autres garde utilisent ``ipaddress.is_global``.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlsplit, urlunsplit

#: Schémas acceptés par défaut (http pour les receivers non TLS, tests).
_HTTP_AND_HTTPS = frozenset(("http", "https"))


def is_public(address: str) -> bool:
    """True si l'adresse n'appartient à aucune plage réservée (loopback, privée…).

    Args:
        address: Adresse IPv4 ou IPv6 textuelle.

    Returns:
        ``True`` si ``ipaddress.is_global`` la classe comme publique ;
        ``False`` aussi pour une adresse illisible.
    """
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def public_host(
    hostname: str,
    *,
    is_public_address: Callable[[str], bool] = is_public,
) -> bool:
    """True si toutes les adresses résolues de ``hostname`` sont publiques.

    Args:
        hostname: Hôte de l'URL à contrôler.
        is_public_address: Prédicat d'adresse appliqué à chaque résolution.

    Returns:
        ``False`` si la résolution échoue, si elle ne renvoie aucune
        adresse, ou si l'une des adresses est refusée par le prédicat.
    """
    try:
        addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(addresses) and all(is_public_address(str(address[4][0])) for address in addresses)


def validated_url(
    url: str,
    *,
    allow_local_targets: bool,
    allowed_schemes: frozenset[str] = _HTTP_AND_HTTPS,
    is_public_address: Callable[[str], bool] = is_public,
) -> str | None:
    """Retourne l'URL à appeler (fragment retiré) ou ``None`` si refusée.

    Args:
        url: URL fournie par un tiers (endpoint push, status list,
            ``request_uri``, entity statement…).
        allow_local_targets: ouvre les destinations locales (tests, dev,
            harness de certification).
        allowed_schemes: Schémas acceptés — la fédération n'accepte que
            ``https``.
        is_public_address: Prédicat d'adresse appliqué à l'hôte résolu.

    Returns:
        L'URL canonique sans fragment, ou ``None`` si le schéma, les
        identifiants ou l'adresse résolue sont refusés.
    """
    parts = urlsplit(url)
    if parts.scheme not in allowed_schemes or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if not allow_local_targets and not public_host(
        parts.hostname, is_public_address=is_public_address
    ):
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
