"""Client HTTP de livraison push des SET (RFC 8935).

POST ``application/secevent+jwt`` vers le endpoint de réception du
receiver, avec l'``Accept: application/json`` et la valeur exacte
d'``Authorization`` fournies à la création du stream (OIDSSF-6.1.1).
Implémentation sur la bibliothèque standard hors de la boucle
d'événements, sans dépendance réseau runtime : un échec (réseau, HTTP
non 2xx) est signalé à l'appelant qui conserve alors le SET en file.

Destination anti-SSRF (issue #347, RFC 8935 §2.2) : ``endpoint_url``
n'est appelée que si son schéma est ``http``/``https``, sans
identifiants, et si **toutes** les adresses résolues de l'hôte sont
publiques — loopback, RFC 1918, link-local (dont les métadonnées
``169.254.169.254``) et leurs équivalents IPv6 sont refusés. Le
contrôle court à la création du stream (400, via ``accepts_url``) et
**à chaque envoi** : l'adresse peut changer entre-temps (TOCTOU DNS).
Seules les instances qui écoutent elles-mêmes en loopback (tests,
dev) ou qui posent ``ssf_push_allow_local_targets`` acceptent une
destination locale.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import urllib.request
from email.message import Message
from urllib.parse import urlsplit, urlunsplit

from puridentityserver.domain.ssf import SET_CONTENT_TYPE

_REQUEST_TIMEOUT_SECONDS = 10
_ALLOWED_SCHEMES = frozenset(("http", "https"))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse toute redirection : le push doit cibler l'URL déclarée."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> None:
        """Annule toute tentative de redirection HTTP."""
        return None


def validated_push_url(url: str, *, allow_local_targets: bool) -> str | None:
    """Retourne l'URL à appeler (fragment retiré) ou ``None`` si refusée.

    Args:
        url: ``endpoint_url`` fourni à la création du stream.
        allow_local_targets: ouvre les destinations locales (tests, dev).

    Returns:
        L'URL canonique sans fragment, ou ``None`` si le schéma, les
        identifiants ou l'adresse résolue sont refusés.
    """
    parts = urlsplit(url)
    if parts.scheme not in _ALLOWED_SCHEMES or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if not allow_local_targets and not _public_host(parts.hostname):
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _public_host(hostname: str) -> bool:
    """True si toutes les adresses résolues de ``hostname`` sont publiques."""
    try:
        addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(addresses) and all(_is_public(str(address[4][0])) for address in addresses)


def _is_public(address: str) -> bool:
    """True si l'adresse n'appartient à aucune plage réservée (loopback, privée…)."""
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


class HTTPSetPushNotifier:
    """Pousse un SET vers le endpoint du receiver (meilleur effort)."""

    def __init__(self, *, allow_local_targets: bool = False) -> None:
        """``allow_local_targets`` ouvre les destinations locales (tests, harness)."""
        self._allow_local_targets = allow_local_targets

    def accepts_url(self, url: str) -> bool:
        """True si ``url`` est une destination push autorisée (issue #347)."""
        return validated_push_url(url, allow_local_targets=self._allow_local_targets) is not None

    async def push(self, *, url: str, set_token: str, authorization_header: str) -> bool:
        """Envoie le SET ; ``True`` si le receiver a répondu 2xx.

        ``authorization_header`` porte la valeur complète à présenter
        (ex. ``Bearer push_token_<uuid>``) ; sans elle, aucune en-tête
        d'autorisation n'est émise (module push sans auth). Une
        destination refusée n'émet aucune requête et vaut échec.
        """
        target = validated_push_url(url, allow_local_targets=self._allow_local_targets)
        if target is None:
            return False

        def _post() -> None:
            headers = {
                "Content-Type": SET_CONTENT_TYPE,
                "Accept": "application/json",
            }
            if authorization_header:
                headers["Authorization"] = authorization_header
            request = urllib.request.Request(  # NOSONAR(S310)
                target,
                data=set_token.encode("ascii"),
                method="POST",
                headers=headers,
            )
            opener = urllib.request.build_opener(_NoRedirectHandler)
            with opener.open(request, timeout=_REQUEST_TIMEOUT_SECONDS) as response:
                response.read()

        try:
            await asyncio.to_thread(_post)
        except OSError:
            return False
        return True
