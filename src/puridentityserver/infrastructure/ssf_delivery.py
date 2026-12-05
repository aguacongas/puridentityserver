"""Client HTTP de livraison push des SET (RFC 8935).

POST ``application/secevent+jwt`` vers l'endpoint de réception du
receiver, avec l'``Accept: application/json`` et la valeur exacte
d'``Authorization`` fournies à la création du stream (OIDSSF-6.1.1).
Implémentation sur la bibliothèque standard hors de la boucle
d'événements, sans dépendance réseau runtime : un échec (réseau, HTTP
non 2xx) est signalé à l'appelant qui conserve alors le SET en file.
"""

from __future__ import annotations

import asyncio
import urllib.error
import urllib.request
from email.message import Message

from puridentityserver.domain.ssf import SET_CONTENT_TYPE

_REQUEST_TIMEOUT_SECONDS = 10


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


class HTTPSetPushNotifier:
    """Pousse un SET vers le endpoint du receiver (meilleur effort)."""

    async def push(self, *, url: str, set_token: str, authorization_header: str) -> bool:
        """Envoie le SET ; ``True`` si le receiver a répondu 2xx.

        ``authorization_header`` porte la valeur complète à présenter
        (ex. ``Bearer push_token_<uuid>``) ; sans elle, aucune en-tête
        d'autorisation n'est émise (module push sans auth).
        """

        def _post() -> None:
            headers = {
                "Content-Type": SET_CONTENT_TYPE,
                "Accept": "application/json",
            }
            if authorization_header:
                headers["Authorization"] = authorization_header
            request = urllib.request.Request(  # NOSONAR(S310)
                url,
                data=set_token.encode("ascii"),
                method="POST",
                headers=headers,
            )
            opener = urllib.request.build_opener(_NoRedirectHandler)
            with opener.open(request, timeout=_REQUEST_TIMEOUT_SECONDS) as response:
                response.read()

        try:
            await asyncio.to_thread(_post)
        except (OSError, urllib.error.URLError):
            return False
        return True
