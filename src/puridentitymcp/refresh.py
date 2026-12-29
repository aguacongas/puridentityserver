"""Renouvellement proactif du jeton admin du serveur MCP (issue #434).

Le jeton admin (access token ``client_credentials``) expire (TTL par défaut
3600 s). En mode ``client_credentials``, le serveur MCP ne reçoit plus un
jeton figé : il obtient lui-même un jeton frais via ``POST /token`` et le
**renouvelle avant expiration**, à l'approche d'un seuil (``skew_seconds``).
Ainsi, au moment de l'appel outil qui en a besoin, le jeton est toujours
valable — aucune action de l'opérateur, aucun ``401`` lié à l'expiration,
aucun ``/reload`` requis pour ça.

Le décodage du claim ``exp`` est **non vérifié** (scheduling uniquement) :
la validation réelle du jeton reste côté API, qui restitue le statut tels
quels. Aucun secret n'est journalisé : le log ne porte que le claim ``exp``.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from typing import NoReturn

import httpx

_logger = logging.getLogger("puridentitymcp")

_DEFAULT_SKEW_SECONDS = 60.0
_DEFAULT_TIMEOUT = 30.0
_DEFAULT_MAX_ATTEMPTS = 6
_DEFAULT_RETRY_DELAY_SECONDS = 10.0


class TokenRefreshError(RuntimeError):
    """Echec de l'obtention d'un jeton admin (4xx, réseau épuisé, réponse illisible)."""


def decode_token_expiry(token: str) -> float | None:
    """Extrait le claim ``exp`` d'un JWT (non vérifié - scheduling uniquement).

    Args:
        token: Jeton JWT (trois segments séparés par ``.``).

    Returns:
        Le timestamp ``exp`` (secondes, UTC), ``None`` si le jeton n'est pas
        un JWT parsable ou si le claim est absent ou illisible.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return None
    if not isinstance(claims, dict):
        return None
    exp = claims.get("exp")
    return float(exp) if isinstance(exp, (int, float)) else None


def format_expiry(expires_at: float | None) -> str:
    """Rend le timestamp ``exp`` lisible pour le log (diagnostic uniquement).

    Args:
        expires_at: Timestamp Unix (secondes) ou ``None``.

    Returns:
        La date lisible en UTC, ``"?"`` si le timestamp est absent.
    """
    if expires_at is None:
        return "?"
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(expires_at))


class TokenManager:
    """Gère le cycle de vie du jeton admin : obtention et renouvellement.

    Le jeton courant est conservé en mémoire ; à chaque appel, il est
    renouvelé si son expiration approche (seuil ``skew_seconds``). Le
    jeton n'est jamais journalisé.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        *,
        skew_seconds: float = _DEFAULT_SKEW_SECONDS,
        timeout: float = _DEFAULT_TIMEOUT,
        max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
        retry_delay_seconds: float = _DEFAULT_RETRY_DELAY_SECONDS,
        initial_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Prépare le gestionnaire du jeton (aucun appel réseau au constructeur).

        Args:
            base_url: URL de base de l'API d'administration (endpoint ``/token``).
            client_id: Identifiant du client admin (grant ``client_credentials``).
            client_secret: Secret du client admin.
            skew_seconds: Renouvelle le jeton si moins de ce nombre de secondes reste.
            timeout: Délai maximum d'une requête ``/token``, en secondes.
            max_attempts: Nombre maximum de tentatives sur 5xx/réseau.
            retry_delay_seconds: Délai entre deux tentatives (0 pour les tests).
            initial_token: Jeton déjà détenu (réutilisé s'il est encore frais).
            transport: Transport injectable (tests : ``MockTransport``).
        """
        self._client_id = client_id
        self._client_secret = client_secret
        self._skew_seconds = skew_seconds
        self._max_attempts = max_attempts
        self._retry_delay_seconds = retry_delay_seconds
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/") + "/",
            timeout=timeout,
            transport=transport,
        )
        self._token = initial_token
        self._expires_at = decode_token_expiry(initial_token) if initial_token else None
        self._lock = asyncio.Lock()

    async def current_token(self) -> str:
        """Retourne un jeton frais : le jeton courant s'il est encore valable.

        Returns:
            Le jeton courant s'il dépasse le seuil de renouvellement, sinon
            le jeton nouvellement obtenu.

        Raises:
            TokenRefreshError: Si l'obtention d'un jeton échoue.
        """
        async with self._lock:
            if (
                self._token
                and self._expires_at
                and self._expires_at - time.time() > self._skew_seconds
            ):
                return self._token
            return await self._refresh()

    async def force_refresh(self) -> str:
        """Force un renouvellement (ex. après un ``401``) et retourne le jeton frais.

        Returns:
            Le jeton nouvellement obtenu.

        Raises:
            TokenRefreshError: Si l'obtention d'un jeton échoue.
        """
        async with self._lock:
            return await self._refresh()

    async def _refresh(self) -> str:
        """Obtient un jeton frais ; retries sur 5xx/réseau, échec net sur 4xx.

        Returns:
            Le jeton obtenu, conservé en mémoire pour les appels suivants.

        Raises:
            TokenRefreshError: Si l'identification est rejetée (4xx) ou si toutes
                les tentatives échouent.
        """
        body = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
        }
        last_error = "erreur inconnue"
        for attempt in range(1, self._max_attempts + 1):
            token, error = await self._try_once(body)
            if token is not None:
                return token
            last_error = error
            if attempt < self._max_attempts and self._retry_delay_seconds > 0:
                await asyncio.sleep(self._retry_delay_seconds)
        raise TokenRefreshError(
            f"jeton admin indisponible apres {self._max_attempts} tentatives ({last_error})"
        )

    async def _try_once(self, body: dict[str, str]) -> tuple[str | None, str]:
        """Tente un échange de jeton ; retourne le jeton ou l'erreur à retenter.

        Args:
            body: Corps de la requête ``client_credentials``.

        Returns:
            Le jeton (et ``""``) en cas de succès, ``(None, erreur)`` sinon.

        Raises:
            TokenRefreshError: Si l'identification est rejetée (4xx).
        """
        try:
            response = await self._client.post("token", data=body)
        except httpx.HTTPError as error:
            return None, str(error)
        if response.status_code == 200:
            return self._store_token(response)
        if 400 <= response.status_code < 500:
            self._raise_auth_error(response)
        return None, f"HTTP {response.status_code} : {response.text[:200]}"

    def _store_token(self, response: httpx.Response) -> tuple[str | None, str]:
        """Valide une réponse 200, la conserve en mémoire et la rend lisible.

        Args:
            response: Réponse HTTP 200 du endpoint ``/token``.

        Returns:
            Le jeton (et ``""``) s'il est exploitable, ``(None, erreur)`` sinon.
        """
        token, expires_at = _parse_token_response(response)
        if token is None:
            return None, "reponse sans access_token"
        self._token = token
        self._expires_at = expires_at
        _logger.info("jeton admin renouvele (exp : %s)", format_expiry(expires_at))
        return token, ""

    def _raise_auth_error(self, response: httpx.Response) -> NoReturn:
        """Rejette l'échange quand l'OP refuse l'identification (4xx).

        Args:
            response: Réponse HTTP 4xx du endpoint ``/token``.

        Raises:
            TokenRefreshError: Toujours (l'identification est rejetée).
        """
        detail = response.text[:200]
        raise TokenRefreshError(
            f"l'OP a rejete l'identification (HTTP {response.status_code} : "
            f"{detail}). Verifiez que PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID et "
            "PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET correspondent bien au "
            "client d'administration."
        )

    async def aclose(self) -> None:
        """Ferme le client HTTP interne (connexions libérées à l'arrêt du serveur)."""
        await self._client.aclose()


def _parse_token_response(response: httpx.Response) -> tuple[str | None, float | None]:
    """Extrait le jeton et son timestamp d'expiration d'une réponse 200.

    Args:
        response: Réponse HTTP 200 du endpoint ``/token``.

    Returns:
        Le jeton (ou ``None``) et le timestamp ``exp`` (ou ``None`` si le
        jeton est illisible : le jeton sera alors renouvelé au prochain appel).
    """
    try:
        payload = response.json()
    except ValueError:
        return None, None
    if not isinstance(payload, dict):
        return None, None
    token = str(payload.get("access_token", ""))
    if not token:
        return None, None
    exp = decode_token_expiry(token)
    if exp is not None:
        return token, exp
    expires_in = payload.get("expires_in")
    if isinstance(expires_in, (int, float)) and expires_in > 0:
        return token, time.time() + expires_in
    return token, None
