"""Client HTTP de l'API d'administration consommé par le serveur MCP (issue #387).

Le MCP est un simple adaptateur : chaque tool traduit une commande en
langage naturel vers un appel HTTP sur les routes d'administration
existantes, avec le jeton Bearer claim admin fourni par l'opérateur (jeton
statique) ou par le ``TokenManager`` (renouvellement proactif, issue #434).
Aucune logique métier ne vit ici - validation, 409, 404 restent côté
API, le client restitue le statut et le corps tels quels.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

_logger = logging.getLogger("puridentitymcp")


class TokenProvider(Protocol):
    """Interface minimale d'un gestionnaire de jeton (credentials ou utilisateur).

    Implémentée par ``refresh.TokenManager`` (mode credentials, issue #434) et
    ``user_auth.UserTokenManager`` (mode utilisateur, issue #436).
    """

    async def current_token(self) -> str:
        """Retourne le jeton admin frais (renouvelé au besoin)."""
        ...

    async def force_refresh(self) -> str:
        """Renouvelle le jeton immédiatement (ignoré le seuil)."""
        ...

    async def aclose(self) -> None:
        """Ferme le client HTTP partagé."""
        ...


_DEFAULT_TIMEOUT = 10.0


class ApiResponse(BaseModel):
    """Réponse de l'API d'administration restituée dans un résultat de tool."""

    status: int
    """Statut HTTP de l'appel (200, 201, 204, 401, 404, 409…)."""

    body: Any
    """Corps décodé en JSON si la réponse l'est, sinon texte brut ; ``None`` sans corps."""


class AdminApiClient:
    """Appelle les routes d'administration avec le jeton Bearer claim admin.

    Le jeton est résolu **à chaque appel** : jeton statique fourni, ou jeton
    frais issu du ``TokenManager`` (renouvellement proactif avant expiration).
    """

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        token_manager: TokenProvider | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        """Prépare le client HTTP ``httpx`` sur ``base_url``.

        Args:
            base_url: URL de base de l'API d'administration (ex. ``http://127.0.0.1:8000``).
            token: Jeton Bearer claim admin statique (ignoré si ``token_manager`` est fourni).
            token_manager: Gestionnaire du cycle de vie du jeton (renouvellement proactif).
            transport: Transport injectable (tests : ``MockTransport`` / ``ASGITransport``).
            timeout: Délai maximum d'un appel, en secondes.

        Raises:
            ValueError: Si ni jeton statique ni gestionnaire ne sont fournis.
        """
        if token_manager is None and not token:
            raise ValueError("AdminApiClient requiert un jeton statique ou un TokenProvider")
        self._token = token
        self._manager = token_manager
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/") + "/",
            timeout=timeout,
            transport=transport,
        )

    async def _authorization(self) -> str:
        """Résout l'en-tête ``Authorization`` de l'appel en cours.

        Returns:
            L'en-tête ``Bearer <jeton>``, frais si un ``TokenManager`` est en place.
        """
        if self._manager is not None:
            return f"Bearer {await self._manager.current_token()}"
        return f"Bearer {self._token}"

    async def request(
        self,
        method: str,
        path: str,
        *,
        tool: str,
        params: dict[str, Any] | None = None,
        json_body: object = None,
        data: dict[str, str] | None = None,
        files: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """Exécute un appel et restitue statut + corps sans jamais lever d'erreur HTTP.

        Args:
            method: Méthode HTTP (GET, POST, PUT, DELETE).
            path: Chemin relatif à la base URL (sans barre initiale).
            tool: Nom du tool appelant, tracé pour l'audit (jamais le jeton).
            params: Paramètres de query string.
            json_body: Corps JSON (aucun pour GET/DELETE sans corps).
            data: Champs de formulaire (multipart, téléversement de langue).
            files: Fichiers de formulaire (multipart, téléversement de langue).

        Returns:
            La réponse avec son statut HTTP et son corps décodé.

        Raises:
            TokenRefreshError: Si l'obtention d'un jeton proactif échoue (4xx, réseau épuisé).
        """
        query = {key: value for key, value in (params or {}).items() if value is not None}
        auth = await self._authorization()
        response = await self._client.request(
            method,
            path,
            params=query,
            headers={"Authorization": auth},
            json=json_body,
            data=data,
            files=files,
        )
        if response.status_code == 401 and self._manager is not None:
            # Un jeton proactif ne devrait jamais expirer ici ; un 401 signale
            # un jeton révoqué ou forgery - rafraîchir et retenter une fois.
            auth = f"Bearer {await self._manager.force_refresh()}"
            response = await self._client.request(
                method,
                path,
                params=query,
                headers={"Authorization": auth},
                json=json_body,
                data=data,
                files=files,
            )
        _logger.info("tool=%s %s %s -> HTTP %s", tool, method.upper(), path, response.status_code)
        return ApiResponse(status=response.status_code, body=_decode_body(response))

    async def aclose(self) -> None:
        """Ferme le client HTTP et le gestionnaire de jeton (connexions libérées)."""
        await self._client.aclose()
        if self._manager is not None:
            await self._manager.aclose()


def _decode_body(response: httpx.Response) -> object:
    """Décode le corps en JSON quand c'est possible, sinon renvoie le texte brut."""
    try:
        return response.json()
    except ValueError:
        return response.text
