"""Client HTTP de l'API d'administration consommé par le serveur MCP (issue #387).

Le MCP est un simple adaptateur : chaque tool traduit une commande en
langage naturel vers un appel HTTP sur les routes d'administration
existantes, avec le jeton Bearer claim admin fourni par l'opérateur.
Aucune logique métier ne vit ici — validation, 409, 404 restent côté
API, le client restitue le statut et le corps tels quels.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
from pydantic import BaseModel

_logger = logging.getLogger("puridentitymcp")

_DEFAULT_TIMEOUT = 10.0


class ApiResponse(BaseModel):
    """Réponse de l'API d'administration restituée dans un résultat de tool."""

    status: int
    """Statut HTTP de l'appel (200, 201, 204, 401, 404, 409…)."""

    body: Any
    """Corps décodé en JSON si la réponse l'est, sinon texte brut ; ``None`` sans corps."""


class AdminApiClient:
    """Appelle les routes d'administration avec le jeton Bearer claim admin."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        """Prépare le client HTTP ``httpx`` sur ``base_url`` avec le Bearer fourni.

        Args:
            base_url: URL de base de l'API d'administration (ex. ``http://127.0.0.1:8000``).
            token: Jeton Bearer claim admin, envoyé sur chaque appel.
            transport: Transport injectable (tests : ``MockTransport`` / ``ASGITransport``).
            timeout: Délai maximum d'un appel, en secondes.
        """
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/") + "/",
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
            transport=transport,
        )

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
        """
        response = await self._client.request(
            method,
            path,
            params={key: value for key, value in (params or {}).items() if value is not None},
            json=json_body,
            data=data,
            files=files,
        )
        _logger.info("tool=%s %s %s -> HTTP %s", tool, method.upper(), path, response.status_code)
        return ApiResponse(status=response.status_code, body=_decode_body(response))

    async def aclose(self) -> None:
        """Ferme le client HTTP (connexions libérées à l'arrêt du serveur)."""
        await self._client.aclose()


def _decode_body(response: httpx.Response) -> object:
    """Décode le corps en JSON quand c'est possible, sinon renvoie le texte brut."""
    try:
        return response.json()
    except ValueError:
        return response.text
