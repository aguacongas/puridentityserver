"""Routes FastAPI de gestion des clients OAuth/OIDC (CRUD administrateur).

Expose ``GET /clients`` (liste paginée), ``POST /clients`` (création) et,
sur ``/clients/{client_id}``, la lecture (``GET``), le remplacement
(``PUT``) et la suppression (``DELETE``). Le schéma de réponse est aligné
sur la Dynamic Client Registration (RFC 7591 §3.2.1) et le corps des
requêtes attend du JSON. Monté sur le serveur d'administration, chaque
route exige le JWT portant le claim administrateur configuré (issue #384).
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Path, Query, Request
from fastapi.responses import Response

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.client_admin import ClientUseCase
from puridentityserver.application.pagination import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
from puridentityserver.application.registration import ClientRegistration, RegistrationError
from puridentityserver.interfaces.api.registration import (
    registration_error_response,
    registration_json,
    registration_json_body,
)
from puridentityserver.interfaces.api.security import authorization_dependencies
from puridentityserver.interfaces.schemas.admin_crud import (
    ClientPage,
    ClientRegistrationRequest,
    OAuthError,
    json_request_body,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    ClientRegistration as ClientRegistrationSchema,
)

_JSON_MEDIA_TYPE = "application/json"


def clients_router(
    usecase: ClientUseCase,
    *,
    authorizer: BearerClaimAuthorizer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI de la gestion des clients (issue #384).

    Si ``authorizer`` est fourni, chaque route exige un JWT portant le
    claim administrateur configuré (401 sinon).
    """
    router = APIRouter(tags=["clients"], dependencies=authorization_dependencies(authorizer))

    @router.get(
        "/clients",
        summary="Liste les clients",
        response_model=None,
        responses={200: {"description": "Page de clients", "model": ClientPage}},
    )
    async def list_clients(
        offset: Annotated[int, Query(ge=0, description="Index du premier client retourné")] = 0,
        limit: Annotated[
            int,
            Query(ge=1, le=MAX_PAGE_SIZE, description="Nombre de clients par page"),
        ] = DEFAULT_PAGE_SIZE,
    ) -> Response:
        """Retourne une page de clients (tri par ``client_id``)."""
        page = await usecase.list(offset=offset, limit=limit)
        return Response(
            content=json.dumps(
                {
                    "items": [registration_json(item) for item in page.items],
                    "total": page.total,
                    "offset": page.offset,
                    "limit": page.limit,
                },
                separators=(",", ":"),
            ),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.post(
        "/clients",
        summary="Crée un client",
        status_code=201,
        response_model=None,
        responses={
            201: {"description": "Créée", "model": ClientRegistrationSchema},
            400: {"description": "Métadonnées ou client_id invalides", "model": OAuthError},
            409: {"description": "client_id déjà pris", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(ClientRegistrationRequest)},
    )
    async def create_client(request: Request) -> Response:
        """Crée un client à partir de son JSON (secret émis une seule fois).

        Le champ optionnel ``client_id`` permet de choisir l'identifiant
        (sinon il est généré) ; il est retiré des métadonnées validées.
        """
        result = await _create(usecase, request)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
            status_code=201,
            headers={"Location": f"/clients/{result.client_id}"},
        )

    @router.get(
        "/clients/{client_id}",
        summary="Lit un client",
        response_model=None,
        responses={
            200: {"description": "Client lu", "model": ClientRegistrationSchema},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def read_client(client_id: Annotated[str, Path()]) -> Response:
        """Relit la configuration du client identifié (jamais son secret)."""
        result = await usecase.read(client_id)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.put(
        "/clients/{client_id}",
        summary="Remplace un client",
        response_model=None,
        responses={
            200: {"description": "Client remplacé", "model": ClientRegistrationSchema},
            400: {"description": "Métadonnées invalides", "model": OAuthError},
            404: {"description": "Inconnu", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(ClientRegistrationRequest)},
    )
    async def update_client(client_id: Annotated[str, Path()], request: Request) -> Response:
        """Remplace la configuration du client (identifiant stable)."""
        result = await _update(usecase, client_id, request)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.delete(
        "/clients/{client_id}",
        summary="Supprime un client",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Supprimé"},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def delete_client(client_id: Annotated[str, Path()]) -> Response:
        """Supprime le client : ses codes et refresh tokens émis deviennent invalides."""
        result = await usecase.delete(client_id)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(status_code=204)

    return router


async def _create(
    usecase: ClientUseCase, request: Request
) -> ClientRegistration | RegistrationError:
    """Décode le corps, retire le ``client_id`` choisi puis délègue à la création."""
    payload = await registration_json_body(request)
    if isinstance(payload, RegistrationError):
        return payload
    client_id = payload.pop("client_id", "")
    if not isinstance(client_id, str):
        return RegistrationError("invalid_client_metadata", "client_id doit être une chaîne")
    return await usecase.create(payload, client_id=client_id)


async def _update(
    usecase: ClientUseCase, client_id: str, request: Request
) -> ClientRegistration | RegistrationError:
    """Décode le corps puis délègue le remplacement au usecase."""
    payload = await registration_json_body(request)
    if isinstance(payload, RegistrationError):
        return payload
    return await usecase.replace(client_id, payload)
