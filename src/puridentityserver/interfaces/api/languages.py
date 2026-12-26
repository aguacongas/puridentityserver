"""Routes FastAPI de gestion des langues administrées (CRUD, issue #382).

Expose ``GET /languages`` (liste livrées + administrées), ``POST /languages``
(ajout par téléversement d'un catalogue ``.po`` — corps ``multipart/form-data``
: champ ``code`` + fichier) et, sur ``/languages/{code}``, la lecture
(``GET``), le remplacement du catalogue (``PUT``, nouveau fichier) et la
suppression (``DELETE``). Les langues livrées avec le code sont immuables
depuis cette API (409).

Les réponses d'erreur suivent le format JSON OAuth (RFC 6749 §5.2) des
autres routes d'administration ; elles ne sont jamais traduites.
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, File, Form, Path, UploadFile
from fastapi.responses import Response

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.language import (
    LanguageData,
    LanguageError,
    LanguageUseCase,
)
from puridentityserver.interfaces.api.security import authorization_dependencies
from puridentityserver.interfaces.schemas.admin_crud import Language, OAuthError

_JSON_MEDIA_TYPE = "application/json"


def languages_router(
    usecase: LanguageUseCase,
    *,
    authorizer: BearerClaimAuthorizer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI exposant la gestion des langues.

    Si ``authorizer`` est fourni, chaque route exige un JWT portant le
    claim administrateur configuré (401 sinon).
    """
    router = APIRouter(tags=["languages"], dependencies=authorization_dependencies(authorizer))

    @router.get(
        "/languages",
        summary="Liste les langues supportées (livrées et administrées)",
        response_model=None,
        responses={200: {"description": "Langues supportées", "model": list[Language]}},
    )
    async def list_languages() -> Response:
        """Retourne toutes les langues supportées avec origine et couverture."""
        languages = await usecase.list()
        return Response(
            content=json.dumps([_data_json(language) for language in languages]),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.post(
        "/languages",
        summary="Ajoute une langue par téléversement d'un catalogue .po",
        status_code=201,
        response_model=None,
        responses={
            201: {"description": "Langue ajoutée", "model": Language},
            400: {"description": "Catalogue invalide", "model": OAuthError},
            409: {"description": "Code déjà pris", "model": OAuthError},
        },
    )
    async def create_language(
        code: Annotated[str, Form()],
        file: Annotated[UploadFile, File()],
    ) -> Response:
        """Crée une langue administrée à partir du fichier ``.po`` téléversé."""
        result = await usecase.create(code, await file.read())
        if isinstance(result, LanguageError):
            return _error_response(result)
        return Response(
            content=json.dumps(_data_json(result)),
            media_type=_JSON_MEDIA_TYPE,
            status_code=201,
            headers={"Location": f"/languages/{result.code}"},
        )

    @router.get(
        "/languages/{code}",
        summary="Lit une langue supportée",
        response_model=None,
        responses={
            200: {"description": "Langue lue", "model": Language},
            404: {"description": "Inconnue", "model": OAuthError},
        },
    )
    async def read_language(code: Annotated[str, Path()]) -> Response:
        """Retourne la langue identifiée par ``code`` (métadonnées, couverture)."""
        result = await usecase.read(code)
        if isinstance(result, LanguageError):
            return _error_response(result)
        return Response(content=json.dumps(_data_json(result)), media_type=_JSON_MEDIA_TYPE)

    @router.put(
        "/languages/{code}",
        summary="Remplace le catalogue d'une langue administrée",
        response_model=None,
        responses={
            200: {"description": "Catalogue remplacé", "model": Language},
            400: {"description": "Catalogue invalide", "model": OAuthError},
            404: {"description": "Inconnue", "model": OAuthError},
            409: {"description": "Langue livrée immuable", "model": OAuthError},
        },
    )
    async def update_language(
        code: Annotated[str, Path()],
        file: Annotated[UploadFile, File()],
    ) -> Response:
        """Remplace le catalogue de ``code`` par le fichier téléversé (version +1)."""
        result = await usecase.update(code, await file.read())
        if isinstance(result, LanguageError):
            return _error_response(result)
        return Response(content=json.dumps(_data_json(result)), media_type=_JSON_MEDIA_TYPE)

    @router.delete(
        "/languages/{code}",
        summary="Supprime une langue administrée",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Supprimée"},
            404: {"description": "Inconnue", "model": OAuthError},
            409: {"description": "Langue livrée immuable", "model": OAuthError},
        },
    )
    async def delete_language(code: Annotated[str, Path()]) -> Response:
        """Supprime la langue administrée identifiée par ``code``."""
        result = await usecase.delete(code)
        if result is not None:
            return _error_response(result)
        return Response(status_code=204)

    return router


def _data_json(language: LanguageData) -> dict[str, object]:
    """Sérialise une langue au format de réponse (origine, statut, couverture)."""
    return {
        "code": language.code,
        "origin": language.origin,
        "status": language.status,
        "version": language.version,
        "coverage": {
            "reference": language.reference_count,
            "translated": language.translated_count,
            "missing": language.missing_count,
        },
        "discarded_unknown": language.discarded_unknown,
        "updated_at": language.updated_at,
    }


def _error_response(error: LanguageError) -> Response:
    """Sérialise une erreur au format JSON OAuth (RFC 6749 §5.2)."""
    return Response(
        content=json.dumps(
            {"error": error.error, "error_description": error.error_description},
            separators=(",", ":"),
        ),
        media_type=_JSON_MEDIA_TYPE,
        status_code=error.status_code,
    )
