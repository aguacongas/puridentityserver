"""Routes FastAPI de gestion des providers d'identité externes (CRUD, issue #391).

Expose ``GET /identity-providers`` (liste), ``POST /identity-providers``
(création) et, sur ``/identity-providers/{name}``, la lecture (``GET``), le
remplacement complet (``PUT`` — ``client_secret`` vide = secret conservé)
et la suppression (``DELETE``, liens d'identités purgés avec). Le secret
client n'est jamais renvoyé (seul ``client_secret_configured`` transite).
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Path, Request
from fastapi.responses import Response

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.identity_provider import (
    IdentityProviderData,
    IdentityProviderError,
    IdentityProviderRequest,
    IdentityProviderUseCase,
)
from puridentityserver.interfaces.api.security import authorization_dependencies
from puridentityserver.interfaces.schemas.admin_crud import (
    IdentityProvider,
    OAuthError,
    json_request_body,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    IdentityProviderRequest as IdentityProviderRequestSchema,
)

_JSON_MEDIA_TYPE = "application/json"


def identity_providers_router(
    usecase: IdentityProviderUseCase,
    *,
    authorizer: BearerClaimAuthorizer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI exposant la gestion des providers externes.

    Si ``authorizer`` est fourni, chaque route exige un JWT portant le
    claim administrateur configuré (401 sinon).
    """
    router = APIRouter(
        tags=["identity-providers"], dependencies=authorization_dependencies(authorizer)
    )

    @router.get(
        "/identity-providers",
        summary="Liste les providers d'identité externes",
        response_model=None,
        responses={200: {"description": "Providers enregistrés", "model": list[IdentityProvider]}},
    )
    async def list_providers() -> Response:
        """Retourne la liste des providers enregistrés."""
        providers = await usecase.list()
        return Response(
            content=json.dumps([_data_json(provider) for provider in providers]),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.post(
        "/identity-providers",
        summary="Crée un provider d'identité externe",
        status_code=201,
        response_model=None,
        responses={
            201: {"description": "Créé", "model": IdentityProvider},
            400: {"description": "Corps invalide", "model": OAuthError},
            409: {"description": "Nom déjà pris", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(IdentityProviderRequestSchema)},
    )
    async def create_provider(request: Request) -> Response:
        """Crée un provider à partir de son JSON (secret scellé, effet immédiat)."""
        result = await _create(usecase, request)
        if isinstance(result, IdentityProviderError):
            return _error_response(result)
        return Response(
            content=json.dumps(_data_json(result)),
            media_type=_JSON_MEDIA_TYPE,
            status_code=201,
            headers={"Location": f"/identity-providers/{result.name}"},
        )

    @router.get(
        "/identity-providers/{name}",
        summary="Lit un provider d'identité externe",
        response_model=None,
        responses={
            200: {"description": "Provider lu", "model": IdentityProvider},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def read_provider(name: Annotated[str, Path()]) -> Response:
        """Retourne le provider identifié par ``name``."""
        result = await usecase.read(name)
        if isinstance(result, IdentityProviderError):
            return _error_response(result)
        return Response(content=json.dumps(_data_json(result)), media_type=_JSON_MEDIA_TYPE)

    @router.put(
        "/identity-providers/{name}",
        summary="Remplace un provider d'identité externe",
        response_model=None,
        responses={
            200: {"description": "Provider remplacé", "model": IdentityProvider},
            400: {"description": "Corps invalide", "model": OAuthError},
            404: {"description": "Inconnu", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(IdentityProviderRequestSchema)},
    )
    async def update_provider(name: Annotated[str, Path()], request: Request) -> Response:
        """Remplace la configuration (nom stable ; secret vide = secret conservé)."""
        result = await _update(usecase, name, request)
        if isinstance(result, IdentityProviderError):
            return _error_response(result)
        return Response(content=json.dumps(_data_json(result)), media_type=_JSON_MEDIA_TYPE)

    @router.delete(
        "/identity-providers/{name}",
        summary="Supprime un provider d'identité externe",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Supprimé"},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def delete_provider(name: Annotated[str, Path()]) -> Response:
        """Supprime le provider et ses liens d'identités identifiés par ``name``."""
        result = await usecase.delete(name)
        if result is not None:
            return _error_response(result)
        return Response(status_code=204)

    return router


async def _create(
    usecase: IdentityProviderUseCase, request: Request
) -> IdentityProviderData | IdentityProviderError:
    """Décode le corps puis délègue la création au usecase."""
    payload = await _json_body(request)
    if isinstance(payload, IdentityProviderError):
        return payload
    return await usecase.create(_parse_payload(payload))


async def _update(
    usecase: IdentityProviderUseCase, name: str, request: Request
) -> IdentityProviderData | IdentityProviderError:
    """Décode le corps puis délègue le remplacement au usecase."""
    payload = await _json_body(request)
    if isinstance(payload, IdentityProviderError):
        return payload
    return await usecase.update(name, _parse_payload(payload))


def _tokens(payload: dict[str, object], key: str) -> tuple[str, ...]:
    """Jetons texte d'un champ tableau du JSON (vide si absent/non-liste)."""
    value = payload.get(key, ())
    return tuple(str(item) for item in value) if isinstance(value, list) else ()


def _parse_payload(payload: dict[str, object]) -> IdentityProviderRequest:
    """Transforme le JSON reçu en demande de gestion normalisée."""
    enabled = payload.get("enabled", True)
    provider_type = str(payload.get("type", "oidc"))
    scopes = _tokens(payload, "scopes")
    if not scopes:
        scopes = (
            ("profile", "email")
            if provider_type.strip().lower() != "oidc"
            else ("openid", "profile", "email")
        )
    return IdentityProviderRequest(
        name=str(payload.get("name", "")),
        provider_type=provider_type,
        issuer=str(payload.get("issuer", "")),
        discovery_url=str(payload.get("discovery_url", "")),
        client_id=str(payload.get("client_id", "")),
        client_secret=str(payload.get("client_secret", "")),
        scopes=scopes,
        requested_claims=_tokens(payload, "requested_claims"),
        enabled=enabled if isinstance(enabled, bool) else True,
        button_label=str(payload.get("button_label", "")),
        button_icon=str(payload.get("button_icon", "")),
        authorization_endpoint=str(payload.get("authorization_endpoint", "")),
        token_endpoint=str(payload.get("token_endpoint", "")),
        userinfo_endpoint=str(payload.get("userinfo_endpoint", "")),
        saml_entity_id=str(payload.get("saml_entity_id", "")),
        saml_sso_url=str(payload.get("saml_sso_url", "")),
        saml_certificate_pem=str(payload.get("saml_certificate_pem", "")),
        metadata_url=str(payload.get("metadata_url", "")),
    )


async def _json_body(request: Request) -> dict[str, object] | IdentityProviderError:
    """Décode le corps JSON de la requête (objet) ou retourne une erreur 400."""
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return IdentityProviderError("invalid_identity_provider", "Corps JSON invalide", 400)
    if not isinstance(payload, dict):
        return IdentityProviderError("invalid_identity_provider", "Objet JSON attendu", 400)
    return payload


def _data_json(provider: IdentityProviderData) -> dict[str, object]:
    """Sérialise un provider au format de réponse (secret jamais présent)."""
    return {
        "name": provider.name,
        "type": provider.provider_type,
        "issuer": provider.issuer,
        "discovery_url": provider.discovery_url,
        "client_id": provider.client_id,
        "client_secret_configured": provider.client_secret_configured,
        "scopes": provider.scopes,
        "requested_claims": provider.requested_claims,
        "enabled": provider.enabled,
        "button_label": provider.button_label,
        "button_icon": provider.button_icon,
        "authorization_endpoint": provider.authorization_endpoint,
        "token_endpoint": provider.token_endpoint,
        "userinfo_endpoint": provider.userinfo_endpoint,
        "saml_entity_id": provider.saml_entity_id,
        "saml_sso_url": provider.saml_sso_url,
        "saml_certificate_pem": provider.saml_certificate_pem,
        "metadata_url": provider.metadata_url,
    }


def _error_response(error: IdentityProviderError) -> Response:
    """Sérialise une erreur au format JSON OAuth (RFC 6749 §5.2)."""
    return Response(
        content=json.dumps(
            {"error": error.error, "error_description": error.error_description},
            separators=(",", ":"),
        ),
        media_type=_JSON_MEDIA_TYPE,
        status_code=error.status_code,
    )
