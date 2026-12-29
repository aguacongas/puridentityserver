"""Routes FastAPI de l'enregistrement dynamique de clients (RFC 7591 + 7592).

Expose ``POST /register`` (création) et, sur ``/register/{client_id}``,
les opérations de gestion autentifiées par le registration access token :
``GET`` (lecture), ``PUT`` (remplacement), ``DELETE`` (suppression).

Le corps des requêtes est du JSON ; l'authentification se fait dans
l'en-tête ``Authorization: Bearer <token>`` (initial access token pour la
création, registration access token pour la gestion).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import Response

from puridentityserver.application.registration import (
    ClientRegistration,
    DeleteClientRequest,
    ReadClientRequest,
    RegisterRequest,
    RegistrationError,
    RegistrationUseCase,
    UpdateClientRequest,
)
from puridentityserver.interfaces.api.security import bearer_token

_JSON_MEDIA_TYPE = "application/json"


def registration_router(usecase: RegistrationUseCase) -> APIRouter:
    """Construit le routeur FastAPI exposant les endpoints de registration."""
    router = APIRouter(tags=["registration"])

    @router.post(
        "/register",
        summary="Dynamic Client Registration (RFC 7591)",
        response_model=None,
    )
    async def register(request: Request) -> Response:
        """Crée un client à partir de ses métadonnées JSON (RFC 7591 §4)."""
        result = await _create_client(usecase, request)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
            status_code=201,
            headers={"Location": result.registration_client_uri},
        )

    @router.get(
        "/register/{client_id}",
        summary="Lecture de la configuration d'un client (RFC 7592 §2)",
        response_model=None,
    )
    async def read(client_id: str, request: Request) -> Response:
        """Relit la configuration enregistrée d'un client (registration token)."""
        result = await usecase.read(ReadClientRequest(client_id, bearer_token(request)))
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.put(
        "/register/{client_id}",
        summary="Remplacement de la configuration d'un client (RFC 7592 §3)",
        response_model=None,
    )
    async def update(client_id: str, request: Request) -> Response:
        """Remplace la configuration d'un client (registration token)."""
        result = await _update_client(usecase, client_id, request)
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(
            content=json.dumps(registration_json(result), separators=(",", ":")),
            media_type=_JSON_MEDIA_TYPE,
        )

    @router.delete(
        "/register/{client_id}",
        summary="Suppression d'un client (RFC 7592 §4)",
        response_model=None,
    )
    async def delete(client_id: str, request: Request) -> Response:
        """Supprime le client et sa configuration (registration token)."""
        result = await usecase.delete(DeleteClientRequest(client_id, bearer_token(request)))
        if isinstance(result, RegistrationError):
            return registration_error_response(result)
        return Response(status_code=204)

    return router


async def _create_client(
    usecase: RegistrationUseCase, request: Request
) -> ClientRegistration | RegistrationError:
    """Décode le corps puis délègue la création au usecase."""
    payload = await registration_json_body(request)
    if isinstance(payload, RegistrationError):
        return payload
    return await usecase.register(
        RegisterRequest(payload, initial_access_token=bearer_token(request))
    )


async def _update_client(
    usecase: RegistrationUseCase, client_id: str, request: Request
) -> ClientRegistration | RegistrationError:
    """Décode le corps puis délègue le remplacement au usecase."""
    payload = await registration_json_body(request)
    if isinstance(payload, RegistrationError):
        return payload
    return await usecase.update(UpdateClientRequest(client_id, bearer_token(request), payload))


async def registration_json_body(request: Request) -> dict[str, object] | RegistrationError:
    """Décode le corps JSON de la requête (objet) ou retourne une erreur 400."""
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return RegistrationError("invalid_client_metadata", "Corps JSON invalide", 400)
    if not isinstance(payload, dict):
        return RegistrationError("invalid_client_metadata", "Objet JSON attendu", 400)
    return payload


def registration_json(result: ClientRegistration) -> dict[str, object]:
    """Sérialise la réponse de registration (RFC 7591 §3.2.1), sans champs vides.

    Partagée par ``POST /register`` et par le CRUD d'administration
    ``/clients`` (issue #384) : les deux voies exposent le même schéma.
    """
    data: dict[str, object] = {
        "client_id": result.client_id,
        "client_id_issued_at": result.client_id_issued_at,
        "client_type": result.client_type.value,
        "token_endpoint_auth_method": result.token_endpoint_auth_method,
        "grant_types": result.grant_types,
        "response_types": result.response_types,
        "scope": result.scope,
        "redirect_uris": result.redirect_uris,
        "client_secret_expires_at": result.client_secret_expires_at,
        "subject_type": result.subject_type,
    }
    jwks: object = json.loads(result.jwks) if result.jwks else ""
    optional_fields: tuple[tuple[str, object], ...] = (
        ("post_logout_redirect_uris", result.post_logout_redirect_uris),
        ("web_origins", result.web_origins),
        ("jwks_uri", result.jwks_uri),
        ("jwks", jwks),
        ("tls_client_auth_subject_dn", result.tls_client_auth_subject_dn),
        ("tls_client_certificate_hash", result.tls_client_certificate_hash),
        ("client_secret", result.client_secret),
        ("registration_access_token", result.registration_access_token),
        ("registration_client_uri", result.registration_client_uri),
        (
            "require_pushed_authorization_requests",
            result.require_pushed_authorization_requests,
        ),
        ("require_consent", result.require_consent),
        ("require_mfa", result.require_mfa),
        ("default_acr_values", result.default_acr_values),
        (
            "tls_client_certificate_bound_access_tokens",
            result.tls_client_certificate_bound_access_tokens,
        ),
        ("id_token_signed_response_alg", result.id_token_signed_response_alg),
        ("userinfo_signed_response_alg", result.userinfo_signed_response_alg),
        ("id_token_encrypted_response_alg", result.id_token_encrypted_response_alg),
        ("id_token_encrypted_response_enc", result.id_token_encrypted_response_enc),
        ("frontchannel_logout_uri", result.frontchannel_logout_uri),
        (
            "frontchannel_logout_session_required",
            result.frontchannel_logout_session_required,
        ),
        ("backchannel_logout_uri", result.backchannel_logout_uri),
        (
            "backchannel_logout_session_required",
            result.backchannel_logout_session_required,
        ),
        ("backchannel_token_delivery_mode", result.backchannel_token_delivery_mode),
        (
            "backchannel_client_notification_endpoint",
            result.backchannel_client_notification_endpoint,
        ),
        (
            "backchannel_authentication_request_signing_alg",
            result.backchannel_authentication_request_signing_alg,
        ),
        ("sector_identifier_uri", result.sector_identifier_uri),
        ("sse_transmitter", result.sse_transmitter),
    )
    data.update({name: value for name, value in optional_fields if value})
    # Filtrage par client des providers externes (issue #391) : la
    # restriction n'est échoée que si elle est déclarée (None = tous), et
    # le login local désactivé seulement quand il l'est (False = omis).
    if result.external_providers is not None:
        data["external_providers"] = result.external_providers
    if not result.local_login_enabled:
        data["local_login_enabled"] = False
    if result.claim_mappings:
        data["claim_mappings"] = result.claim_mappings
    return data


def registration_error_response(error: RegistrationError) -> Response:
    """Sérialise une erreur au format JSON OAuth (RFC 6749 §5.2)."""
    return Response(
        content=json.dumps(
            {"error": error.error, "error_description": error.error_description},
            separators=(",", ":"),
        ),
        media_type=_JSON_MEDIA_TYPE,
        status_code=error.status_code,
    )
