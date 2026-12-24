"""Routes FastAPI du transmitter Shared Signals (SSF 1.0).

Expose la metadata ``/.well-known/ssf-configuration``, le cycle de vie
des streams sous ``/sse``, l'endpoint de vérification et le endpoint de
poll unique par stream (routeur public, monté sur le serveur
protocole). L'endpoint d'administration de déclenchement vit dans
:func:`ssf_admin_router`, monté sur le serveur administration avec
l'auteur commun (issue #386). Les erreurs de corps rendent 400 avant
toute lecture de ``Authorization`` (OIDSSF-8.1.1.1) ; les réponses
protégées portent le défi ``WWW-Authenticate`` exigé par RFC 6750 §3.
Chaque opération sur un stream exige que son ``audience`` soit le
présentateur du jeton (issue #346) : un stream d'un autre client répond
404, sans révéler son existence ; la route d'administration, protégée
par le claim d'administration, reste exempt.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Query, Request, Response

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.ssf import (
    SsfCreateStreamRequest,
    SsfError,
    SsfPollRequest,
    SsfPrincipal,
    SsfTransmitterUseCase,
    SsfVerificationRequest,
)
from puridentityserver.domain.ssf import SCOPE_SSF_MANAGE, SCOPE_SSF_READ
from puridentityserver.interfaces.api.security import authorization_dependencies

_JSON_MEDIA_TYPE = "application/json"
_ADMIN_EVENT_CREDENTIAL_CHANGE = "credential-change"
_ADMIN_EVENT_SESSION_REVOKED = "session-revoked"


def ssf_router(usecase: SsfTransmitterUseCase) -> APIRouter:
    """Construit le routeur public du transmitter (serveur protocole, issue #386)."""
    router = APIRouter(tags=["ssf"])
    _register_metadata(router, usecase)
    _register_stream_create(router, usecase)
    _register_streams_read(router, usecase)
    _register_stream_status(router, usecase)
    _register_stream_delete(router, usecase)
    _register_verification(router, usecase)
    _register_poll(router, usecase)
    return router


def ssf_admin_router(
    usecase: SsfTransmitterUseCase,
    *,
    authorizer: BearerClaimAuthorizer,
) -> APIRouter:
    """Routeur d'administration SSF monté sur le serveur admin (issue #386).

    ``authorizer`` est l'auteur au claim d'administration commun du
    serveur administration : la route n'existe que protégée (401 sans
    jeton, claim exigé), à l'image des autres CRUD d'administration.
    """
    router = APIRouter(tags=["ssf"])
    _register_admin(router, usecase, authorizer)
    return router


def _register_metadata(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Document de metadata transmitter (public, SSF 1.0 §7.2.1)."""

    @router.get("/.well-known/ssf-configuration", summary="Metadata transmitter SSF")
    async def ssf_configuration() -> Response:
        return _json(usecase.metadata())


def _register_stream_create(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Création de stream : corps 400, authentification, 201 (§8.1.1)."""

    @router.post("/sse", status_code=201, summary="Création de stream (SSF 1.0 §8.1.1)")
    async def create_stream(request: Request) -> Response:
        body = await _json_body(request)
        if body is None:
            return _error(_bad_body())
        principal = await _authenticate(request, usecase, SCOPE_SSF_MANAGE)
        if isinstance(principal, SsfError):
            return _error(principal)
        result = await usecase.create_stream(_create_request(body), principal)
        if isinstance(result, SsfError):
            return _error(result)
        return _json(result, status_code=201)


def _register_streams_read(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Lecture d'une configuration (``?stream_id=``) ou liste du présentateur (§8.1.1.2)."""

    @router.get("/sse", summary="Lecture d'une configuration de stream (§8.1.1.2)")
    async def read_or_list_streams(
        request: Request, stream_id: str | None = Query(default=None)
    ) -> Response:
        principal = await _authenticate(request, usecase, SCOPE_SSF_READ)
        if isinstance(principal, SsfError):
            return _error(principal)
        if stream_id is None:
            return _json(await usecase.list_streams(principal))
        result = await usecase.read_stream(stream_id, principal)
        if isinstance(result, SsfError):
            return _error(result)
        return _json(result)


def _register_stream_status(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Statut d'un stream (200 / 404, shape OIDSSF-8.1.2.1)."""

    @router.get("/sse/status", summary="Statut d'un stream (§8.1.2)")
    async def stream_status(request: Request, stream_id: str = Query(...)) -> Response:
        principal = await _authenticate(request, usecase, SCOPE_SSF_READ)
        if isinstance(principal, SsfError):
            return _error(principal)
        result = await usecase.stream_status(stream_id, principal)
        if isinstance(result, SsfError):
            return _error(result)
        return _json(result)


def _register_stream_delete(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Suppression de stream (204 / 404, OIDSSF-8.1.1.5)."""

    @router.delete("/sse", status_code=204, summary="Suppression d'un stream (§8.1.1.5)")
    async def delete_stream(request: Request, stream_id: str = Query(...)) -> Response:
        principal = await _authenticate(request, usecase, SCOPE_SSF_MANAGE)
        if isinstance(principal, SsfError):
            return _error(principal)
        error = await usecase.delete_stream(stream_id, principal)
        if error is not None:
            return _error(error)
        return Response(status_code=204)


def _register_verification(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Déclenchement d'un événement de vérification (SSF 1.0 §8.1.4.2)."""

    @router.post("/sse/verification", status_code=204, summary="Vérification de stream")
    async def verify_stream(request: Request) -> Response:
        body = await _json_body(request)
        if body is None:
            return _error(_bad_body())
        principal = await _authenticate(request, usecase, SCOPE_SSF_MANAGE)
        if isinstance(principal, SsfError):
            return _error(principal)
        error = await usecase.verify(_verification_request(body), principal)
        if error is not None:
            return _error(error)
        return Response(status_code=204)


def _register_poll(router: APIRouter, usecase: SsfTransmitterUseCase) -> None:
    """Endpoint de poll unique par stream (RFC 8936, URL ``/sse/{stream_id}/events``)."""

    @router.post("/sse/{stream_id}/events", summary="Récupération des SET (RFC 8936 §2.2)")
    async def poll_sets(request: Request, stream_id: str) -> Response:
        body = await _json_body(request)
        if body is None:
            return _error(_bad_body())
        principal = await _authenticate(request, usecase, SCOPE_SSF_READ)
        if isinstance(principal, SsfError):
            return _error(principal)
        result = await usecase.poll(stream_id, _poll_request(body), principal)
        if isinstance(result, SsfError):
            return _error(result)
        return _json(result)


def _register_admin(
    router: APIRouter,
    usecase: SsfTransmitterUseCase,
    admin_authorizer: BearerClaimAuthorizer,
) -> None:
    """Déclenchement admin d'un événement (portée par ``admin_required_claim``)."""

    @router.post(
        "/admin/ssf/events",
        summary="Déclenchement d'un événement de sécurité (administration)",
        dependencies=authorization_dependencies(admin_authorizer),
    )
    async def trigger_event(request: Request) -> Response:
        body = await _json_body(request)
        if body is None:
            return _error(_bad_body())
        event = str(body.get("event", ""))
        subject = str(body.get("sub", ""))
        reason = str(body.get("reason", ""))
        if event == _ADMIN_EVENT_SESSION_REVOKED:
            error = await usecase.trigger_session_revoked(subject, reason)
        elif event == _ADMIN_EVENT_CREDENTIAL_CHANGE:
            error = await usecase.trigger_credential_change(subject, reason)
        else:
            return _error(_unsupported_event(event))
        if error is not None:
            return _error(error)
        return _json({"emitted": event})


async def _authenticate(
    request: Request, usecase: SsfTransmitterUseCase, required_scope: str
) -> SsfPrincipal | SsfError:
    """Valide l'en-tête ``Authorization`` de la requête contre l'objet exigé."""
    return await usecase.authenticate(request.headers.get("authorization", ""), required_scope)


async def _json_body(request: Request) -> dict[str, Any] | None:
    """Lit le corps JSON ; ``None`` si absent, malformé ou non-objet (400)."""
    try:
        data: Any = await request.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _create_request(body: dict[str, Any]) -> SsfCreateStreamRequest:
    """Extrait le corps de création de stream (champs ignorés si non conformes)."""
    delivery = body.get("delivery")
    delivery_map = delivery if isinstance(delivery, dict) else {}
    events = body.get("events_requested")
    requested = tuple(str(item) for item in events) if isinstance(events, list) else ()
    return SsfCreateStreamRequest(
        description=str(body.get("description", "")),
        events_requested=requested,
        delivery_method=str(delivery_map.get("method", "")),
        delivery_endpoint_url=str(delivery_map.get("endpoint_url", "")),
        delivery_authorization_header=str(delivery_map.get("authorization_header", "")),
    )


def _verification_request(body: dict[str, Any]) -> SsfVerificationRequest:
    """Extrait le corps de déclenchement de vérification (§8.1.4.2)."""
    return SsfVerificationRequest(
        stream_id=str(body.get("stream_id", "")),
        state=str(body.get("state", "")),
    )


def _poll_request(body: dict[str, Any]) -> SsfPollRequest:
    """Extrait le corps d'appel de poll (RFC 8936 §2.2)."""
    ack = body.get("ack")
    return SsfPollRequest(
        max_events=_int_or(body.get("maxEvents"), 10),
        return_immediately=bool(body.get("returnImmediately", True)),
        ack=tuple(str(item) for item in ack) if isinstance(ack, list) else (),
    )


def _int_or(value: object, default: int) -> int:
    """Convertible en entier, sinon valeur par défaut (``maxEvents``)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _json(payload: object, status_code: int = 200) -> Response:
    """Réponse JSON."""
    return Response(
        content=json.dumps(payload),
        status_code=status_code,
        media_type=_JSON_MEDIA_TYPE,
    )


def _error(error: SsfError) -> Response:
    """Réponse d'erreur OAuth avec défi ``WWW-Authenticate`` le cas échéant."""
    return Response(
        content=json.dumps({"error": error.error, "error_description": error.error_description}),
        status_code=error.status_code,
        media_type=_JSON_MEDIA_TYPE,
        headers={"WWW-Authenticate": error.challenge} if error.challenge else None,
    )


def _bad_body() -> SsfError:
    """Corps JSON absent ou malformé (OIDSSF-8.1.1.1, 400)."""
    return SsfError(
        error="invalid_request",
        error_description="Corps JSON absent ou malformé",
        status_code=400,
    )


def _unsupported_event(event: str) -> SsfError:
    """Événement de déclenchement inconnu (400)."""
    return SsfError(
        error="invalid_request",
        error_description=f"Événement non supporté : {event}",
        status_code=400,
    )
