"""Routes FastAPI OpenID4VP : initiation verifier et réception direct_post.jwt.

Le préfixe ``/oid4vp`` isole la surface de présentation (issue #224) :

- ``POST /oid4vp/presentation_requests`` : crée et signe une demande ;
- ``GET|POST /oid4vp/request_uri/{request_id}`` : sert le request object
  (le POST porte le ``wallet_nonce`` du mode ``request_uri_method=post``) ;
- ``POST /oid4vp/vp_response/{request_id}`` : reçoit la présentation chiffrée
  du wallet et renvoie le verdict de la section 8.2 ;
- ``GET /oid4vp/result/{request_id}`` : page de résultat du ``redirect_uri``.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from puridentityserver.application.oid4vp import (
    REQUEST_OBJECT_MEDIA_TYPE,
    OID4VPVerifierUseCase,
    SessionMismatchError,
)
from puridentityserver.identity.config import session_sid
from puridentityserver.templating import Renderer, default_renderer

_JSON_MEDIA_TYPE = "application/json"

#: Motif du 501 rendu par chaque route quand le verifier n'est pas monté.
_DISABLED_DETAIL = "OpenID4VP non active"


def oid4vp_router(
    *,
    oid4vp_usecase: OID4VPVerifierUseCase | None = None,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI de présentation OpenID4VP.

    Args:
        oid4vp_usecase: cas d'utilisation du verifier, ``None`` si la
            feature est désactivée (chaque route répond alors 501).
        renderer: rendu des pages HTML ; ``None`` = renderer par défaut.

    Returns:
        Le routeur prêt à être monté sur l'application.
    """
    rendered = renderer if renderer is not None else default_renderer()
    router = APIRouter(tags=["oid4vp"])
    _mount_presentation_requests(router, oid4vp_usecase)
    _mount_request_uri(router, oid4vp_usecase)
    _mount_vp_response(router, oid4vp_usecase)
    _mount_result(router, oid4vp_usecase, rendered)
    return router


def _mount_presentation_requests(router: APIRouter, usecase: OID4VPVerifierUseCase | None) -> None:
    """Monte ``POST /oid4vp/presentation_requests`` (création signée)."""

    @router.post(
        "/oid4vp/presentation_requests",
        summary="Crée une demande de présentation signée (OID4VP)",
        status_code=201,
        response_model=None,
    )
    async def presentation_requests(request: Request) -> JSONResponse:
        if usecase is None:
            return _error(501, "not_implemented", _DISABLED_DETAIL)
        payload = await _json_body(request)
        if payload is None:
            return _error(400, "invalid_request", "corps JSON objet attendu")
        dcql_query = payload.get("dcql_query")
        if dcql_query is not None and not isinstance(dcql_query, dict):
            return _error(400, "invalid_request", "dcql_query attendu comme objet JSON")
        # HAIP §5.1 : la demande mémorise la session d'initiation, la page de
        # résultat devra être visitée avec la même session.
        created = usecase.create_presentation_request(
            dcql_query=dcql_query, session_sid=await session_sid(request)
        )
        return JSONResponse(
            {
                "request_id": created.request_id,
                "client_id": created.client_id,
                "request_uri": created.request_uri,
                "nonce": created.nonce,
                "request_object": created.request_object,
            },
            status_code=201,
        )


def _mount_request_uri(router: APIRouter, usecase: OID4VPVerifierUseCase | None) -> None:
    """Monte le ``request_uri`` du verifier (GET idempotent, POST wallet_nonce)."""

    @router.get(
        "/oid4vp/request_uri/{request_id}",
        summary="Sert le request object signé (GET idempotent)",
        response_model=None,
    )
    async def get_request_object(request_id: str) -> Response:
        if usecase is None:
            return _error(501, "not_implemented", _DISABLED_DETAIL)
        document = usecase.get_request_object(request_id)
        if document is None:
            return _error(404, "invalid_request", "demande de presentation inconnue")
        return Response(content=document, media_type=REQUEST_OBJECT_MEDIA_TYPE)

    @router.post(
        "/oid4vp/request_uri/{request_id}",
        summary="Sert le request object enrichi du wallet_nonce (POST)",
        response_model=None,
    )
    async def post_request_object(request: Request, request_id: str) -> Response:
        if usecase is None:
            return _error(501, "not_implemented", _DISABLED_DETAIL)
        form = await request.form()
        wallet_nonce = form.get("wallet_nonce")
        document = usecase.get_request_object(
            request_id,
            wallet_nonce=wallet_nonce if isinstance(wallet_nonce, str) else None,
        )
        if document is None:
            return _error(404, "invalid_request", "demande de presentation inconnue")
        return Response(content=document, media_type=REQUEST_OBJECT_MEDIA_TYPE)


def _mount_vp_response(router: APIRouter, usecase: OID4VPVerifierUseCase | None) -> None:
    """Monte le ``response_uri`` qui reçoit la présentation chiffrée."""

    @router.post(
        "/oid4vp/vp_response/{request_id}",
        summary="Reçoit la présentation chiffrée du wallet (direct_post.jwt)",
        response_model=None,
    )
    async def vp_response(request: Request, request_id: str) -> JSONResponse:
        if usecase is None:
            return _error(501, "not_implemented", _DISABLED_DETAIL)
        form = await request.form()
        response = form.get("response")
        if not isinstance(response, str) or not response:
            return _error(400, "invalid_request", "paramètre de formulaire response manquant")
        # La validation peut fetcher la status list référencée par le
        # credential (réseau bloquant) : hors de la boucle d'événements.
        result = await asyncio.to_thread(
            usecase.validate_presentation_response, request_id, response=response
        )
        return JSONResponse(result.body, status_code=result.status_code)


def _status_page(renderer: Renderer, *, heading: str, detail: str = "") -> str:
    """Rend une page d'état simple (501/403/404) via la marque blanche."""
    return renderer.render(
        "status_page.html",
        {
            "title_label": "résultat",
            "heading": heading,
            "detail": detail,
        },
    )


def _mount_result(
    router: APIRouter,
    usecase: OID4VPVerifierUseCase | None,
    renderer: Renderer,
) -> None:
    """Monte la page de résultat visitée via le ``redirect_uri``."""

    @router.get(
        "/oid4vp/result/{request_id}",
        summary="Page de résultat visitée via le redirect_uri du verifier",
        response_model=None,
    )
    async def result_page(request: Request, request_id: str) -> HTMLResponse:
        if usecase is None:
            return HTMLResponse(
                _status_page(renderer, heading="OpenID4VP non active"),
                status_code=501,
            )
        try:
            page = usecase.result_page(request_id, session_sid=await session_sid(request))
        except SessionMismatchError:
            # HAIP §5.1 : retour de redirection servi dans une autre session
            # que celle d'initiation — refusé pour limiter le phishing.
            return HTMLResponse(
                _status_page(
                    renderer,
                    heading="Acces refuse",
                    detail="Session differente de celle d'initiation de la demande.",
                ),
                status_code=403,
            )
        if page is None:
            return HTMLResponse(
                _status_page(renderer, heading="Demande inconnue"),
                status_code=404,
            )
        return HTMLResponse(page)


async def _json_body(request: Request) -> dict[str, Any] | None:
    """Lit le corps JSON d'une requête ; ``{}`` si vide, ``None`` si invalide."""
    try:
        raw = await request.body()
        if not raw.strip():
            return {}
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _error(status_code: int, error: str, description: str) -> JSONResponse:
    """Réponse d'erreur OAuth 2.0 en JSON (RFC 6749 §5.2)."""
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        media_type=_JSON_MEDIA_TYPE,
    )
