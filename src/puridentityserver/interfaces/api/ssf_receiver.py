"""Routes FastAPI du receiver Shared Signals (SSF 1.0, issue #327).

Endpoint unique ``POST /sse/events`` : reçoit les SET poussés
(RFC 8935 §2.2) au format ``application/secevent+jwt`` — corps = le JWT
lui-même. Le routeur n'est monté que si ``ssf_enabled`` et qu'au moins
un client déclare un ``sse_transmitter`` (composition root) ; aucune
authentification d'en-tête n'est exigée : la signature du SET est
l'authentification du transmitter (RFC 8417 §2).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request, Response

from puridentityserver.application.ssf import SsfError
from puridentityserver.application.ssf_receiver import SsfReceiverUseCase
from puridentityserver.domain.ssf import SET_CONTENT_TYPE

_JSON_MEDIA_TYPE = "application/json"


def ssf_receiver_router(usecase: SsfReceiverUseCase) -> APIRouter:
    """Construit le routeur receiver : endpoint de réception push des SET."""
    router = APIRouter(tags=["ssf"])

    @router.post(
        "/sse/events",
        summary="Réception d'un SET poussé (RFC 8935 §2.2)",
        response_model=None,
    )
    async def receive_set(request: Request) -> Response:
        token = await _set_token(request)
        if token is None:
            return _error(
                SsfError(
                    error="invalid_request",
                    error_description=(
                        f"Corps JWT attendu ({SET_CONTENT_TYPE}) — corps absent ou malformé"
                    ),
                    status_code=400,
                )
            )
        error = await usecase.receive(token)
        if error is not None:
            return _error(error)
        return _json({})

    return router


async def _set_token(request: Request) -> str | None:
    """Extrait le SET du corps ; ``None`` si absent ou non-JWT (400)."""
    body = (await request.body()).decode("utf-8", errors="replace").strip()
    if not body or body.startswith("{") or body.count(".") != 2:
        return None
    return body


def _json(payload: object) -> Response:
    """Réponse JSON."""
    return Response(
        content=json.dumps(payload),
        status_code=200,
        media_type=_JSON_MEDIA_TYPE,
    )


def _error(error: SsfError) -> Response:
    """Réponse d'erreur RFC 6749 §5.2."""
    return Response(
        content=json.dumps({"error": error.error, "error_description": error.error_description}),
        status_code=error.status_code,
        media_type=_JSON_MEDIA_TYPE,
    )
