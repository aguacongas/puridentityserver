"""Routes FastAPI du Session Management OIDC 1.0 (suivi navigateur).

Expose deux endpoints (OIDC Session Management 1.0 §3.2-3.3) :

- ``GET /session_state`` — page ``check_session_iframe`` : le RP l'embarque
  en iframe cachée ; un script y écoute les ``postMessage``
  ``"<client_id> <session_state>"`` et interroge l'endpoint de statut en
  provenance du même serveur, puis répond ``unchanged`` / ``changed`` /
  ``error`` à l'émetteur (origines restreintes).
- ``GET /check_session`` — endpoint de statut de session : recalcule le
  ``session_state`` côté serveur (client, origin issue du ``postMessage``,
  ``sid`` du cookie HttpOnly) et indique si la session est toujours active.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from puridentityserver.application.session_management import (
    SessionManagementUseCase,
    origin_of_url,
)
from puridentityserver.identity.config import session_sid
from puridentityserver.interfaces.repositories.readers import ClientReader
from puridentityserver.templating import Renderer, default_renderer


def session_management_router(
    usecase: SessionManagementUseCase,
    client_repository: ClientReader,
    *,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur du Session Management (iframe + endpoint de statut).

    ``renderer`` rend la page via ``session_management.html`` (marque blanche) ;
    défaut : ``default_renderer()``.
    """
    router = APIRouter(tags=["session-management"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get(
        "/session_state",
        response_class=HTMLResponse,
        summary="check_session_iframe (OIDC Session Management 1.0 §3.2)",
    )
    async def check_session_iframe() -> HTMLResponse:
        """Page HTML à embarquer en iframe cachée côté RP.

        Porte sa propre ``Content-Security-Policy`` (issue #396) :
        ``script-src`` limité au **nonce unique à la réponse** (le
        ``<script>`` inline d'écoute des ``postMessage``) et
        ``frame-ancestors *`` — la page est faite pour être embarquée
        en iframe **cross-origin** par n'importe quel RP, le
        ``X-Frame-Options`` et le ``Cross-Origin-Resource-Policy``
        bloquants sont donc épargnés sur ce chemin par le middleware.
        """
        nonce = secrets.token_urlsafe(16)
        page = rendered.render(
            "session_management.html",
            {"title_label": "session state", "nonce": nonce},
        )
        policy = (
            "default-src 'none'; base-uri 'none'; form-action 'none'; "
            f"style-src 'none'; script-src 'nonce-{nonce}'; frame-ancestors *"
        )
        return HTMLResponse(page, headers={"Content-Security-Policy": policy})

    @router.get(
        "/check_session",
        response_class=PlainTextResponse,
        summary="Session status (OIDC Session Management 1.0 §3.2)",
    )
    async def check_session(
        request: Request,
        client_id: str = Query(default=""),
        session_state: str = Query(default=""),
        origin: str = Query(default=""),
    ) -> Response:
        """Statut de la session : ``ok`` tant que la valeur correspond toujours.

        Récalcule le ``session_state`` avec le ``sid`` courant de la session
        navigateur (cookie HttpOnly). ``error`` (400) si la demande est
        malformée ou le client inconnu ; ``changed`` quand aucune session
        active ne correspond au ``session_state`` reçu.
        """
        if (
            not client_id
            or not session_state
            or " " in session_state
            or not _is_valid_origin(origin)
        ):
            return PlainTextResponse("error", status_code=400)
        client = await client_repository.find_by_id(client_id)
        if client is None or not client.is_active:
            return PlainTextResponse("error", status_code=400)

        sid = await session_sid(request)
        if not sid:
            return PlainTextResponse("changed", status_code=200)
        current = usecase.verify_session_state(
            client_id=client_id,
            origin=origin,
            session_id=sid,
            session_state=session_state,
        )
        return PlainTextResponse("ok" if current else "changed", status_code=200)

    return router


def _is_valid_origin(origin: str) -> bool:
    """Vérifie qu'``origin`` est une origin HTTP(S) bien formée du RP."""
    return (
        origin.startswith(("http://", "https://"))
        and " " not in origin
        and origin_of_url(origin) == origin
    )
