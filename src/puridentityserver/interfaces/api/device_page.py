"""Page de vérification du Device Authorization Grant (RFC 8628 §3.2).

``GET /device`` affiche le formulaire de saisie du ``user_code`` (prérempli
si reçu via ``verification_uri_complete``). ``POST /device`` applique la
décision de l'utilisateur connecté (cookie de session, ``fastapi_users``) :
autoriser ou refuser l'appareil. Un utilisateur non connecté est redirigé
vers le formulaire de connexion avant de pouvoir valider.
"""

from __future__ import annotations

import html
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, Query
from fastapi.responses import HTMLResponse, RedirectResponse
from markupsafe import Markup

from puridentityserver.application.device_authorize import DeviceAuthorizationUseCase
from puridentityserver.identity.config import CurrentUserOptional
from puridentityserver.templating import Renderer, default_renderer, safe_fragment


def _login_hint(user_code: str) -> Markup:
    """Lien HTML vers /login, avec ``user_code`` préservé dans ``next``."""
    url = f"/login?next=/device?user_code={quote(html.escape(user_code))}"
    return safe_fragment(
        f'Vous devez être connecté pour autoriser l\'appareil : <a href="{url}">se connecter</a>'
    )


def device_page_router(
    usecase: DeviceAuthorizationUseCase,
    *,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI exposant la page de vérification ``/device``.

    ``renderer`` rend les pages via ``device.html`` / ``device_decision.html``
    (marque blanche) ; défaut : ``default_renderer()``.
    """
    router = APIRouter(tags=["device-authorization"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get(
        "/device",
        response_class=HTMLResponse,
        summary="Page de vérification de l'appareil",
    )
    async def device_prompt(
        user_code: Annotated[str, Query()] = "",
    ) -> str:
        return rendered.render(
            "device.html",
            {
                "title_label": "autoriser l'appareil",
                "user_code": safe_fragment(html.escape(user_code)),
                "notice": safe_fragment(""),
                "login_hint": _login_hint(user_code),
            },
        )

    @router.post(
        "/device",
        response_class=HTMLResponse,
        response_model=None,
        summary="Autorise ou refuse l'appareil",
    )
    async def device_decision(
        user_code: Annotated[str, Form()],
        action: Annotated[str, Form()] = "authorize",
        user: CurrentUserOptional = None,
    ) -> RedirectResponse | str:
        if user is None:
            next_url = f"/device?user_code={quote(user_code)}"
            return RedirectResponse(f"/login?next={quote(next_url)}", status_code=302)
        if action == "deny":
            decision = await usecase.deny(user_code)
        else:
            decision = await usecase.approve(user_code, str(user.id))
        css = "ok" if decision.accepted else "ko"
        title = "Appareil " + ("autorisé" if decision.accepted else "non validé")
        return rendered.render(
            "device_decision.html",
            {
                "title_label": "appareil",
                "css": css,
                "heading": title,
                "message": decision.message,
            },
        )

    return router
