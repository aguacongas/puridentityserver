"""Sélecteur de langue des pages HTML publiques (issue #381).

``GET /lang/<code>?next=<page>`` : le lien FR | EN | ES du gabarit de base
(``templates/_base.html``) arrive ici. La route pose le cookie
``puridentityserver_locale`` (``SameSite=Lax``, ``Path=/``, ``Secure`` selon
le réglage ``cookie_secure`` du serveur — même politique que le cookie de
session) puis redirige vers ``next``, la page courante assainie par
``safe_next`` (anti open-redirect, issue #343 : seul un chemin relatif de
même origine ou une URL absolue de l'hôte de l'OP est accepté, tout le reste
replie sur ``/``). Un ``<code>`` non supporté retombe sur ``default_locale``
(jamais d'erreur, jamais de boucle : un ``next`` vers ``/lang/…`` replie
aussi sur ``/``).

La résolution effective (cookie > ``Accept-Language`` > ``default_locale``)
vit dans ``puridentityserver.i18n`` ; cette route ne fait qu'écrire la
préférence explicite de l'utilisateur.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import RedirectResponse

from puridentityserver.i18n import (
    DEFAULT_LOCALE,
    LOCALE_COOKIE,
    SUPPORTED_LOCALES,
    LanguageRegistry,
    supported_locale,
)
from puridentityserver.identity.config import safe_next

#: Durée de vie du cookie de préférence de langue (un an).
_LOCALE_COOKIE_MAX_AGE = 365 * 24 * 3600


def _lang_target(next_url: str) -> str:
    """Cible de redirection assainie, sans boucle vers le sélecteur lui-même."""
    target = safe_next(next_url)
    if target.startswith("/lang/"):
        return "/"
    return target


def lang_router(
    *,
    cookie_secure: bool = True,
    default_locale: str = DEFAULT_LOCALE,
    registry: LanguageRegistry | None = None,
) -> APIRouter:
    """Construit le routeur du sélecteur de langue (``GET /lang/<code>``).

    Args:
        cookie_secure: drapeau ``Secure`` du cookie de langue (réglage
            ``Settings.cookie_secure``, comme le cookie de session).
        default_locale: langue de repli pour un ``<code>`` non supporté
            (réglage ``Settings.default_locale``).
        registry: registre des langues administrées (issue #382) — un
            code administré est accepté tel quel ; sans registre, seules
            les langues livrées sont acceptées.

    Returns:
        Routeur FastAPI à monter sur l'application.
    """
    fallback = supported_locale(default_locale, fallback=DEFAULT_LOCALE)
    router = APIRouter(tags=["public"])

    @router.get(
        "/lang/{code}",
        summary="Choisit la langue des pages HTML et revient à la page courante",
        response_class=RedirectResponse,
        include_in_schema=False,
    )
    async def choose_language(
        code: str,
        next_url: Annotated[str, Query(alias="next")] = "/",
    ) -> RedirectResponse:
        """Pose le cookie de langue puis redirige vers la page courante."""
        supported = registry.supported_codes() if registry is not None else SUPPORTED_LOCALES
        resolved = supported_locale(code, fallback=fallback, supported=supported)
        response = RedirectResponse(_lang_target(next_url), status_code=302)
        response.set_cookie(
            key=LOCALE_COOKIE,
            value=resolved,
            max_age=_LOCALE_COOKIE_MAX_AGE,
            path="/",
            samesite="lax",
            secure=cookie_secure,
            httponly=True,
        )
        return response

    return router
