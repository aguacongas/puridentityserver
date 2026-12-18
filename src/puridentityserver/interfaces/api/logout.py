"""Route FastAPI du RP-Initiated Logout (OIDC Core 1.0 §5.2).

Expose ``GET /end_session`` : le user agent est redirigé ici par le client
(``id_token_hint``, ``post_logout_redirect_uri``, ``state``) ; l'op purge
le cookie de session puis renvoie le navigateur vers l'URI de sortie
enregistrée, ou affiche une page de confirmation. Les clients ayant
enregistré une ``frontchannel_logout_uri`` sont chargés en iframe
(Front-Channel Logout 1.0) et ceux ayant enregistré une
``backchannel_logout_uri`` reçoivent un ``logout_token`` POST
(Back-Channel Logout 1.0).
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from urllib.parse import quote

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from puridentityserver.application.logout import (
    LogoutError,
    LogoutRequest,
    LogoutResult,
    LogoutUseCase,
)
from puridentityserver.identity.config import CurrentUserOptional, cookie_backend, session_sid
from puridentityserver.templating import Renderer, default_renderer, safe_fragment

_FRONT_CHANNEL_IFRAME = '<iframe class="secret" src="{uri}"></iframe>'
_FRONT_CHANNEL_REDIRECT_META = '<meta http-equiv="refresh" content="0.5; url={target}">'


def logout_router(
    usecase: LogoutUseCase,
    *,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI exposant ``GET /end_session``.

    ``renderer`` rend les pages via ``logout_success.html`` /
    ``logout_error.html`` (marque blanche) ; défaut : ``default_renderer()``.
    """
    router = APIRouter(tags=["logout"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get(
        "/end_session",
        summary="RP-Initiated Logout (OIDC Core 1.0 §5.2)",
        response_model=None,
    )
    async def end_session(
        request: Request,
        id_token_hint: str = Query(default=""),
        post_logout_redirect_uri: str = Query(default=""),
        state: str = Query(default=""),
        user: CurrentUserOptional = None,
    ) -> RedirectResponse | HTMLResponse:
        """Termine la session de l'op et redirige vers l'URI de sortie du client.

        - ``id_token_hint`` : id_token courant de l'utilisateur (précédemment
          validé par ce client) ; s'il est présent et invalide, la demande
          est rejetée et la session n'est PAS terminée.
        - ``post_logout_redirect_uri`` : URI préréglée par le client ; toute
          valeur non enregistrée (ou client inconnu/inactif sans hint) est
          rejetée — pas de redirection vers l'extérieur.
        - ``state`` : renvoyé tel quel dans la redirection.
        - Front/back-channel : les clients concernés sont notifiés (iframes /
          ``logout_token``) une fois la session du ``sid`` courant terminée.
        """
        sid = await session_sid(request)
        result = await usecase.execute(
            LogoutRequest(
                id_token_hint=id_token_hint,
                post_logout_redirect_uri=post_logout_redirect_uri,
                state=state,
                session_id=sid,
            )
        )

        cleared_cookie = await _logout_cookie()
        if isinstance(result, LogoutError):
            return _error_page(result, renderer=rendered)

        response = await _success_response(
            usecase=usecase,
            subject=_subject(user, result),
            sid=sid,
            target=result.post_logout_redirect_uri,
            state=result.state,
            renderer=rendered,
        )
        if cleared_cookie:
            response.headers["set-cookie"] = cleared_cookie
        return response

    return router


def _subject(user: CurrentUserOptional, result: LogoutResult) -> str:
    """Identifiant de l'utilisateur sortant : session active sinon résultat."""
    if user is not None and str(user.id):
        return str(user.id)
    return result.subject


async def _success_response(
    *,
    usecase: LogoutUseCase,
    subject: str,
    sid: str,
    target: str,
    state: str,
    renderer: Renderer,
) -> RedirectResponse | HTMLResponse:
    """Notification front/back-channel et réponse de succès du logout.

    Renvoie la redirection vers l'URI de sortie validée quand aucune
    notification front-channel n'est requise, sinon la page de confirmation
    (iframes + ``<meta refresh>`` vers la cible).
    """
    await usecase.broadcast_backchannel_logout(subject=subject, session_id=sid)
    frontchannel = await usecase.frontchannel_uris(session_id=sid)
    if target and state:
        target = f"{target}?state={quote(state, safe='')}"
    if target and not frontchannel:
        return RedirectResponse(target, status_code=302)
    return HTMLResponse(
        _logout_page(iframes=frontchannel, target=target, renderer=renderer),
        status_code=200,
    )


def _logout_page(
    *,
    iframes: Sequence[str],
    target: str,
    renderer: Renderer | None = None,
) -> str:
    """Page de confirmation : notifications front-channel puis redirection.

    Les iframes (front-channel logout) sont chargés dans une zone non
    visible ; si une ``post_logout_redirect_uri`` validée existe, un
    ``<meta refresh>`` court renvoie ensuite le navigateur vers elle.
    """
    rendered = renderer if renderer is not None else default_renderer()
    injected = "\n".join(
        _FRONT_CHANNEL_IFRAME.format(uri=html.escape(uri, quote=True)) for uri in iframes
    )
    redirect_meta = ""
    if target:
        redirect_meta = _FRONT_CHANNEL_REDIRECT_META.format(target=html.escape(target, quote=True))
    return rendered.render(
        "logout_success.html",
        {
            "title_label": "déconnexion",
            "home": target or "/",
            "redirect_meta": safe_fragment(redirect_meta),
            "iframes": safe_fragment(injected),
        },
    )


async def _logout_cookie() -> str:
    """Construit le ``Set-Cookie`` qui efface la session (idempotent, sans session requise)."""
    cleared = await cookie_backend.transport.get_logout_response()
    return cleared.headers.get("set-cookie", "")


def _error_page(error: LogoutError, *, renderer: Renderer | None = None) -> HTMLResponse:
    """Page d'erreur HTML (400) pour une demande de logout rejetée."""
    rendered = renderer if renderer is not None else default_renderer()
    return HTMLResponse(
        rendered.render(
            "logout_error.html",
            {
                "title_label": "déconnexion",
                "error": error.error_description or error.error,
                "description": error.error,
            },
        ),
        status_code=400,
    )
