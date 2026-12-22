"""Internationalisation (i18n) des pages HTML de l'OP.

Résout la langue de la page servie - `<html lang>` et les chaînes
traduites des gabarits (Babel/gettext) - selon trois sources, par ordre
de priorité (issue #381) :

1. cookie ``puridentityserver_locale`` posé par le sélecteur de langue
   (toujours résolu vers une langue supportée ; sinon repli) ;
2. en-tête ``Accept-Language`` (préférence navigateur, q-value respecté) ;
3. réglage ``default_locale`` de ``Settings``.

La résolution est strictement limitée aux langues supportées
(:data:`SUPPORTED_LOCALES`) : une langue non supportée - ou un en-tête
ilisible - retombe sur ``default_locale`` (fail-fast de repli, jamais de
500). Les erreurs OAuth/OIDC renvoyées aux clients (JSON, redirects), les
réponses API, les logs et les messages de certification restent en anglais
- la traduction porte uniquement sur les pages HTML publiques.

``LocaleMiddleware`` : lors de toute requête HTTP, pose
``request.state.locale`` et ``request.state.next_path`` (chemins de la
page courante, utilisés par le sélecteur FR|EN|ES).
"""

from __future__ import annotations

from contextvars import ContextVar, Token

from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

#: Langues supportées par les catalogues (.mo) versionnés.
SUPPORTED_LOCALES: tuple[str, ...] = ("fr", "en", "es")

#: Langue par défaut, utilisée quand aucune source ne fournit une langue
#: supportée (et comme repli en cas d'entrée invalide).
DEFAULT_LOCALE: str = "fr"

#: Nom du cookie de préférence de langue.
LOCALE_COOKIE: str = "puridentityserver_locale"

# Contexte de requête courant, posé par ``LocaleMiddleware`` en plus de
# ``request.state`` : les helpers de rendu sans ``Request`` (pages d'erreur
# de ``/authorize``, transport ``form_post``, page de résultat OID4VP…)
# résolvent ainsi la même langue que le handler, sans qu'un paramètre
# ``locale`` traverse chaque signature. Un ``locale`` explicite passé à
# ``Renderer.render`` reste prioritaire.
_current_locale: ContextVar[str | None] = ContextVar(
    "puridentityserver_current_locale", default=None
)
_current_next_path: ContextVar[str | None] = ContextVar(
    "puridentityserver_current_next_path", default=None
)


def current_locale() -> str | None:
    """Langue de la requête courante (contexte posé par le middleware).

    Returns:
        Code de langue supporté, ou ``None`` hors requête HTTP (tests
        unitaires, rendu hors middleware) — le repli ``default_locale``
        du renderer s'applique alors.
    """
    return _current_locale.get()


def current_next_path() -> str | None:
    """Chemin de la page courante (contexte posé par le middleware).

    Returns:
        Chemin avec query string de la requête, ou ``None`` hors requête.
    """
    return _current_next_path.get()


def locale_of(request: Request | None) -> str | None:
    """Langue posée sur ``request.state`` par le middleware, si présente.

    Args:
        request: requête HTTP courante, ou ``None``.

    Returns:
        Code de langue supporté, ou ``None`` (absent/non supporté) — le
        repli ``default_locale`` s'applique alors chez l'appelant.
    """
    if request is None:
        return None
    value = getattr(request.state, "locale", None)
    return supported_locale(value, fallback="") or None


def next_path_of(request: Request | None) -> str | None:
    """Chemin courant posé sur ``request.state`` par le middleware.

    Args:
        request: requête HTTP courante, ou ``None``.

    Returns:
        Chemin avec query string, ou ``None`` si absent.
    """
    if request is None:
        return None
    value = getattr(request.state, "next_path", None)
    return value if isinstance(value, str) and value else None


def supported_locale(value: str | None, *, fallback: str = DEFAULT_LOCALE) -> str:
    """Renvoie ``value`` si c'est une langue supportée, sinon ``fallback``.

    Args:
        value: valeur candidate (cookie, ``default_locale``, ...).
        fallback: langue de repli quand la valeur n'est pas supportée.

    Returns:
        Code de langue supporté (``fr``/``en``/``es``).
    """
    if not isinstance(value, str):
        return fallback
    code = value.strip().lower()
    if not code:
        return fallback
    if code in SUPPORTED_LOCALES:
        return code
    base = code.split("-", 1)[0]
    if base in SUPPORTED_LOCALES:
        return base
    return fallback


def _parse_accept_language(header: str) -> list[tuple[str, float]]:
    """Pars un en-tête ``Accept-Language`` en ``(langue, q)`` triés.

    Les entrées ``*`` (wildcard) sont ignorées : elles ne disent pas quelle
    langue privilégier, juste qu'une quelconque conviendra. Une entrée
    malformée (langage inconnu, q non numérique) est ignorée faute de
    confiance - la résolution retombe ensuite sur le repli.

    Args:
        header: valeur brute de l'en-tête ``Accept-Language``.

    Returns:
        Liste de ``(langue, q)`` triée par q décroissant (premier =
        plus préféré).
    """
    accepted: list[tuple[str, float]] = []
    for raw_entry in header.split(","):
        entry = raw_entry.strip()
        if not entry or entry == "*":
            continue
        parts = entry.split(";")
        lang = parts[0].strip().lower()
        if not lang:
            continue
        q = 1.0
        for param in parts[1:]:
            key, _, value = param.strip().partition("=")
            if key.strip().lower() == "q":
                try:
                    q = float(value.strip().strip('"'))
                except ValueError:
                    q = 0.0
                break
        accepted.append((lang, q))
    accepted.sort(key=lambda item: item[1], reverse=True)
    return accepted


def locale_from_header(header: str | None, *, fallback: str = DEFAULT_LOCALE) -> str:
    """Résout la langue à partir d'un en-tête ``Accept-Language``.

    Premier code supporté de la liste (premier = préférence la plus élevée),
    sinon ``fallback``. Les codes régionaux sont réduits à leur base
    (``fr-CA`` -> ``fr``).

    Args:
        header: valeur brute de l'en-tête, ou ``None``.
        fallback: langue de repli sans concordance.

    Returns:
        Code de langue supporté.
    """
    if not header:
        return fallback
    for lang, _q in _parse_accept_language(header):
        candidate = supported_locale(lang, fallback="")
        if candidate:
            return candidate
    return fallback


def next_path_for(request: Request) -> str:
    """Chemin (et query string) de la requête courante.

    Utilisé comme cible de la redirection du sélecteur de langue.

    Args:
        request: requête HTTP courante.

    Returns:
        Chemin absolu avec query string (``/path?a=b``), idéalement injecté
        tel quel dans ``?next=`` (assaini ensuite par ``_safe_next``).
    """
    path = str(request.scope.get("path", "/"))
    query = request.scope.get("query_string", b"")
    if isinstance(query, bytes):
        query = query.decode("ascii", errors="ignore")
    if query:
        return f"{path}?{query}"
    return path


def resolve_locale(request: Request, *, fallback: str = DEFAULT_LOCALE) -> str:
    """Résout la langue de la requête courante.

    Ordre de priorité : cookie ``puridentityserver_locale`` > en-tête
    ``Accept-Language`` > ``fallback`` (réglage ``default_locale``).

    Args:
        request: requête HTTP courante.
        fallback: langue de repli (``Settings.default_locale``).

    Returns:
        Code de langue supporté.
    """
    cookie = request.cookies.get(LOCALE_COOKIE)
    if cookie:
        resolved = supported_locale(cookie, fallback="")
        if resolved:
            return resolved
    header = request.headers.get("accept-language")
    return locale_from_header(header, fallback=fallback)


class LocaleMiddleware:
    """Middleware ASGI pur : pose ``request.state.locale`` et ``next_path``.

    Fail-fast de repli : toute entrée non reconnue retombe sur
    ``default_locale`` (jamais de 500). ``next_path`` est aussi posé pour
    que le sélecteur de langue redirige vers la page courante.
    """

    def __init__(self, app: ASGIApp, *, default_locale: str = DEFAULT_LOCALE) -> None:
        """Lie l'application ASGI en aval et la langue par défaut.

        Args:
            app: application ASGI en aval.
            default_locale: langue de repli (``Settings.default_locale``),
                normalisée vers une langue supportée.
        """
        self.app = app
        self.default_locale = supported_locale(default_locale, fallback=DEFAULT_LOCALE)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pose la langue et le chemin courants sur le scope, puis relaie.

        Args:
            scope: scope ASGI de la requête.
            receive: canal d'entrée ASGI.
            send: canal de sortie ASGI.
        """
        if scope["type"] == "http":
            request = Request(scope)
            locale = resolve_locale(request, fallback=self.default_locale)
            state = scope.setdefault("state", {})
            state["locale"] = locale
            state["next_path"] = next_path_for(request)
            locale_token: Token[str | None] = _current_locale.set(locale)
            path_token: Token[str | None] = _current_next_path.set(state["next_path"])
            try:
                await self.app(scope, receive, send)
            finally:
                _current_locale.reset(locale_token)
                _current_next_path.reset(path_token)
            return
        await self.app(scope, receive, send)
