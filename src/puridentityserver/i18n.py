"""Internationalisation (i18n) des pages HTML de l'OP.

Résout la langue de la page servie - `<html lang>` et les chaînes
traduites des gabarits (Babel/gettext) - selon trois sources, par ordre
de priorité (issue #381) :

1. cookie ``puridentityserver_locale`` posé par le sélecteur de langue
   (toujours résolu vers une langue supportée ; sinon repli) ;
2. en-tête ``Accept-Language`` (préférence navigateur, q-value respecté) ;
3. réglage ``default_locale`` de ``Settings``.

La résolution est strictement limitée aux langues supportées — livrées
(:data:`SUPPORTED_LOCALES`) et administrées (registre alimenté par le
store des langues, issue #382) : une langue non supportée - ou un en-tête
ilisible - retombe sur ``default_locale`` (fail-fast de repli, jamais de
500). Les erreurs OAuth/OIDC renvoyées aux clients (JSON, redirects), les
réponses API, les logs et les messages de certification restent en anglais
- la traduction porte uniquement sur les pages HTML publiques.

``LocaleMiddleware`` : lors de toute requête HTTP, pose
``request.state.locale`` et ``request.state.next_path`` (chemins de la
page courante, utilisés par le sélecteur FR|EN|ES).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Collection, Sequence
from contextvars import ContextVar, Token
from typing import Protocol

from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from puridentityserver.domain.language import LanguageCatalog, normalize_language_code

_LOGGER = logging.getLogger(__name__)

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


def locale_of(
    request: Request | None, *, supported: Collection[str] = SUPPORTED_LOCALES
) -> str | None:
    """Langue posée sur ``request.state`` par le middleware, si présente.

    Args:
        request: requête HTTP courante, ou ``None``.
        supported: codes acceptés (livrés + administrés, issue #382).

    Returns:
        Code de langue supporté, ou ``None`` (absent/non supporté) — le
        repli ``default_locale`` s'applique alors chez l'appelant.
    """
    if request is None:
        return None
    value = getattr(request.state, "locale", None)
    return supported_locale(value, fallback="", supported=supported) or None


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


def supported_locale(
    value: str | None,
    *,
    fallback: str = DEFAULT_LOCALE,
    supported: Collection[str] = SUPPORTED_LOCALES,
) -> str:
    """Renvoie ``value`` si c'est une langue supportée, sinon ``fallback``.

    La comparaison passe par la forme canonique BCP 47 restreinte
    (``PT-br`` -> ``pt-BR``) puis, à défaut, par la langue de base
    (``fr-CA`` -> ``fr``) quand le code complet n'a pas de catalogue.

    Args:
        value: valeur candidate (cookie, ``default_locale``, ...).
        fallback: langue de repli quand la valeur n'est pas supportée.
        supported: codes acceptés (livrés ``fr``/``en``/``es`` par défaut,
            plus les langues administrées en registry — issue #382).

    Returns:
        Code de langue supporté.
    """
    if not isinstance(value, str):
        return fallback
    canonical = normalize_language_code(value)
    if canonical is None:
        return fallback
    if canonical in supported:
        return canonical
    base = canonical.split("-", 1)[0]
    if base in supported:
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


def locale_from_header(
    header: str | None,
    *,
    fallback: str = DEFAULT_LOCALE,
    supported: Collection[str] = SUPPORTED_LOCALES,
) -> str:
    """Résout la langue à partir d'un en-tête ``Accept-Language``.

    Premier code supporté de la liste (premier = préférence la plus élevée),
    sinon ``fallback``. Les codes régionaux sont réduits à leur base
    (``fr-CA`` -> ``fr``) quand le code complet n'a pas de catalogue.

    Args:
        header: valeur brute de l'en-tête, ou ``None``.
        fallback: langue de repli sans concordance.
        supported: codes acceptés (livrés + administrés).

    Returns:
        Code de langue supporté.
    """
    if not header:
        return fallback
    for lang, _q in _parse_accept_language(header):
        candidate = supported_locale(lang, fallback="", supported=supported)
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


def resolve_locale(
    request: Request,
    *,
    fallback: str = DEFAULT_LOCALE,
    supported: Collection[str] = SUPPORTED_LOCALES,
) -> str:
    """Résout la langue de la requête courante.

    Ordre de priorité : cookie ``puridentityserver_locale`` > en-tête
    ``Accept-Language`` > ``fallback`` (réglage ``default_locale``).

    Args:
        request: requête HTTP courante.
        fallback: langue de repli (``Settings.default_locale``).
        supported: codes acceptés (livrés + administrés).

    Returns:
        Code de langue supporté.
    """
    cookie = request.cookies.get(LOCALE_COOKIE)
    if cookie:
        resolved = supported_locale(cookie, fallback="", supported=supported)
        if resolved:
            return resolved
    header = request.headers.get("accept-language")
    return locale_from_header(header, fallback=fallback, supported=supported)


class _LanguageStore(Protocol):
    """Lecture des catalogues administrés pour ``LanguageRegistry.refresh``."""

    async def find_all(self) -> Sequence[LanguageCatalog]:
        """Retourne tous les catalogues administrés."""
        ...


class LanguageRegistry:
    """Registre synchrone des langues administrées (issue #382).

    Le middleware le rafraîchit depuis le store à chaque requête HTTP
    (``refresh`` asynchrone : lecture des ``(code, version, contenu)``) ;
    la résolution de langue et le renderer lisent ensuite un snapshot
    synchrone, sans accès base de données au fil du rendu. En
    déploiement séparé (admin + protocole sur magasin partagé), une
    langue ajoutée par l'admin est ainsi visible du protocole dès la
    requête suivante — observation à la frontière de requête, aucun
    thread de polling. Les codes livrés avec le code priment toujours :
    une ligne de store portant un code livré serait ignorée.
    """

    def __init__(self) -> None:
        """Initialise le registre vide (aucune langue administrée)."""
        self._lock = threading.Lock()
        self._catalogs: dict[str, tuple[int, bytes]] = {}

    def supported_codes(self) -> tuple[str, ...]:
        """Codes supportés : livrés d'abord, puis administrés triés.

        Returns:
            Tuple des codes (livrés ``fr``/``en``/``es`` + administrés).
        """
        with self._lock:
            dynamic = sorted(self._catalogs)
        return (*SUPPORTED_LOCALES, *dynamic)

    def snapshot(self) -> dict[str, tuple[int, bytes]]:
        """Copie des catalogues administrés ``{code: (version, octets .po)}``.

        Returns:
            Snapshot synchrone consommé par le renderer pour (re)compiler
            ses environnements dynamiques.
        """
        with self._lock:
            return dict(self._catalogs)

    def version_of(self, code: str) -> int | None:
        """Version administrée de ``code``, ou ``None`` si hors registre.

        Args:
            code: code de langue canonique.

        Returns:
            Version du store, ou ``None``.
        """
        with self._lock:
            entry = self._catalogs.get(code)
        return entry[0] if entry is not None else None

    async def refresh(self, store: _LanguageStore) -> None:
        """Recharge les catalogues administrés depuis le store.

        Args:
            store: repository des langues (même instance partagée entre
                administration et protocole, même magasin en séparé).
        """
        rows = await store.find_all()
        fresh = {
            row.code: (row.version, row.po_content)
            for row in rows
            if row.code not in SUPPORTED_LOCALES
        }
        with self._lock:
            if fresh != self._catalogs:
                self._catalogs = fresh


class LocaleMiddleware:
    """Middleware ASGI pur : pose ``request.state.locale`` et ``next_path``.

    Fail-fast de repli : toute entrée non reconnue retombe sur
    ``default_locale`` (jamais de 500). ``next_path`` est aussi posé pour
    que le sélecteur de langue redirige vers la page courante.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        default_locale: str = DEFAULT_LOCALE,
        registry: LanguageRegistry | None = None,
        store: _LanguageStore | None = None,
    ) -> None:
        """Lie l'application ASGI en aval et la langue par défaut.

        Args:
            app: application ASGI en aval.
            default_locale: langue de repli (``Settings.default_locale``),
                normalisée vers une langue supportée (livrée).
            registry: registre des langues administrées partagé avec le
                renderer (créé vide si absent).
            store: repository des langues relu à chaque requête pour
                rafraîchir le registre (``None`` = langues livrées seules,
                comportement historique de l'issue #381).
        """
        self.app = app
        self.default_locale = supported_locale(default_locale, fallback=DEFAULT_LOCALE)
        self.registry = registry if registry is not None else LanguageRegistry()
        self.store = store

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pose la langue et le chemin courants sur le scope, puis relaie.

        Args:
            scope: scope ASGI de la requête.
            receive: canal d'entrée ASGI.
            send: canal de sortie ASGI.
        """
        if scope["type"] == "http":
            if self.store is not None:
                try:
                    await self.registry.refresh(self.store)
                except Exception:
                    _LOGGER.warning(
                        "Rafraîchissement des langues administrées échoué", exc_info=True
                    )
            request = Request(scope)
            locale = resolve_locale(
                request,
                fallback=self.default_locale,
                supported=self.registry.supported_codes(),
            )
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
