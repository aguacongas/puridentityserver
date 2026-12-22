"""Middleware d'en-têtes de sécurité (alertes ZAP issues #332/#396).

Pose sur **toutes** les réponses HTTP de l'application les en-têtes de
durcissement réclamés par les scans OWASP ZAP baseline/full :

- ``Content-Security-Policy`` (10038) — politique stricte par défaut
  portant ``form-action 'self'`` (sans elle, la directive ne se replie
  pas sur ``default-src`` : ZAP 10055, issue #403). Chromium applique
  ``form-action`` à **toute la chaîne de redirection** d'une
  soumission, en intersection avec la politique du document de départ :
  sur les chemins formulaire (``/login``, ``/signup``, ``/mfa``) le
  middleware ajoute donc l'origine du RP portée par le paramètre
  ``next`` (issues #396/#400/#403) ainsi que l'origine du ``next``
  lui-même — URL absolue de l'OP quand l'issuer diffère de l'hôte de
  navigation (harness local de certification : issuer ``op:9443``,
  navigateur sur ``localhost:9443``, issue #406) ; Swagger UI (``/docs``) reçoit sa
  propre politique compatible CDN ; une page peut porter **sa propre**
  CSP (``form_post``, ``session_state`` et ``consent``, qui ciblent le
  RP et conservent leur ``form-action`` précis) : le middleware ne
  l'écrase jamais ;
- ``X-Frame-Options`` (10020) — ``DENY``, sauf sur
  ``/session_state`` (iframe cross-origin légitime des RP, §3.2) ;
- ``Permissions-Policy`` (10063), ``X-Content-Type-Options: nosniff``
  (10021), ``Cross-Origin-Opener-Policy`` (90004),
  ``Cross-Origin-Embedder-Policy: credentialless`` (90004),
  ``Cross-Origin-Resource-Policy`` (90004, ``cross-origin`` sur la
  page d'iframe).

Monté en middleware **le plus externe** des trois serveurs (protocol,
full, admin) : il couvre aussi les réponses produites par les
middlewares CORS et same-origin.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from puridentityserver.application.session_management import origin_of_url

# Permissions minimales : aucune API sensible n'est utile à une page d'OP.
_PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()"
)

# Politique stricte des pages de l'OP, construite par
# :func:`strict_content_security_policy`. `script-src 'self'` sans aucun
# inline : aucune page ne porte de script hors `form_post` et
# `session_state`, qui émettent leur propre CSP avec nonce. Le style
# inline reste toléré (`'unsafe-inline'`) : 16 blocs `<style>` émaillent
# les gabarits (landing, login, consent, erreurs) — le verrou de
# sécurité est le script, pas la feuille de style.
_POLICY_PREFIX = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
_POLICY_SUFFIX = (
    "script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:"
)


def strict_content_security_policy(*extra_form_actions: str) -> str:
    r"""CSP stricte des pages de l'OP, ``form-action`` élargi aux RP du flux.

    La directive ``form-action`` est **toujours** émise (``'self'`` au
    minimum) : sans elle, elle ne se replie pas sur ``default-src`` et
    équivaut à « tout autoriser » (ZAP 10055, issue #403). Chromium
    l'applique en plus à **toute la chaîne de redirection** d'une
    soumission, évaluée avec la politique du document de départ — une
    politique listant seule l'OP annulerait la finale cross-origin vers
    un RP (``net::ERR_ABORTED``, issues #396/#400). Le RP étant propre à
    chaque flux, il est ajouté ici quand la page le connaît
    (``consent``, ``form_post``) et par le middleware pour les
    formulaires de l'OP qui portent un paramètre ``next``
    (``/login``, ``/signup``, ``/mfa``).

    Args:
        *extra_form_actions: origines RP à admises en plus de ``'self'``
            (une valeur vide est ignorée).

    Returns:
        La valeur complète de ``Content-Security-Policy``.
    """
    origins = " ".join(origin for origin in extra_form_actions if origin)
    action = f"form-action 'self' {origins};" if origins else "form-action 'self';"
    return f"{_POLICY_PREFIX}{action} {_POLICY_SUFFIX}"


# Politique de Swagger UI (FastAPI) : bundle + CSS servis depuis jsdelivr,
# bootstrapping inline du panneau ; ReDoc charge ses polices depuis Google
# Fonts et les gabarits FastAPI leur favicon depuis fastapi.tiangolo.com —
# chaque directive doit admettre l'origine de ses assets, sinon le panneau
# se charge sans styles (issue #412). `docs_enabled` n'est pas censé être
# actif en production (recommandation tracée en #388).
_CONTENT_SECURITY_POLICY_DOCS = (
    "default-src 'self' https://cdn.jsdelivr.net; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "img-src 'self' data: https://cdn.jsdelivr.net https://fastapi.tiangolo.com; "
    "font-src 'self' data: https://fonts.gstatic.com https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; object-src 'none'"
)

# Chemins servis par FastAPI quand `docs_enabled` est actif.
_DOCS_PATHS = frozenset({"/docs", "/redoc", "/oauth2-redirect"})

# Chemins des formulaires de l'OP : leur CSP de réponse admet le RP du
# flux (paramètre ``next``) en plus de ``'self'`` — sinon la chaîne
# ``POST /login → /authorize → RP`` serait annulée par Chromium
# (issues #396/#400/#403).
_FORM_PATHS = frozenset({"/login", "/signup", "/mfa"})

# Page embarquée en iframe **cross-origin** par les RP (OIDC Session
# Management 1.0 §3.2) : X-Frame-Options et CORP `same-origin` la
# bloqueraient — sa propre CSP porte `frame-ancestors *` et le
# middleware épargne les deux en-têtes bloquants sur ce chemin.
_IFRAME_PATH = "/session_state"


def _form_action_origins(query_string: bytes) -> tuple[str, ...]:
    """Origines à admettre dans ``form-action`` d'une page formulaire.

    Deux origines, dédoublonnées dans l'ordre : celle du paramètre
    ``next`` lui-même (URL absolue de l'OP quand l'issuer diffère de
    l'hôte de navigation — harness local : ``https://op:9443/authorize``
    depuis un navigateur sur ``localhost:9443`` ; sans elle, Chromium
    avorte la chaîne ``POST /login → authorize → RP`` dès le premier
    saut cross-origin, issue #406) et celle du ``redirect_uri`` qu'il
    porte (la finale vers le RP, issue #403). Une URL relative ne
    fournit que la seconde.

    Args:
        query_string: query string ASGI de la requête (sans ``?``).

    Returns:
        Tuple d'origines (schéma + hôte + port non par défaut), vide
        si ``next`` est absent ou sans origine exploitable.
    """
    if not query_string:
        return ()
    next_url = parse_qs(query_string.decode("latin-1")).get("next", [""])[0]
    if not next_url:
        return ()
    redirect_uri = parse_qs(urlparse(next_url).query).get("redirect_uri", [""])[0]
    origins: list[str] = []
    for candidate in (origin_of_url(next_url), origin_of_url(redirect_uri)):
        if candidate and candidate not in origins:
            origins.append(candidate)
    return tuple(origins)


class SecurityHeadersMiddleware:
    """Ajoute les en-têtes de sécurité à chaque réponse HTTP.

    À monter en dernier (donc le plus externe) via
    ``app.add_middleware(SecurityHeadersMiddleware, docs_enabled=…)``
    — les middlewares ajoutés après étant les plus externes dans
    Starlette.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        docs_enabled: bool = False,
    ) -> None:
        """Câble le middleware sur l'application.

        Args:
            app: application ASGI appelée pour toute requête.
            docs_enabled: active la politique Swagger sur les chemins
                ``/docs``, ``/redoc`` et ``/oauth2-redirect``.
        """
        self.app = app
        self.docs_enabled = docs_enabled
        self.strict_policy = strict_content_security_policy()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Relaie la requête en enveloppant ``send`` des en-têtes ajoutés.

        Sur les chemins formulaire (``/login``, ``/signup``, ``/mfa``),
        la CSP de réponse admet en plus les origines portées par le
        paramètre ``next`` (sa propre origine et celle du RP, issues
        #403/#406) : la chaîne de redirection finale vers le RP reste
        ainsi autorisée par Chromium.

        Args:
            scope: scope ASGI de la requête.
            receive: canal d'entrée ASGI.
            send: canal de sortie ASGI.
        """
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        policy = self.strict_policy
        if path in _FORM_PATHS:
            policy = strict_content_security_policy(
                *_form_action_origins(scope.get("query_string", b""))
            )
        wrapped = _inject_headers(send, path, self.docs_enabled, policy)
        await self.app(scope, receive, wrapped)


def _inject_headers(send: Send, path: str, docs_enabled: bool, strict_policy: str) -> Send:
    """Enveloppe ``send`` pour compléter ``http.response.start``.

    Args:
        send: canal de sortie ASGI original.
        path: chemin de la requête (exempte ``/session_state``).
        docs_enabled: active la politique Swagger sur les chemins docs.
        strict_policy: CSP stricte à poser.

    Returns:
        Le canal ``send`` enveloppé.
    """
    embedded = path == _IFRAME_PATH

    async def send_with_headers(message: Message) -> None:
        if message["type"] == "http.response.start":
            existing = {name for name, _ in message.get("headers", ())}
            additions = _headers_to_add(path, existing, docs_enabled, embedded, strict_policy)
            if additions:
                message = {**message, "headers": [*message.get("headers", ()), *additions]}
        await send(message)

    return send_with_headers


def _headers_to_add(
    path: str, existing: set[bytes], docs_enabled: bool, embedded: bool, strict_policy: str
) -> list[tuple[bytes, bytes]]:
    """En-têtes de sécurité absents de la réponse.

    Args:
        path: chemin de la requête (choix de la CSP et exemptions).
        existing: noms d'en-têtes déjà présents (bytes, en minuscules
            par Starlette) — jamais en double, jamais d'écrasement.
        docs_enabled: active la politique Swagger sur les chemins docs.
        embedded: ``True`` pour ``/session_state`` (iframe RP).
        strict_policy: CSP stricte à poser.

    Returns:
        Liste des paires ``nom, valeur`` à ajouter.
    """
    additions: list[tuple[bytes, bytes]] = [
        (b"x-content-type-options", b"nosniff"),
        (b"permissions-policy", _PERMISSIONS_POLICY.encode("ascii")),
        (b"cross-origin-opener-policy", b"same-origin"),
        (b"cross-origin-embedder-policy", b"credentialless"),
        (
            b"cross-origin-resource-policy",
            b"cross-origin" if embedded else b"same-origin",
        ),
    ]
    if b"content-security-policy" not in existing:
        policy = _policy_for(path, docs_enabled, strict_policy)
        additions.append((b"content-security-policy", policy.encode("ascii")))
    if not embedded:
        additions.append((b"x-frame-options", b"DENY"))
    return [item for item in additions if item[0] not in existing]


def _policy_for(path: str, docs_enabled: bool, strict_policy: str) -> str:
    """CSP par défaut selon le chemin : Swagger ou politique stricte.

    Args:
        path: chemin de la requête.
        docs_enabled: active la politique Swagger sur les chemins docs.
        strict_policy: CSP stricte à retourner hors des chemins docs.

    Returns:
        La valeur de ``Content-Security-Policy`` à émettre.
    """
    if docs_enabled and path in _DOCS_PATHS:
        return _CONTENT_SECURITY_POLICY_DOCS
    return strict_policy
