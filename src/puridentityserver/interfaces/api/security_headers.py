"""Middleware d'en-têtes de sécurité (alertes ZAP issues #332/#396).

Pose sur **toutes** les réponses HTTP de l'application les en-têtes de
durcissement réclamés par les scans OWASP ZAP baseline/full :

- ``Content-Security-Policy`` (10038) — politique stricte par défaut,
  Swagger UI (``/docs``) recevant sa propre politique compatible CDN ;
  une page peut porter **sa propre** CSP (``form_post`` et
  ``session_state``, qui exécutent du script inline avec nonce) : le
  middleware ne l'écrase jamais ;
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

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Permissions minimales : aucune API sensible n'est utile à une page d'OP.
_PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()"
)

# Politique stricte des pages de l'OP. `script-src 'self'` sans aucun
# inline : aucune page ne porte de script hors `form_post` et
# `session_state`, qui émettent leur propre CSP avec nonce. Le style
# inline reste toléré (`'unsafe-inline'`) : 16 blocs `<style>` émaillent
# les gabarits (landing, login, consent, erreurs) — le verrou de
# sécurité est le script, pas la feuille de style.
_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; base-uri 'self'; object-src 'none'; "
    "frame-ancestors 'none'; form-action 'self'; "
    "script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:"
)

# Politique de Swagger UI (FastAPI) : bundle servé depuis jsdelivr,
# bootstrapping inline du panneau — `docs_enabled` n'est pas censé être
# actif en production (recommandation tracée en #388).
_CONTENT_SECURITY_POLICY_DOCS = (
    "default-src 'self' https://cdn.jsdelivr.net; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' data:; connect-src 'self'; "
    "frame-ancestors 'none'; object-src 'none'"
)

# Chemins servis par FastAPI quand `docs_enabled` est actif.
_DOCS_PATHS = frozenset({"/docs", "/redoc", "/oauth2-redirect"})

# Page embarquée en iframe **cross-origin** par les RP (OIDC Session
# Management 1.0 §3.2) : X-Frame-Options et CORP `same-origin` la
# bloqueraient — sa propre CSP porte `frame-ancestors *` et le
# middleware épargne les deux en-têtes bloquants sur ce chemin.
_IFRAME_PATH = "/session_state"


class SecurityHeadersMiddleware:
    """Ajoute les en-têtes de sécurité à chaque réponse HTTP.

    À monter en dernier (donc le plus externe) via
    ``app.add_middleware(SecurityHeadersMiddleware, docs_enabled=…)`` —
    les middlewares ajoutés après étant les plus externes dans Starlette.
    """

    def __init__(self, app: ASGIApp, *, docs_enabled: bool = False) -> None:
        """Câble le middleware sur l'application.

        Args:
            app: application ASGI appelée pour toute requête.
            docs_enabled: active la politique Swagger sur les chemins
                ``/docs``, ``/redoc`` et ``/oauth2-redirect``.
        """
        self.app = app
        self.docs_enabled = docs_enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Relaie la requête en enveloppant ``send`` des en-têtes ajoutés.

        Args:
            scope: scope ASGI de la requête.
            receive: canal d'entrée ASGI.
            send: canal de sortie ASGI.
        """
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        await self.app(scope, receive, _inject_headers(send, path, self.docs_enabled))


def _inject_headers(send: Send, path: str, docs_enabled: bool) -> Send:
    """Enveloppe ``send`` pour compléter ``http.response.start``.

    Args:
        send: canal de sortie ASGI original.
        path: chemin de la requête (exempte ``/session_state``).
        docs_enabled: active la politique Swagger sur les chemins docs.

    Returns:
        Le canal ``send`` enveloppé.
    """
    embedded = path == _IFRAME_PATH

    async def send_with_headers(message: Message) -> None:
        if message["type"] == "http.response.start":
            existing = {name for name, _ in message.get("headers", ())}
            additions = _headers_to_add(path, existing, docs_enabled, embedded)
            if additions:
                message = {**message, "headers": [*message.get("headers", ()), *additions]}
        await send(message)

    return send_with_headers


def _headers_to_add(
    path: str, existing: set[bytes], docs_enabled: bool, embedded: bool
) -> list[tuple[bytes, bytes]]:
    """En-têtes de sécurité absents de la réponse.

    Args:
        path: chemin de la requête (choix de la CSP et exemptions).
        existing: noms d'en-têtes déjà présents (bytes, en minuscules
            par Starlette) — jamais en double, jamais d'écrasement.
        docs_enabled: active la politique Swagger sur les chemins docs.
        embedded: ``True`` pour ``/session_state`` (iframe RP).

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
        policy = _policy_for(path, docs_enabled)
        additions.append((b"content-security-policy", policy.encode("ascii")))
    if not embedded:
        additions.append((b"x-frame-options", b"DENY"))
    return [item for item in additions if item[0] not in existing]


def _policy_for(path: str, docs_enabled: bool) -> str:
    """CSP par défaut selon le chemin : Swagger ou politique stricte.

    Args:
        path: chemin de la requête.
        docs_enabled: active la politique Swagger sur les chemins docs.

    Returns:
        La valeur de ``Content-Security-Policy`` à émettre.
    """
    if docs_enabled and path in _DOCS_PATHS:
        return _CONTENT_SECURITY_POLICY_DOCS
    return _CONTENT_SECURITY_POLICY
