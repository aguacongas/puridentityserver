"""Middleware d'en-têtes de sécurité (alertes ZAP issues #332/#396).

Pose sur **toutes** les réponses HTTP de l'application les en-têtes de
durcissement réclamés par les scans OWASP ZAP baseline/full :

- ``Content-Security-Policy`` (10038) — politique stricte par défaut,
  ``form-action`` élargi aux origines de confiance de l'OP (les
  soumissions de l'OP répondent parfois un ``302`` cross-origin, cf.
  :func:`strict_content_security_policy`), Swagger UI (``/docs``)
  recevant sa propre politique compatible CDN ; une page peut porter
  **sa propre** CSP (``form_post``, ``session_state`` et ``consent``,
  qui ciblent le RP) : le middleware ne l'écrase jamais ;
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

from collections.abc import Sequence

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
    r"""CSP stricte des pages de l'OP, ``form-action`` éventuellement étendu.

    Chromium applique ``form-action`` à **toute la chaîne de redirection**
    d'une soumission de formulaire : un ``POST`` de l'OP qui répond par un
    ``302`` vers une origine absente de la directive est annulé avant
    d'être envoyé (``net::ERR_ABORTED``, issue #396). La directive doit
    donc lister, au-delà de ``'self'``, les origines vers lesquelles un
    formulaire de l'OP redirige légitimement.

    Args:
        *extra_form_actions: origines supplémentaires admises (l'origine
            de confiance de l'OP, le RP visé par une page) — une valeur
            vide est ignorée.

    Returns:
        La valeur complète de ``Content-Security-Policy``.
    """
    actions = " ".join(("form-action 'self'", *(origin for origin in extra_form_actions if origin)))
    return f"{_POLICY_PREFIX}{actions}; {_POLICY_SUFFIX}"


def trusted_form_action_origin(base_url: str, issuer: str) -> tuple[str, ...]:
    """Origine de confiance à ajouter à ``form-action`` (issues #332/#396).

    Args:
        base_url: URL de base publique configurée (``Settings.base_url``).
        issuer: identifiant d'émetteur (``Settings.issuer``).

    Returns:
        Un singleton portant l'origine (schéma + hôte + port non
        par défaut), ou la tuple vide si aucune des deux valeurs n'est
        une URL exploitable.
    """
    origin = origin_of_url((base_url or issuer).strip())
    return (origin,) if origin else ()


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
    ``app.add_middleware(SecurityHeadersMiddleware, docs_enabled=…,
    form_action_origins=…)`` — les middlewares ajoutés après étant les
    plus externes dans Starlette.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        docs_enabled: bool = False,
        form_action_origins: Sequence[str] = (),
    ) -> None:
        """Câble le middleware sur l'application.

        Args:
            app: application ASGI appelée pour toute requête.
            docs_enabled: active la politique Swagger sur les chemins
                ``/docs``, ``/redoc`` et ``/oauth2-redirect``.
            form_action_origins: origines de confiance ajoutées à
                ``form-action`` de la CSP stricte (l'OP est parfois
                atteint sous une autorité différente de celle de la
                configuration, cf. :func:`trusted_form_action_origin`).
        """
        self.app = app
        self.docs_enabled = docs_enabled
        self.strict_policy = strict_content_security_policy(*form_action_origins)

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
        wrapped = _inject_headers(send, path, self.docs_enabled, self.strict_policy)
        await self.app(scope, receive, wrapped)


def _inject_headers(send: Send, path: str, docs_enabled: bool, strict_policy: str) -> Send:
    """Enveloppe ``send`` pour compléter ``http.response.start``.

    Args:
        send: canal de sortie ASGI original.
        path: chemin de la requête (exempte ``/session_state``).
        docs_enabled: active la politique Swagger sur les chemins docs.
        strict_policy: CSP stricte à poser (origines de confiance incluses).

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
        strict_policy: CSP stricte à poser (origines de confiance incluses).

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
