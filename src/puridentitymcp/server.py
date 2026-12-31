"""Composition root du serveur MCP d'administration (issue #387).

Le serveur expose les outils en miroir des routes d'administration sur
deux transports : ``stdio`` (défaut, agent local) et ``streamable-http``
(port dédié, protégé par un bearer de transport). Le jeton admin porté
par les outils et le jeton de transport HTTP sont deux secrets distincts.

Le jeton admin est obtenu de trois façons, jamais en dur : jeton statique
fourni par l'opérateur, grant ``client_credentials`` (renouvellement
proactif, issue #434), ou grant ``authorization_code`` + PKCE en mode
utilisateur (l'utilisateur se connecte dans son navigateur avec un compte
admin, issue #436).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from pydantic import AnyHttpUrl

from puridentitymcp.auth import StaticBearerVerifier
from puridentitymcp.client import AdminApiClient
from puridentitymcp.refresh import TokenManager
from puridentitymcp.tools import AdminTools, tool_names
from puridentitymcp.user_auth import UserTokenManager
from puridentityserver.infrastructure.settings import Settings

_logger = logging.getLogger("puridentitymcp")

_TRANSPORTS = ("stdio", "streamable-http")

_INSTRUCTIONS = (
    "Serveur d'administration de PurIdentityServer. Chaque outil appelle une route "
    "de l'API d'administration et restitue le statut HTTP et le corps tels quels : "
    "un 401 signale un jeton invalide, un 409 un doublon, un 404 une ressource "
    "absente. Vérifiez le statut avant de conclure."
)


class _ClientLifespan:
    """Lifespan du serveur MCP : referme le client HTTP à l'arrêt du serveur."""

    def __init__(self, client: AdminApiClient) -> None:
        """Conserve le client à fermer à la fin du lifespan.

        Args:
            client: Client HTTP de l'API d'administration partagé par les tools.
        """
        self._client = client

    def __call__(self, _server: MCPServer[None]) -> AbstractAsyncContextManager[None]:
        """Produit le context manager du lifespan appelé par le SDK.

        Args:
            _server: Serveur appelant (non utilisé, signature imposée par le SDK).

        Returns:
            Le context manager qui ferme le client en sortie.
        """
        return self._closing()

    @asynccontextmanager
    async def _closing(self) -> AsyncIterator[None]:
        """Ferme le client HTTP quand le serveur s'arrête.

        Yields:
            ``None`` tant que le serveur tourne.
        """
        try:
            yield None
        finally:
            await self._client.aclose()


def _missing_settings(settings: Settings) -> list[str]:
    """Liste les variables d'environnement MCP absentes de la configuration.

    Args:
        settings: Réglages chargés par l'application.

    Returns:
        Les noms de variables manquantes, vides si la configuration est complète.
    """
    missing: list[str] = []
    if not settings.mcp_api_url:
        missing.append("PURIDENTITYSERVER_MCP_API_URL")
    has_credentials = bool(settings.mcp_admin_client_id) and bool(settings.mcp_admin_client_secret)
    has_user = bool(settings.mcp_admin_user_client_id) and bool(
        settings.mcp_admin_user_redirect_uri
    )
    if not has_credentials and not has_user and not settings.mcp_admin_token:
        missing.append("PURIDENTITYSERVER_MCP_ADMIN_TOKEN")
    if settings.mcp_transport == "streamable-http" and not settings.mcp_http_token:
        missing.append("PURIDENTITYSERVER_MCP_HTTP_TOKEN")
    return missing


def build_server(settings: Settings) -> MCPServer:
    """Construit le serveur MCP : configuration vérifiée, client HTTP et outils montés.

    La construction échoue immédiatement (fail-fast) si un réglage obligatoire
    manque ou si le transport est inconnu, plutôt que de démarrer un serveur
    qui refuserait chaque appel.

    Args:
        settings: Réglages de l'application (endpoint API, jeton admin, transport).

    Returns:
        Le serveur MCP prêt à être lancé sur son transport.

    Raises:
        ValueError: Si un réglage obligatoire manque ou si le transport est inconnu.
    """
    if bool(settings.mcp_admin_client_id) != bool(settings.mcp_admin_client_secret):
        raise ValueError(
            "PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID et PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET "
            "doivent être fournis ensemble"
        )
    if bool(settings.mcp_admin_user_client_id) != bool(settings.mcp_admin_user_redirect_uri):
        raise ValueError(
            "PURIDENTITYSERVER_MCP_ADMIN_USER_CLIENT_ID et "
            "PURIDENTITYSERVER_MCP_ADMIN_USER_REDIRECT_URI doivent être fournis ensemble"
        )
    has_credentials = bool(settings.mcp_admin_client_id)
    has_user = bool(settings.mcp_admin_user_client_id)
    if has_credentials and has_user:
        raise ValueError(
            "Les modes credentials et utilisateur sont exclusifs : "
            "fournissez soit PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID/SECRET, soit "
            "PURIDENTITYSERVER_MCP_ADMIN_USER_CLIENT_ID/REDIRECT_URI"
        )
    if has_user and settings.mcp_admin_token:
        raise ValueError(
            "PURIDENTITYSERVER_MCP_ADMIN_TOKEN n'est pas utilisé en mode utilisateur "
            "(le jeton est géré par le fichier de persistance) ; supprimez-le"
        )
    missing = _missing_settings(settings)
    if missing:
        raise ValueError(
            "Configuration MCP incomplète, variables manquantes : " + ", ".join(missing)
        )
    if settings.mcp_transport not in _TRANSPORTS:
        raise ValueError(
            f"Transport MCP inconnu : {settings.mcp_transport!r}"
            f" (attendu : {', '.join(_TRANSPORTS)})"
        )

    token_manager = _build_token_manager(settings)
    if token_manager is not None:
        client = AdminApiClient(settings.mcp_api_url, token_manager=token_manager)
    else:
        client = AdminApiClient(settings.mcp_api_url, settings.mcp_admin_token)
    server = MCPServer(
        name="puridentitymcp",
        title="PurIdentityServer admin",
        description="Administration de PurIdentityServer (API d'administration)",
        instructions=_INSTRUCTIONS,
        lifespan=_ClientLifespan(client),
        auth=_http_auth_settings(settings),
        token_verifier=_http_token_verifier(settings),
    )
    tools = AdminTools(client)
    for name in tool_names():
        server.add_tool(getattr(tools, name))
    _logger.info(
        "serveur MCP construit : transport=%s tools=%d", settings.mcp_transport, len(tool_names())
    )
    return server


def _build_token_manager(settings: Settings) -> TokenManager | UserTokenManager | None:
    """Construit le gestionnaire de jeton proactif (modes credentials ou utilisateur).

    Args:
        settings: Réglages de l'application.

    Returns:
        Le ``TokenManager`` (credentials) ou ``UserTokenManager`` (utilisateur)
        prêt à l'emploi, ``None`` en mode statique.
    """
    if settings.mcp_admin_client_id and settings.mcp_admin_client_secret:
        return TokenManager(
            settings.mcp_api_url,
            settings.mcp_admin_client_id,
            settings.mcp_admin_client_secret,
            skew_seconds=settings.mcp_token_refresh_skew_seconds,
            initial_token=settings.mcp_admin_token or None,
        )
    if settings.mcp_admin_user_client_id and settings.mcp_admin_user_redirect_uri:
        return UserTokenManager(
            settings.mcp_api_url,
            settings.mcp_admin_user_client_id,
            settings.mcp_admin_user_redirect_uri,
            settings.mcp_admin_user_token_file,
            skew_seconds=settings.mcp_token_refresh_skew_seconds,
            callback_timeout=settings.mcp_admin_user_callback_timeout_seconds,
        )
    return None


def _http_auth_settings(settings: Settings) -> AuthSettings | None:
    """Paramètre l'authentification du transport HTTP (aucun effet en stdio).

    Args:
        settings: Réglages de l'application.

    Returns:
        Les réglages OAuth du SDK pour ``streamable-http``, ``None`` en stdio.
    """
    if settings.mcp_transport != "streamable-http":
        return None
    return AuthSettings(
        issuer_url=AnyHttpUrl(settings.mcp_api_url),
        resource_server_url=None,
        validate_token_resource=False,
    )


def _http_token_verifier(settings: Settings) -> StaticBearerVerifier | None:
    """Vérificateur du bearer de transport HTTP (aucun effet en stdio).

    Args:
        settings: Réglages de l'application.

    Returns:
        Le vérificateur du jeton ``mcp_http_token``, ``None`` en stdio.
    """
    if settings.mcp_transport != "streamable-http":
        return None
    return StaticBearerVerifier(settings.mcp_http_token)


def run(settings: Settings) -> None:
    """Construit le serveur puis le lance sur le transport configuré.

    Args:
        settings: Réglages de l'application.
    """
    server = build_server(settings)
    if settings.mcp_transport == "stdio":
        server.run("stdio")
        return
    server.run(
        "streamable-http",
        host=settings.mcp_http_host,
        port=settings.mcp_http_port,
    )
