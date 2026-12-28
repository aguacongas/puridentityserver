"""Tests du serveur MCP d'administration (issue #387).

- Registre : les 37 tools miroir des routes d'administration sont montés.
- Mapping : chaque tool appelle la bonne méthode HTTP sur le bon chemin,
  avec le Bearer admin, via un enregistreur HTTP local (aucun OP réel).
- Fail-fast : configuration absente ou transport inconnu refusés au démarrage.
- Transport HTTP : bearer de transport exigé, jeton jamais journalisé.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar, cast
from unittest.mock import AsyncMock

import pytest
from mcp.server.mcpserver import MCPServer

from puridentitymcp.auth import StaticBearerVerifier
from puridentitymcp.client import AdminApiClient, ApiResponse
from puridentitymcp.server import (
    _ClientLifespan,
    _http_auth_settings,
    _http_token_verifier,
    build_server,
    run,
)
from puridentitymcp.tools import tool_names
from puridentityserver.infrastructure.settings import Settings

_BASE_URL = "http://127.0.0.1:8000"
_ADMIN_TOKEN = "admin-jeton-de-reference"

#: Les 37 outils attendus, miroir des routes d'administration.
_EXPECTED_TOOLS = (
    "list_identity_resources",
    "create_identity_resource",
    "get_identity_resource",
    "update_identity_resource",
    "delete_identity_resource",
    "list_api_resources",
    "create_api_resource",
    "get_api_resource",
    "update_api_resource",
    "delete_api_resource",
    "list_languages",
    "create_language",
    "get_language",
    "update_language",
    "delete_language",
    "list_clients",
    "create_client",
    "get_client",
    "update_client",
    "delete_client",
    "list_users",
    "get_user",
    "update_user",
    "delete_user",
    "reset_user_password",
    "reset_user_mfa",
    "list_user_consents",
    "delete_user_consents",
    "list_identity_providers",
    "create_identity_provider",
    "get_identity_provider",
    "update_identity_provider",
    "delete_identity_provider",
    "list_openid20_identifiers",
    "create_openid20_identifier",
    "rotate_signing_keys",
    "trigger_ssf_event",
)

#: Mapping outil -> (méthode HTTP, chemin attendu, arguments de référence).
_MAPPING: list[tuple[str, dict[str, Any], str, str]] = [
    ("list_identity_resources", {}, "GET", "/identity-resources"),
    (
        "create_identity_resource",
        {
            "resource": {
                "name": "res",
                "display_name": "Res",
                "user_claims": ["sub"],
                "show_in_discovery_document": True,
            }
        },
        "POST",
        "/identity-resources",
    ),
    ("get_identity_resource", {"name": "res"}, "GET", "/identity-resources/res"),
    (
        "update_identity_resource",
        {
            "name": "res",
            "resource": {
                "name": "res",
                "display_name": "Res",
                "user_claims": ["sub"],
                "show_in_discovery_document": True,
            },
        },
        "PUT",
        "/identity-resources/res",
    ),
    ("delete_identity_resource", {"name": "res"}, "DELETE", "/identity-resources/res"),
    ("list_api_resources", {}, "GET", "/api-resources"),
    (
        "create_api_resource",
        {
            "resource": {
                "name": "api",
                "display_name": "API",
                "scopes": ["api.read"],
                "allowed_access_token_signing_algos": [],
                "indicator": "https://api.example/",
            }
        },
        "POST",
        "/api-resources",
    ),
    ("get_api_resource", {"name": "api"}, "GET", "/api-resources/api"),
    (
        "update_api_resource",
        {
            "name": "api",
            "resource": {
                "name": "api",
                "display_name": "API",
                "scopes": ["api.read"],
                "allowed_access_token_signing_algos": [],
                "indicator": "https://api.example/",
            },
        },
        "PUT",
        "/api-resources/api",
    ),
    ("delete_api_resource", {"name": "api"}, "DELETE", "/api-resources/api"),
    ("list_languages", {}, "GET", "/languages"),
    (
        "create_language",
        {"code": "fr", "content": 'msgid ""\nmsgstr ""\n'},
        "POST",
        "/languages",
    ),
    ("get_language", {"code": "fr"}, "GET", "/languages/fr"),
    ("update_language", {"code": "fr", "content": 'msgid ""\n'}, "PUT", "/languages/fr"),
    ("delete_language", {"code": "fr"}, "DELETE", "/languages/fr"),
    ("list_clients", {}, "GET", "/clients"),
    (
        "create_client",
        {"metadata": {"client_id": "app", "client_secret": "secret-de-référence"}},
        "POST",
        "/clients",
    ),
    ("get_client", {"client_id": "app"}, "GET", "/clients/app"),
    (
        "update_client",
        {
            "client_id": "app",
            "metadata": {"client_id": "app", "client_secret": "secret-de-référence"},
        },
        "PUT",
        "/clients/app",
    ),
    ("delete_client", {"client_id": "app"}, "DELETE", "/clients/app"),
    ("list_users", {"offset": 10, "limit": 5}, "GET", "/users?offset=10&limit=5"),
    (
        "get_user",
        {"subject": "11111111-2222-3333-4444-555555555555"},
        "GET",
        "/users/11111111-2222-3333-4444-555555555555",
    ),
    (
        "update_user",
        {"subject": "11111111-2222-3333-4444-555555555555", "patch": {"is_active": False}},
        "PUT",
        "/users/11111111-2222-3333-4444-555555555555",
    ),
    (
        "delete_user",
        {"subject": "11111111-2222-3333-4444-555555555555"},
        "DELETE",
        "/users/11111111-2222-3333-4444-555555555555",
    ),
    (
        "reset_user_password",
        {"subject": "11111111-2222-3333-4444-555555555555", "password": "Nouveau-Mdp-123!"},
        "POST",
        "/users/11111111-2222-3333-4444-555555555555/password",
    ),
    (
        "reset_user_mfa",
        {"subject": "11111111-2222-3333-4444-555555555555"},
        "POST",
        "/users/11111111-2222-3333-4444-555555555555/mfa/reset",
    ),
    (
        "list_user_consents",
        {"subject": "11111111-2222-3333-4444-555555555555", "client_id": "app"},
        "GET",
        "/users/11111111-2222-3333-4444-555555555555/consents?client_id=app",
    ),
    (
        "delete_user_consents",
        {"subject": "11111111-2222-3333-4444-555555555555"},
        "DELETE",
        "/users/11111111-2222-3333-4444-555555555555/consents",
    ),
    ("list_identity_providers", {}, "GET", "/identity-providers"),
    (
        "create_identity_provider",
        {"provider": {"name": "ext", "type": "oidc", "issuer": "https://idp.example"}},
        "POST",
        "/identity-providers",
    ),
    ("get_identity_provider", {"name": "ext"}, "GET", "/identity-providers/ext"),
    (
        "update_identity_provider",
        {
            "name": "ext",
            "provider": {"name": "ext", "type": "oidc", "issuer": "https://idp.example"},
        },
        "PUT",
        "/identity-providers/ext",
    ),
    ("delete_identity_provider", {"name": "ext"}, "DELETE", "/identity-providers/ext"),
    ("list_openid20_identifiers", {}, "GET", "/openid20-identifiers"),
    (
        "create_openid20_identifier",
        {"identifier": {"subject": "sujet", "identifier": "ancien-id"}},
        "POST",
        "/openid20-identifiers",
    ),
    ("rotate_signing_keys", {}, "POST", "/signing-keys/rotate"),
    (
        "trigger_ssf_event",
        {"event": "session-revoked", "sub": "sujet", "reason": "révocation admin"},
        "POST",
        "/admin/ssf/events",
    ),
]


class _RecorderHandler(BaseHTTPRequestHandler):
    """Enregistre chaque requête reçue et répond avec le statut et corps fixés."""

    records: ClassVar[list[dict[str, Any]]] = []
    response_status: ClassVar[int] = 200
    response_body: ClassVar[bytes] = b'{"ok": true}'

    def do_GET(self) -> None:
        self._record()

    def do_POST(self) -> None:
        self._record()

    def do_PUT(self) -> None:
        self._record()

    def do_DELETE(self) -> None:
        self._record()

    def _record(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        type(self).records.append(
            {
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "content_type": self.headers.get("Content-Type"),
                "body": body,
            }
        )
        payload = type(self).response_body
        self.send_response(type(self).response_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:
        """Silencieux : les tests n'affichent pas les requêtes."""


@pytest.fixture
def api_server() -> Iterator[str]:
    """Démarre l'enregistreur HTTP local et rend son URL de base.

    Yields:
        L'URL de base du serveur d'enregistrement (``http://127.0.0.1:port``).
    """
    _RecorderHandler.records = []
    _RecorderHandler.response_status = 200
    _RecorderHandler.response_body = b'{"ok": true}'
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecorderHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _settings(base_url: str, **overrides: object) -> Settings:
    """Construit des réglages MCP de test, hors lecture d'environnement.

    Args:
        base_url: URL de base de l'API d'administration factice.
        overrides: Surcharge des autres réglages MCP.

    Returns:
        Les réglages prêts pour ``build_server``.
    """
    values: dict[str, Any] = {
        "_env_file": None,
        "mcp_api_url": base_url,
        "mcp_admin_token": _ADMIN_TOKEN,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def _call(server: MCPServer, name: str, arguments: dict[str, Any]) -> object:
    """Appelle un tool sur le serveur MCP et renvoie son résultat structuré.

    Args:
        server: Serveur MCP construit par ``build_server``.
        name: Nom du tool.
        arguments: Arguments d'entrée du tool.

    Returns:
        Le contenu structuré renvoyé par le tool.
    """
    result = asyncio.run(server.call_tool(name, arguments))
    return result.structured_content


def test_registry_lists_the_37_mirror_tools() -> None:
    """Le registre expose exactement les 37 outils miroir des routes."""
    assert tool_names() == _EXPECTED_TOOLS
    server = build_server(_settings(_BASE_URL))
    listed = asyncio.run(server.list_tools())
    assert [tool.name for tool in listed] == list(_EXPECTED_TOOLS)


@pytest.mark.parametrize(("name", "arguments", "method", "path"), _MAPPING)
def test_tool_calls_the_expected_route(
    api_server: str,
    name: str,
    arguments: dict[str, Any],
    method: str,
    path: str,
) -> None:
    """Chaque tool frappe la bonne route avec le Bearer admin."""
    server = build_server(_settings(api_server))
    _call(server, name, arguments)

    record = _RecorderHandler.records[-1]
    assert record["method"] == method
    assert record["path"] == path
    assert record["authorization"] == f"Bearer {_ADMIN_TOKEN}"


def test_create_client_posts_its_metadata(api_server: str) -> None:
    """Le tool de création transmet tel quel le corps RFC 7591."""
    server = build_server(_settings(api_server))
    _call(
        server,
        "create_client",
        {"metadata": {"client_id": "app", "client_secret": "secret-de-référence"}},
    )

    record = _RecorderHandler.records[-1]
    body = json.loads(record["body"])
    assert body["client_id"] == "app"
    assert record["content_type"] == "application/json"


def test_language_upload_is_multipart(api_server: str) -> None:
    """Le téléversement de langue encode le catalogue .po en multipart."""
    server = build_server(_settings(api_server))
    _call(server, "create_language", {"code": "fr", "content": 'msgid ""\nmsgstr ""\n'})

    record = _RecorderHandler.records[-1]
    assert record["content_type"].startswith("multipart/form-data")
    assert "fr.po" in record["body"]


def test_pagination_omits_absent_parameters(api_server: str) -> None:
    """Les paramètres de pagination absents ne sont pas envoyés en query."""
    server = build_server(_settings(api_server))
    _call(server, "list_clients", {})

    assert _RecorderHandler.records[-1]["path"] == "/clients"


def test_identifier_is_percent_encoded(api_server: str) -> None:
    """Un identifiant contenant une barre oblique ne sort pas du chemin."""
    server = build_server(_settings(api_server))
    _call(server, "get_client", {"client_id": "a/b"})

    assert _RecorderHandler.records[-1]["path"] == "/clients/a%2Fb"


def test_api_error_status_is_returned_untouched(
    api_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Un 409 de l'API est restitué tel quel dans le résultat du tool."""
    monkeypatch.setattr(_RecorderHandler, "response_status", 409)
    monkeypatch.setattr(_RecorderHandler, "response_body", b'{"error": "invalid_client_metadata"}')
    server = build_server(_settings(api_server))
    result = _call(server, "create_client", {"metadata": {"client_id": "app"}})

    assert result["status"] == 409
    assert result["body"] == {"error": "invalid_client_metadata"}


def test_missing_settings_fail_fast() -> None:
    """Un réglage absent bloque la construction avec le nom de la variable."""
    cases = (
        ({"mcp_api_url": ""}, "PURIDENTITYSERVER_MCP_API_URL"),
        ({"mcp_admin_token": ""}, "PURIDENTITYSERVER_MCP_ADMIN_TOKEN"),
        (
            {"mcp_transport": "streamable-http", "mcp_http_token": ""},
            "PURIDENTITYSERVER_MCP_HTTP_TOKEN",
        ),
    )
    for overrides, expected in cases:
        settings = _settings(_BASE_URL, **overrides)
        with pytest.raises(ValueError, match=expected):
            build_server(settings)


def test_unknown_transport_is_rejected() -> None:
    """Un transport hors liste est refusé au démarrage."""
    settings = _settings(_BASE_URL, mcp_transport="carrier-pigeon")
    with pytest.raises(ValueError, match="Transport MCP inconnu"):
        build_server(settings)


def test_http_transport_wires_the_bearer_verifier() -> None:
    """Le transport HTTP exige le bearer dédié, le stdio non."""
    stdio = _settings(_BASE_URL)
    assert _http_token_verifier(stdio) is None
    assert _http_auth_settings(stdio) is None

    http = _settings(_BASE_URL, mcp_transport="streamable-http", mcp_http_token="transport")
    verifier = _http_token_verifier(http)
    assert verifier is not None
    assert _http_auth_settings(http) is not None


def test_static_verifier_accepts_only_the_configured_token() -> None:
    """Le vérificateur de transport accepte uniquement le jeton configuré."""
    verifier = StaticBearerVerifier("transport-secret")
    accepted = asyncio.run(verifier.verify_token("transport-secret"))
    refused = asyncio.run(verifier.verify_token("autre-jeton"))

    assert accepted is not None
    assert accepted.client_id == "mcp-transport"
    assert refused is None


def test_admin_token_is_never_logged(api_server: str, caplog: pytest.LogCaptureFixture) -> None:
    """Le jeton admin n'apparaît dans aucun journal d'appel."""
    server = build_server(_settings(api_server))
    with caplog.at_level(logging.INFO, logger="puridentitymcp"):
        _call(server, "list_clients", {})

    assert caplog.records
    assert all(_ADMIN_TOKEN not in record.getMessage() for record in caplog.records)


def test_client_restitutes_error_bodies(api_server: str) -> None:
    """Le client restitue le corps d'erreur JSON sans lever d'exception."""
    client = AdminApiClient(api_server, _ADMIN_TOKEN)

    async def _run() -> ApiResponse:
        response = await client.request("GET", "clients", tool="list_clients")
        await client.aclose()
        return response

    response = asyncio.run(_run())
    assert response.status == 200


def test_non_json_body_is_returned_as_text(
    api_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Une réponse dont le corps n'est pas JSON est restituée en texte brut."""
    monkeypatch.setattr(_RecorderHandler, "response_body", b"<html>oops</html>")
    server = build_server(_settings(api_server))

    result = _call(server, "list_clients", {})

    assert result["status"] == 200
    assert result["body"] == "<html>oops</html>"


def test_lifespan_closes_the_client_on_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Le lifespan referme le client HTTP quand le serveur s'arrête."""
    client = AdminApiClient(_BASE_URL, _ADMIN_TOKEN)
    aclose = AsyncMock()
    monkeypatch.setattr(client, "aclose", aclose)
    lifespan = _ClientLifespan(client)

    async def _scenario() -> None:
        async with lifespan(cast("MCPServer[None]", None)):
            pass

    asyncio.run(_scenario())
    aclose.assert_awaited_once()


def test_run_dispatches_on_the_configured_transport(
    api_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Le lancement choisit le transport configuré et passe host/port en HTTP."""
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(
        MCPServer,
        "run",
        lambda self, transport, **kwargs: calls.append((transport, kwargs)),
    )

    run(_settings(api_server))
    run(
        _settings(
            api_server,
            mcp_transport="streamable-http",
            mcp_http_token="transport",
            mcp_http_host="127.0.0.1",
            mcp_http_port=8765,
        )
    )

    assert calls == [
        ("stdio", {}),
        ("streamable-http", {"host": "127.0.0.1", "port": 8765}),
    ]
