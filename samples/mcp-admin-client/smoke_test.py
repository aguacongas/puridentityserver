"""Smoke test du sample ``mcp-admin-client`` (serveur MCP, issue #387).

Lance un serveur « protocole + administration » (port 8141) puis enchaîne :

1. obtention d'un jeton admin (``client_credentials``, scope ``admin``) ;
2. démarrage du serveur MCP en transport ``stdio`` et handshake complet
   (``initialize``) : la liste des 37 outils miroir des routes est exposée ;
3. ``create_client`` -> ``201`` (secret émis) puis ``get_client`` -> ``200`` ;
4. ``reset_user_mfa`` sur un compte réel -> ``204``, puis ``delete_client``
   -> ``204`` (nettoyage) ;
5. transport ``streamable-http`` (port 8142) : sans bearer de transport ->
   ``401``, avec le bearer -> handshake et les 37 outils.

Usage (depuis la racine du dépôt) :

    uv run python samples/mcp-admin-client/smoke_test.py
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any

import httpx2
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, REPO_ROOT, run_server, wait_port, watchdog

SERVER_PORT = 8141
MCP_HTTP_PORT = 8142

ADMIN_CLIENT = "admin-app"
ADMIN_SECRET = "admin-demo-secret"
DEMO_CLIENT = "mcp-demo"
DEMO_CLIENT_SECRET = "secret-de-demo-suffisant"

HTTP_TOKEN = "transport-de-reference"
ALICE_EMAIL = "alice@example.com"

_CLIENTS = (
    {
        "client_id": ADMIN_CLIENT,
        "client_secret": ADMIN_SECRET,
        "scopes": "openid admin",
        "grant_types": ["client_credentials"],
        "client_type": "confidential",
    },
)

_API_RESOURCES = ({"name": "management", "display_name": "API de gestion", "scopes": ["admin"]},)

_USERS = {"alice": {"email": ALICE_EMAIL, "password": "password"}}
_USERS_SEED = {"alice": {"roles": ["admin"]}}

_HTTP_TIMEOUT = 10
_DEADLINE = 120
_STEPS = 5


def _mcp_env(**overrides: str) -> dict[str, str]:
    """Environnement du sous-processus MCP : config serveur écartée, réglages MCP posés.

    Args:
        overrides: Variables ``PURIDENTITYSERVER_*`` du serveur MCP.

    Returns:
        L'environnement complet à transmettre au sous-processus.
    """
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("PURIDENTITYSERVER_"):
            env.pop(key)
    env.update(overrides)
    return env


def _structured(result: object) -> dict[str, Any]:
    """Extrait le résultat structuré d'un appel de tool.

    Args:
        result: Résultat renvoyé par ``ClientSession.call_tool``.

    Returns:
        Le dictionnaire ``{"status": ..., "body": ...}`` renvoyé par l'outil.
    """
    content = getattr(result, "structured_content", None)
    assert isinstance(content, dict), result
    return content


@asynccontextmanager
async def _stdio_server(server_url: str, token: str) -> AsyncIterator[ClientSession]:
    """Démarre le serveur MCP en stdio et fournit une session initialisée.

    Args:
        server_url: URL de l'API d'administration à administrer.
        token: Jeton Bearer claim admin transmis aux outils.

    Yields:
        La session MCP prête (``initialize`` effectué).
    """
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "puridentitymcp"],
        cwd=str(REPO_ROOT),
        env=_mcp_env(
            PURIDENTITYSERVER_MCP_API_URL=server_url,
            PURIDENTITYSERVER_MCP_ADMIN_TOKEN=token,
        ),
    )
    async with (
        stdio_client(params, errlog=sys.stderr) as (read, write),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        yield session


@contextmanager
def _http_server(server_url: str, token: str) -> Iterator[str]:
    """Démarre le serveur MCP en transport HTTP et attend son port.

    Args:
        server_url: URL de l'API d'administration à administrer.
        token: Jeton Bearer claim admin transmis aux outils.

    Yields:
        L'URL de l'endpoint MCP (``http://host:port/mcp``).
    """
    proc = subprocess.Popen(
        [sys.executable, "-m", "puridentitymcp"],
        cwd=str(REPO_ROOT),
        env=_mcp_env(
            PURIDENTITYSERVER_MCP_API_URL=server_url,
            PURIDENTITYSERVER_MCP_ADMIN_TOKEN=token,
            PURIDENTITYSERVER_MCP_TRANSPORT="streamable-http",
            PURIDENTITYSERVER_MCP_HTTP_PORT=str(MCP_HTTP_PORT),
            PURIDENTITYSERVER_MCP_HTTP_TOKEN=HTTP_TOKEN,
        ),
    )
    try:
        wait_port(MCP_HTTP_PORT)
        yield f"http://{HOST}:{MCP_HTTP_PORT}/mcp"
    finally:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass


async def _fetch_admin_token(server_url: str) -> str:
    """Obtient le jeton admin ``client_credentials`` (scope ``admin``).

    Args:
        server_url: URL du serveur de démonstration.

    Returns:
        Le jeton d'accès à transmettre au serveur MCP.
    """
    async with httpx2.AsyncClient(timeout=_HTTP_TIMEOUT) as http:
        response = await http.post(
            f"{server_url}/token",
            data={
                "grant_type": "client_credentials",
                "client_id": ADMIN_CLIENT,
                "client_secret": ADMIN_SECRET,
                "scope": "admin",
            },
        )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


async def _run_scenario(server_url: str) -> None:
    """Enchaîne les vérifications sur les deux transports du serveur MCP.

    Args:
        server_url: URL de l'API d'administration de démonstration.
    """
    token = await _fetch_admin_token(server_url)
    print(f"  [1/{_STEPS}] jeton admin obtenu ({len(token)} caractères)")

    async with _stdio_server(server_url, token) as session:
        tools = await session.list_tools()
        names = [tool.name for tool in tools.tools]
        assert len(names) == 37, names
        print(f"  [2/{_STEPS}] transport stdio : handshake OK, {len(names)} outils exposés")

        created = _structured(
            await session.call_tool(
                "create_client",
                {
                    "metadata": {
                        "client_id": DEMO_CLIENT,
                        "client_secret": DEMO_CLIENT_SECRET,
                        "redirect_uris": ["https://app.example/callback"],
                        "grant_types": ["authorization_code"],
                        "client_type": "confidential",
                    }
                },
            )
        )
        assert created["status"] == 201, created
        secret_emitted = "client_secret" in created["body"]
        print(f"  [3/{_STEPS}] create_client -> 201 (secret émis : {secret_emitted})")

        fetched = _structured(await session.call_tool("get_client", {"client_id": DEMO_CLIENT}))
        assert fetched["status"] == 200, fetched
        assert fetched["body"]["client_id"] == DEMO_CLIENT, fetched

        users = _structured(await session.call_tool("list_users", {}))
        assert users["status"] == 200, users
        alice = next(item for item in users["body"]["items"] if item["email"] == ALICE_EMAIL)
        reset = _structured(
            await session.call_tool("reset_user_mfa", {"subject": alice["subject"]})
        )
        assert reset["status"] == 204, reset
        print(f"  [4/{_STEPS}] get_client -> 200, list_users -> 200, reset_user_mfa -> 204")

        deleted = _structured(await session.call_tool("delete_client", {"client_id": DEMO_CLIENT}))
        assert deleted["status"] == 204, deleted

    with _http_server(server_url, token) as mcp_url:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "sans-bearer", "version": "0"},
            },
        }
        async with httpx2.AsyncClient(timeout=_HTTP_TIMEOUT) as http:
            refused = await http.post(
                mcp_url,
                json=payload,
                headers={"Accept": "application/json, text/event-stream"},
            )
            assert refused.status_code == 401, (refused.status_code, refused.text)

        bearer = httpx2.AsyncClient(
            timeout=_HTTP_TIMEOUT,
            headers={"Authorization": f"Bearer {HTTP_TOKEN}"},
        )
        try:
            async with (
                streamable_http_client(mcp_url, http_client=bearer) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                tools = await session.list_tools()
                assert len(tools.tools) == 37, tools
        finally:
            await bearer.aclose()
        print(
            f"  [5/{_STEPS}] transport HTTP : sans bearer -> 401, "
            f"avec bearer -> {len(tools.tools)} outils ; delete_client -> 204"
        )
    print()


def main() -> None:
    """Lance le serveur dédié puis le scénario d'administration par MCP."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            api_resources=_API_RESOURCES,
            users=_USERS,
            users_seed=_USERS_SEED,
            extra_settings={
                "admin_required_claim_values": ["admin"],
                "mfa_enabled": True,
            },
        ) as server_url,
    ):
        print(f"\nScénario serveur MCP (deadline={_DEADLINE}s, {server_url})...")
        asyncio.run(_run_scenario(server_url))
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
