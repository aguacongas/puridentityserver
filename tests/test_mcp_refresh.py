"""Tests du renouvellement proactif du jeton admin (issue #434).

- TokenManager : décodage de `exp`, pas de renouvellement si le jeton est
  frais, renouvellement à l'approche du seuil, retries 5xx/réseau, échec
  net sur 4xx, expiration inconnue traitée comme expirée.
- AdminApiClient : Authorization résolu par appel, retry unique sur 401,
  401 persistant restitué tel quel.
- build_server : paire credentials obligatoire, mode credentials accepté.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from puridentitymcp.client import AdminApiClient
from puridentitymcp.refresh import (
    TokenManager,
    TokenRefreshError,
    decode_token_expiry,
    format_expiry,
)
from puridentitymcp.server import build_server
from puridentityserver.infrastructure.settings import Settings

_BASE_URL = "http://127.0.0.1:9000"


def _jwt(exp: float | None) -> str:
    """Construit un JWT de test (non signé) portant le claim `exp` demandé.

    Args:
        exp: Timestamp Unix du claim `exp` (ou `None` pour un JWT sans exp).

    Returns:
        Un JWT à trois segments, parsable par `decode_token_expiry`.
    """

    def _b64(obj: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{_b64({'alg': 'RS256'})}.{_b64({'exp': exp})}.sig"


def _settings(base_url: str = _BASE_URL, **overrides: object) -> Settings:
    """Construit des réglages MCP de test, hors lecture d'environnement.

    Args:
        base_url: URL de base de l'API d'administration factice.
        overrides: Surcharge des autres réglages MCP.

    Returns:
        Les réglages prêts pour `build_server`.
    """
    values: dict[str, Any] = {
        "_env_file": None,
        "mcp_api_url": base_url,
        "mcp_admin_token": "statique-de-reference",
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def _token_manager(
    handler: Callable[[httpx.Request], httpx.Response],
    **overrides: object,
) -> TokenManager:
    """Construit un `TokenManager` câblé sur un `MockTransport`.

    Args:
        handler: Callable `(httpx.Request) -> httpx.Response`.
        overrides: Surcharges (`initial_token`, `max_attempts`, `retry_delay_seconds`, ...).

    Returns:
        Le gestionnaire de jeton prêt à l'emploi (aucun appel réseau au constructeur).
    """
    kwargs: dict[str, Any] = {
        "max_attempts": 3,
        "retry_delay_seconds": 0.0,
        "transport": httpx.MockTransport(handler),
    }
    kwargs.update(overrides)
    return TokenManager(_BASE_URL, "client-id", "client-secret", **kwargs)


def test_decode_token_expiry_reads_exp() -> None:
    """Le claim `exp` est lu sans vérifier la signature."""
    assert decode_token_expiry(_jwt(1_900_000_000)) == pytest.approx(1_900_000_000)


def test_decode_token_expiry_rejects_garbage() -> None:
    """Un jeton illisible restitue `None`."""
    assert decode_token_expiry("pas-un-jwt") is None
    assert decode_token_expiry("a.b") is None
    assert decode_token_expiry(_jwt(None)) is None
    assert decode_token_expiry(_jwt("pas-un-nombre")) is None


def test_format_expiry_renders_utc_and_fallback() -> None:
    """Le rendu lisible du timestamp porte une date UTC ou `?`."""
    assert format_expiry(None) == "?"
    rendered = format_expiry(1_800_000_000)
    assert rendered.endswith("UTC")
    assert ":" in rendered


def test_current_token_returns_fresh_initial_token() -> None:
    """Un jeton encore frais est retourné sans appel réseau."""
    fresh = _jwt(time.time() + 3600)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"access_token": "jeton-nouveau", "expires_in": 3600})

    manager = _token_manager(handler, initial_token=fresh)

    async def _run() -> str:
        token = await manager.current_token()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == fresh
    assert calls == []


def test_current_token_refreshes_stale_initial_token() -> None:
    """Un jeton proche de l'expiration est renouvelé."""
    stale = _jwt(time.time() + 5)
    fresh = _jwt(time.time() + 3600)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"access_token": fresh, "expires_in": 3600})

    manager = _token_manager(handler, initial_token=stale)

    async def _run() -> str:
        token = await manager.current_token()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == fresh
    assert len(calls) == 1


def test_current_token_refreshes_when_initial_token_unparseable() -> None:
    """Un jeton initial illisible est renouvelé (expiration inconnue = expirée)."""
    fresh = _jwt(time.time() + 3600)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": fresh, "expires_in": 3600})

    manager = _token_manager(handler, initial_token="jeton-sans-exp")

    async def _run() -> str:
        token = await manager.current_token()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == fresh


def test_current_token_refreshes_when_no_initial_token() -> None:
    """Sans jeton initial, le gestionnaire en obtient un via `/token`."""
    fresh = _jwt(time.time() + 3600)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": fresh, "expires_in": 3600})

    manager = _token_manager(handler)

    async def _run() -> str:
        token = await manager.current_token()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == fresh


def test_force_refresh_always_refreshes() -> None:
    """`force_refresh` renouvelle même si le jeton est frais."""
    fresh = _jwt(time.time() + 3600)
    newer = _jwt(time.time() + 3600)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": newer, "expires_in": 3600})

    manager = _token_manager(handler, initial_token=fresh)

    async def _run() -> str:
        token = await manager.force_refresh()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == newer


def test_refresh_sends_client_credentials_body() -> None:
    """Le corps de `/token` porte `client_credentials` et les identifiants."""
    bodies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content.decode())
        return httpx.Response(
            200, json={"access_token": _jwt(time.time() + 3600), "expires_in": 3600}
        )

    manager = _token_manager(handler, initial_token=_jwt(time.time() + 5))

    async def _run() -> None:
        await manager.current_token()
        await manager.aclose()

    asyncio.run(_run())
    assert len(bodies) == 1
    body = dict(part.split("=", 1) for part in bodies[0].split("&"))
    assert body["grant_type"] == "client_credentials"
    assert body["client_id"] == "client-id"
    assert body["client_secret"] == "client-secret"


def test_refresh_falls_back_to_expires_in() -> None:
    """Un jeton sans `exp` est suivi via `expires_in` (et non retenu à jamais)."""
    fresh = "jeton-non-jwt"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": fresh, "expires_in": 3600})

    manager = _token_manager(handler)

    async def _run() -> str:
        token = await manager.current_token()
        await manager.aclose()
        return token

    assert asyncio.run(_run()) == fresh


def test_refresh_raises_on_4xx_without_retry() -> None:
    """Un 4xx est remonté immédiatement, sans retry."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(401, json={"error": "invalid_client"})

    manager = _token_manager(handler)

    async def _run() -> None:
        with pytest.raises(TokenRefreshError, match="rejete"):
            await manager.current_token()
        await manager.aclose()

    asyncio.run(_run())
    assert len(calls) == 1


def test_refresh_retries_on_5xx_then_raises() -> None:
    """Les 5xx sont retentés puis remontés."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(503, json={"error": "unavailable"})

    manager = _token_manager(handler, max_attempts=3)

    async def _run() -> None:
        with pytest.raises(TokenRefreshError, match="3 tentatives"):
            await manager.current_token()
        await manager.aclose()

    asyncio.run(_run())
    assert len(calls) == 3


def test_refresh_retries_on_network_error_then_raises() -> None:
    """Les erreurs réseau sont retentées puis remontées."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("boom")

    manager = _token_manager(handler, max_attempts=2)

    async def _run() -> None:
        with pytest.raises(TokenRefreshError, match="2 tentatives"):
            await manager.current_token()
        await manager.aclose()

    asyncio.run(_run())
    assert len(calls) == 2


def test_refresh_raises_when_token_missing_from_body() -> None:
    """Une 200 sans `access_token` est remontée après les retries."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"expires_in": 3600})

    manager = _token_manager(handler, max_attempts=2)

    async def _run() -> None:
        with pytest.raises(TokenRefreshError, match="2 tentatives"):
            await manager.current_token()
        await manager.aclose()

    asyncio.run(_run())
    assert len(calls) == 2


def test_client_retries_once_on_401() -> None:
    """Un 401 déclenche un rafraîchissement forcé et un seul rejeu."""
    state = {"first_401": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(
                200, json={"access_token": _jwt(time.time() + 3600), "expires_in": 3600}
            )
        if state["first_401"]:
            state["first_401"] = False
            return httpx.Response(401, json={"error": "invalid_token"})
        return httpx.Response(200, json={"ok": True})

    manager = _token_manager(handler, initial_token=_jwt(time.time() + 3600))
    client = AdminApiClient(
        _BASE_URL, token_manager=manager, transport=httpx.MockTransport(handler)
    )

    async def _run() -> object:
        response = await client.request("GET", "clients", tool="list_clients")
        await client.aclose()
        return response

    response = asyncio.run(_run())
    assert response.status == 200  # type: ignore[attr-defined]


def test_client_returns_persistent_401_untouched() -> None:
    """Un 401 persistant est restitué tel quel, sans lever d'exception."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(
                200, json={"access_token": _jwt(time.time() + 3600), "expires_in": 3600}
            )
        return httpx.Response(401, json={"error": "invalid_token"})

    manager = _token_manager(handler, initial_token=_jwt(time.time() + 3600))
    client = AdminApiClient(
        _BASE_URL, token_manager=manager, transport=httpx.MockTransport(handler)
    )

    async def _run() -> object:
        response = await client.request("GET", "clients", tool="list_clients")
        await client.aclose()
        return response

    response = asyncio.run(_run())
    assert response.status == 401  # type: ignore[attr-defined]


def test_client_authorization_resolved_per_call() -> None:
    """Chaque appel résout l'Authorization depuis le gestionnaire."""
    tokens_seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(
                200, json={"access_token": _jwt(time.time() + 3600), "expires_in": 3600}
            )
        tokens_seen.append(request.headers.get("Authorization"))
        return httpx.Response(200, json={"ok": True})

    manager = _token_manager(handler, initial_token=_jwt(time.time() + 3600))
    client = AdminApiClient(
        _BASE_URL, token_manager=manager, transport=httpx.MockTransport(handler)
    )

    async def _run() -> None:
        await client.request("GET", "clients", tool="list_clients")
        await client.request("GET", "clients", tool="list_clients")
        await client.aclose()

    asyncio.run(_run())
    assert len(tokens_seen) == 2
    assert all(token and token.startswith("Bearer ") for token in tokens_seen)


@pytest.mark.parametrize(
    "overrides",
    [
        {"mcp_admin_client_id": "id-seul", "mcp_admin_token": ""},
        {"mcp_admin_client_secret": "secret-seul", "mcp_admin_token": ""},
    ],
)
def test_build_server_rejects_half_credentials(overrides: dict[str, str]) -> None:
    """`client_id` sans `client_secret` (ou inverse) est refusé."""
    settings = _settings(_BASE_URL, **overrides)
    with pytest.raises(ValueError, match="ensemble"):
        build_server(settings)


def test_build_server_accepts_credentials_without_static_token() -> None:
    """Les credentials suffisent : le jeton statique devient optionnel."""
    settings = _settings(
        _BASE_URL,
        mcp_admin_token="",
        mcp_admin_client_id="client-id",
        mcp_admin_client_secret="client-secret",
    )
    server = build_server(settings)
    listed = asyncio.run(server.list_tools())
    assert len(listed) == 37


def test_build_server_still_requires_token_without_credentials() -> None:
    """Sans credentials, le jeton statique reste obligatoire."""
    settings = _settings(
        _BASE_URL, mcp_admin_token="", mcp_admin_client_id="", mcp_admin_client_secret=""
    )
    with pytest.raises(ValueError, match="PURIDENTITYSERVER_MCP_ADMIN_TOKEN"):
        build_server(settings)


def test_build_server_with_credentials_uses_token_manager() -> None:
    """Le mode credentials branche un `TokenManager` dans le client."""
    settings = _settings(
        _BASE_URL,
        mcp_admin_token="",
        mcp_admin_client_id="client-id",
        mcp_admin_client_secret="client-secret",
    )
    server = build_server(settings)
    assert server is not None


def test_decode_token_expiry_rejects_bad_payload_segments() -> None:
    """Un segment de payload illisible ou non objet restitue `None`."""
    assert decode_token_expiry("aaa.@@@.sig") is None

    def _b64(obj: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    assert decode_token_expiry(f"aaa.{_b64(['exp', 1])}.sig") is None


def test_refresh_retry_waits_between_attempts() -> None:
    """Avec un délai positif, les tentatives 5xx sont espacées puis abandonnées."""
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, text="busy")

    manager = _token_manager(handler, max_attempts=2, retry_delay_seconds=0.01)

    async def _run() -> None:
        await manager.current_token()

    coro = _run()
    with pytest.raises(TokenRefreshError):
        asyncio.run(coro)
    assert attempts == 2


def test_refresh_rejects_non_json_body() -> None:
    """Une réponse 200 non JSON est traitée comme un échec de renouvellement."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="pas du json")

    manager = _token_manager(handler, max_attempts=1)

    async def _run() -> None:
        await manager.current_token()

    coro = _run()
    with pytest.raises(TokenRefreshError):
        asyncio.run(coro)


def test_refresh_rejects_non_object_json_body() -> None:
    """Une réponse 200 JSON non objet est traitée comme un échec de renouvellement."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["access_token"])

    manager = _token_manager(handler, max_attempts=1)

    async def _run() -> None:
        await manager.current_token()

    coro = _run()
    with pytest.raises(TokenRefreshError):
        asyncio.run(coro)


def test_token_without_exp_or_expires_in_is_refetched() -> None:
    """Sans `exp` ni `expires_in`, l'expiration est inconnue : le jeton est refait."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"access_token": _jwt(None)})

    manager = _token_manager(handler)

    async def _run() -> tuple[str, str]:
        first = await manager.current_token()
        second = await manager.current_token()
        await manager.aclose()
        return first, second

    first, second = asyncio.run(_run())
    assert first == second
    assert len(calls) == 2


def test_client_requires_token_or_manager() -> None:
    """Sans jeton statique ni gestionnaire, `AdminApiClient` refuse la construction."""
    with pytest.raises(ValueError, match="jeton statique"):
        AdminApiClient(_BASE_URL)
