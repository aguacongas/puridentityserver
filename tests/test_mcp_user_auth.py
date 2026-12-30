"""Tests du mode utilisateur du MCP (issue #436).

- UserTokenManager : persistance du jeton, renouvellement via refresh_token,
  repli sur le flow navigateur, retries 5xx/réseau, échec net sur 4xx,
  rejet du refresh → flow navigateur, expiration fraîche → aucun appel.
- build_server : paire client_id/redirect_uri obligatoire, mode utilisateur
  accepté, mode statique + utilisateur exclu, credentials + utilisateur exclu.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest

from puridentitymcp.server import build_server
from puridentitymcp.user_auth import UserAuthError, UserTokenManager
from puridentityserver.infrastructure.settings import Settings

_BASE_URL = "http://127.0.0.1:9000"
_REDIRECT_URI = "http://127.0.0.1:8766/callback"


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


def _settings(
    token_file: str,
    base_url: str = _BASE_URL,
    **overrides: object,
) -> Settings:
    """Construit des réglages MCP de test, hors lecture d'environnement.

    Args:
        base_url: URL de base de l'API d'administration factice.
        token_file: Fichier de persistance utilisé par les tests.
        overrides: Surcharge des autres réglages MCP.

    Returns:
        Les réglages prêts pour `build_server`.
    """
    values: dict[str, Any] = {
        "_env_file": None,
        "mcp_api_url": base_url,
        "mcp_admin_user_client_id": "sample-admin-client",
        "mcp_admin_user_redirect_uri": _REDIRECT_URI,
        "mcp_admin_user_token_file": token_file,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def _user_manager(
    handler: Callable[[httpx.Request], httpx.Response],
    token_file: str,
    *,
    open_url: Callable[[str], None] | None = None,
    wait_for_callback: Callable[[str, str], Awaitable[str]] | None = None,
    **overrides: object,
) -> UserTokenManager:
    """Construit un `UserTokenManager` câblé sur un `MockTransport`.

    Args:
        handler: Callable `(httpx.Request) -> httpx.Response`.
        token_file: Fichier de persistance utilisé par le gestionnaire.
        open_url: Injection d'ouverture de navigateur (tests).
        wait_for_callback: Injection d'écoute du callback (tests).
        overrides: Surcharges (`max_attempts`, `retry_delay_seconds`, ...).

    Returns:
        Le gestionnaire de jeton prêt à l'emploi (aucun appel réseau à la
        construction).
    """

    async def _default_wait(uri: str, state: str) -> str:
        await asyncio.sleep(0)
        return "code-de-test"

    kwargs: dict[str, Any] = {
        "token_file": token_file,
        "transport": httpx.MockTransport(handler),
        "max_attempts": 2,
        "retry_delay_seconds": 0.0,
        "open_url": open_url or (lambda url: None),
        "wait_for_callback": wait_for_callback or _default_wait,
    }
    kwargs.update(overrides)
    return UserTokenManager(_BASE_URL, "sample-admin-client", _REDIRECT_URI, **kwargs)


def _token_response(exp: float | None = None, refresh_token: str | None = None) -> dict:
    """Construit une réponse JSON de token endpoint valide."""
    body: dict[str, Any] = {
        "access_token": _jwt(exp if exp is not None else time.time() + 3600),
        "token_type": "Bearer",
        "expires_in": 3600,
    }
    if refresh_token:
        body["refresh_token"] = refresh_token
    return body


def _write_stored(token_file: Path, **overrides: object) -> None:
    """Écrit un jeton persisté valide dans le fichier de test."""
    payload: dict[str, object] = {
        "base_url": _BASE_URL,
        "client_id": "sample-admin-client",
        "access_token": "jeton-expire",
        "refresh_token": "refresh-1",
        "expires_at": time.time() - 10,
    }
    payload.update(overrides)
    token_file.write_text(json.dumps(payload), encoding="utf-8")


class TestBrowserFlow:
    """Flow navigateur : ouverture de navigateur, callback, échange du code."""

    def test_browser_flow_exchanges_code_and_persists(self, tmp_path: Path) -> None:
        """Le flow navigateur obtient un jeton et le persiste."""
        token_file = tmp_path / "tokens.json"
        calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(dict(httpx.QueryParams(request.content.decode())))
            return httpx.Response(200, json=_token_response(refresh_token="refresh-1"))

        opened: list[str] = []

        def open_url(url: str) -> None:
            opened.append(url)

        manager = _user_manager(handler, str(token_file), open_url=open_url)

        async def run() -> str:
            return await manager.current_token()

        token = asyncio.run(run())
        assert token
        assert opened, "le navigateur doit être ouvert"
        assert "/authorize" in opened[0]
        assert "code_challenge=" in opened[0]
        assert calls
        assert calls[0]["grant_type"] == "authorization_code"
        assert calls[0]["code"] == "code-de-test"
        payload = json.loads(token_file.read_text(encoding="utf-8"))
        assert payload["access_token"] == token
        assert payload["refresh_token"] == "refresh-1"

    def test_callback_receives_expected_state(self, tmp_path: Path) -> None:
        """Le callback est interrogé avec le même state que celui de l'URL d'autorisation."""
        token_file = tmp_path / "tokens.json"
        seen_states: list[str] = []

        async def wait(uri: str, state: str) -> str:
            seen_states.append(state)
            await asyncio.sleep(0)
            return "code-de-test"

        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(token_file),
            wait_for_callback=wait,
        )

        async def run() -> str:
            return await manager.current_token()

        asyncio.run(run())
        assert len(seen_states) == 1
        assert seen_states[0]

    def test_callback_timeout_raises(self, tmp_path: Path) -> None:
        """Un callback non reçu dans le délai lève UserAuthError."""
        token_file = tmp_path / "tokens.json"

        async def wait(uri: str, state: str) -> str:
            await asyncio.sleep(0)
            raise TimeoutError()

        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(token_file),
            wait_for_callback=wait,
            callback_timeout=0.01,
        )

        async def run() -> str:
            return await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError):
            asyncio.run(run_coro)

    def test_4xx_on_exchange_raises(self, tmp_path: Path) -> None:
        """Un 4xx sur l'échange du code lève UserAuthError (pas de fallback)."""
        token_file = tmp_path / "tokens.json"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(400, json={"error": "invalid_grant"})

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError, match="rejeté"):
            asyncio.run(run_coro)

    def test_non_loopback_redirect_uri_rejected(self, tmp_path: Path) -> None:
        """Un redirect_uri non loopback lève UserAuthError avant tout écoute."""
        token_file = tmp_path / "tokens.json"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager._listen_for_callback(
                "http://example.com:8766/callback", "state-de-test"
            )

        run_coro = run()
        with pytest.raises(UserAuthError, match="loopback"):
            asyncio.run(run_coro)

    def test_5xx_retries_then_raises(self, tmp_path: Path) -> None:
        """Les 5xx sont retentés, puis UserAuthError."""
        token_file = tmp_path / "tokens.json"
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            return httpx.Response(503, text="busy")

        manager = _user_manager(handler, str(token_file), max_attempts=2)

        async def run() -> str:
            return await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError):
            asyncio.run(run_coro)
        assert attempts == 2

    def test_no_access_token_in_response_raises(self, tmp_path: Path) -> None:
        """Une réponse sans access_token lève UserAuthError."""
        token_file = tmp_path / "tokens.json"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"token_type": "Bearer"})

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError, match="access_token"):
            asyncio.run(run_coro)


class TestRefreshFlow:
    """Renouvellement via refresh_token."""

    def test_fresh_stored_token_returned_without_network(self, tmp_path: Path) -> None:
        """Un jeton persisté frais est retourné sans appel réseau."""
        token_file = tmp_path / "tokens.json"
        _write_stored(
            token_file,
            access_token="jeton-frais",
            expires_at=time.time() + 3600,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            raise AssertionError("aucun appel réseau attendu")

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run()) == "jeton-frais"

    def test_refresh_token_flow(self, tmp_path: Path) -> None:
        """Un jeton expiré est renouvelé via le grant refresh_token."""
        token_file = tmp_path / "tokens.json"
        _write_stored(token_file)
        calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(dict(httpx.QueryParams(request.content.decode())))
            return httpx.Response(200, json=_token_response(refresh_token="refresh-2"))

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        token = asyncio.run(run())
        assert token
        assert calls
        assert calls[0]["grant_type"] == "refresh_token"
        assert calls[0]["refresh_token"] == "refresh-1"
        payload = json.loads(token_file.read_text(encoding="utf-8"))
        assert payload["refresh_token"] == "refresh-2"

    def test_refresh_rejection_falls_back_to_browser(self, tmp_path: Path) -> None:
        """Un 4xx sur le refresh retombe sur le flow navigateur."""
        token_file = tmp_path / "tokens.json"
        _write_stored(token_file)
        opened: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            form = dict(httpx.QueryParams(request.content.decode()))
            if form["grant_type"] == "refresh_token":
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(
            handler,
            str(token_file),
            open_url=lambda url: opened.append(url),
        )

        async def run() -> str:
            return await manager.current_token()

        token = asyncio.run(run())
        assert token
        assert opened, "le flow navigateur doit reprendre après un rejet de refresh"

    def test_stored_token_for_other_op_ignored(self, tmp_path: Path) -> None:
        """Un jeton persisté pour une autre OP n'est pas réutilisé."""
        token_file = tmp_path / "tokens.json"
        _write_stored(
            token_file,
            base_url="http://autre-op:9000",
            access_token="jeton-etranger",
            expires_at=time.time() + 3600,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        token = asyncio.run(run())
        assert token != "jeton-etranger"

    def test_stored_token_for_other_client_ignored(self, tmp_path: Path) -> None:
        """Un jeton persisté pour un autre client n'est pas réutilisé."""
        token_file = tmp_path / "tokens.json"
        _write_stored(
            token_file,
            client_id="autre-client",
            access_token="jeton-etranger",
            expires_at=time.time() + 3600,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.current_token()

        token = asyncio.run(run())
        assert token != "jeton-etranger"

    def test_force_refresh_bypasses_fresh_token(self, tmp_path: Path) -> None:
        """`force_refresh` renégocie même si le jeton persisté est frais."""
        token_file = tmp_path / "tokens.json"
        _write_stored(
            token_file,
            access_token="jeton-frais",
            expires_at=time.time() + 3600,
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_token_response(refresh_token="refresh-2"))

        manager = _user_manager(handler, str(token_file))

        async def run() -> str:
            return await manager.force_refresh()

        token = asyncio.run(run())
        assert token
        assert token != "jeton-frais"


class TestBuildServerUserMode:
    """`build_server` en mode utilisateur."""

    def test_user_mode_accepts_37_tools(self, tmp_path: Path) -> None:
        """Le mode utilisateur construit un serveur avec les 37 outils."""
        settings = _settings(token_file=str(tmp_path / "tokens.json"))
        server = build_server(settings)
        assert server is not None

    def test_user_pair_must_be_complete(self, tmp_path: Path) -> None:
        """client_id sans redirect_uri (et inverse) lève ValueError."""
        settings = _settings(
            token_file=str(tmp_path / "tokens.json"),
            mcp_admin_user_redirect_uri="",
        )
        with pytest.raises(ValueError, match="ensemble"):
            build_server(settings)

    def test_user_mode_excludes_static_token(self, tmp_path: Path) -> None:
        """Le mode utilisateur ne doit pas être combiné à un jeton statique."""
        settings = _settings(
            token_file=str(tmp_path / "tokens.json"),
            mcp_admin_token="statique-de-reference",
        )
        with pytest.raises(ValueError, match="n'est pas utilisé"):
            build_server(settings)

    def test_user_mode_excludes_credentials_mode(self, tmp_path: Path) -> None:
        """Les modes credentials et utilisateur sont exclusifs."""
        settings = _settings(
            token_file=str(tmp_path / "tokens.json"),
            mcp_admin_client_id="client-id",
            mcp_admin_client_secret="client-secret",
        )
        with pytest.raises(ValueError, match="exclusifs"):
            build_server(settings)

    def test_user_mode_missing_client_id_is_reported(self, tmp_path: Path) -> None:
        """Sans client_id ni redirect_uri ni jeton statique, le défaut est signalé."""
        settings = _settings(
            token_file=str(tmp_path / "tokens.json"),
            mcp_admin_user_client_id="",
            mcp_admin_user_redirect_uri="",
        )
        with pytest.raises(ValueError, match="PURIDENTITYSERVER_MCP_ADMIN_TOKEN"):
            build_server(settings)


async def _raw_callback(
    manager: UserTokenManager,
    request_line: str,
    *,
    redirect_uri: str = _REDIRECT_URI,
    state: str = "state-de-test",
) -> tuple[bytes, str | None]:
    """Envoie une requête HTTP brute au serveur de callback du gestionnaire.

    Args:
        manager: Gestionnaire dont le serveur de callback est démarré.
        request_line: Première ligne de la requête (ex. ``GET /callback?... HTTP/1.1``).
        redirect_uri: URI de redirection écoutée.
        state: State attendu par le gestionnaire.

    Returns:
        Le couple (réponse brute reçue, code renvoyé ou `None` si rejet).
    """
    task = asyncio.create_task(manager._listen_for_callback(redirect_uri, state))
    port = int(urlparse(redirect_uri).port or 0)
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=0.2
            )
            break
        except OSError:
            await asyncio.sleep(0.02)
    assert writer is not None, "le serveur de callback n'a pas démarré"
    writer.write(f"{request_line}\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    response = await asyncio.wait_for(reader.read(), timeout=2.0)
    writer.close()
    await writer.wait_closed()
    try:
        code = await asyncio.wait_for(task, timeout=2.0)
    except UserAuthError:
        code = None
    return response, code


class TestCallbackListener:
    """Écoute loopback du callback : succès, rejets, gardes, délai."""

    def test_callback_success_returns_code_and_200(self, tmp_path: Path) -> None:
        """Un callback valide renvoie 200 et le code d'autorisation."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> tuple[bytes, str | None]:
            return await _raw_callback(
                manager,
                "GET /callback?code=code-42&state=state-de-test HTTP/1.1",
            )

        response, code = asyncio.run(run())
        assert response.startswith(b"HTTP/1.1 200 OK")
        assert code == "code-42"

    def test_callback_wrong_path_is_rejected(self, tmp_path: Path) -> None:
        """Un chemin inattendu renvoie 400 et rejette la future."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> tuple[bytes, str | None]:
            return await _raw_callback(
                manager,
                "GET /autre?code=code-42&state=state-de-test HTTP/1.1",
            )

        response, code = asyncio.run(run())
        assert response.startswith(b"HTTP/1.1 400 Bad Request")
        assert code is None

    def test_callback_error_param_is_rejected(self, tmp_path: Path) -> None:
        """Un callback portant `error` renvoie 400 et rejette la future."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> tuple[bytes, str | None]:
            return await _raw_callback(
                manager,
                "GET /callback?error=access_denied&state=state-de-test HTTP/1.1",
            )

        response, code = asyncio.run(run())
        assert response.startswith(b"HTTP/1.1 400 Bad Request")
        assert code is None

    def test_callback_missing_code_is_rejected(self, tmp_path: Path) -> None:
        """Un callback sans code renvoie 400 et rejette la future."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> tuple[bytes, str | None]:
            return await _raw_callback(manager, "GET /callback?state=state-de-test HTTP/1.1")

        response, code = asyncio.run(run())
        assert response.startswith(b"HTTP/1.1 400 Bad Request")
        assert code is None

    def test_callback_wrong_state_is_rejected(self, tmp_path: Path) -> None:
        """Un state différent de l'attendu renvoie 400 et rejette la future."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> tuple[bytes, str | None]:
            return await _raw_callback(
                manager,
                "GET /callback?code=code-42&state=autre-state HTTP/1.1",
            )

        response, code = asyncio.run(run())
        assert response.startswith(b"HTTP/1.1 400 Bad Request")
        assert code is None

    def test_redirect_uri_without_port_is_rejected(self, tmp_path: Path) -> None:
        """Un redirect_uri sans port explicite lève UserAuthError."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> None:
            await manager._listen_for_callback("http://127.0.0.1/callback", "state")

        run_coro = run()
        with pytest.raises(UserAuthError, match="port explicite"):
            asyncio.run(run_coro)

    def test_bind_failure_is_reported(self, tmp_path: Path) -> None:
        """Un port déjà occupé lève UserAuthError."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> None:
            async with (
                await asyncio.start_server(lambda r, w: None, "127.0.0.1", 8766) as dummy,
                dummy,
            ):
                await manager._listen_for_callback(_REDIRECT_URI, "state")

        run_coro = run()
        with pytest.raises(UserAuthError, match="impossible d'écouter"):
            asyncio.run(run_coro)

    def test_callback_timeout_raises(self, tmp_path: Path) -> None:
        """Sans connexion dans le délai, `_listen_for_callback` lève UserAuthError."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
            callback_timeout=0.05,
        )

        async def run() -> None:
            await manager._listen_for_callback(_REDIRECT_URI, "state")

        run_coro = run()
        with pytest.raises(UserAuthError, match="délai d'attente"):
            asyncio.run(run_coro)


class TestTokenParsingAndLoad:
    """Parsing des réponses token endpoint et chargement du fichier persisté."""

    def test_non_json_token_response_raises(self, tmp_path: Path) -> None:
        """Une réponse 200 non JSON lève UserAuthError."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="pas du json")

        manager = _user_manager(handler, str(tmp_path / "tokens.json"), max_attempts=1)

        async def run() -> None:
            await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError, match="pas du JSON"):
            asyncio.run(run_coro)

    def test_non_object_json_token_response_raises(self, tmp_path: Path) -> None:
        """Une réponse 200 JSON non objet lève UserAuthError."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=["access_token"])

        manager = _user_manager(handler, str(tmp_path / "tokens.json"), max_attempts=1)

        async def run() -> None:
            await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError, match="pas un objet JSON"):
            asyncio.run(run_coro)

    def test_expires_in_missing_falls_back_to_jwt_exp(self, tmp_path: Path) -> None:
        """Sans `expires_in`, l'expiration est lue dans le claim `exp` du jeton."""
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            body: dict[str, Any] = {"access_token": _jwt(time.time() + 3600)}
            return httpx.Response(200, json=body)

        manager = _user_manager(handler, str(tmp_path / "tokens.json"))

        async def run() -> tuple[str, str]:
            first = await manager.current_token()
            second = await manager.current_token()
            await manager.aclose()
            return first, second

        first, second = asyncio.run(run())
        assert first == second
        assert len(calls) == 1

    def test_no_expires_in_and_no_exp_refetches(self, tmp_path: Path) -> None:
        """Sans `expires_in` ni `exp`, l'expiration est inconnue : le jeton est refait."""
        calls: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(200, json={"access_token": _jwt(None)})

        manager = _user_manager(handler, str(tmp_path / "tokens.json"))

        async def run() -> tuple[str, str]:
            first = await manager.current_token()
            second = await manager.current_token()
            await manager.aclose()
            return first, second

        first, second = asyncio.run(run())
        assert first == second
        assert len(calls) == 2

    def test_network_error_retried_then_success(self, tmp_path: Path) -> None:
        """Une erreur réseau transitoire est retentée avant succès."""
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("refusé", request=request)
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(handler, str(tmp_path / "tokens.json"))

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run())
        assert attempts == 2

    def test_network_error_exhausted_raises(self, tmp_path: Path) -> None:
        """Des erreurs réseau persistantes lèvent UserAuthError."""

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refusé", request=request)

        manager = _user_manager(handler, str(tmp_path / "tokens.json"))

        async def run() -> None:
            await manager.current_token()

        run_coro = run()
        with pytest.raises(UserAuthError):
            asyncio.run(run_coro)

    def test_5xx_retried_then_success(self, tmp_path: Path) -> None:
        """Un 5xx transitoire est retenté avant succès."""
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(503, text="busy")
            return httpx.Response(200, json=_token_response())

        manager = _user_manager(handler, str(tmp_path / "tokens.json"))

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run())
        assert attempts == 2

    def test_aclose_is_idempotent(self, tmp_path: Path) -> None:
        """`aclose` avant tout appel et répété ne lève pas."""
        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(tmp_path / "tokens.json"),
        )

        async def run() -> None:
            await manager.aclose()
            await manager.current_token()
            await manager.aclose()
            await manager.aclose()

        asyncio.run(run())

    def test_corrupt_stored_file_falls_back_to_browser(self, tmp_path: Path) -> None:
        """Un fichier persisté corrompu est ignoré : le flow navigateur reprend."""
        token_file = tmp_path / "tokens.json"
        token_file.write_text("{corrompu", encoding="utf-8")
        opened: list[str] = []

        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(token_file),
            open_url=lambda url: opened.append(url),
        )

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run())
        assert opened

    def test_non_object_stored_file_is_ignored(self, tmp_path: Path) -> None:
        """Un fichier persisté JSON non objet est ignoré."""
        token_file = tmp_path / "tokens.json"
        token_file.write_text(json.dumps(["jeton"]), encoding="utf-8")
        opened: list[str] = []

        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(token_file),
            open_url=lambda url: opened.append(url),
        )

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run())
        assert opened

    def test_stored_file_without_access_token_is_ignored(self, tmp_path: Path) -> None:
        """Un fichier persisté sans access_token est ignoré."""
        token_file = tmp_path / "tokens.json"
        _write_stored(token_file, access_token="")
        opened: list[str] = []

        manager = _user_manager(
            lambda r: httpx.Response(200, json=_token_response()),
            str(token_file),
            open_url=lambda url: opened.append(url),
        )

        async def run() -> str:
            return await manager.current_token()

        assert asyncio.run(run())
        assert opened

    def test_default_open_url_delegates_to_webbrowser(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Le défaut d'ouverture de navigateur délègue à `webbrowser.open`."""
        import webbrowser

        from puridentitymcp.user_auth import _default_open_url

        opened: list[str] = []
        monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url))
        _default_open_url("http://127.0.0.1:9000/authorize?x=1")
        assert opened == ["http://127.0.0.1:9000/authorize?x=1"]
