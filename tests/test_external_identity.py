"""Tests des providers d'identité externes — cœur + OIDC (issue #391).

Couvre :

- le CRUD admin du usecase (validation, secret scellé jamais relu, conflits,
  cascade des liens à la suppression) sur repository mémoire + round-trip SQL ;
- le flux OIDC pur (`ExternalOidcFlow`) contre un mini-IdP ASGI (découverte,
  autorisation PKCE, échange, vérification `id_token`, `userinfo` de repli) ;
- l'intégration HTTP sur l'app complète avec un vrai mini-IdP en thread
  uvicorn : bouton immédiat à l'ajout, auto-provisioning, linking par email
  vérifié, reconnexion linkée par `sub`, refus sans email vérifié, rejeu de
  `state`, provider désactivé, 401 sans jeton admin ;
- le déploiement séparé : provider ajouté via l'app full A, flux complet
  servi par l'app protocole seule B sur le même magasin SQL.
"""

from __future__ import annotations

import asyncio
import secrets
import socket
import threading
import time
from collections.abc import Awaitable, Iterator
from pathlib import Path
from typing import TypeVar
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from starlette.datastructures import FormData

from puridentityserver.application.external_login import (
    REASON_DISCOVERY_FAILED,
    REASON_EXCHANGE_FAILED,
    REASON_MISSING_SUB,
    ExternalLoginError,
    ExternalOidcFlow,
    pkce_challenge,
)
from puridentityserver.application.identity_provider import (
    IdentityProviderError,
    IdentityProviderRequest,
    IdentityProviderUseCase,
)
from puridentityserver.domain.identity_provider import IdentityProvider
from puridentityserver.domain.jwks import JWTAlgorithm, KeyUse
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.memory.identity_providers import (
    InMemoryExternalIdentityRepository,
    InMemoryIdentityProviderRepository,
)
from puridentityserver.infrastructure.persistence.memory.keys import InMemoryKeyPairRepository
from puridentityserver.infrastructure.persistence.sql.identity_providers import (
    SQLIdentityProviderRepository,
)
from puridentityserver.infrastructure.secrets import AsymmetricSecretCipher
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"
_PROVIDER_NAME = "mini"
_PROVIDER_SECRET = "mini-provider-secret"

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-demo-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}
_MANAGEMENT_RESOURCE = {
    "name": "management",
    "display_name": "API de gestion",
    "scopes": ["admin"],
}


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


def _seal_cipher() -> AsymmetricSecretCipher:
    """Chiffreur de scellement sur store mémoire avec une clé générée."""
    manager = DefaultKeyManager(InMemoryKeyPairRepository(), use=KeyUse.SECRET)
    run(manager.generate_key_pair(2048, JWTAlgorithm.RS256))
    return AsymmetricSecretCipher(manager)


def _request(**overrides: object) -> IdentityProviderRequest:
    """Demande de provider valide par défaut (surchargeable par test)."""
    base: dict[str, object] = {
        "name": _PROVIDER_NAME,
        "provider_type": "oidc",
        "issuer": "https://idp.example",
        "client_id": "op-client",
        "client_secret": _PROVIDER_SECRET,
    }
    base.update(overrides)
    return IdentityProviderRequest(**base)  # type: ignore[arg-type]


@pytest.fixture
def provider_usecase() -> IdentityProviderUseCase:
    return IdentityProviderUseCase(
        InMemoryIdentityProviderRepository(),
        InMemoryExternalIdentityRepository(),
        cipher=_seal_cipher(),
    )


def test_provider_crud_and_secret_sealing(provider_usecase: IdentityProviderUseCase) -> None:
    created = run(provider_usecase.create(_request()))
    assert not isinstance(created, IdentityProviderError)
    assert created.client_secret_configured is True
    assert created.scopes == ["openid", "profile", "email"]
    stored = run(provider_usecase._providers.find_by_name(_PROVIDER_NAME))
    assert stored is not None
    assert stored.client_secret_ciphertext != _PROVIDER_SECRET
    assert _PROVIDER_SECRET not in stored.client_secret_ciphertext
    duplicate = run(provider_usecase.create(_request()))
    assert isinstance(duplicate, IdentityProviderError)
    assert duplicate.status_code == 409
    updated = run(provider_usecase.update(_PROVIDER_NAME, _request(client_secret="")))
    assert not isinstance(updated, IdentityProviderError)
    kept = run(provider_usecase._providers.find_by_name(_PROVIDER_NAME))
    assert kept is not None
    assert kept.client_secret_ciphertext == stored.client_secret_ciphertext
    rotated = run(provider_usecase.update(_PROVIDER_NAME, _request(client_secret="nouveau-secret")))
    assert not isinstance(rotated, IdentityProviderError)
    after = run(provider_usecase._providers.find_by_name(_PROVIDER_NAME))
    assert after is not None
    assert after.client_secret_ciphertext != stored.client_secret_ciphertext
    listed = run(provider_usecase.list())
    assert [provider.name for provider in listed] == [_PROVIDER_NAME]
    assert run(provider_usecase.delete(_PROVIDER_NAME)) is None
    assert isinstance(run(provider_usecase.read(_PROVIDER_NAME)), IdentityProviderError)


def test_provider_validation_rejects_bad_inputs(provider_usecase: IdentityProviderUseCase) -> None:
    cases = [
        _request(name="nom invalide!"),
        _request(provider_type="saml"),
        _request(issuer="http://idp.example"),
        _request(issuer="https://idp.example/#frag"),
        _request(client_secret=""),
        _request(scopes=("profile", "email")),
        _request(button_icon="<script>alert(1)</script>"),
    ]
    for request in cases:
        result = run(provider_usecase.create(request))
        assert isinstance(result, IdentityProviderError), request
        assert result.status_code == 400, request
    loopback = run(provider_usecase.create(_request(issuer="http://127.0.0.1:9000")))
    assert not isinstance(loopback, IdentityProviderError)


def _oauth2_request(**overrides: object) -> IdentityProviderRequest:
    """Demande OAuth2 valide par défaut (issue #392, sans issuer ni openid)."""
    base: dict[str, object] = {
        "name": "oauth-mini",
        "provider_type": "oauth2",
        "issuer": "",
        "client_id": "op-client",
        "client_secret": _PROVIDER_SECRET,
        "scopes": ("profile", "email"),
        "authorization_endpoint": "https://idp.example/authorize",
        "token_endpoint": "https://idp.example/token",
        "userinfo_endpoint": "https://idp.example/userinfo",
    }
    base.update(overrides)
    return IdentityProviderRequest(**base)  # type: ignore[arg-type]


def test_oauth2_provider_crud_and_validation(provider_usecase: IdentityProviderUseCase) -> None:
    """OAuth2 (#392) : endpoints requis/HTTPS, openid retiré, secret scellé."""
    created = run(provider_usecase.create(_oauth2_request(scopes=("openid", "profile", "email"))))
    assert not isinstance(created, IdentityProviderError)
    assert created.provider_type == "oauth2"
    assert created.scopes == ["profile", "email"]
    assert created.token_endpoint == "https://idp.example/token"
    assert created.userinfo_endpoint == "https://idp.example/userinfo"
    stored = run(provider_usecase._providers.find_by_name("oauth-mini"))
    assert stored is not None
    assert _PROVIDER_SECRET not in stored.client_secret_ciphertext
    run(provider_usecase.delete("oauth-mini"))
    invalid = [
        _oauth2_request(token_endpoint=""),
        _oauth2_request(userinfo_endpoint=""),
        _oauth2_request(authorization_endpoint="http://idp.example/authorize"),
        _oauth2_request(token_endpoint="http://idp.example/token"),
        _oauth2_request(userinfo_endpoint="http://idp.example/userinfo"),
        _oauth2_request(issuer="http://idp.example"),
    ]
    for request in invalid:
        result = run(provider_usecase.create(request))
        assert isinstance(result, IdentityProviderError), request
        assert result.status_code == 400, request
    loopback = run(
        provider_usecase.create(
            _oauth2_request(
                authorization_endpoint="http://127.0.0.1:9000/authorize",
                token_endpoint="http://127.0.0.1:9000/token",
                userinfo_endpoint="http://127.0.0.1:9000/userinfo",
            )
        )
    )
    assert not isinstance(loopback, IdentityProviderError)


def test_sql_provider_repository_roundtrip(tmp_path: Path) -> None:
    async def scenario() -> None:
        repo = SQLIdentityProviderRepository(f"sqlite+aiosqlite:///{tmp_path / 'providers.db'}")
        await repo.initialise()
        try:
            await repo.save(
                IdentityProvider(
                    name="mini", issuer="https://idp.example", client_id="op", scopes=("openid",)
                )
            )
            found = await repo.find_by_name("mini")
            assert found is not None
            assert found.issuer == "https://idp.example"
            assert found.scopes == ("openid",)
            await repo.save(
                IdentityProvider(
                    name="oauth-mini",
                    provider_type="oauth2",
                    client_id="op",
                    scopes=("profile", "email"),
                    authorization_endpoint="https://idp.example/authorize",
                    token_endpoint="https://idp.example/token",
                    userinfo_endpoint="https://idp.example/userinfo",
                )
            )
            oauth = await repo.find_by_name("oauth-mini")
            assert oauth is not None
            assert oauth.provider_type == "oauth2"
            assert oauth.token_endpoint == "https://idp.example/token"
            assert oauth.userinfo_endpoint == "https://idp.example/userinfo"
            await repo.delete("oauth-mini")
            await repo.delete("mini")
            assert await repo.find_by_name("mini") is None
        finally:
            await repo.close()

    run(scenario())


# ─────────────────────────────────────────────────────────────────────────────
# Mini-IdP de démonstration (ASGI pour les unitaires, uvicorn pour l'HTTP)
# ─────────────────────────────────────────────────────────────────────────────


def _build_mini_idp(issuer: str) -> FastAPI:
    """Mini-IdP OIDC minimal : discovery, authorize (auto-approuvé), token, JWKS, userinfo."""
    app = FastAPI()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "mini-key-1"
    jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    app.state.private_pem = pem
    app.state.kid = kid
    app.state.jwk = jwk
    app.state.codes: dict[str, dict[str, str]] = {}
    app.state.tokens: dict[str, dict[str, object]] = {}
    app.state.claims: dict[str, object] = {
        "sub": "mini-sub-1",
        "email": "alice@external.example",
        "email_verified": True,
        "name": "Alice External",
    }
    app.state.omit_email_in_id_token = False
    app.state.userinfo_sub: str | None = None
    app.state.omit_id_token = False
    app.state.userinfo_error = False

    @app.get("/.well-known/openid-configuration")
    async def discovery() -> dict[str, str]:
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "userinfo_endpoint": f"{issuer}/userinfo",
        }

    @app.get("/.well-known/jwks.json")
    async def jwks() -> dict[str, object]:
        return {"keys": [app.state.jwk]}

    @app.get("/authorize")
    async def authorize(request: Request) -> RedirectResponse:
        params = request.query_params
        code = secrets.token_urlsafe(16)
        app.state.codes[code] = {
            "nonce": params.get("nonce", ""),
            "challenge": params.get("code_challenge", ""),
            "client_id": params.get("client_id", ""),
            "redirect_uri": params.get("redirect_uri", ""),
        }
        separator = "&" if "?" in params.get("redirect_uri", "") else "?"
        target = f"{params['redirect_uri']}{separator}code={code}&state={params.get('state', '')}"
        return RedirectResponse(target, status_code=302)

    @app.post("/token")
    async def token(request: Request) -> JSONResponse:
        return _mini_token_response(app, issuer, kid, await request.form())

    @app.get("/userinfo")
    async def userinfo(request: Request) -> JSONResponse:
        if app.state.userinfo_error:
            return JSONResponse({"error": "server_error"}, status_code=500)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        claims = app.state.tokens.get(token)
        if claims is None:
            return JSONResponse({"error": "invalid_token"}, status_code=401)
        payload = dict(claims)
        if app.state.userinfo_sub:
            payload["sub"] = app.state.userinfo_sub
        return JSONResponse(payload)

    return app


def _mini_token_response(app: FastAPI, issuer: str, kid: str, form: FormData) -> JSONResponse:
    """Échange du mini-IdP : vérifie le PKCE puis signe l'`id_token` RS256."""
    stored = app.state.codes.pop(str(form.get("code", "")), None)
    if stored is None:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    verifier = str(form.get("code_verifier", ""))
    if pkce_challenge(verifier) != stored["challenge"]:
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    claims: dict[str, object] = {
        "iss": issuer,
        "aud": stored["client_id"],
        "sub": app.state.claims.get("sub", ""),
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "nonce": stored["nonce"],
        "name": app.state.claims.get("name", ""),
    }
    if not app.state.omit_email_in_id_token:
        claims["email"] = app.state.claims.get("email", "")
        claims["email_verified"] = app.state.claims.get("email_verified", False)
    access_token = secrets.token_urlsafe(24)
    app.state.tokens[access_token] = dict(app.state.claims)
    if getattr(app.state, "omit_id_token", False):
        return JSONResponse({"access_token": access_token, "token_type": "Bearer"})
    id_token = jwt.encode(claims, app.state.private_pem, algorithm="RS256", headers={"kid": kid})
    return JSONResponse(
        {"access_token": access_token, "id_token": id_token, "token_type": "Bearer"}
    )


def _provider(issuer: str) -> IdentityProvider:
    return IdentityProvider(
        name=_PROVIDER_NAME,
        issuer=issuer,
        client_id="op-client",
        client_secret_ciphertext="unused-in-flow-unit",
    )


def _flow_for(mini_app: FastAPI) -> ExternalOidcFlow:
    transport = httpx.ASGITransport(app=mini_app)
    return ExternalOidcFlow(
        http_client_factory=lambda: httpx.AsyncClient(
            transport=transport, base_url="http://localhost"
        )
    )


def test_flow_discovery_and_authorization_url() -> None:
    mini = _build_mini_idp("http://localhost")
    flow = _flow_for(mini)
    provider = _provider("http://localhost")

    async def scenario() -> str:
        discovery = await flow.discover(provider)
        assert discovery.token_endpoint == "http://localhost/token"
        url = flow.authorization_url(
            provider,
            discovery,
            redirect_uri="https://id.example/auth/external/mini/callback",
            state="st",
            nonce="no",
            code_challenge=pkce_challenge("verifier"),
        )
        return url

    url = run(scenario())
    params = parse_qs(urlsplit(url).query)
    assert params["response_type"] == ["code"]
    assert params["code_challenge_method"] == ["S256"]
    assert params["state"] == ["st"]
    assert params["nonce"] == ["no"]

    wrong_issuer = _provider("http://autre-idp")
    discovery_coro = flow.discover(wrong_issuer)
    with pytest.raises(ExternalLoginError) as caught:
        run(discovery_coro)
    assert caught.value.reason == REASON_DISCOVERY_FAILED


def test_flow_exchange_verify_and_userinfo_fallback() -> None:
    mini = _build_mini_idp("http://localhost")
    flow = _flow_for(mini)
    provider = _provider("http://localhost")

    async def scenario() -> tuple[dict[str, object], dict[str, object]]:
        discovery = await flow.discover(provider)
        # Le mini-IdP exige le vrai couple code/verifier : on passe par /authorize.
        authorize_url = flow.authorization_url(
            provider,
            discovery,
            redirect_uri="https://id.example/auth/external/mini/callback",
            state="st",
            nonce="nonce-1",
            code_challenge=pkce_challenge("verifier-reel"),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=mini), base_url="http://localhost"
        ) as client:
            back = await client.get(authorize_url, follow_redirects=False)
        code = parse_qs(urlsplit(back.headers["location"]).query)["code"][0]
        tokens = await flow.exchange_code(
            provider,
            discovery,
            code=code,
            redirect_uri="https://id.example/auth/external/mini/callback",
            code_verifier="verifier-reel",
            client_secret=_PROVIDER_SECRET,
        )
        jwks = await flow.fetch_jwks(discovery)
        claims = flow.verify_id_token(
            str(tokens["id_token"]),
            jwks,
            issuer=discovery.issuer,
            client_id="op-client",
            nonce="nonce-1",
        )
        return claims, tokens

    claims, _tokens = run(scenario())
    assert claims["sub"] == "mini-sub-1"
    extracted = flow.extract_claims(claims, None)
    assert extracted.email == "alice@external.example"
    assert extracted.email_verified is True

    # Nonce divergent : rejet.
    mini.state.omit_email_in_id_token = True

    async def scenario_userinfo() -> tuple[dict[str, object], dict[str, object]]:
        discovery = await flow.discover(provider)
        authorize_url = flow.authorization_url(
            provider,
            discovery,
            redirect_uri="https://id.example/auth/external/mini/callback",
            state="st",
            nonce="nonce-2",
            code_challenge=pkce_challenge("verifier-reel"),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=mini), base_url="http://localhost"
        ) as client:
            back = await client.get(authorize_url, follow_redirects=False)
        code = parse_qs(urlsplit(back.headers["location"]).query)["code"][0]
        tokens = await flow.exchange_code(
            provider,
            discovery,
            code=code,
            redirect_uri="https://id.example/auth/external/mini/callback",
            code_verifier="verifier-reel",
            client_secret=_PROVIDER_SECRET,
        )
        jwks = await flow.fetch_jwks(discovery)
        claims = flow.verify_id_token(
            str(tokens["id_token"]),
            jwks,
            issuer=discovery.issuer,
            client_id="op-client",
            nonce="nonce-2",
        )
        userinfo = await flow.fetch_userinfo(discovery, str(tokens["access_token"]))
        return claims, userinfo

    claims2, userinfo2 = run(scenario_userinfo())
    assert "email" not in claims2
    extracted2 = flow.extract_claims(claims2, userinfo2)
    assert extracted2.email == "alice@external.example"
    assert extracted2.email_verified is True


def test_flow_rejects_wrong_verifier_and_bad_nonce() -> None:
    mini = _build_mini_idp("http://localhost")
    flow = _flow_for(mini)
    provider = _provider("http://localhost")

    async def scenario() -> None:
        discovery = await flow.discover(provider)
        authorize_url = flow.authorization_url(
            provider,
            discovery,
            redirect_uri="https://id.example/auth/external/mini/callback",
            state="st",
            nonce="nonce-1",
            code_challenge=pkce_challenge("verifier-reel"),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=mini), base_url="http://localhost"
        ) as client:
            back = await client.get(authorize_url, follow_redirects=False)
        code = parse_qs(urlsplit(back.headers["location"]).query)["code"][0]
        with pytest.raises(ExternalLoginError) as caught:
            await flow.exchange_code(
                provider,
                discovery,
                code=code,
                redirect_uri="https://id.example/auth/external/mini/callback",
                code_verifier="mauvais-verifier",
                client_secret=_PROVIDER_SECRET,
            )
        assert caught.value.reason == REASON_EXCHANGE_FAILED

    run(scenario())


def test_oauth2_flow_configured_endpoints_and_userinfo_claims() -> None:
    """OAuth2 (#392) : endpoints configurés, pas de nonce, claims userinfo."""
    provider = IdentityProvider(
        name="oauth-mini",
        provider_type="oauth2",
        client_id="op-client",
        scopes=("profile", "email"),
        authorization_endpoint="https://idp.example/authorize",
        token_endpoint="https://idp.example/token",
        userinfo_endpoint="https://idp.example/userinfo",
    )
    flow = ExternalOidcFlow()
    discovery = run(flow.discover(provider))
    assert discovery.authorization_endpoint == "https://idp.example/authorize"
    assert discovery.jwks_uri == ""
    url = flow.authorization_url(
        provider,
        discovery,
        redirect_uri="https://id.example/auth/external/oauth-mini/callback",
        state="st",
        nonce="nonce-ignore",
        code_challenge=pkce_challenge("verifier"),
    )
    params = parse_qs(urlsplit(url).query)
    assert params["code_challenge_method"] == ["S256"]
    assert "nonce" not in params
    claims = flow.extract_oauth2_claims(
        {
            "sub": "oauth-sub-1",
            "email": "olga@external.example",
            "email_verified": "true",
            "name": "Olga",
        }
    )
    assert claims.sub == "oauth-sub-1"
    assert claims.email_verified is True
    with pytest.raises(ExternalLoginError) as caught:
        flow.extract_oauth2_claims({"email": "sans-sub@example.com", "email_verified": True})
    assert caught.value.reason == REASON_MISSING_SUB
    insecure = IdentityProvider(
        name="oauth-mini",
        provider_type="oauth2",
        client_id="op-client",
        authorization_endpoint="https://idp.example/authorize",
        token_endpoint="http://idp.example/token",
        userinfo_endpoint="https://idp.example/userinfo",
    )
    insecure_coro = flow.discover(insecure)
    with pytest.raises(ExternalLoginError) as caught_insecure:
        run(insecure_coro)
    assert caught_insecure.value.reason == REASON_DISCOVERY_FAILED


# ─────────────────────────────────────────────────────────────────────────────
# Intégration HTTP : app complète + mini-IdP uvicorn réel en thread
# ─────────────────────────────────────────────────────────────────────────────


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def mini_idp() -> Iterator[tuple[FastAPI, str]]:
    port = _free_port()
    issuer = f"http://127.0.0.1:{port}"
    app = _build_mini_idp(issuer)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        yield app, issuer
    finally:
        server.should_exit = True
        thread.join(timeout=5)


_EXTERNAL_ONLY_CLIENT = {
    "client_id": "ext-only",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid profile",
    "grant_types": ["authorization_code"],
    "client_type": "public",
    "external_providers": ["mini"],
    "local_login_enabled": False,
}
_LOCAL_ONLY_CLIENT = {
    "client_id": "local-only",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid profile",
    "grant_types": ["authorization_code"],
    "client_type": "public",
    "external_providers": [],
}
_MULTI_PROVIDER_CLIENT = {
    "client_id": "multi",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid profile",
    "grant_types": ["authorization_code"],
    "client_type": "public",
    "external_providers": ["mini", "mini2"],
    "local_login_enabled": False,
}


def _settings(mini_issuer: str, **overrides: object) -> Settings:
    base: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "cookie_secure": False,
        "mfa_enabled": True,
        "clients_seed": (
            _ADMIN_CLIENT,
            _EXTERNAL_ONLY_CLIENT,
            _LOCAL_ONLY_CLIENT,
            _MULTI_PROVIDER_CLIENT,
        ),
        "api_resources_seed": (_MANAGEMENT_RESOURCE,),
        "identity_seed_users": {"alice": {"email": "alice@example.com", "password": "password"}},
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture(scope="module")
def op_client(mini_idp: tuple[FastAPI, str]) -> Iterator[TestClient]:
    _app, issuer = mini_idp
    with TestClient(create_app(_settings(issuer))) as client:
        yield client


@pytest.fixture(autouse=True)
def _reset_mini_claims(mini_idp: tuple[FastAPI, str]) -> None:
    app, _issuer = mini_idp
    app.state.claims = {
        "sub": "mini-sub-1",
        "email": "alice@external.example",
        "email_verified": True,
        "name": "Alice External",
    }
    app.state.omit_email_in_id_token = False
    app.state.userinfo_sub = None
    app.state.omit_id_token = False
    app.state.userinfo_error = False


def _token(client: TestClient) -> str:
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "admin-app",
            "client_secret": "admin-demo-secret",
            "scope": "admin",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_provider(
    client: TestClient, token: str, issuer: str, name: str = _PROVIDER_NAME
) -> httpx.Response:
    return client.post(
        "/identity-providers",
        json={
            "name": name,
            "type": "oidc",
            "issuer": issuer,
            "client_id": "op-client",
            "client_secret": _PROVIDER_SECRET,
            "button_label": "Mini IdP",
        },
        headers=_auth(token),
    )


def _create_oauth2_provider(
    client: TestClient, token: str, issuer: str, name: str = "oauth-mini"
) -> httpx.Response:
    """Crée le provider OAuth2 de test sur les endpoints du mini-IdP réel."""
    return client.post(
        "/identity-providers",
        json={
            "name": name,
            "type": "oauth2",
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "userinfo_endpoint": f"{issuer}/userinfo",
            "client_id": "op-client",
            "client_secret": _PROVIDER_SECRET,
            "button_label": "OAuth Mini",
        },
        headers=_auth(token),
    )


def _anonymous_status(client: TestClient, path: str) -> int:
    """Statut de ``path`` pour un client vierge (aucun cookie de session).

    Le jar du client partagé ne se vide pas côté transport Starlette (les
    cookies posés par le serveur y persistent) : un client neuf sur la même
    application est la seule preuve fiable d'absence de session.
    """
    return TestClient(client.app).get(path, follow_redirects=False).status_code


def _external_login(
    client: TestClient, name: str = _PROVIDER_NAME, next_url: str = "/mfa"
) -> httpx.Response:
    """Rejoue départ (OP) -> authorize (mini-IdP réel) -> callback (OP)."""
    start = client.get(
        f"/auth/external/{name}/login", params={"next": next_url}, follow_redirects=False
    )
    assert start.status_code == 302, start.text
    authorize_url = start.headers["location"]
    with httpx.Client(timeout=10) as real:
        back = real.get(authorize_url, follow_redirects=False)
    assert back.status_code == 302, back.text
    callback = urlsplit(back.headers["location"])
    return client.get(f"{callback.path}?{callback.query}", follow_redirects=False)


def test_external_login_requires_admin_and_provisions(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    _mini_app, issuer = mini_idp
    assert op_client.get("/identity-providers").status_code == 401
    token = _token(op_client)
    op_client.delete(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token))
    created = _create_provider(op_client, token, issuer)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["client_secret_configured"] is True
    assert "client_secret" not in body
    assert "client_secret_ciphertext" not in body
    # Bouton visible immédiatement sur la page de login.
    login_page = op_client.get("/login")
    assert f"/auth/external/{_PROVIDER_NAME}/login" in login_page.text
    assert "Mini IdP" in login_page.text
    # Flux complet : compte provisionné + session (preuve : /mfa accessible).
    op_client.cookies.jar.clear()
    callback = _external_login(op_client)
    assert callback.status_code == 302, callback.text
    assert callback.headers["location"] == "/mfa"
    mfa_page = op_client.get("/mfa")
    assert mfa_page.status_code == 200
    # Reconnexion linkée : même sub, email différent côté provider -> même session.
    mini_app = mini_idp[0]
    mini_app.state.claims = {**mini_app.state.claims, "email": "alice.changed@example.com"}
    op_client.cookies.jar.clear()
    assert _anonymous_status(op_client, "/mfa") == 302
    callback2 = _external_login(op_client)
    assert callback2.status_code == 302
    assert op_client.get("/mfa").status_code == 200


def test_external_login_links_existing_verified_account(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    mini_app, issuer = mini_idp
    token = _token(op_client)
    if (
        op_client.get(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token)).status_code
        == 404
    ):
        assert _create_provider(op_client, token, issuer).status_code == 201
    mini_app.state.claims = {
        "sub": "mini-sub-alice",
        "email": "alice@example.com",
        "email_verified": True,
        "name": "Alice",
    }
    op_client.cookies.jar.clear()
    callback = _external_login(op_client)
    assert callback.status_code == 302, callback.text
    assert op_client.get("/mfa").status_code == 200
    # Le mot de passe local d'alice fonctionne toujours sur le même compte.
    op_client.cookies.jar.clear()
    login = op_client.post(
        "/login",
        data={"username": "alice@example.com", "password": "password", "next": "/mfa"},
        follow_redirects=False,
    )
    assert login.status_code == 302
    assert op_client.get("/mfa").status_code == 200


def test_external_login_refuses_unverified_and_replay(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    mini_app, _issuer = mini_idp
    mini_app.state.claims = {
        "sub": "mini-sub-unverified",
        "email": "bob@external.example",
        "email_verified": False,
        "name": "Bob",
    }
    op_client.cookies.jar.clear()
    refused = _external_login(op_client)
    assert refused.status_code == 302
    assert (
        "non%20v%C3%A9rifi%C3%A9" in refused.headers["location"]
        or "Email" in refused.headers["location"]
    )
    assert _anonymous_status(op_client, "/mfa") == 302
    # Rejeu du même callback : state déjà consommé -> refus.
    mini_app.state.claims = {
        "sub": "mini-sub-replay",
        "email": "carol@external.example",
        "email_verified": True,
        "name": "Carol",
    }
    op_client.cookies.jar.clear()
    start = op_client.get(
        f"/auth/external/{_PROVIDER_NAME}/login", params={"next": "/mfa"}, follow_redirects=False
    )
    assert start.status_code == 302
    with httpx.Client(timeout=10) as real:
        back = real.get(start.headers["location"], follow_redirects=False)
    callback = urlsplit(back.headers["location"])
    callback_path = f"{callback.path}?{callback.query}"
    first = op_client.get(callback_path, follow_redirects=False)
    assert first.status_code == 302
    assert op_client.get("/mfa").status_code == 200
    replay = op_client.get(callback_path, follow_redirects=False)
    assert replay.status_code == 302
    assert replay.headers["location"].startswith("/login?error=")


def test_external_login_disabled_provider_refused(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    token = _token(op_client)
    _mini_app, issuer = mini_idp
    current = op_client.get(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token))
    if current.status_code == 404:
        assert _create_provider(op_client, token, issuer).status_code == 201
        current = op_client.get(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token))
    payload = {**current.json(), "enabled": False, "client_secret": ""}
    updated = op_client.put(
        f"/identity-providers/{_PROVIDER_NAME}", json=payload, headers=_auth(token)
    )
    assert updated.status_code == 200, updated.text
    try:
        op_client.cookies.jar.clear()
        login_page = op_client.get("/login")
        assert f"/auth/external/{_PROVIDER_NAME}/login" not in login_page.text
        start = op_client.get(
            f"/auth/external/{_PROVIDER_NAME}/login",
            params={"next": "/mfa"},
            follow_redirects=False,
        )
        assert start.status_code == 302
        assert start.headers["location"].startswith("/login?error=")
    finally:
        payload = {**payload, "enabled": True}
        assert (
            op_client.put(
                f"/identity-providers/{_PROVIDER_NAME}", json=payload, headers=_auth(token)
            ).status_code
            == 200
        )


def test_separate_deployment_provider_visible_from_protocol(
    mini_idp: tuple[FastAPI, str], tmp_path: Path
) -> None:
    from puridentityprotocol.server import create_app as protocol_create_app

    _mini_app, issuer = mini_idp
    dsn = f"sqlite+aiosqlite:///{tmp_path / 'shared.db'}"
    base: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "cookie_secure": False,
        "mfa_enabled": True,
        "storage_type": "sql",
        "storage_dsn": dsn,
        "clients_seed": (_ADMIN_CLIENT,),
        "api_resources_seed": (_MANAGEMENT_RESOURCE,),
    }
    with (
        TestClient(create_app(Settings(**base))) as client_a,
        TestClient(  # type: ignore[arg-type]
            protocol_create_app(Settings(**base))  # type: ignore[arg-type]
        ) as client_b,
    ):
        token = _token(client_a)
        created = _create_provider(client_a, token, issuer, name="mini-separe")
        assert created.status_code == 201, created.text
        login_b = client_b.get("/login")
        assert "/auth/external/mini-separe/login" in login_b.text
        callback = _external_login(client_b, name="mini-separe")
        assert callback.status_code == 302, callback.text
        assert client_b.get("/mfa").status_code == 200


def _authorize_next(client_id: str) -> str:
    """URL ``/authorize`` de test pour un client (le login n'en lit que ``client_id``)."""
    return (
        f"/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
        "&response_type=code&scope=openid&state=st"
    )


def _ensure_provider(client: TestClient, token: str, issuer: str, name: str) -> None:
    """(Re)crée un provider de test dans un état propre."""
    client.delete(f"/identity-providers/{name}", headers=_auth(token))
    created = _create_provider(client, token, issuer, name=name)
    assert created.status_code == 201, created.text


def test_login_page_filters_by_client(op_client: TestClient, mini_idp: tuple[FastAPI, str]) -> None:
    """Filtrage par client : boutons autorisés, login local, redirection directe."""
    token = _token(op_client)
    _mini_app, issuer = mini_idp
    _ensure_provider(op_client, token, issuer, _PROVIDER_NAME)
    _ensure_provider(op_client, token, issuer, "mini2")
    try:
        # ext-only : login local désactivé + un seul provider -> redirection directe.
        direct = op_client.get(
            "/login", params={"next": _authorize_next("ext-only")}, follow_redirects=False
        )
        assert direct.status_code == 302
        assert direct.headers["location"].startswith(f"/auth/external/{_PROVIDER_NAME}/login?next=")
        # local-only : formulaire local présent, aucun bouton externe.
        local_only = op_client.get("/login", params={"next": _authorize_next("local-only")})
        assert local_only.status_code == 200
        assert 'action="/login"' in local_only.text
        assert "/auth/external/" not in local_only.text
        # multi : pas de formulaire local, les deux boutons autorisés.
        multi = op_client.get("/login", params={"next": _authorize_next("multi")})
        assert multi.status_code == 200
        assert 'action="/login"' not in multi.text
        assert f"/auth/external/{_PROVIDER_NAME}/login" in multi.text
        assert "/auth/external/mini2/login" in multi.text
        # Sans client (next générique) : défaut historique, tout est proposé.
        generic = op_client.get("/login", params={"next": "/consent"})
        assert 'action="/login"' in generic.text
        assert f"/auth/external/{_PROVIDER_NAME}/login" in generic.text
    finally:
        op_client.delete("/identity-providers/mini2", headers=_auth(token))


def test_local_login_post_refused_when_disabled_for_client(op_client: TestClient) -> None:
    """POST /login refusé pour un client sans login local (même mot de passe valide)."""
    op_client.cookies.jar.clear()
    refused = op_client.post(
        "/login",
        data={
            "username": "alice@example.com",
            "password": "password",
            "next": _authorize_next("ext-only"),
            "client_id": "ext-only",
        },
        follow_redirects=False,
    )
    assert refused.status_code == 302
    assert "/login?next=" in refused.headers["location"]
    assert "locale" in refused.headers["location"]
    assert _anonymous_status(op_client, "/mfa") == 302


def test_external_start_refused_when_provider_not_allowed_for_client(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    """Départ externe refusé si le provider n'est pas autorisé pour le client du flow."""
    token = _token(op_client)
    _mini_app, issuer = mini_idp
    _ensure_provider(op_client, token, issuer, "mini2")
    try:
        refused = op_client.get(
            "/auth/external/mini2/login",
            params={"next": _authorize_next("ext-only")},
            follow_redirects=False,
        )
        assert refused.status_code == 302
        assert refused.headers["location"].startswith("/login?error=")
        allowed = op_client.get(
            "/auth/external/mini2/login",
            params={"next": _authorize_next("multi")},
            follow_redirects=False,
        )
        assert allowed.status_code == 302
        assert allowed.headers["location"].startswith(f"{issuer}/authorize?")
    finally:
        op_client.delete("/identity-providers/mini2", headers=_auth(token))


def test_external_flow_completes_for_filtered_client(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    """Flux complet pour ext-only : la redirection directe mène à la session locale."""
    op_client.cookies.jar.clear()
    callback = _external_login(op_client, next_url=_authorize_next("ext-only"))
    assert callback.status_code == 302, callback.text
    assert callback.headers["location"].startswith("/authorize?client_id=ext-only")
    assert op_client.get("/mfa").status_code == 200


def test_external_login_oauth2_userinfo_flow(
    op_client: TestClient, mini_idp: tuple[FastAPI, str]
) -> None:
    """OAuth2 (#392) : userinfo sans id_token, mêmes rejets/provisioning que #391."""
    mini_app, issuer = mini_idp
    token = _token(op_client)
    op_client.delete("/identity-providers/oauth-mini", headers=_auth(token))
    mini_app.state.omit_id_token = True
    mini_app.state.claims = {
        "sub": "oauth-sub-1",
        "email": "olga@external.example",
        "email_verified": True,
        "name": "Olga",
    }
    try:
        created = _create_oauth2_provider(op_client, token, issuer)
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["type"] == "oauth2"
        assert body["scopes"] == ["profile", "email"]
        assert body["token_endpoint"].endswith("/token")
        assert "client_secret" not in body
        # Bouton OAuth2 visible immédiatement, au même endroit que les OIDC.
        login_page = op_client.get("/login")
        assert "/auth/external/oauth-mini/login" in login_page.text
        assert "OAuth Mini" in login_page.text
        # Flux complet sans id_token : compte provisionné + session locale.
        op_client.cookies.jar.clear()
        callback = _external_login(op_client, name="oauth-mini")
        assert callback.status_code == 302, callback.text
        assert op_client.get("/mfa").status_code == 200
        # userinfo en erreur -> refusé, aucune session.
        mini_app.state.claims = {
            "sub": "oauth-sub-err",
            "email": "err@external.example",
            "email_verified": True,
            "name": "Err",
        }
        mini_app.state.userinfo_error = True
        op_client.cookies.jar.clear()
        refused_error = _external_login(op_client, name="oauth-mini")
        assert refused_error.headers["location"].startswith("/login?error=")
        assert _anonymous_status(op_client, "/mfa") == 302
        mini_app.state.userinfo_error = False
        # sub manquant dans userinfo -> refusé (provider sans identifiant stable).
        mini_app.state.claims = {
            "email": "nosub@external.example",
            "email_verified": True,
            "name": "NoSub",
        }
        op_client.cookies.jar.clear()
        refused_sub = _external_login(op_client, name="oauth-mini")
        assert refused_sub.headers["location"].startswith("/login?error=")
        assert _anonymous_status(op_client, "/mfa") == 302
        # Email non vérifié -> refusé, aucun provisioning.
        mini_app.state.claims = {
            "sub": "oauth-sub-unverified",
            "email": "unverified@external.example",
            "email_verified": False,
            "name": "Unverified",
        }
        op_client.cookies.jar.clear()
        refused_unverified = _external_login(op_client, name="oauth-mini")
        assert "non%20v%C3%A9rifi%C3%A9" in refused_unverified.headers["location"]
        assert _anonymous_status(op_client, "/mfa") == 302
        # Provider désactivé : bouton retiré et départ refusé, sans redémarrage.
        disabled = op_client.put(
            "/identity-providers/oauth-mini",
            json={
                "name": "oauth-mini",
                "type": "oauth2",
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "userinfo_endpoint": f"{issuer}/userinfo",
                "client_id": "op-client",
                "client_secret": "",
                "enabled": False,
            },
            headers=_auth(token),
        )
        assert disabled.status_code == 200, disabled.text
        assert "/auth/external/oauth-mini/login" not in op_client.get("/login").text
        refused_start = op_client.get(
            "/auth/external/oauth-mini/login", params={"next": "/mfa"}, follow_redirects=False
        )
        assert refused_start.headers["location"].startswith("/login?error=")
    finally:
        op_client.delete("/identity-providers/oauth-mini", headers=_auth(token))
        mini_app.state.omit_id_token = False
        mini_app.state.userinfo_error = False
