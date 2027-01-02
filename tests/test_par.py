"""Tests de la Pushed Authorization Request (RFC 9126)."""

import asyncio
import base64
import hashlib
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TypeVar
from urllib.parse import parse_qs, quote, urlparse

import jwt as pyjwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.authorize import AuthorizeRequest
from puridentityserver.application.par import (
    PushedAuthorizationConfig,
    PushedAuthorizationUseCase,
    PushError,
    PushResult,
)
from puridentityserver.domain.authorization import (
    Client,
    ClientCertificate,
    ClientType,
    PushedAuthorization,
    Scope,
    TokenEndpointAuthMethod,
)
from puridentityserver.infrastructure.client_assertions import PyJWTClientAssertionVerifier
from puridentityserver.infrastructure.persistence.factory import (
    build_pushed_authorization_repository,
)
from puridentityserver.infrastructure.persistence.memory.clients import InMemoryClientRepository
from puridentityserver.infrastructure.persistence.memory.pushed_authorizations import (
    InMemoryPushedAuthorizationRepository,
)
from puridentityserver.infrastructure.persistence.sql.pushed_authorizations import (
    SQLPushedAuthorizationRepository,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.domain.client_assertions import CLIENT_ASSERTION_TYPE_URN
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"
_TOKEN_ENDPOINT = f"{_ISSUER}/token"
_CLIENT_ID = "par-app"
_CLIENT_SECRET = "super-secret"

_PUBLIC_CLIENT = Client(
    client_id=_CLIENT_ID,
    redirect_uris=frozenset({"https://app.example/callback"}),
    scopes=frozenset({Scope.OPENID, Scope.PROFILE}),
    client_type=ClientType.PUBLIC,
    pkce_required=False,
)

_CONFIDENTIAL_CLIENT = Client(
    client_id="par-web",
    redirect_uris=frozenset({"https://app.example/callback"}),
    scopes=frozenset({Scope.OPENID}),
    client_type=ClientType.CONFIDENTIAL,
    client_secret_hash=hashlib.sha256(_CLIENT_SECRET.encode("utf-8")).hexdigest(),
)

_PARAMS = {
    "response_type": "code",
    "client_id": _CLIENT_ID,
    "redirect_uri": "https://app.example/callback",
    "scope": "openid",
    "state": "st-1",
}

_MTLS_SUBJECT = "CN=par-tls-client"
_MTLS_CLIENT_ID = "par-tls"
#: Secret partagé proxy ↔ OP des apps de test (issue #320) : les en-têtes
#: de certificat ne sont crus qu'avec lui (fail-closed).
_PROXY_SECRET = "test-proxy-secret"

_MTLS_SEED: dict[str, object] = {
    "client_id": _MTLS_CLIENT_ID,
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid",
    "client_type": "confidential",
    "token_endpoint_auth_method": "tls_client_auth",
    "tls_client_auth_subject_dn": _MTLS_SUBJECT,
}

_TLS_CLIENT = Client(
    client_id=_MTLS_CLIENT_ID,
    redirect_uris=frozenset({"https://app.example/callback"}),
    scopes=frozenset({Scope.OPENID}),
    client_type=ClientType.CONFIDENTIAL,
    token_endpoint_auth_method=TokenEndpointAuthMethod.TLS_CLIENT_AUTH,
    tls_client_auth_subject_dn=_MTLS_SUBJECT,
)


def run(awaitable: Awaitable[_T]) -> _T:
    return asyncio.run(awaitable)


def _future_expiry() -> datetime:
    return datetime.now(UTC) + timedelta(minutes=5)


def _past_expiry() -> datetime:
    return datetime.now(UTC) - timedelta(minutes=1)


def _make_usecase(
    client: Client = _PUBLIC_CLIENT,
    repo: InMemoryPushedAuthorizationRepository | None = None,
    ttl: int = 90,
) -> tuple[
    PushedAuthorizationUseCase, InMemoryClientRepository, InMemoryPushedAuthorizationRepository
]:
    clients = InMemoryClientRepository()
    pushed = repo if repo is not None else InMemoryPushedAuthorizationRepository()
    uc = PushedAuthorizationUseCase(PushedAuthorizationConfig(ttl_seconds=ttl), clients, pushed)
    run(clients.save(client))
    return uc, clients, pushed


def _s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _self_signed_cert(common_name: str) -> tuple[str, bytes, str]:
    """Génère un certificat auto-signé (PEM, DER, sujet RFC 4514) valide 48 h."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=48))
        .sign(key, hashes.SHA256())
    )
    return (
        certificate.public_bytes(Encoding.PEM).decode("ascii"),
        certificate.public_bytes(Encoding.DER),
        certificate.subject.rfc4514_string(),
    )


def _app(seed: tuple[dict[str, object], ...] | None = None, **settings: object) -> FastAPI:
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            client_certificate_proxy_secret=_PROXY_SECRET,
            clients_seed=tuple(
                seed
                or (
                    {
                        "client_id": _CLIENT_ID,
                        "redirect_uris": ["https://app.example/callback"],
                        "scopes": "openid profile",
                        "client_type": "public",
                        "pkce_required": False,
                    },
                )
            ),
            **settings,
        )
    )


def _redirect_query(redirect_url: str) -> dict[str, list[str]]:
    return parse_qs(urlparse(redirect_url).query)


class TestPushedAuthorizationUseCase:
    """Tests unitaires de PushedAuthorizationUseCase."""

    def test_push_rejects_request_uri_in_body(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "request_uri": "urn:ietf:params:oauth:request_uri:x"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request"
        assert result.status_code == 400

    def test_push_rejects_unknown_client(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "client_id": "unknown"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_push_rejects_bad_secret_for_confidential(self) -> None:
        uc, _, _ = _make_usecase(_CONFIDENTIAL_CLIENT)
        result = run(uc.push({**_PARAMS, "client_id": "par-web", "client_secret": "wrong"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_push_rejects_secret_for_public_client(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "client_secret": "anything"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_push_confidential_with_valid_secret(self) -> None:
        uc, _, _ = _make_usecase(_CONFIDENTIAL_CLIENT)
        result = run(uc.push({**_PARAMS, "client_id": "par-web", "client_secret": _CLIENT_SECRET}))
        assert isinstance(result, PushResult)
        assert result.expires_in == 90
        assert result.request_uri.startswith("urn:ietf:params:oauth:request_uri:")
        assert len(result.request_uri) > 40

    def test_push_public_client(self) -> None:
        uc, _, pushed = _make_usecase()
        result = run(uc.push(dict(_PARAMS)))
        assert isinstance(result, PushResult)
        stored = run(pushed.find_by_request_uri(result.request_uri))
        assert stored is not None
        assert stored.client_id == _CLIENT_ID
        assert stored.params["state"] == "st-1"
        assert "client_secret" not in stored.params

    def test_push_allows_oauth_request_without_openid_scope(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "scope": "profile"}))
        assert isinstance(result, PushResult)

    def test_push_rejects_unsupported_response_type(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "response_type": "foo"}))
        assert isinstance(result, PushError)
        assert result.error == "unsupported_response_type"
        assert result.status_code == 400

    def test_push_rejects_unregistered_redirect_uri(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.push({**_PARAMS, "redirect_uri": "https://evil.example/phish"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request"

    def test_push_unknown_client_does_not_store(self) -> None:
        uc, _, pushed = _make_usecase()
        result = run(uc.push({**_PARAMS, "client_id": "unknown"}))
        assert isinstance(result, PushError)
        assert run(pushed.find_by_request_uri("anything")) is None

    def test_resolve_unknown_request_uri(self) -> None:
        uc, _, _ = _make_usecase()
        result = run(uc.resolve("urn:ietf:params:oauth:request_uri:unknown", _CLIENT_ID))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request_uri"
        assert result.redirect_uri == ""

    def test_resolve_round_trip(self) -> None:
        uc, _, _ = _make_usecase()
        pushed_result = run(uc.push(dict(_PARAMS)))
        assert isinstance(pushed_result, PushResult)
        resolved = run(uc.resolve(pushed_result.request_uri, _CLIENT_ID))
        assert isinstance(resolved, AuthorizeRequest)
        assert resolved.client_id == _CLIENT_ID
        assert resolved.response_type == "code"
        assert resolved.redirect_uri == "https://app.example/callback"
        assert resolved.scope == "openid"
        assert resolved.state == "st-1"

    def test_resolve_single_use_applies_at_completion(self) -> None:
        uc, _, _ = _make_usecase()
        pushed_result = run(uc.push(dict(_PARAMS)))
        assert isinstance(pushed_result, PushResult)
        first = run(uc.resolve(pushed_result.request_uri, _CLIENT_ID))
        assert isinstance(first, AuthorizeRequest)
        again = run(uc.resolve(pushed_result.request_uri, _CLIENT_ID))
        assert isinstance(again, AuthorizeRequest)
        run(uc.complete(pushed_result.request_uri))
        after = run(uc.resolve(pushed_result.request_uri, _CLIENT_ID))
        assert isinstance(after, PushError)
        assert after.error == "invalid_request_uri"
        assert after.redirect_uri == "https://app.example/callback"
        assert after.state == "st-1"

    def test_resolve_rejects_other_client(self) -> None:
        uc, _, _ = _make_usecase()
        pushed_result = run(uc.push(dict(_PARAMS)))
        assert isinstance(pushed_result, PushResult)
        result = run(uc.resolve(pushed_result.request_uri, "other-client"))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request"
        assert result.redirect_uri == "https://app.example/callback"
        assert result.state == "st-1"

    def test_resolve_rejects_expired(self) -> None:
        uc, _, pushed = _make_usecase()
        expired = PushedAuthorization(
            request_uri="urn:ietf:params:oauth:request_uri:expired",
            client_id=_CLIENT_ID,
            params=dict(_PARAMS),
            expires_at=_past_expiry(),
        )
        run(pushed.save(expired))
        result = run(uc.resolve(expired.request_uri, _CLIENT_ID))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request_uri"
        assert "expiré" in result.error_description.lower() or "expired" in result.error_description
        assert result.redirect_uri == "https://app.example/callback"
        assert result.state == "st-1"

    def test_resolve_rejects_consumed(self) -> None:
        uc, _, pushed = _make_usecase()
        consumed = PushedAuthorization(
            request_uri="urn:ietf:params:oauth:request_uri:used",
            client_id=_CLIENT_ID,
            params=dict(_PARAMS),
            expires_at=_future_expiry(),
            is_consumed=True,
        )
        run(pushed.save(consumed))
        result = run(uc.resolve(consumed.request_uri, _CLIENT_ID))
        assert isinstance(result, PushError)
        assert result.error == "invalid_request_uri"
        assert result.redirect_uri == "https://app.example/callback"

    def test_status_code_of_push_errors(self) -> None:
        uc, _, _ = _make_usecase()
        assert isinstance(
            run(uc.push({**_PARAMS, "redirect_uri": "https://evil.example/phish"})), PushError
        )
        assert isinstance(run(uc.push({**_PARAMS, "client_id": "unknown"})), PushError)


class TestPushedAuthorizationRepositories:
    """Round-trip mémoire et SQL du repository PushedAuthorization."""

    def test_memory_round_trip(self) -> None:
        repo = InMemoryPushedAuthorizationRepository()
        pushed = PushedAuthorization(
            request_uri="urn:ietf:params:oauth:request_uri:m1",
            client_id=_CLIENT_ID,
            params=dict(_PARAMS),
            expires_at=_future_expiry(),
        )
        run(repo.save(pushed))
        found = run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:m1"))
        assert found is not None
        assert found.client_id == _CLIENT_ID
        assert found.params["state"] == "st-1"

        run(repo.consume("urn:ietf:params:oauth:request_uri:m1"))
        consumed = run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:m1"))
        assert consumed is not None
        assert consumed.is_consumed is True

        run(repo.delete("urn:ietf:params:oauth:request_uri:m1"))
        assert run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:m1")) is None

    def test_sql_round_trip(self, tmp_path: Path) -> None:
        db = tmp_path / "par.db"
        repo = SQLPushedAuthorizationRepository(f"sqlite+aiosqlite:///{db}")
        run(repo.initialise())
        pushed = PushedAuthorization(
            request_uri="urn:ietf:params:oauth:request_uri:sql1",
            client_id=_CLIENT_ID,
            params=dict(_PARAMS),
            expires_at=_future_expiry(),
        )
        run(repo.save(pushed))
        found = run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:sql1"))
        assert found is not None
        assert found.client_id == _CLIENT_ID
        assert found.params == _PARAMS

        run(repo.consume("urn:ietf:params:oauth:request_uri:sql1"))
        consumed = run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:sql1"))
        assert consumed is not None
        assert consumed.is_consumed is True

        run(repo.delete("urn:ietf:params:oauth:request_uri:sql1"))
        assert run(repo.find_by_request_uri("urn:ietf:params:oauth:request_uri:sql1")) is None
        run(repo.close())

    def test_factory_memory(self) -> None:
        repo = build_pushed_authorization_repository(Settings(storage_type="memory"))
        assert isinstance(repo, InMemoryPushedAuthorizationRepository)

    def test_factory_sql(self, tmp_path: Path) -> None:
        db = tmp_path / "factory.db"
        repo = build_pushed_authorization_repository(
            Settings(storage_type="sql", storage_dsn=f"sqlite+aiosqlite:///{db}")
        )
        assert isinstance(repo, SQLPushedAuthorizationRepository)


class TestParIntegrationHTTP:
    """Tests d'intégration HTTP du flow PAR (TestClient FastAPI)."""

    def test_discovery_exposes_par_endpoint(self) -> None:
        with TestClient(_app()) as client:
            metadata = client.get("/.well-known/openid-configuration").json()
        assert metadata["pushed_authorization_request_endpoint"] == f"{_ISSUER}/par"

    def test_push_returns_request_uri(self) -> None:
        with TestClient(_app()) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-1",
                },
            )
        assert resp.status_code == 201
        body = resp.json()
        assert body["request_uri"].startswith("urn:ietf:params:oauth:request_uri:")
        assert body["expires_in"] == 90

    def test_push_rejects_unknown_client(self) -> None:
        with TestClient(_app()) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": "unknown",
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_client"

    def test_push_rejects_invalid_scope(self) -> None:
        with TestClient(_app()) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "unknown_scope",
                },
            )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_scope"

    def test_full_flow_code_with_request_uri(self) -> None:
        with TestClient(_app()) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-par",
                    "code_challenge": _s256_challenge("verifier-verifier"),
                },
            )
            assert push.status_code == 201
            request_uri = push.json()["request_uri"]

            auth = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": request_uri},
                follow_redirects=False,
            )
            assert auth.status_code == 302
            query = _redirect_query(auth.headers["location"])
            assert query["code"]
            assert query["state"] == ["st-par"]

            resp = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": query["code"][0],
                    "redirect_uri": "https://app.example/callback",
                    "client_id": _CLIENT_ID,
                    "code_verifier": "verifier-verifier",
                },
            )
        assert resp.status_code == 200
        assert resp.json()["access_token"]

    def test_request_uri_is_single_use(self) -> None:
        with TestClient(_app()) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
            request_uri = push.json()["request_uri"]

            first = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": request_uri},
                follow_redirects=False,
            )
            assert first.status_code == 302

            second = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": request_uri},
                follow_redirects=False,
            )
        assert second.status_code == 302
        location = second.headers["location"]
        assert location.startswith("https://app.example/callback?")
        assert "error=invalid_request_uri" in location

    def test_authorize_ignores_extra_params_with_request_uri(self) -> None:
        with TestClient(_app()) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-pushed",
                },
            )
            request_uri = push.json()["request_uri"]

            resp = client.get(
                "/authorize",
                params={
                    "client_id": _CLIENT_ID,
                    "request_uri": request_uri,
                    "scope": "openid profile",
                    "state": "st-query",
                    "response_type": "token",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 302
        query = _redirect_query(resp.headers["location"])
        assert query["code"]
        assert query["state"] == ["st-pushed"]

    def test_authorize_rejects_unknown_request_uri(self) -> None:
        with TestClient(_app()) as client:
            resp = client.get(
                "/authorize",
                params={
                    "client_id": _CLIENT_ID,
                    "request_uri": "urn:ietf:params:oauth:request_uri:not-found",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 400
        assert resp.headers["content-type"].startswith("text/html")
        assert "invalid_request_uri" in resp.text

    def test_authorize_rejects_mismatched_client(self) -> None:
        with TestClient(_app()) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
            request_uri = push.json()["request_uri"]

            resp = client.get(
                "/authorize",
                params={"client_id": "other-client", "request_uri": request_uri},
                follow_redirects=False,
            )
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("https://app.example/callback?")
        assert "error=invalid_request" in location

    def test_push_rejects_request_uri_in_body(self) -> None:
        with TestClient(_app()) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "request_uri": "urn:ietf:params:oauth:request_uri:whatever",
                },
            )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"

    def test_authorize_without_params_returns_html_400(self) -> None:
        """Sans response_type : page HTML 400 (RFC 6749 §3.1.1), plus de JSON 422."""
        with TestClient(_app()) as client:
            resp = client.get("/authorize", follow_redirects=False)
        assert resp.status_code == 400
        assert resp.headers["content-type"].startswith("text/html")
        assert "Requête d'autorisation invalide" in resp.text
        assert "response_type" in resp.text

    def test_confidential_client_with_secret_at_par(self) -> None:
        seed = (
            {
                "client_id": "par-web",
                "client_secret": _CLIENT_SECRET,
                "redirect_uris": ["https://app.example/callback"],
                "scopes": "openid",
                "client_type": "confidential",
            },
        )
        with TestClient(_app(seed)) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": "par-web",
                    "client_secret": _CLIENT_SECRET,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
            assert resp.status_code == 201
            request_uri = resp.json()["request_uri"]

            auth = client.get(
                "/authorize",
                params={"client_id": "par-web", "request_uri": request_uri},
                follow_redirects=False,
            )
        assert auth.status_code == 302
        assert _redirect_query(auth.headers["location"])["code"]

    def test_par_login_next_carries_resolved_redirect_uri(self) -> None:
        """Issue #443 : la ``next`` de /login porte la ``redirect_uri`` résolue.

        Dans le flux PAR, la ``redirect_uri`` est cachée derrière
        ``request_uri`` : sans injection en query, le CSP ``form-action`` de
        la page /login omet l'origine du RP et le navigateur de la suite de
        conformance avorte le saut final cross-origin vers le callback
        (timeouts du plan federation).
        """
        app = _app(
            require_login=True,
            identity_seed_users={"alice": {"email": "alice@example.com", "password": "password"}},
        )
        with TestClient(app) as client:
            push = client.post("/par", data=dict(_PARAMS))
            assert push.status_code == 201

            auth = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": push.json()["request_uri"]},
                follow_redirects=False,
            )
            assert auth.status_code == 302
            location = auth.headers["location"]
            assert location.startswith("/login?next=")
            next_url = _redirect_query(location)["next"][0]

            assert parse_qs(urlparse(next_url).query)["redirect_uri"] == [
                "https://app.example/callback"
            ]

            login = client.get("/login", params={"next": next_url}, follow_redirects=False)
        policy = login.headers["content-security-policy"]
        form_action = policy.split("form-action")[1].split(";")[0]
        assert "https://app.example" in form_action


class TestParRequiredPerClient:
    """Obligation PAR par client (RFC 9126 §6.1) — comportement /authorize."""

    _SEED = (
        {
            "client_id": _CLIENT_ID,
            "redirect_uris": ["https://app.example/callback"],
            "scopes": "openid profile",
            "client_type": "public",
            "pkce_required": False,
            "par_required": True,
        },
    )

    def test_direct_authorize_rejected_when_par_required(self) -> None:
        with TestClient(_app(self._SEED)) as client:
            resp = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-par",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("https://app.example/callback?")
        assert "error=invalid_request" in location
        assert "state=st-par" in location

    def test_direct_authorize_par_required_unregistered_redirect_stays_page(
        self,
    ) -> None:
        """Sans callback enregistré sûr, le refus PAR est une page HTML (issue #160)."""
        with TestClient(_app(self._SEED)) as client:
            resp = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://evil.example/phish",
                    "scope": "openid",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 400
        assert resp.headers["content-type"].startswith("text/html")
        assert "invalid_request" in resp.text

    def test_par_flow_allowed_when_par_required(self) -> None:
        with TestClient(_app(self._SEED)) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-req",
                },
            )
            assert push.status_code == 201
            auth = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": push.json()["request_uri"]},
                follow_redirects=False,
            )
        assert auth.status_code == 302
        query = _redirect_query(auth.headers["location"])
        assert query["code"]
        assert query["state"] == ["st-req"]

    def test_non_required_client_keeps_direct_flow(self) -> None:
        with TestClient(_app()) as client:
            resp = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 302
        assert _redirect_query(resp.headers["location"])["code"]


class TestParRequiredServer:
    """Obligation PAR serveur (``Settings.par_required``) — RFC 9126 §6.1."""

    def test_direct_authorize_rejected_for_any_client(self) -> None:
        with TestClient(_app(par_required=True)) as client:
            resp = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("https://app.example/callback?")
        assert "error=invalid_request" in location

    def test_par_flow_allowed_when_server_requires_par(self) -> None:
        with TestClient(_app(par_required=True)) as client:
            push = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
            assert push.status_code == 201
            auth = client.get(
                "/authorize",
                params={"client_id": _CLIENT_ID, "request_uri": push.json()["request_uri"]},
                follow_redirects=False,
            )
        assert auth.status_code == 302
        assert _redirect_query(auth.headers["location"])["code"]

    def test_discovery_advertises_server_par_requirement(self) -> None:
        with TestClient(_app(par_required=True)) as client:
            metadata = client.get("/.well-known/openid-configuration").json()
        assert metadata["require_pushed_authorization_requests"] is True


class TestParDisabled:
    """Le endpoint /par et la résolution sont coupés quand par_enabled=False."""

    def test_par_endpoint_404_when_disabled(self) -> None:
        with TestClient(_app(par_enabled=False)) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                },
            )
        assert resp.status_code == 404

    def test_discovery_omits_par_endpoint_when_disabled(self) -> None:
        with TestClient(_app(par_enabled=False)) as client:
            metadata = client.get("/.well-known/openid-configuration").json()
        assert metadata.get("pushed_authorization_request_endpoint") is None

    def test_authorize_rejects_request_uri_when_disabled(self) -> None:
        with TestClient(_app(par_enabled=False)) as client:
            resp = client.get(
                "/authorize",
                params={
                    "client_id": _CLIENT_ID,
                    "request_uri": "urn:ietf:params:oauth:request_uri:whatever",
                },
                follow_redirects=False,
            )
        assert resp.status_code == 400
        assert resp.headers["content-type"].startswith("text/html")
        assert "invalid_request" in resp.text


class TestParClientAssertion:
    """Authentification par ``client_assertion`` au push (RFC 7523 §2.2, FAPI1 PAR-2)."""

    @staticmethod
    def _key() -> tuple[RSAPrivateKey, dict[str, object]]:
        """Paire RSA de test et son JWK public ``RS256`` (kid unique)."""
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = private.public_key().public_numbers()
        n = base64.urlsafe_b64encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))
        e = base64.urlsafe_b64encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))
        jwk: dict[str, object] = {
            "kty": "RSA",
            "use": "sig",
            "kid": "par-kid",
            "alg": "RS256",
            "n": n.rstrip(b"=").decode("ascii"),
            "e": e.rstrip(b"=").decode("ascii"),
        }
        return private, jwk

    @staticmethod
    def _assertion(
        private: RSAPrivateKey,
        *,
        aud: object = _ISSUER,
        sub: str | None = None,
        iss: str = "par-jwt",
    ) -> str:
        """Assertion ``private_key_jwt`` fraîche (``iss = sub = client_id``)."""
        now = datetime.now(UTC)
        payload: dict[str, object] = {
            "iss": iss,
            "sub": sub if sub is not None else iss,
            "aud": aud,
            "exp": int(now.timestamp()) + 600,
            "iat": int(now.timestamp()),
            "jti": "n0ce",
        }
        return str(pyjwt.encode(payload, private, algorithm="RS256", headers={"kid": "par-kid"}))

    @staticmethod
    def _usecase(
        client: Client,
    ) -> tuple[
        PushedAuthorizationUseCase, InMemoryClientRepository, InMemoryPushedAuthorizationRepository
    ]:
        clients = InMemoryClientRepository()
        pushed = InMemoryPushedAuthorizationRepository()
        uc = PushedAuthorizationUseCase(
            PushedAuthorizationConfig(
                ttl_seconds=90,
                issuer=_ISSUER,
                token_endpoint=_TOKEN_ENDPOINT,
                par_endpoint=f"{_ISSUER}/par",
            ),
            clients,
            pushed,
            client_assertions=PyJWTClientAssertionVerifier(),
        )
        run(clients.save(client))
        return uc, clients, pushed

    @staticmethod
    def _jwt_client(jwk: dict[str, object]) -> Client:
        """Client ``private_key_jwt`` confidentiel avec ``jwk`` embarqué."""
        return Client(
            client_id="par-jwt",
            redirect_uris=frozenset({"https://app.example/callback"}),
            scopes=frozenset({Scope.OPENID}),
            client_type=ClientType.CONFIDENTIAL,
            token_endpoint_auth_method=TokenEndpointAuthMethod.PRIVATE_KEY_JWT,
            jwks=(jwk,),
        )

    def _push(
        self,
        *,
        aud: object = _ISSUER,
        sub: str | None = None,
        assertion: str = "",
        with_client_id: bool = True,
    ) -> PushResult | PushError:
        """Pousse une demande authentifiée par ``client_assertion`` fraîche."""
        private, jwk = self._key()
        uc, _, _ = self._usecase(self._jwt_client(jwk))
        params: dict[str, str] = dict(_PARAMS)
        if with_client_id:
            params["client_id"] = "par-jwt"
        else:
            params.pop("client_id", None)
        params["client_assertion_type"] = CLIENT_ASSERTION_TYPE_URN
        params["client_assertion"] = assertion or self._assertion(private, aud=aud, sub=sub)
        return run(uc.push(params))

    def test_push_accepts_assertion_with_issuer_audience(self) -> None:
        assert isinstance(self._push(), PushResult)

    def test_push_accepts_array_audience_containing_issuer(self) -> None:
        result = self._push(aud=[_ISSUER, "https://other.example"])
        assert isinstance(result, PushResult)

    def test_push_accepts_token_endpoint_audience(self) -> None:
        result = self._push(aud=_TOKEN_ENDPOINT)
        assert isinstance(result, PushResult)

    def test_push_accepts_par_url_audience(self) -> None:
        result = self._push(aud=f"{_ISSUER}/par")
        assert isinstance(result, PushResult)

    def test_push_rejects_foreign_audience(self) -> None:
        result = self._push(aud="https://foreign.example")
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_push_rejects_wrong_sub(self) -> None:
        result = self._push(sub="autre-client")
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"

    def test_push_rejects_missing_assertion_for_jwt_client(self) -> None:
        _, jwk = self._key()
        uc, _, _ = self._usecase(self._jwt_client(jwk))
        result = run(uc.push({**_PARAMS, "client_id": "par-jwt"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_push_derives_client_id_from_assertion_iss(self) -> None:
        assert isinstance(self._push(with_client_id=False), PushResult)

    def test_push_rejects_confidential_without_secret(self) -> None:
        uc, _, _ = self._usecase(_CONFIDENTIAL_CLIENT)
        result = run(uc.push({**_PARAMS, "client_id": "par-web"}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401


class TestParMtlsClientAuth:
    """Authentification client mTLS au push (RFC 8705 §2, issue #318).

    Un client ``tls_client_auth`` doit être authentifié par le certificat
    présenté à ``POST /par`` : sans extraction du certificat au routeur,
    le push est rejeté ``invalid_client`` même en présence d'un certificat
    valide (modules FAPI2 Security Profile / Message Signing).
    """

    def test_push_accepts_certificate_header(self) -> None:
        pem, _, subject_dn = _self_signed_cert("par-tls-client")
        assert subject_dn == _MTLS_SUBJECT
        with TestClient(_app((_MTLS_SEED,))) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _MTLS_CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-1",
                },
                # PEM URL-encodé : c'est la forme qu'nginx transmet
                # ($ssl_client_escaped_cert, cf. client_tls.py).
                headers={"X-SSL-Client-Cert": quote(pem), "X-Proxy-Secret": _PROXY_SECRET},
            )
        assert resp.status_code == 201
        assert resp.json()["request_uri"].startswith("urn:ietf:params:oauth:request_uri:")

    def test_push_rejects_missing_certificate(self) -> None:
        with TestClient(_app((_MTLS_SEED,))) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _MTLS_CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-1",
                },
            )
        assert resp.status_code == 401
        body = resp.json()
        assert body["error"] == "invalid_client"
        assert body["error_description"] == "Certificat client invalide"

    def test_push_rejects_mismatched_certificate_subject(self) -> None:
        pem, _, _ = _self_signed_cert("autre-client")
        with TestClient(_app((_MTLS_SEED,))) as client:
            resp = client.post(
                "/par",
                data={
                    "response_type": "code",
                    "client_id": _MTLS_CLIENT_ID,
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-1",
                },
                headers={"X-SSL-Client-Cert": quote(pem), "X-Proxy-Secret": _PROXY_SECRET},
            )
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_client"

    def test_push_accepts_presented_certificate(self) -> None:
        _, der, subject_dn = _self_signed_cert("par-tls-client")
        uc, _, _ = _make_usecase(_TLS_CLIENT)
        result = run(
            uc.push(
                {**_PARAMS, "client_id": _MTLS_CLIENT_ID},
                tls_certificate=ClientCertificate(der=der, subject_dn=subject_dn),
            )
        )
        assert isinstance(result, PushResult)

    def test_push_rejects_absent_certificate(self) -> None:
        uc, _, _ = _make_usecase(_TLS_CLIENT)
        result = run(uc.push({**_PARAMS, "client_id": _MTLS_CLIENT_ID}))
        assert isinstance(result, PushError)
        assert result.error == "invalid_client"
        assert result.status_code == 401
