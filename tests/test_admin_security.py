"""Tests de la séparation administration / protocole et de l'authentification JWT.

- Unitaires : ``ClaimRule`` / ``BearerClaimAuthorizer``, ``Settings``
  (rôle, claim, mode de registration), sélection et comportement des
  vérificateurs Bearer (local, JWKS distant, discovery).
- HTTP E2E : CRUD protégés par JWT (401/200) via un vrai access token
  ``client_credentials``, montage conditionnel des routeurs selon le rôle,
  et modes d'autorisation de ``POST /register``.
"""

import asyncio
import base64
import hashlib
import json
from collections.abc import Awaitable
from datetime import datetime, timedelta, timezone
from typing import TypeVar
from urllib.parse import parse_qs, unquote, urlparse

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jwt import PyJWK
from jwt.algorithms import RSAAlgorithm

from puridentityserver.application.claim_authorizer import (
    AccessDecision,
    AdminRoleAuthorizer,
    BearerClaimAuthorizer,
    ClaimRule,
)
from puridentityserver.domain.authorization import Scope
from puridentityserver.domain.jwks import JWTAlgorithm
from puridentityserver.domain.revocation import RevokedSubject, RevokedToken, token_hash
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.infrastructure import bearer as bearer_module
from puridentityserver.infrastructure.bearer import (
    JwksBearerVerifier,
    LocalBearerVerifier,
    build_bearer_verifier,
)
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.memory.keys import InMemoryKeyPairRepository
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.tokens import PyJWTTokenManager
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_ADMIN_API = {"name": "management", "scopes": ["admin"]}
_SAMPLE_API = {"name": "sample-api", "scopes": ["api.read"]}

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

_PLAIN_CLIENT = {
    "client_id": "plain-app",
    "client_secret": "plain-secret",
    "scopes": "openid api.read",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

_REGISTRATION = {
    "redirect_uris": ["https://app.example/callback"],
    "scope": "openid profile email",
}

# Client de flow utilisateur porteur du scope `admin` (scénario de l'audit #345).
_USER_CLIENT = {
    "client_id": "swagger-app",
    "client_secret": "swagger-secret",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid admin",
    "grant_types": ["authorization_code"],
    "client_type": "confidential",
}

# Comptes de connexion du flow utilisateur (alice = rôle admin, bob = member).
_IDENTITY_SEED = {
    "alice": {"email": "alice@example.com", "password": "password"},
    "bob": {"email": "bob@example.com", "password": "password"},
}

_PROFILES = {"alice": {"roles": ["admin"]}, "bob": {"roles": ["member"]}}

# Conforme à la politique de mots de passe par défaut (12+ caractères, classes).
_STRONG_PASSWORD = "Motdepasse123!"


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


def _app(
    *,
    api_resources: tuple[dict[str, object], ...] = (_ADMIN_API, _SAMPLE_API),
    clients_seed: tuple[dict[str, object], ...] = (_ADMIN_CLIENT, _PLAIN_CLIENT),
    **settings: object,
) -> FastAPI:
    """Assemble une application de test (protection admin par défaut)."""
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            api_resources_seed=api_resources,
            clients_seed=clients_seed,
            **settings,
        )
    )


def _access_token(
    client: TestClient,
    *,
    client_id: str = "admin-app",
    client_secret: str = "admin-secret",  # ruff: ignore[hardcoded-password-default] (secret de test)
    scope: str = "openid admin",
) -> str:
    """Émet un access token ``client_credentials`` pour un client de test."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _code_challenge(verifier: str) -> str:
    """Calcule le ``code_challenge`` S256 (RFC 7636 §4.2) du ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _full_app() -> FastAPI:
    """Application complète (protocole + administration) du flow utilisateur.

    Les comptes ``alice``/``bob`` sont seedés avec leurs profils de rôles et
    le client ``swagger-app`` porte le scope ``admin`` en authorization code.
    """
    return _app(
        clients_seed=(_ADMIN_CLIENT, _PLAIN_CLIENT, _USER_CLIENT),
        identity_seed_users=_IDENTITY_SEED,
        users_seed=_PROFILES,
        require_login=True,
    )


def _login(client: TestClient, email: str) -> None:
    """Ouvre une session de navigateur pour ``email`` (cookie de session posé)."""
    response = client.post(
        "/login",
        data={"username": email, "password": "password", "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text


def _user_access_token(client: TestClient, email: str) -> str:
    """Émet un access token ``authorization_code`` (PKCE) pour le compte ``email``."""
    _login(client, email)
    verifier = "puridentity-code-verifier-0123456789abcdefghijklmnopqrstuv"
    authorize = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": "swagger-app",
            "redirect_uri": "https://app.example/callback",
            "scope": "openid admin",
            "state": "state-admin",
            "code_challenge": _code_challenge(verifier),
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert authorize.status_code == 302, authorize.text
    code = parse_qs(urlparse(authorize.headers["location"]).query)["code"][0]
    exchange = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "swagger-app",
            "client_secret": "swagger-secret",
            "code": code,
            "redirect_uri": "https://app.example/callback",
            "code_verifier": verifier,
        },
    )
    assert exchange.status_code == 200, exchange.text
    return str(exchange.json()["access_token"])


class _FakeVerifier:
    """Vérificateur Bearer factice retournant des claims fixes."""

    def __init__(self, claims: dict[str, object] | None) -> None:
        self._claims = claims

    async def verify(self, token: str) -> dict[str, object] | None:
        """Retourne les claims configurés, quel que soit le jeton."""
        return self._claims


class _FakeResponse:
    """Réponse HTTP factice (context manager) pour ``urlopen``."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._payload


class TestClaimRule:
    """Couvre l'évaluation d'un claim (appartenance ``scope``, égalité)."""

    def test_scope_membership(self) -> None:
        rule = ClaimRule("scope", frozenset({"admin"}))

        assert rule.matches({"scope": "openid admin"}) is True
        assert rule.matches({"scope": "openid profile"}) is False

    def test_missing_claim(self) -> None:
        assert ClaimRule("scope", frozenset({"admin"})).matches({}) is False

    def test_non_scope_string_equality(self) -> None:
        rule = ClaimRule("role", frozenset({"operator"}))

        assert rule.matches({"role": "operator"}) is True
        assert rule.matches({"role": "viewer"}) is False

    def test_list_claim_membership(self) -> None:
        rule = ClaimRule("roles", frozenset({"operator"}))

        assert rule.matches({"roles": ["viewer", "operator"]}) is True
        assert rule.matches({"roles": ["viewer"]}) is False

    def test_unsupported_claim_type(self) -> None:
        assert ClaimRule("roles", frozenset({"operator"})).matches({"roles": 42}) is False


class TestBearerClaimAuthorizer:
    """Couvre l'autorisation (jeton valide + claim attendu)."""

    def _authorizer(self, claims: dict[str, object] | None) -> BearerClaimAuthorizer:
        return BearerClaimAuthorizer(
            _FakeVerifier(claims), ClaimRule("scope", frozenset({"admin"}))
        )

    def test_accepts_valid_token_with_claim(self) -> None:
        assert run(self._authorizer({"scope": "openid admin"}).authorise("t")) is True

    def test_rejects_invalid_token(self) -> None:
        assert run(self._authorizer(None).authorise("t")) is False

    def test_rejects_missing_claim(self) -> None:
        assert run(self._authorizer({"scope": "openid"}).authorise("t")) is False


class TestAdminSettings:
    """Couvre les réglages de rôle, de claim et de mode de registration."""

    def test_defaults_are_secure(self) -> None:
        settings = Settings(_env_file=None)

        assert settings.role == "full"
        assert settings.admin_required_claim == "scope"
        assert settings.admin_required_claim_values == ("admin",)
        assert settings.admin_protected is True
        assert settings.registration_initial_access_token_mode == "static"

    def test_management_issuer_defaults_to_server_issuer(self) -> None:
        settings = Settings(issuer=_ISSUER)

        assert settings.management_issuer == _ISSUER

    def test_management_issuer_override(self) -> None:
        settings = Settings(issuer=_ISSUER, management_jwt_issuer="https://admin.example")

        assert settings.management_issuer == "https://admin.example"

    def test_empty_claim_values_disable_protection(self) -> None:
        assert Settings(admin_required_claim_values=()).admin_protected is False

    def test_rejects_unknown_role(self) -> None:
        with pytest.raises(ValueError, match="Rôle non supporté"):
            Settings(role="gateway")

    def test_rejects_unknown_registration_mode(self) -> None:
        with pytest.raises(ValueError, match="Mode d'initial access token non supporté"):
            Settings(registration_initial_access_token_mode="magic")

    def test_env_splits_claim_values(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PURIDENTITYSERVER_ADMIN_REQUIRED_CLAIM_VALUES", "admin, operator")
        monkeypatch.setenv("PURIDENTITYSERVER_REGISTRATION_REQUIRED_CLAIM_VALUES", "register")

        settings = Settings(_env_file=None)

        assert settings.admin_required_claim_values == ("admin", "operator")
        assert settings.registration_required_claim_values == ("register",)

    def test_env_splits_protected_resource_expected_audiences(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(
            "PURIDENTITYSERVER_PROTECTED_RESOURCE_EXPECTED_AUDIENCES",
            "https://api.example/protected, sample-api",
        )

        settings = Settings(_env_file=None)

        assert settings.protected_resource_expected_audiences == (
            "https://api.example/protected",
            "sample-api",
        )


class TestBearerVerifierSelection:
    """Couvre le choix du vérificateur local ou distant (JWKS)."""

    def _manager(self) -> PyJWTTokenManager:
        return PyJWTTokenManager(DefaultKeyManager(InMemoryKeyPairRepository()))

    def test_local_when_issuer_matches(self) -> None:
        settings = Settings(issuer=_ISSUER)

        assert isinstance(
            build_bearer_verifier(settings, self._manager(), InMemoryRevokedTokenRepository()),
            LocalBearerVerifier,
        )

    def test_remote_when_issuer_differs(self) -> None:
        settings = Settings(issuer=_ISSUER, management_jwt_issuer="https://admin.example")

        assert isinstance(
            build_bearer_verifier(settings, self._manager(), InMemoryRevokedTokenRepository()),
            JwksBearerVerifier,
        )

    def test_remote_when_jwks_url_configured(self) -> None:
        settings = Settings(issuer=_ISSUER, management_jwt_jwks_url="https://admin.example/jwks")

        assert isinstance(
            build_bearer_verifier(settings, self._manager(), InMemoryRevokedTokenRepository()),
            JwksBearerVerifier,
        )


class TestLocalBearerVerifierAudience:
    """Couvre le contrôle d'audience du vérificateur local (RFC 9068 §4, issue #342)."""

    def _token(self, manager: PyJWTTokenManager, audience: str | list[str] = "management") -> str:
        """Émet un access token local portant ``audience``."""
        return run(
            manager.create_access_token(
                algorithm=JWTAlgorithm.RS256,
                issuer=_ISSUER,
                subject="admin-app",
                audience=audience,
                expires_at=9999999999,
                issued_at=1000000000,
                scopes=frozenset({Scope("admin")}),
            )
        )

    def _manager(self) -> PyJWTTokenManager:
        return PyJWTTokenManager(DefaultKeyManager(InMemoryKeyPairRepository()))

    def test_accepts_token_with_expected_audience(self) -> None:
        manager = self._manager()
        verifier = LocalBearerVerifier(
            manager, _ISSUER, InMemoryRevokedTokenRepository(), audience="management"
        )

        claims = run(verifier.verify(self._token(manager)))

        assert claims is not None
        assert claims["aud"] == "management"

    def test_accepts_token_with_audience_list_containing_expected(self) -> None:
        manager = self._manager()
        verifier = LocalBearerVerifier(
            manager, _ISSUER, InMemoryRevokedTokenRepository(), audience="management"
        )

        claims = run(verifier.verify(self._token(manager, ["other", "management"])))

        assert claims is not None

    def test_refuses_token_with_foreign_audience(self) -> None:
        manager = self._manager()
        verifier = LocalBearerVerifier(
            manager, _ISSUER, InMemoryRevokedTokenRepository(), audience="management"
        )

        assert run(verifier.verify(self._token(manager, "other-app"))) is None

    def test_empty_audience_disables_check(self) -> None:
        manager = self._manager()
        verifier = LocalBearerVerifier(manager, _ISSUER, InMemoryRevokedTokenRepository())

        assert run(verifier.verify(self._token(manager, "other-app"))) is not None

    def test_refuses_invalid_token(self) -> None:
        verifier = LocalBearerVerifier(
            self._manager(), _ISSUER, InMemoryRevokedTokenRepository(), audience="management"
        )

        assert run(verifier.verify("pas-un-jwt")) is None


class TestJwksBearerVerifier:
    """Couvre la validation distante (discovery, signature, échecs)."""

    def test_fetch_json_parses_payload(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            bearer_module, "urlopen", lambda url, timeout: _FakeResponse(b'{"a": 1}')
        )

        assert bearer_module._fetch_json("https://x/metadata") == {"a": 1}

    def test_fetch_json_ignores_non_object(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(bearer_module, "urlopen", lambda url, timeout: _FakeResponse(b"[1, 2]"))

        assert bearer_module._fetch_json("https://x/metadata") == {}

    def test_accepts_token_signed_by_discovered_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token = pyjwt.encode({"iss": _ISSUER, "sub": "s", "scope": "admin"}, key, "RS256")
        public_jwk = PyJWK(json.loads(RSAAlgorithm.to_jwk(key.public_key())))

        class _FakeClient:
            def __init__(self, url: str, timeout: int) -> None:
                self.url = url

            def get_signing_key_from_jwt(self, raw: str) -> object:
                return public_jwk

        monkeypatch.setattr(bearer_module, "PyJWKClient", _FakeClient)
        verifier = JwksBearerVerifier(issuer=_ISSUER, jwks_url="https://admin.example/jwks")

        claims = run(verifier.verify(token))

        assert claims is not None
        assert claims["scope"] == "admin"

    def test_discovers_jwks_url(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, str] = {}

        class _FakeClient:
            def __init__(self, url: str, timeout: int) -> None:
                captured["url"] = url

            def get_signing_key_from_jwt(self, raw: str) -> object:
                raise pyjwt.PyJWTError("boom")

        monkeypatch.setattr(bearer_module, "PyJWKClient", _FakeClient)
        monkeypatch.setattr(
            bearer_module,
            "_fetch_json",
            lambda url: {"jwks_uri": "https://admin.example/keys"},
        )
        verifier = JwksBearerVerifier(issuer=_ISSUER)

        assert run(verifier.verify("token")) is None
        assert captured["url"] == "https://admin.example/keys"

    def test_returns_none_when_discovery_lacks_jwks_uri(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(bearer_module, "_fetch_json", lambda url: {})
        verifier = JwksBearerVerifier(issuer=_ISSUER)

        assert run(verifier.verify("token")) is None


class TestAdminApiAuthentication:
    """Couvre la protection JWT des CRUD d'administration."""

    def test_crud_requires_token_by_default(self) -> None:
        with TestClient(_app()) as client:
            assert client.get("/api-resources").status_code == 401
            assert client.get("/identity-resources").status_code == 401

    def test_unauthorized_response_advertises_bearer(self) -> None:
        with TestClient(_app()) as client:
            response = client.get("/api-resources")

        assert response.headers["www-authenticate"] == "Bearer"

    def test_rejects_token_without_admin_scope(self) -> None:
        with TestClient(_app()) as client:
            token = _access_token(
                client, client_id="plain-app", client_secret="plain-secret", scope="openid api.read"
            )
            response = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})

        assert response.status_code == 401

    def test_accepts_token_with_admin_scope(self) -> None:
        with TestClient(_app()) as client:
            token = _access_token(client)
            api = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})
            identity = client.get(
                "/identity-resources", headers={"authorization": f"Bearer {token}"}
            )

        assert api.status_code == 200
        assert identity.status_code == 200

    def test_custom_claim_is_enforced(self) -> None:
        with TestClient(
            _app(admin_required_claim="role", admin_required_claim_values=("operator",))
        ) as client:
            token = _access_token(client)
            response = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})

        assert response.status_code == 401


class TestRoleMounting:
    """Couvre le montage conditionnel des routeurs selon le rôle."""

    def test_protocol_role_omits_admin_endpoints(self) -> None:
        with TestClient(_app(role="protocol", admin_required_claim_values=())) as client:
            assert client.get("/api-resources").status_code == 404
            assert client.get("/identity-resources").status_code == 404
            assert client.get("/.well-known/openid-configuration").status_code == 200

    def test_admin_role_omits_protocol_endpoints(self) -> None:
        with TestClient(_app(role="admin", admin_required_claim_values=())) as client:
            assert client.get("/api-resources").status_code == 200
            assert client.get("/identity-resources").status_code == 200
            assert client.get("/.well-known/openid-configuration").status_code == 404
            assert client.get("/authorize").status_code == 404
            assert client.get("/.well-known/jwks.json").status_code == 404


class TestRegistrationAuthorizationModes:
    """Couvre les modes ``static`` / ``jwt`` / ``disabled`` de ``POST /register``."""

    def test_static_mode_uses_hashed_initial_token(self) -> None:
        with TestClient(
            _app(registration_enabled=True, registration_initial_access_tokens=("registrar",))
        ) as client:
            assert client.post("/register", json=_REGISTRATION).status_code == 401
            response = client.post(
                "/register",
                json=_REGISTRATION,
                headers={"authorization": "Bearer registrar"},
            )

        assert response.status_code == 201

    def test_jwt_mode_requires_authorized_token(self) -> None:
        with TestClient(
            _app(
                registration_enabled=True,
                registration_initial_access_token_mode="jwt",
                registration_required_claim_values=("admin",),
            )
        ) as client:
            assert client.post("/register", json=_REGISTRATION).status_code == 401
            token = _access_token(client)
            response = client.post(
                "/register",
                json=_REGISTRATION,
                headers={"authorization": f"Bearer {token}"},
            )

        assert response.status_code == 201

    def test_disabled_mode_allows_registration(self) -> None:
        with TestClient(
            _app(
                registration_enabled=True,
                registration_initial_access_token_mode="disabled",
            )
        ) as client:
            response = client.post("/register", json=_REGISTRATION)

        assert response.status_code == 201


class _FakeUsers:
    """Lecteur de profils factice (port ``UserReader``)."""

    def __init__(self, profiles: dict[str, UserClaims]) -> None:
        self._profiles = profiles

    async def find_by_subject(self, subject: str) -> UserClaims | None:
        """Retourne le profil seedé pour ``subject``, ou ``None``."""
        return self._profiles.get(subject)


class TestAdminRoleAuthorizer:
    """Couvre le contrôle de rôle utilisateur des routes d'administration (issue #345)."""

    def test_machine_token_is_admitted_on_claim_only(self) -> None:
        """Un jeton ``client_credentials`` (``sub`` = ``client_id``) n'a pas de rôle."""
        authorizer = AdminRoleAuthorizer(_FakeUsers({}))

        assert run(authorizer.allows({"sub": "admin-app", "client_id": "admin-app"})) is True

    def test_user_token_with_admin_role_is_admitted(self) -> None:
        users = _FakeUsers(
            {"uuid-alice": UserClaims(subject="uuid-alice", claims={"roles": ["admin"]})}
        )
        authorizer = AdminRoleAuthorizer(users)

        assert run(authorizer.allows({"sub": "uuid-alice", "client_id": "swagger-app"})) is True

    def test_user_token_with_member_role_is_refused(self) -> None:
        users = _FakeUsers(
            {"uuid-bob": UserClaims(subject="uuid-bob", claims={"roles": ["member"]})}
        )
        authorizer = AdminRoleAuthorizer(users)

        assert run(authorizer.allows({"sub": "uuid-bob", "client_id": "swagger-app"})) is False

    def test_user_token_without_local_profile_is_refused(self) -> None:
        """Un sujet sans profil local (compte fraîchement créé) est refusé."""
        authorizer = AdminRoleAuthorizer(_FakeUsers({}))

        assert run(authorizer.allows({"sub": "uuid-ghost", "client_id": "swagger-app"})) is False

    def test_token_without_subject_is_refused(self) -> None:
        authorizer = AdminRoleAuthorizer(_FakeUsers({}))

        assert run(authorizer.allows({"client_id": "swagger-app"})) is False

    def test_roles_as_plain_string_are_refused(self) -> None:
        """Le rôle doit être une liste de valeurs : une chaîne brute est refusée."""
        users = _FakeUsers({"u": UserClaims(subject="u", claims={"roles": "admin"})})
        authorizer = AdminRoleAuthorizer(users)

        assert run(authorizer.allows({"sub": "u", "client_id": "app"})) is False

    def test_check_reports_forbidden_for_member(self) -> None:
        users = _FakeUsers({"u": UserClaims(subject="u", claims={"roles": ["member"]})})
        authorizer = BearerClaimAuthorizer(
            _FakeVerifier({"sub": "u", "client_id": "app", "scope": "admin"}),
            ClaimRule("scope", frozenset({"admin"})),
            role_authorizer=AdminRoleAuthorizer(users),
        )

        assert run(authorizer.check("jeton")) is AccessDecision.FORBIDDEN

    def test_check_reports_authorised_for_machine_token(self) -> None:
        authorizer = BearerClaimAuthorizer(
            _FakeVerifier({"sub": "app", "client_id": "app", "scope": "admin"}),
            ClaimRule("scope", frozenset({"admin"})),
            role_authorizer=AdminRoleAuthorizer(_FakeUsers({})),
        )

        assert run(authorizer.check("jeton")) is AccessDecision.AUTHORISED

    def test_check_keeps_unauthorised_without_claim(self) -> None:
        """Le claim reste la première porte : sans lui, pas de 403 mais un 401."""
        authorizer = BearerClaimAuthorizer(
            _FakeVerifier({"sub": "u", "client_id": "app"}),
            ClaimRule("scope", frozenset({"admin"})),
            role_authorizer=AdminRoleAuthorizer(_FakeUsers({})),
        )

        assert run(authorizer.check("jeton")) is AccessDecision.UNAUTHORISED

    def test_check_without_role_authorizer_stays_claim_only(self) -> None:
        """L'autorisation de registration (mode ``jwt``) ignore les rôles."""
        authorizer = BearerClaimAuthorizer(
            _FakeVerifier({"sub": "u", "scope": "admin"}),
            ClaimRule("scope", frozenset({"admin"})),
        )

        assert run(authorizer.check("jeton")) is AccessDecision.AUTHORISED


class TestUserRoleOnAdminRoutes:
    """Couvre les CRUD admin face à un jeton émis à un utilisateur (issue #345)."""

    def test_member_user_is_forbidden(self) -> None:
        """Le scope ``admin`` du client ne suffit plus : bob (member) reçoit un 403."""
        with TestClient(_full_app()) as client:
            token = _user_access_token(client, "bob@example.com")
            listed = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})
            created = client.post(
                "/api-resources",
                json={"name": "by-bob", "scopes": ["api.read"]},
                headers={"authorization": f"Bearer {token}"},
            )

        assert listed.status_code == 403
        assert listed.headers["www-authenticate"] == 'Bearer error="insufficient_scope"'
        assert created.status_code == 403

    def test_admin_user_is_authorised(self) -> None:
        """Alice (rôle ``admin``) conserve l'accès complet aux CRUD."""
        with TestClient(_full_app()) as client:
            token = _user_access_token(client, "alice@example.com")
            listed = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})
            created = client.post(
                "/api-resources",
                json={"name": "by-alice", "scopes": ["api.read"]},
                headers={"authorization": f"Bearer {token}"},
            )

        assert listed.status_code == 200
        assert created.status_code == 201

    def test_machine_token_is_unaffected(self) -> None:
        """Le jeton ``client_credentials`` (M2M) ne subit pas le contrôle de rôle."""
        with TestClient(_full_app()) as client:
            token = _access_token(client)
            listed = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})

        assert listed.status_code == 200

    def test_fresh_signup_is_forbidden(self) -> None:
        """Un compte créé par ``prompt=create`` n'a aucun rôle : 403 (issue #345)."""
        verifier = "puridentity-code-verifier-0123456789abcdefghijklmnopqrstuv"
        with TestClient(_full_app()) as client:
            start = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": "swagger-app",
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid admin",
                    "state": "state-create",
                    "prompt": "create",
                    "code_challenge": _code_challenge(verifier),
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            assert start.status_code == 302, start.text
            next_target = unquote(parse_qs(urlparse(start.headers["location"]).query)["next"][0])
            signup = client.post(
                "/signup",
                data={
                    "email": "inscrit-345@example.com",
                    "password": _STRONG_PASSWORD,
                    "next": next_target,
                },
                follow_redirects=False,
            )
            assert signup.status_code == 302, signup.text
            parsed = urlparse(next_target)
            replayed = client.get(f"{parsed.path}?{parsed.query}", follow_redirects=False)
            assert replayed.status_code == 302, replayed.text
            code = parse_qs(urlparse(replayed.headers["location"]).query)["code"][0]
            exchange = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": "swagger-app",
                    "client_secret": "swagger-secret",
                    "code": code,
                    "redirect_uri": "https://app.example/callback",
                    "code_verifier": verifier,
                },
            )
            assert exchange.status_code == 200, exchange.text
            token = str(exchange.json()["access_token"])

            response = client.get("/api-resources", headers={"authorization": f"Bearer {token}"})

        # Le claim `admin` est présent (le 403 prouve le contrôle de rôle, pas un 401).
        assert response.status_code == 403
        assert response.headers["www-authenticate"] == 'Bearer error="insufficient_scope"'


def _in_five_minutes() -> datetime:
    """Échéance courante + 5 minutes (fenêtre d'expiration des entrées denylist)."""
    return datetime.now(timezone.utc) + timedelta(minutes=5)


class _StubTokenManager:
    """Validateur de jetons qui renvoie des claims fixes (sans couche crypto)."""

    def __init__(self, claims: dict[str, object] | None) -> None:
        """Mémorise les claims à restituer (``None`` simule un jeton invalide)."""
        self._claims = claims

    async def validate_access_token(self, *, token: str, issuer: str) -> dict[str, object] | None:
        """Restitue les claims prédéfinis (paramètres ignorés)."""
        return self._claims


class TestLocalBearerVerifierRevocation:
    """Couvre l'opposition du denylist dans le vérificateur local (issue #348)."""

    def _verifier(
        self, claims: dict[str, object] | None, repository: InMemoryRevokedTokenRepository
    ) -> LocalBearerVerifier:
        """Construit le vérificateur local avec les claims et le denylist donnés."""
        return LocalBearerVerifier(_StubTokenManager(claims), _ISSUER, repository)

    def test_accepts_valid_token(self) -> None:
        """Un jeton valide et non révoqué reste accepté (non-régression)."""
        repository = InMemoryRevokedTokenRepository()
        claims = {"sub": "alice", "scope": "admin"}

        result = asyncio.run(self._verifier(claims, repository).verify("jwt-valide"))

        assert result == claims

    def test_refuses_revoked_token(self) -> None:
        """L'empreinte d'un jeton révoqué (RFC 7009) est refusée."""
        repository = InMemoryRevokedTokenRepository()
        asyncio.run(
            repository.save(
                RevokedToken(token_hash=token_hash("jwt-revoque"), expires_at=_in_five_minutes())
            )
        )

        result = asyncio.run(self._verifier({"sub": "alice"}, repository).verify("jwt-revoque"))

        assert result is None

    def test_refuses_subject_revoked(self) -> None:
        """Un sujet révoqué (receiver SSF) est refusé même avec un jeton intègre."""
        repository = InMemoryRevokedTokenRepository()
        asyncio.run(
            repository.save_subject(RevokedSubject(subject="alice", expires_at=_in_five_minutes()))
        )

        result = asyncio.run(self._verifier({"sub": "alice"}, repository).verify("jwt"))

        assert result is None

    def test_invalid_token_short_circuits(self) -> None:
        """Un jeton invalide est rejeté avant toute consultation du denylist."""
        repository = InMemoryRevokedTokenRepository()

        result = asyncio.run(self._verifier(None, repository).verify("jwt"))

        assert result is None

    def test_other_subject_still_accepted(self) -> None:
        """La révocation d'un sujet n'affecte pas un autre sujet."""
        repository = InMemoryRevokedTokenRepository()
        asyncio.run(
            repository.save_subject(RevokedSubject(subject="bob", expires_at=_in_five_minutes()))
        )

        result = asyncio.run(self._verifier({"sub": "alice"}, repository).verify("jwt"))

        assert result is not None


class TestRevocationOnAdminRoutes:
    """La révocation RFC 7009 neutralise l'accès aux CRUD admin (issue #348)."""

    def test_revoked_user_token_loses_admin_access(self) -> None:
        """AT utilisateur admin révoqué → 401 sur les CRUD (200 avant révocation)."""
        with TestClient(_full_app()) as client:
            token = _user_access_token(client, "alice@example.com")
            headers = {"authorization": f"Bearer {token}"}
            before = client.get("/api-resources", headers=headers)
            assert before.status_code == 200

            revoked = client.post(
                "/revoke",
                data={
                    "token": token,
                    "client_id": "swagger-app",
                    "client_secret": "swagger-secret",
                },
            )
            assert revoked.status_code == 200, revoked.text
            after = client.get("/api-resources", headers=headers)

        assert after.status_code == 401
        assert after.headers["www-authenticate"] == "Bearer"

    def test_revoked_machine_token_loses_admin_access(self) -> None:
        """AT ``client_credentials`` révoqué → 401 (le M2M n'échappe pas à la denylist)."""
        with TestClient(_full_app()) as client:
            token = _access_token(client)
            headers = {"authorization": f"Bearer {token}"}
            before = client.get("/api-resources", headers=headers)
            assert before.status_code == 200

            revoked = client.post(
                "/revoke",
                data={
                    "token": token,
                    "client_id": "admin-app",
                    "client_secret": "admin-secret",
                },
            )
            assert revoked.status_code == 200, revoked.text
            after = client.get("/api-resources", headers=headers)

        assert after.status_code == 401
        assert after.headers["www-authenticate"] == "Bearer"
