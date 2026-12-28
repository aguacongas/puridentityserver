"""Tests des routes d'administration des comptes utilisateurs (issue #385).

Couvre la liste paginée ``GET /users`` (fusion compte + profil + état MFA,
tri par email, bornes de pagination), la lecture, la mise à jour (email,
rôles, activation, mot de passe), la suppression, la réinitialisation de
mot de passe, la révocation d'enrollment MFA, le listing et la révocation
des consentements, la protection JWT admin, le refus de connexion d'un
compte désactivé, le montage selon le rôle et les rejets de corps ou
erreurs métier (400/404/409). La cascade de suppression et la traduction
des erreurs du domaine sont testées en unitaire sur les stores mémoire.
"""

import asyncio
import base64
import hashlib
from collections.abc import AsyncIterator, Awaitable
from datetime import timedelta
from typing import NamedTuple, TypeVar
from urllib.parse import parse_qs, unquote, urlparse

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.user_admin import (
    UserAdminError,
    UserAdminUseCase,
    parse_patch,
)
from puridentityserver.domain.account import (
    Account,
    AccountNotFoundError,
    EmailAlreadyUsedError,
    InvalidAccountEmailError,
    InvalidAccountPasswordError,
)
from puridentityserver.domain.authorization import Consent, RefreshToken, Scope
from puridentityserver.domain.mfa import MfaCredential
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.identity.config import apply_schema, seed_users
from puridentityserver.infrastructure.accounts import IdentityAccountRepository
from puridentityserver.infrastructure.persistence.memory.consents import (
    InMemoryConsentRepository,
)
from puridentityserver.infrastructure.persistence.memory.mfa import InMemoryMfaRepository
from puridentityserver.infrastructure.persistence.memory.refresh_tokens import (
    InMemoryRefreshTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.users import InMemoryUserRepository
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.repositories.account_repository import AccountRepository
from puridentityserver.interfaces.repositories.consent_repository import ConsentRepository
from puridentityserver.interfaces.repositories.mfa_repository import MfaRepository
from puridentityserver.interfaces.repositories.refresh_token_repository import (
    RefreshTokenRepository,
)
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)
from puridentityserver.interfaces.repositories.user_repository import UserRepository
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_ADMIN_API = {"name": "management", "scopes": ["admin"]}

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

# Comptes seedés : alice (admin), bob (member), carol (sans profil) et dave
# (réservé au test de suppression, pour ne pas impacter les autres).
_IDENTITY_SEED = {
    "alice": {"email": "alice.users-admin@example.com", "password": "password"},
    "bob": {"email": "bob.users-admin@example.com", "password": "password"},
    "carol": {"email": "carol.users-admin@example.com", "password": "password"},
    "dave": {"email": "dave.users-admin@example.com", "password": "password"},
}

_PROFILES = {"alice": {"roles": ["admin"]}, "bob": {"roles": ["member"]}}

# Client de flux utilisé pour créer un consentement réel (issue #385).
_FLOW_REDIRECT_URI = "https://consent.example/callback"

_FLOW_CLIENT = {
    "client_id": "consent-app",
    "client_secret": "consent-secret",
    "redirect_uris": [_FLOW_REDIRECT_URI],
    "scopes": "openid profile offline_access",
    "grant_types": ["authorization_code", "refresh_token"],
    "client_type": "confidential",
    "require_consent": True,
}

# Compte du test unitaire (hors seed applicatif, pour isoler les stores).
_UNIT_EMAIL = "unit.users-admin@example.com"

_UNKNOWN_SUBJECT = "00000000-0000-4000-8000-000000000000"

# Conformes à la politique de mots de passe par défaut (12+ caractères, classes).
_STRONG_PASSWORD = "Motdepasse123!"
_RESET_PASSWORD = "NouveauMotDePasse789!"


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


@pytest.fixture(autouse=True)
def _fresh_identity_store(monkeypatch: pytest.MonkeyPatch) -> None:
    """Repasse l'identité mémoire à vide : ses globals survivent aux tests.

    Sans cela, les comptes seedés d'un test restent dans le store du processus
    et les tests suivants (emails différents, suppression, réécriture) voient un
    état qu'ils n'attendent pas.
    """
    from puridentityserver.identity import config as identity_config

    monkeypatch.setattr(identity_config, "_storage_type", "memory")
    monkeypatch.setattr(identity_config, "_memory_users", None)
    monkeypatch.setattr(identity_config, "_engine", None)


def _app(**settings: object) -> FastAPI:
    """Assemble une application « protocole + administration » de test.

    La protection JWT est désactivée par défaut (les tests CRUD
    n'envoient pas de jeton) ; passer ``admin_required_claim_values`` pour
    l'activer. Les comptes et profils sont seedés au démarrage du
    protocole, les profils étant rattachés au ``subject`` UUID du compte.
    """
    settings.setdefault("admin_required_claim_values", ())
    settings.setdefault("identity_seed_users", _IDENTITY_SEED)
    settings.setdefault("users_seed", _PROFILES)
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            api_resources_seed=(_ADMIN_API,),
            clients_seed=(_ADMIN_CLIENT, _FLOW_CLIENT),
            **settings,
        )
    )


def _s256(verifier: str) -> str:
    """Calcule le ``code_challenge`` S256 (RFC 7636 §4.2) du ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _headers(token: str) -> dict[str, str]:
    """En-tête ``Authorization`` Bearer du jeton fourni."""
    return {"Authorization": f"Bearer {token}"}


def _token(client: TestClient) -> str:
    """Émet un access token ``client_credentials`` portant le scope admin."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "admin-app",
            "client_secret": "admin-secret",
            "scope": "admin",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _accounts(client: TestClient, token: str) -> list[dict[str, object]]:
    """Liste tous les comptes (page par défaut) et valide la forme de la page."""
    response = client.get("/users", headers=_headers(token))
    assert response.status_code == 200, response.text
    page = response.json()
    assert {"items", "total", "offset", "limit"} <= page.keys(), page
    return list(page["items"])


def _subject_of(accounts: list[dict[str, object]], email: str) -> str:
    """Retourne le ``subject`` du compte dont l'email correspond (échec sinon)."""
    for account in accounts:
        if account["email"] == email:
            return str(account["subject"])
    raise AssertionError(f"compte introuvable : {email}")


def _login(client: TestClient, email: str, password: str) -> httpx.Response:
    """Tente une connexion formulaire (sans suivre la redirection)."""
    return client.post(
        "/login",
        data={"username": email, "password": password, "next": "/"},
        follow_redirects=False,
    )


class TestUsersRoutes:
    """Routes ``/users`` du serveur d'administration (protection JWT désactivée)."""

    def test_list_merges_accounts_profiles_and_mfa(self) -> None:
        """La liste fusionne compte, profil (rôles) et enrollment MFA, triée par email."""
        with TestClient(_app()) as client:
            token = _token(client)
            accounts = _accounts(client, token)

        emails = [str(account["email"]) for account in accounts]
        assert len(accounts) >= 4
        assert emails == sorted(emails, key=str.lower)
        by_email = {str(account["email"]): account for account in accounts}
        alice = by_email["alice.users-admin@example.com"]
        bob = by_email["bob.users-admin@example.com"]
        carol = by_email["carol.users-admin@example.com"]
        assert alice["roles"] == ["admin"]
        assert bob["roles"] == ["member"]
        assert carol["roles"] == []
        assert alice["claims"]["roles"] == ["admin"]
        assert "address" in alice["claims"]
        assert carol["claims"] == {}
        for account in (alice, bob, carol):
            assert account["is_active"] is True
            assert account["is_verified"] is False
            assert account["mfa_enabled"] is False
            assert "password" not in account
            assert "hashed_password" not in account

    def test_profile_claims_are_exposed_including_address(self) -> None:
        """Les claims du profil (dont address, issue #423) sont exposés en lecture."""
        address = {
            "formatted": "1 rue de la Paix\n75002 Paris",
            "locality": "Paris",
            "postal_code": "75002",
            "country": "FR",
        }
        seed = {"alice": {"roles": ["admin"], "name": "Alice A", "address": address}}
        with TestClient(_app(users_seed=seed)) as client:
            token = _token(client)
            accounts = _accounts(client, token)
            alice_subject = _subject_of(accounts, "alice.users-admin@example.com")
            carol_subject = _subject_of(accounts, "carol.users-admin@example.com")
            alice = client.get(f"/users/{alice_subject}", headers=_headers(token))
            carol = client.get(f"/users/{carol_subject}", headers=_headers(token))

        assert alice.status_code == 200, alice.text
        claims = alice.json()["claims"]
        # Le seed fusionne le profil fourni avec le profil de démonstration
        # par défaut : on vérifie l'inclusion, pas l'égalité stricte.
        for key, value in address.items():
            assert claims["address"][key] == value
        assert claims["name"].startswith("Alice")
        assert claims["roles"] == ["admin"]
        assert carol.json()["claims"] == {}

    def test_list_requires_admin_token(self) -> None:
        """Sans jeton portant le claim admin, la liste est refusée (401 Bearer)."""
        with TestClient(_app(admin_required_claim_values=("admin",))) as client:
            token = _token(client)
            denied = client.get("/users")
            allowed = client.get("/users", headers=_headers(token))

        assert denied.status_code == 401
        assert denied.headers["www-authenticate"] == "Bearer"
        assert allowed.status_code == 200, allowed.text

    def test_list_pagination_bounds(self) -> None:
        """Les bornes de page sont appliquées : découpage valide, hors bornes en 422."""
        with TestClient(_app()) as client:
            token = _token(client)
            page = client.get("/users?limit=1&offset=1", headers=_headers(token))
            beyond = client.get("/users?offset=9999", headers=_headers(token))
            zero = client.get("/users?limit=0", headers=_headers(token))
            too_large = client.get("/users?limit=101", headers=_headers(token))
            negative = client.get("/users?offset=-1", headers=_headers(token))

        assert page.status_code == 200, page.text
        assert page.json()["offset"] == 1
        assert len(page.json()["items"]) == 1
        assert beyond.status_code == 200
        assert beyond.json()["items"] == []
        assert beyond.json()["total"] >= 4
        assert zero.status_code == 422
        assert too_large.status_code == 422
        assert negative.status_code == 422

    def test_read_account(self) -> None:
        """La lecture renvoie le compte fusionné ; inconnu ou UUID invalide en 404."""
        with TestClient(_app()) as client:
            token = _token(client)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            found = client.get(f"/users/{subject}", headers=_headers(token))
            unknown = client.get(f"/users/{_UNKNOWN_SUBJECT}", headers=_headers(token))
            malformed = client.get("/users/pas-un-uuid", headers=_headers(token))

        assert found.status_code == 200, found.text
        body = found.json()
        assert body["subject"] == subject
        assert body["email"] == "alice.users-admin@example.com"
        assert body["roles"] == ["admin"]
        assert "password" not in body
        for missing in (unknown, malformed):
            assert missing.status_code == 404
            assert missing.json()["error"] == "unknown_user"

    def test_update_email_roles_and_activation(self) -> None:
        """PUT met à jour email, rôles et statut, puis restitue l'état initial."""
        with TestClient(_app()) as client:
            token = _token(client)
            subject = _subject_of(_accounts(client, token), "carol.users-admin@example.com")
            renamed = client.put(
                f"/users/{subject}",
                json={"email": "carole.users-admin@example.com", "roles": ["admin"]},
                headers=_headers(token),
            )
            reread = client.get(f"/users/{subject}", headers=_headers(token))
            deactivated = client.put(
                f"/users/{subject}", json={"is_active": False}, headers=_headers(token)
            )
            restored = client.put(
                f"/users/{subject}",
                json={
                    "email": "carol.users-admin@example.com",
                    "is_active": True,
                    "roles": [],
                },
                headers=_headers(token),
            )

        assert renamed.status_code == 200, renamed.text
        assert renamed.json()["email"] == "carole.users-admin@example.com"
        assert renamed.json()["roles"] == ["admin"]
        assert reread.status_code == 200, reread.text
        assert reread.json()["email"] == "carole.users-admin@example.com"
        assert reread.json()["roles"] == ["admin"]
        assert deactivated.json()["is_active"] is False
        assert restored.json()["is_active"] is True
        assert restored.json()["roles"] == []

    def test_update_rejects_invalid_payloads(self) -> None:
        """Champ inconnu, type invalide ou corps non objet sont refusés en 400."""
        with TestClient(_app()) as client:
            token = _token(client)
            headers = {
                **_headers(token),
                "Content-Type": "application/json",
            }
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            rejections = [
                client.put(f"/users/{subject}", json={"pseudo": "x"}, headers=headers),
                client.put(f"/users/{subject}", json={"is_active": "oui"}, headers=headers),
                client.put(f"/users/{subject}", json={"email": ""}, headers=headers),
                client.put(f"/users/{subject}", json={"password": ""}, headers=headers),
                client.put(f"/users/{subject}", json={"roles": "admin"}, headers=headers),
                client.put(f"/users/{subject}", json=["email"], headers=headers),
                client.put(f"/users/{subject}", content="{", headers=headers),
                client.put(f"/users/{_UNKNOWN_SUBJECT}", json={"is_active": True}, headers=headers),
            ]

        for rejection in rejections[:7]:
            assert rejection.status_code == 400, rejection.text
            assert rejection.json()["error"] == "invalid_request"
        assert rejections[7].status_code == 404
        assert rejections[7].json()["error"] == "unknown_user"

    def test_update_rejects_duplicate_email(self) -> None:
        """Un email déjà porté par un autre compte est refusé en 409."""
        with TestClient(_app()) as client:
            token = _token(client)
            accounts = _accounts(client, token)
            subject = _subject_of(accounts, "carol.users-admin@example.com")
            conflict = client.put(
                f"/users/{subject}",
                json={"email": "alice.users-admin@example.com"},
                headers=_headers(token),
            )

        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"] == "email_exists"

    def test_update_password_applies_policy_and_invalidates_old_password(self) -> None:
        """Le mot de passe imposé par PUT respecte la politique et invalide l'ancien."""
        with TestClient(_app()) as client:
            token = _token(client)
            subject = _subject_of(_accounts(client, token), "carol.users-admin@example.com")
            weak = client.put(
                f"/users/{subject}", json={"password": "court"}, headers=_headers(token)
            )
            strong = client.put(
                f"/users/{subject}",
                json={"password": _STRONG_PASSWORD},
                headers=_headers(token),
            )
            fresh_login = _login(client, "carol.users-admin@example.com", _STRONG_PASSWORD)
            stale_login = _login(client, "carol.users-admin@example.com", "password")

        assert weak.status_code == 400, weak.text
        assert weak.json()["error"] == "invalid_password"
        assert strong.status_code == 200, strong.text
        assert "password" not in strong.json()
        assert fresh_login.status_code == 302
        assert fresh_login.headers["location"] == "/"
        assert "set-cookie" in fresh_login.headers
        assert stale_login.status_code == 302
        assert "error=" in stale_login.headers["location"]
        assert "identifiants" in unquote(stale_login.headers["location"])

    def test_deactivated_account_cannot_login(self) -> None:
        """Un compte désactivé ne peut plus se connecter, et se réactive au besoin."""
        with TestClient(_app()) as client:
            token = _token(client)
            subject = _subject_of(_accounts(client, token), "carol.users-admin@example.com")
            prepared = client.put(
                f"/users/{subject}",
                json={"password": _STRONG_PASSWORD},
                headers=_headers(token),
            )
            deactivated = client.put(
                f"/users/{subject}", json={"is_active": False}, headers=_headers(token)
            )
            refused = _login(client, "carol.users-admin@example.com", _STRONG_PASSWORD)
            reactivated = client.put(
                f"/users/{subject}", json={"is_active": True}, headers=_headers(token)
            )
            accepted = _login(client, "carol.users-admin@example.com", _STRONG_PASSWORD)

        assert prepared.status_code == 200, prepared.text
        assert deactivated.json()["is_active"] is False
        assert refused.status_code == 302
        assert "error=" in refused.headers["location"]
        assert "identifiants" in unquote(refused.headers["location"])
        assert "set-cookie" not in refused.headers
        assert reactivated.json()["is_active"] is True
        assert accepted.status_code == 302
        assert accepted.headers["location"] == "/"

    def test_deactivation_invalidates_issued_refresh_token(self) -> None:
        """« Ni token » : le refresh émis avant désactivation est refusé (400)."""
        verifier = "puridentity-refresh-verifier-0123456789abcdefghijklmnop"
        params = {
            "response_type": "code",
            "client_id": "consent-app",
            "redirect_uri": _FLOW_REDIRECT_URI,
            "scope": "openid offline_access",
            "state": "st-385-refresh",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
        }
        with TestClient(_app()) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            login = client.post(
                "/login",
                data={
                    "username": "alice.users-admin@example.com",
                    "password": "password",
                    "next": "/",
                },
                follow_redirects=False,
            )
            authorize = client.get("/authorize", params=params, follow_redirects=False)
            decision = client.post(
                "/consent",
                data={**params, "nonce": "", "response_mode": "", "action": "authorize"},
                follow_redirects=False,
            )
            code = parse_qs(urlparse(decision.headers["location"]).query)["code"][0]
            issued = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": "consent-app",
                    "client_secret": "consent-secret",
                    "code": code,
                    "redirect_uri": _FLOW_REDIRECT_URI,
                    "code_verifier": verifier,
                },
            )
            assert issued.status_code == 200, issued.text
            rotated = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": "consent-app",
                    "client_secret": "consent-secret",
                    "refresh_token": str(issued.json()["refresh_token"]),
                },
            )
            assert rotated.status_code == 200, rotated.text
            live_refresh = str(rotated.json()["refresh_token"])
            deactivated = client.put(
                f"/users/{subject}", json={"is_active": False}, headers=headers
            )
            refused = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": "consent-app",
                    "client_secret": "consent-secret",
                    "refresh_token": live_refresh,
                },
            )

        assert login.status_code == 302
        assert authorize.status_code == 302, authorize.text
        assert authorize.headers["location"].startswith("/consent?")
        assert decision.status_code == 302, decision.text
        assert deactivated.status_code == 200, deactivated.text
        assert deactivated.json()["is_active"] is False
        assert refused.status_code == 400, refused.text
        assert refused.json()["error"] == "invalid_grant"

    def test_reset_password_endpoint(self) -> None:
        """Le reset opérateur applique le mot de passe (204) sans jamais le renvoyer."""
        with TestClient(_app()) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "bob.users-admin@example.com")
            weak = client.post(
                f"/users/{subject}/password", json={"password": "court"}, headers=headers
            )
            extra_field = client.post(
                f"/users/{subject}/password",
                json={"password": _STRONG_PASSWORD, "x": 1},
                headers=headers,
            )
            absent = client.post(f"/users/{subject}/password", json={}, headers=headers)
            broken = client.post(f"/users/{subject}/password", content="{")
            applied = client.post(
                f"/users/{subject}/password",
                json={"password": _RESET_PASSWORD},
                headers=headers,
            )
            login = _login(client, "bob.users-admin@example.com", _RESET_PASSWORD)
            missing_user = client.post(
                f"/users/{_UNKNOWN_SUBJECT}/password",
                json={"password": _RESET_PASSWORD},
                headers=headers,
            )

        assert weak.status_code == 400, weak.text
        assert weak.json()["error"] == "invalid_password"
        assert extra_field.status_code == 400
        assert absent.status_code == 400
        assert broken.status_code == 400
        assert broken.json()["error"] == "invalid_request"
        assert applied.status_code == 204
        assert applied.text == ""
        assert login.status_code == 302
        assert login.headers["location"] == "/"
        assert missing_user.status_code == 404
        assert missing_user.json()["error"] == "unknown_user"

    def test_reset_mfa_refused_when_feature_disabled(self) -> None:
        """La révocation MFA est refusée (400) quand la fonction est désactivée."""
        with TestClient(_app()) as client:
            token = _token(client)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            refused = client.post(f"/users/{subject}/mfa/reset", headers=_headers(token))

        assert refused.status_code == 400, refused.text
        assert refused.json()["error"] == "mfa_disabled"

    def test_reset_mfa_is_idempotent_when_enabled(self) -> None:
        """Avec la fonction MFA, la révocation répond 204, y compris répétée."""
        with TestClient(_app(mfa_enabled=True)) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            first = client.post(f"/users/{subject}/mfa/reset", headers=headers)
            again = client.post(f"/users/{subject}/mfa/reset", headers=headers)
            missing = client.post(f"/users/{_UNKNOWN_SUBJECT}/mfa/reset", headers=headers)

        assert first.status_code == 204
        assert again.status_code == 204
        assert missing.status_code == 404

    def test_consents_listing_and_revocation(self) -> None:
        """Le listing renvoie la page des consentements, la révocation vide la page."""
        with TestClient(_app()) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            listed = client.get(f"/users/{subject}/consents", headers=headers)
            revoked = client.delete(f"/users/{subject}/consents", headers=headers)
            missing = client.get(f"/users/{_UNKNOWN_SUBJECT}/consents", headers=headers)
            revoke_missing = client.delete(f"/users/{_UNKNOWN_SUBJECT}/consents", headers=headers)

        assert listed.status_code == 200, listed.text
        assert listed.json() == {"items": []}
        assert revoked.status_code == 204
        assert missing.status_code == 404
        assert missing.json()["error"] == "unknown_user"
        assert revoke_missing.status_code == 404

    def test_consent_granted_by_flow_is_listed_and_revoked(self) -> None:
        """Un consentement réellement accordé est listé puis révoqué par l'admin."""
        verifier = "puridentity-consent-verifier-0123456789abcdefghijklmnop"
        params = {
            "response_type": "code",
            "client_id": "consent-app",
            "redirect_uri": _FLOW_REDIRECT_URI,
            "scope": "openid profile",
            "state": "st-385",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
        }
        with TestClient(_app()) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "alice.users-admin@example.com")
            login = client.post(
                "/login",
                data={
                    "username": "alice.users-admin@example.com",
                    "password": "password",
                    "next": "/",
                },
                follow_redirects=False,
            )
            authorize = client.get("/authorize", params=params, follow_redirects=False)
            decision = client.post(
                "/consent",
                data={**params, "nonce": "", "response_mode": "", "action": "authorize"},
                follow_redirects=False,
            )
            listed = client.get(f"/users/{subject}/consents", headers=headers)
            filtered = client.get(
                f"/users/{subject}/consents?client_id=consent-app", headers=headers
            )
            absent = client.get(f"/users/{subject}/consents?client_id=autre-app", headers=headers)
            kept = client.delete(f"/users/{subject}/consents?client_id=autre-app", headers=headers)
            revoked = client.delete(f"/users/{subject}/consents", headers=headers)
            emptied = client.get(f"/users/{subject}/consents", headers=headers)

        assert login.status_code == 302
        assert authorize.status_code == 302, authorize.text
        assert authorize.headers["location"].startswith("/consent?")
        assert decision.status_code == 302, decision.text
        assert decision.headers["location"].startswith(_FLOW_REDIRECT_URI)
        assert listed.status_code == 200, listed.text
        entries = listed.json()["items"]
        assert [entry["client_id"] for entry in entries] == ["consent-app"]
        assert entries[0]["scopes"] == ["openid", "profile"]
        assert entries[0]["granted_at"]
        assert filtered.status_code == 200, filtered.text
        assert [entry["client_id"] for entry in filtered.json()["items"]] == ["consent-app"]
        assert absent.status_code == 200, absent.text
        assert absent.json()["items"] == []
        assert kept.status_code == 204, kept.text
        assert revoked.status_code == 204
        assert emptied.json() == {"items": []}

    def test_delete_removes_account(self) -> None:
        """La suppression retire le compte (204), puis il disparaît des lectures."""
        with TestClient(_app()) as client:
            token = _token(client)
            headers = _headers(token)
            subject = _subject_of(_accounts(client, token), "dave.users-admin@example.com")
            deleted = client.delete(f"/users/{subject}", headers=headers)
            reread = client.get(f"/users/{subject}", headers=headers)
            unknown = client.delete(f"/users/{_UNKNOWN_SUBJECT}", headers=headers)
            remaining = _accounts(client, token)

        assert deleted.status_code == 204
        assert reread.status_code == 404
        assert unknown.status_code == 404
        assert all(account["email"] != "dave.users-admin@example.com" for account in remaining)

    def test_protocol_role_omits_users_routes(self) -> None:
        """Le serveur protocole seul n'expose aucun chemin ``/users``."""
        with TestClient(_app(role="protocol")) as client:
            response = client.get("/users")

        assert response.status_code == 404

    def test_admin_role_serves_users_routes(self) -> None:
        """Le serveur administration seul sert la liste (stores ouverts par le lifespan)."""
        with TestClient(_app(role="admin")) as client:
            response = client.get("/users")

        assert response.status_code == 200, response.text
        assert {"items", "total", "offset", "limit"} <= response.json().keys()

    def test_admin_lifespan_opens_mfa_store_when_enabled(self) -> None:
        """Le lifespan administration ouvre aussi le store MFA si la feature est active."""
        with TestClient(_app(role="admin", mfa_enabled=True)) as client:
            response = client.get("/users")

        assert response.status_code == 200, response.text


class _Fixture(NamedTuple):
    """Compte seedé et stores mémoire associés (test unitaire du usecase)."""

    usecase: UserAdminUseCase
    subject: str
    profiles: InMemoryUserRepository
    consents: InMemoryConsentRepository
    refresh: InMemoryRefreshTokenRepository
    mfa: InMemoryMfaRepository
    revoked: InMemoryRevokedTokenRepository


def _usecase(
    accounts: AccountRepository,
    profiles: UserRepository,
    consents: ConsentRepository,
    mfa: MfaRepository | None,
    refresh: RefreshTokenRepository,
    revoked: RevokedTokenRepository | None = None,
    window: timedelta = timedelta(hours=1),
) -> UserAdminUseCase:
    """Assemble un usecase administratif (denylist mémoire, fenêtre d'une heure).

    Les tests branchent leurs stores mémoire ; ``window`` est la durée de
    révocation des sessions à la désactivation (« login ni token »).
    """
    return UserAdminUseCase(
        accounts,
        profiles,
        consents,
        mfa,
        refresh,
        InMemoryRevokedTokenRepository() if revoked is None else revoked,
        window,
    )


def _fixture() -> _Fixture:
    """Construit un compte seedé relié à profil, consentement, jeton et MFA."""
    run(apply_schema("memory"))
    seeded = run(seed_users({"unit": {"email": _UNIT_EMAIL, "password": "password"}}))
    subject = str(seeded["unit"].id)
    profiles = InMemoryUserRepository()
    run(profiles.save(UserClaims(subject=subject, claims={"roles": ["admin"]})))
    consents = InMemoryConsentRepository()
    run(
        consents.save(
            Consent(
                subject=subject,
                client_id="demo-app",
                scopes=frozenset({Scope.OPENID, Scope.EMAIL}),
            )
        )
    )
    refresh = InMemoryRefreshTokenRepository()
    run(refresh.save(RefreshToken(token_hash="a" * 64, subject=subject, client_id="demo-app")))
    mfa = InMemoryMfaRepository()
    run(mfa.save(MfaCredential(user_id=subject, totp_secret_ciphertext="chiffré")))
    revoked = InMemoryRevokedTokenRepository()
    usecase = _usecase(IdentityAccountRepository(), profiles, consents, mfa, refresh, revoked)
    return _Fixture(usecase, subject, profiles, consents, refresh, mfa, revoked)


class _FailingAccounts:
    """Adaptateur ``AccountRepository`` qui lève une erreur métier choisie."""

    def __init__(self, error: Exception | None, *, found: bool = True) -> None:
        """Enregistre l'erreur à lever et la présence (ou non) du compte."""
        self._error = error
        self._found = found

    async def list(self) -> list[Account]:
        """Aucun compte : le listage n'est pas exercé par les tests d'erreur."""
        return []

    async def find(self, subject: str) -> Account | None:
        """Retourne un compte factice, ou ``None`` si le compte est absent."""
        if not self._found:
            return None
        return Account(
            subject=subject,
            email="factice@example.com",
            is_active=True,
            is_verified=False,
        )

    async def update(
        self,
        account: Account,
        *,
        email: str | None = None,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> Account:
        """Lève l'erreur configurée (écriture toujours refusée)."""
        raise self._error  # type: ignore[misc]

    async def delete(self, account: Account) -> None:
        """Lève l'erreur configurée (suppression toujours refusée)."""
        raise self._error  # type: ignore[misc]


class TestUserAdminUseCase:
    """Cascade de suppression, consentements et MFA du usecase (stores mémoire)."""

    def test_delete_cascades_over_dependent_stores(self) -> None:
        """La suppression vide profil, consentements, jetons et MFA, puis le compte."""
        fixture = _fixture()

        result = run(fixture.usecase.delete(fixture.subject))

        assert result is None
        assert run(fixture.profiles.find_by_subject(fixture.subject)) is None
        assert run(fixture.consents.list_by_subject(fixture.subject)) == []
        assert run(fixture.refresh.delete_by_subject(fixture.subject)) == 0
        assert run(fixture.mfa.get(fixture.subject)) is None
        assert run(fixture.revoked.is_subject_revoked(fixture.subject)) is True
        read_back = run(fixture.usecase.read(fixture.subject))
        assert isinstance(read_back, UserAdminError)
        assert read_back.error == "unknown_user"

    def test_deactivation_revokes_sessions(self) -> None:
        """Désactiver un compte révoque ses sessions (« login ni token »)."""
        fixture = _fixture()

        result = run(fixture.usecase.update(fixture.subject, {"is_active": False}))

        assert not isinstance(result, UserAdminError)
        assert result.is_active is False
        assert run(fixture.revoked.is_subject_revoked(fixture.subject)) is True
        assert run(fixture.refresh.find_by_token_hash("a" * 64)) is None, (
            "le refresh token doit être purgé à la désactivation"
        )

    def test_reactivation_keeps_account_but_lets_window_expire(self) -> None:
        """Réactiver ne restaure pas les jetons : la fenêtre de révocation expire."""
        fixture = _fixture()
        zero_window = _usecase(
            IdentityAccountRepository(),
            fixture.profiles,
            fixture.consents,
            fixture.mfa,
            fixture.refresh,
            fixture.revoked,
            timedelta(0),
        )

        deactivated = run(zero_window.update(fixture.subject, {"is_active": False}))
        reactivated = run(fixture.usecase.update(fixture.subject, {"is_active": True}))

        assert not isinstance(deactivated, UserAdminError)
        assert not isinstance(reactivated, UserAdminError)
        assert reactivated.is_active is True
        # Fenêtre nulle : l'entrée denylist expire immédiatement, mais les
        # refresh tokens purgés ne reviennent pas (reconnexion nécessaire).
        assert run(zero_window.read(fixture.subject)) is not None
        assert run(fixture.revoked.is_subject_revoked(fixture.subject)) is False
        assert run(fixture.refresh.find_by_token_hash("a" * 64)) is None

    def test_activation_put_does_not_revoke_sessions(self) -> None:
        """Une mise à jour qui garde le compte actif ne touche pas au denylist."""
        fixture = _fixture()

        result = run(fixture.usecase.update(fixture.subject, {"is_active": True}))

        assert not isinstance(result, UserAdminError)
        assert result.is_active is True
        assert run(fixture.revoked.is_subject_revoked(fixture.subject)) is False

    def test_list_and_consents_expose_profile_and_mfa(self) -> None:
        """La lecture fusionnée montre rôles et MFA ; les consentements sont détaillés."""
        fixture = _fixture()

        page = run(fixture.usecase.list())
        consents = run(fixture.usecase.list_consents(fixture.subject))

        account = next(item for item in page.items if item.subject == fixture.subject)
        assert account.roles == ("admin",)
        assert account.mfa_enabled is True
        assert page.total >= 1
        assert not isinstance(consents, UserAdminError)
        assert [entry.client_id for entry in consents] == ["demo-app"]
        assert consents[0].scopes == ("email", "openid")

    def test_revoke_consents_keeps_account(self) -> None:
        """La révocation des consentements vide la page sans toucher au compte."""
        fixture = _fixture()

        result = run(fixture.usecase.revoke_consents(fixture.subject))

        assert result is None
        assert run(fixture.consents.list_by_subject(fixture.subject)) == []
        assert not isinstance(run(fixture.usecase.read(fixture.subject)), UserAdminError)

    def test_consents_can_be_filtered_per_client(self) -> None:
        """Le filtre ``client_id`` isole un consentement pour le lister et le révoquer."""
        fixture = _fixture()
        run(
            fixture.consents.save(
                Consent(
                    subject=fixture.subject,
                    client_id="other-app",
                    scopes=frozenset({Scope.PROFILE}),
                )
            )
        )

        listed = run(fixture.usecase.list_consents(fixture.subject, "demo-app"))
        absent = run(fixture.usecase.list_consents(fixture.subject, "absent-app"))
        revoked = run(fixture.usecase.revoke_consents(fixture.subject, "demo-app"))
        remaining = run(fixture.consents.list_by_subject(fixture.subject))

        assert not isinstance(listed, UserAdminError)
        assert [entry.client_id for entry in listed] == ["demo-app"]
        assert not isinstance(absent, UserAdminError)
        assert absent == []
        assert revoked is None
        assert [consent.client_id for consent in remaining] == ["other-app"]

    def test_reset_mfa_revokes_enrollment(self) -> None:
        """La révocation retire le credential MFA du compte."""
        fixture = _fixture()

        result = run(fixture.usecase.reset_mfa(fixture.subject))

        assert result is None
        assert run(fixture.mfa.get(fixture.subject)) is None

    def test_reset_mfa_without_store_is_refused(self) -> None:
        """Sans store MFA branché, la révocation est refusée et l'état inchangé."""
        fixture = _fixture()
        without_mfa = _usecase(
            IdentityAccountRepository(),
            fixture.profiles,
            fixture.consents,
            None,
            fixture.refresh,
        )

        result = run(without_mfa.reset_mfa(fixture.subject))

        assert isinstance(result, UserAdminError)
        assert result.error == "mfa_disabled"
        assert result.status_code == 400
        assert run(fixture.mfa.get(fixture.subject)) is not None

    def test_update_maps_domain_errors_to_http(self) -> None:
        """Les erreurs métier du domaine deviennent 409/400/404 sur PUT."""
        cases = (
            (EmailAlreadyUsedError("x@example.test"), "email_exists", 409),
            (InvalidAccountEmailError("format invalide"), "invalid_request", 400),
            (InvalidAccountPasswordError("trop court"), "invalid_password", 400),
            (AccountNotFoundError("sujet"), "unknown_user", 404),
        )
        for error, expected, status_code in cases:
            usecase = _usecase(
                _FailingAccounts(error),
                InMemoryUserRepository(),
                InMemoryConsentRepository(),
                None,
                InMemoryRefreshTokenRepository(),
            )

            result = run(usecase.update(_UNKNOWN_SUBJECT, {"email": "nouveau@example.test"}))

            assert isinstance(result, UserAdminError), error
            assert result.error == expected
            assert result.status_code == status_code

    def test_update_without_account_reports_unknown_user(self) -> None:
        """Un compte disparu entre la lecture et l'écriture est rapporté en 404."""
        usecase = _usecase(
            _FailingAccounts(None, found=False),
            InMemoryUserRepository(),
            InMemoryConsentRepository(),
            None,
            InMemoryRefreshTokenRepository(),
        )

        result = run(usecase.update(_UNKNOWN_SUBJECT, {"is_active": True}))

        assert isinstance(result, UserAdminError)
        assert result.error == "unknown_user"
        assert result.status_code == 404

    def test_payload_validators_reject_non_object_bodies(self) -> None:
        """Les validateurs de corps refusent un payload qui n'est pas un objet."""
        patch = parse_patch(["email"])

        assert isinstance(patch, UserAdminError)
        assert patch.error == "invalid_request"
        usecase = _usecase(
            _FailingAccounts(None),
            InMemoryUserRepository(),
            InMemoryConsentRepository(),
            None,
            InMemoryRefreshTokenRepository(),
        )

        result = run(usecase.set_password(_UNKNOWN_SUBJECT, ["password"]))

        assert isinstance(result, UserAdminError)
        assert result.error == "invalid_request"
        assert result.status_code == 400

    def test_delete_reports_account_lost_during_write(self) -> None:
        """Un compte supprimé entre la lecture et l'écriture est rapporté en 404."""
        usecase = _usecase(
            _FailingAccounts(AccountNotFoundError("sujet")),
            InMemoryUserRepository(),
            InMemoryConsentRepository(),
            None,
            InMemoryRefreshTokenRepository(),
        )

        result = run(usecase.delete(_UNKNOWN_SUBJECT))

        assert isinstance(result, UserAdminError)
        assert result.error == "unknown_user"

    def test_set_password_reports_account_lost_during_write(self) -> None:
        """Un compte disparu pendant le reset est rapporté en 404, pas en 500."""
        usecase = _usecase(
            _FailingAccounts(AccountNotFoundError("sujet")),
            InMemoryUserRepository(),
            InMemoryConsentRepository(),
            None,
            InMemoryRefreshTokenRepository(),
        )

        result = run(usecase.set_password(_UNKNOWN_SUBJECT, {"password": _STRONG_PASSWORD}))

        assert isinstance(result, UserAdminError)
        assert result.error == "unknown_user"

    def test_list_reports_profile_without_roles_claim(self) -> None:
        """Un profil sans claim ``roles`` est exposé avec une liste de rôles vide."""
        fixture = _fixture()
        run(fixture.profiles.save(UserClaims(subject=fixture.subject, claims={})))

        page = run(fixture.usecase.list())

        account = next(item for item in page.items if item.subject == fixture.subject)
        assert account.roles == ()


class TestIdentityAccountRepository:
    """Adaptateur fastapi-users : traduction des erreurs vers le domaine."""

    def test_find_returns_none_for_unknown_or_malformed_subject(self) -> None:
        """Un subject absent ou non UUID est traité comme un compte inconnu."""
        run(apply_schema("memory"))
        repository = IdentityAccountRepository()

        assert run(repository.find(_UNKNOWN_SUBJECT)) is None
        assert run(repository.find("pas-un-uuid")) is None

    def test_update_and_delete_raise_when_account_is_gone(self) -> None:
        """Lecture d'un compte disparu avant l'écriture lève ``AccountNotFoundError``."""
        run(apply_schema("memory"))
        repository = IdentityAccountRepository()
        gone = Account(
            subject=_UNKNOWN_SUBJECT,
            email="inconnu@example.com",
            is_active=True,
            is_verified=False,
        )

        # Coroutines créées avant les blocs ``with`` : une seule invocation
        # unsafe dans chaque corps (S5778), l'exception n'étant levée qu'à
        # l'exécution de ``run``.
        pending_update = repository.update(gone, is_active=True)
        with pytest.raises(AccountNotFoundError):
            run(pending_update)
        pending_delete = repository.delete(gone)
        with pytest.raises(AccountNotFoundError):
            run(pending_delete)

    def test_update_rejects_malformed_email(self) -> None:
        """Un email qui échoue à la validation fastapi-users devient erreur domaine."""
        fixture = _fixture()
        repository = IdentityAccountRepository()
        account = Account(
            subject=fixture.subject,
            email=_UNIT_EMAIL,
            is_active=True,
            is_verified=False,
        )

        # Coroutine créée avant le bloc ``with`` : une seule invocation
        # unsafe dans le corps (S5778).
        pending_update = repository.update(account, email="pas-un-email")
        with pytest.raises(InvalidAccountEmailError):
            run(pending_update)

    def test_list_identity_users_rejects_unexpected_backend(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Un backend identité inattendu est refusé par le listage administratif."""
        from contextlib import asynccontextmanager

        from puridentityserver.identity import config as identity_config

        @asynccontextmanager
        async def _unexpected_db() -> AsyncIterator[object]:
            yield object()

        monkeypatch.setattr(identity_config, "_user_db", _unexpected_db)

        with pytest.raises(RuntimeError, match="backend identité"):
            run(identity_config.list_identity_users())
