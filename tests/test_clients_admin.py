"""Tests du CRUD administrateur des clients (issue #384).

Couvre les routes ``/clients`` du serveur d'administration (liste
paginée, création, lecture, remplacement, suppression), la protection
JWT admin (401/200), l'identifiant choisi (doublon 409), la validation
alignée sur le DCR (redirect_uris, scopes, web_origins, PKCE), l'usage
immédiat du client créé dans un flux authorization code, la sémantique
de suppression et le seed insert-if-absent.
"""

import asyncio
import base64
import hashlib
from collections.abc import Awaitable
from dataclasses import replace as dataclass_replace
from pathlib import Path
from typing import TypeVar
from urllib.parse import parse_qs, urlparse

from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.client_admin import ClientUseCase
from puridentityserver.application.registration import (
    ClientRegistration,
    RegistrationConfig,
    RegistrationError,
    RegistrationUseCase,
)
from puridentityserver.infrastructure.persistence.memory.clients import InMemoryClientRepository
from puridentityserver.infrastructure.persistence.stores import (
    Stores,
    build_stores,
    close_resources,
    initialise_resources,
)
from puridentityserver.infrastructure.settings import Settings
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

_PLAIN_CLIENT = {
    "client_id": "plain-app",
    "client_secret": "plain-secret",
    "scopes": "openid",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

_SEED_CLIENT = {
    "client_id": "seed-app",
    "client_secret": "seed-secret",
    "redirect_uris": ["https://seed.example/callback"],
    "scopes": "openid",
    "grant_types": ["authorization_code"],
    "client_type": "confidential",
}

_CONFIDENTIAL_BODY = {
    "redirect_uris": ["https://app.example/callback"],
    "grant_types": ["authorization_code", "client_credentials"],
    "token_endpoint_auth_method": "client_secret_basic",
    "scope": "openid",
}

_PUBLIC_BODY = {
    "redirect_uris": ["https://app.example/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
}


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


def _app(**settings: object) -> FastAPI:
    """Assemble une application complète, CRUD sans protection JWT.

    La protection admin est désactivée par défaut (les tests CRUD
    n'envoient pas de jeton) ; passer ``admin_required_claim_values`` pour
    l'activer.
    """
    settings.setdefault("admin_required_claim_values", ())
    # Grants étendus ouverts (client_credentials) pour un parcours admin
    # représentatif : la validation reste celle du DCR (issue #384).
    settings.setdefault("dcr_allow_full_grants", True)
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            api_resources_seed=(_ADMIN_API,),
            clients_seed=(_SEED_CLIENT, _ADMIN_CLIENT, _PLAIN_CLIENT),
            **settings,
        )
    )


def _access_token(client: TestClient, *, client_id: str, client_secret: str, scope: str) -> str:
    """Émet un access token ``client_credentials`` pour le client indiqué."""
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
    return str(response.json()["access_token"])


def _s256(verifier: str) -> str:
    """Calcule le ``code_challenge`` S256 (RFC 7636 §4.2) du ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _create(client: TestClient, body: dict[str, object]) -> dict[str, object]:
    """Crée un client via l'API admin et retourne la réponse (201 attendu)."""
    response = client.post("/clients", json=body)
    assert response.status_code == 201, response.text
    return response.json()


class TestClientsRoutes:
    """Routes CRUD ``/clients`` (protection JWT désactivée)."""

    def test_list_returns_paginated_page_with_seed(self) -> None:
        with TestClient(_app()) as client:
            response = client.get("/clients")

        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["total"] == 3
        assert payload["offset"] == 0
        assert payload["limit"] == 50
        ids = [item["client_id"] for item in payload["items"]]
        assert ids == sorted(ids)
        assert "seed-app" in ids
        assert "client_secret" not in payload["items"][0]
        assert "registration_access_token" not in payload["items"][0]

    def test_list_slices_with_offset_and_limit(self) -> None:
        with TestClient(_app()) as client:
            for index in range(3):
                _create(client, {**_CONFIDENTIAL_BODY, "client_id": f"extra-{index}"})
            response = client.get("/clients", params={"offset": 1, "limit": 2})

        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["total"] == 6
        assert payload["offset"] == 1
        assert payload["limit"] == 2
        assert len(payload["items"]) == 2
        assert payload["items"][0]["client_id"] == "extra-0"

    def test_list_rejects_out_of_range_pagination(self) -> None:
        with TestClient(_app()) as client:
            too_large = client.get("/clients", params={"limit": 101})
            negative = client.get("/clients", params={"offset": -1})

        assert too_large.status_code == 422, too_large.text
        assert negative.status_code == 422, negative.text

    def test_create_confidential_returns_secret_exactly_once(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, _CONFIDENTIAL_BODY)
            assert created["client_secret"]
            assert created["registration_access_token"]
            assert created["client_type"] == "confidential"

            reread = client.get(f"/clients/{created['client_id']}")

        assert reread.status_code == 200, reread.text
        assert "client_secret" not in reread.json()
        assert "registration_access_token" not in reread.json()

    def test_create_public_client_has_no_secret(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, _PUBLIC_BODY)

        assert created["client_type"] == "public"
        assert created["token_endpoint_auth_method"] == "none"
        assert "client_secret" not in created

    def test_create_with_chosen_id_and_reject_duplicate(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, {**_CONFIDENTIAL_BODY, "client_id": "mon-app"})
            duplicate = client.post("/clients", json={**_CONFIDENTIAL_BODY, "client_id": "mon-app"})

        assert created["client_id"] == "mon-app"
        assert duplicate.status_code == 409, duplicate.text
        assert duplicate.json()["error"] == "invalid_client"

    def test_create_rejects_malformed_chosen_id(self) -> None:
        with TestClient(_app()) as client:
            response = client.post(
                "/clients", json={**_CONFIDENTIAL_BODY, "client_id": "id invalide!"}
            )

        assert response.status_code == 400, response.text
        assert response.json()["error"] == "invalid_client_metadata"

    def test_create_generates_id_when_absent(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, _CONFIDENTIAL_BODY)

        assert created["client_id"]
        assert created["client_id"] != "mon-app"

    def test_unknown_client_returns_404_on_read_replace_delete(self) -> None:
        with TestClient(_app()) as client:
            read = client.get("/clients/ghost")
            replace = client.put("/clients/ghost", json=_CONFIDENTIAL_BODY)
            delete = client.delete("/clients/ghost")

        assert read.status_code == 404, read.text
        assert replace.status_code == 404, replace.text
        assert delete.status_code == 404, delete.text
        assert read.json()["error"] == "invalid_client"

    def test_replace_updates_metadata_and_keeps_identity(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, _CONFIDENTIAL_BODY)
            replaced = client.put(
                f"/clients/{created['client_id']}",
                json={**_CONFIDENTIAL_BODY, "redirect_uris": ["https://other.example/cb"]},
            )
            reread = client.get(f"/clients/{created['client_id']}")

        assert replaced.status_code == 200, replaced.text
        assert replaced.json()["redirect_uris"] == ["https://other.example/cb"]
        assert "client_secret" not in replaced.json()
        assert reread.json()["redirect_uris"] == ["https://other.example/cb"]
        assert reread.json()["client_id_issued_at"] == created["client_id_issued_at"]

    def test_replace_rotates_secret_only_when_provided(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, _CONFIDENTIAL_BODY)
            rotated = client.put(
                f"/clients/{created['client_id']}",
                json={**_CONFIDENTIAL_BODY, "client_secret": "chosen-secret-value"},
            )
            kept = client.put(f"/clients/{created['client_id']}", json=_CONFIDENTIAL_BODY)

        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["client_secret"] == "chosen-secret-value"
        assert "client_secret" not in kept.json()

    def test_delete_removes_client_and_invalidates_client_credentials(self) -> None:
        with TestClient(_app()) as client:
            created = _create(client, {**_CONFIDENTIAL_BODY, "client_id": "to-be-deleted"})
            deleted = client.delete("/clients/to-be-deleted")
            reread = client.get("/clients/to-be-deleted")
            token = client.post(
                "/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "to-be-deleted",
                    "client_secret": created["client_secret"],
                },
            )

        assert deleted.status_code == 204, deleted.text
        assert reread.status_code == 404, reread.text
        assert token.status_code in (400, 401), token.text

    def test_validation_matches_dcr(self) -> None:
        with TestClient(_app()) as client:
            missing_redirect = client.post(
                "/clients", json={"grant_types": ["authorization_code"], "scope": "openid"}
            )
            unknown_scope = client.post(
                "/clients", json={**_CONFIDENTIAL_BODY, "scope": "openid nope"}
            )
            bad_grant = client.post(
                "/clients", json={**_CONFIDENTIAL_BODY, "grant_types": ["password"]}
            )
            bad_web_origin = client.post(
                "/clients", json={**_CONFIDENTIAL_BODY, "web_origins": ["https://app.example/p"]}
            )

        assert missing_redirect.status_code == 400, missing_redirect.text
        assert missing_redirect.json()["error"] == "invalid_client_metadata"
        assert unknown_scope.status_code == 400, unknown_scope.text
        assert bad_grant.status_code == 400, bad_grant.text
        assert bad_web_origin.status_code == 400, bad_web_origin.text

    def test_created_client_is_immediately_usable_in_flow(self) -> None:
        verifier = "puridentity-code-verifier-0123456789abcdefghijklmnopqr"
        with TestClient(_app()) as client:
            created = _create(client, _CONFIDENTIAL_BODY)
            authorize = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": created["client_id"],
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "state": "st-384",
                    "code_challenge": _s256(verifier),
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
                    "client_id": created["client_id"],
                    "client_secret": created["client_secret"],
                    "code": code,
                    "redirect_uri": "https://app.example/callback",
                    "code_verifier": verifier,
                },
            )
            credentials = client.post(
                "/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": created["client_id"],
                    "client_secret": created["client_secret"],
                },
            )

        assert exchange.status_code == 200, exchange.text
        assert exchange.json()["access_token"]
        assert credentials.status_code == 200, credentials.text


class TestClientsAuthorizer:
    """Protection JWT des routes ``/clients`` (claim administrateur)."""

    def test_requires_bearer_token(self) -> None:
        with TestClient(_app(admin_required_claim_values=("admin",))) as client:
            response = client.get("/clients")

        assert response.status_code == 401, response.text
        assert "Bearer" in response.headers["www-authenticate"]

    def test_accepts_admin_token(self) -> None:
        with TestClient(_app(admin_required_claim_values=("admin",))) as client:
            token = _access_token(
                client, client_id="admin-app", client_secret="admin-secret", scope="openid admin"
            )
            response = client.get("/clients", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 200, response.text

    def test_rejects_token_without_admin_claim(self) -> None:
        with TestClient(_app(admin_required_claim_values=("admin",))) as client:
            token = _access_token(
                client, client_id="plain-app", client_secret="plain-secret", scope="openid"
            )
            response = client.get("/clients", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 401, response.text


class TestClientUseCase:
    """Cœur du usecase admin (pagination, 404, secret haché)."""

    @staticmethod
    def _usecase() -> tuple[ClientUseCase, InMemoryClientRepository]:
        repo = InMemoryClientRepository()
        registration = RegistrationUseCase(
            RegistrationConfig(issuer=_ISSUER, dcr_allow_full_grants=True), repo
        )
        return ClientUseCase(registration, repo), repo

    @staticmethod
    async def _seed(repo: InMemoryClientRepository, count: int) -> None:
        registration = RegistrationUseCase(
            RegistrationConfig(issuer=_ISSUER, dcr_allow_full_grants=True), repo
        )
        for index in range(count):
            result = await registration.create_client(
                dict(_CONFIDENTIAL_BODY), client_id=f"app-{index:02d}"
            )
            assert not isinstance(result, RegistrationError)

    def test_list_orders_by_client_id_and_slices(self) -> None:
        usecase, repo = self._usecase()
        run(self._seed(repo, 5))

        page = run(usecase.list(offset=2, limit=2))

        assert page.total == 5
        assert page.offset == 2
        assert page.limit == 2
        assert [item.client_id for item in page.items] == ["app-02", "app-03"]

    def test_read_replace_delete_report_404(self) -> None:
        usecase, _repo = self._usecase()

        read = run(usecase.read("ghost"))
        replaced = run(usecase.replace("ghost", dict(_CONFIDENTIAL_BODY)))
        deleted = run(usecase.delete("ghost"))

        assert isinstance(read, RegistrationError)
        assert isinstance(replaced, RegistrationError)
        assert isinstance(deleted, RegistrationError)
        assert read.status_code == 404
        assert replaced.status_code == 404
        assert deleted.status_code == 404

    def test_create_stores_hashed_secret_only(self) -> None:
        usecase, repo = self._usecase()

        created = run(usecase.create(dict(_CONFIDENTIAL_BODY), client_id="hashed-app"))
        stored = run(repo.find_by_id("hashed-app"))

        assert isinstance(created, ClientRegistration)
        assert created.client_secret
        assert stored is not None
        assert (
            stored.client_secret_hash
            == hashlib.sha256(created.client_secret.encode("utf-8")).hexdigest()
        )
        assert stored.client_secret_ciphertext == ""

    def test_public_client_requires_pkce(self) -> None:
        usecase, repo = self._usecase()

        created = run(usecase.create(dict(_PUBLIC_BODY), client_id="public-app"))
        stored = run(repo.find_by_id("public-app"))

        assert isinstance(created, ClientRegistration)
        assert stored is not None
        assert stored.pkce_required is True

    def test_create_rejects_duplicate_id_before_persisting(self) -> None:
        usecase, repo = self._usecase()
        run(self._seed(repo, 1))

        result = run(usecase.create(dict(_CONFIDENTIAL_BODY), client_id="app-00"))

        assert isinstance(result, RegistrationError)
        assert result.status_code == 409


class TestSeedInsertIfAbsent:
    """Le seed ``clients_seed`` ne réécrit jamais un client modifié via l'API."""

    @staticmethod
    def _settings(**overrides: object) -> Settings:
        base: dict[str, object] = {
            "issuer": _ISSUER,
            "base_url": _ISSUER,
            "jwks_algorithms": ("RS256",),
            "storage_type": "sql",
            "admin_required_claim_values": (),
        }
        base.update(overrides)
        return Settings(**base)  # type: ignore[arg-type]

    def test_seed_never_overwrites_api_modifications(self, tmp_path: Path) -> None:
        dsn = f"sqlite+aiosqlite:///{tmp_path / 'clients_seed.db'}"
        first = self._settings(storage_dsn=dsn, clients_seed=(_SEED_CLIENT,))
        stores: Stores = build_stores(first)
        run(initialise_resources(stores, first))
        stored = run(stores.client.find_by_id("seed-app"))
        assert stored is not None
        modified = dataclass_replace(
            stored, redirect_uris=frozenset({"https://changed.example/callback"})
        )
        run(stores.client.save(modified))

        # « Redémarrage » sur le même magasin : le seed réinsère l'absent
        # (client additionnel) mais n'écrase jamais la modification API.
        second = self._settings(
            storage_dsn=dsn,
            clients_seed=(
                _SEED_CLIENT,
                {**_SEED_CLIENT, "client_id": "seed-extra"},
            ),
        )
        run(initialise_resources(stores, second))
        kept = run(stores.client.find_by_id("seed-app"))
        inserted = run(stores.client.find_by_id("seed-extra"))
        run(close_resources(stores))

        assert kept is not None
        assert kept.redirect_uris == frozenset({"https://changed.example/callback"})
        assert inserted is not None
