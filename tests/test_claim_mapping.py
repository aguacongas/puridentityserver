"""Tests du mapping de claims par client à la délivrance (issue #425)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from pathlib import Path
from typing import TypeVar

from puridentityserver.application.claim_mapping import apply_claim_mappings
from puridentityserver.application.claims_request import client_mapped_claims
from puridentityserver.application.registration import (
    RegistrationConfig,
    RegistrationError,
    RegistrationUseCase,
)
from puridentityserver.application.userinfo import UserInfoConfig, UserInfoRequest, UserInfoUseCase
from puridentityserver.domain.authorization import Client, Scope
from puridentityserver.domain.claim_mapping import ClaimMapping
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.infrastructure.claims import UserStoreClaimsProvider
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.memory.clients import InMemoryClientRepository
from puridentityserver.infrastructure.persistence.memory.keys import InMemoryKeyPairRepository
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.users import InMemoryUserRepository
from puridentityserver.infrastructure.persistence.sql.clients import SQLClientRepository
from puridentityserver.infrastructure.tokens import PyJWTTokenManager
from puridentityserver.interfaces.domain.jwks import JWTAlgorithm

_T = TypeVar("_T")
_ISSUER = "https://id.example"


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


def test_apply_rename_selection_subfield_and_constant() -> None:
    """Renommage, sélection, sous-champ et constante ; sources absentes ignorées."""
    profile = {
        "mail": "Alice@Example.com",
        "givenName": "  Alice  ",
        "address": {"locality": "Lyon"},
        "secret": "jeté",
    }
    result = apply_claim_mappings(
        profile,
        (
            ClaimMapping(source="mail", target="email", transform="lowercase"),
            ClaimMapping(source="givenName", target="given_name", transform="trim"),
            ClaimMapping(source="address.locality", target="city"),
            ClaimMapping(source="absent", target="nope"),
            ClaimMapping(target="source", has_value=True, value="external"),
        ),
    )
    assert result == {
        "email": "alice@example.com",
        "given_name": "Alice",
        "city": "Lyon",
        "source": "external",
    }


def test_apply_last_rule_wins_and_non_string_transform_ignored() -> None:
    """La dernière règle gagne ; une transformation ne touche que les textes."""
    result = apply_claim_mappings(
        {"groups": ["admins"]},
        (
            ClaimMapping(source="groups", target="groups", transform="lowercase"),
            ClaimMapping(source="groups", target="groups"),
        ),
    )
    assert result == {"groups": ["admins"]}


def _usecase(repo: InMemoryClientRepository) -> RegistrationUseCase:
    config = RegistrationConfig(issuer=_ISSUER, base_url=_ISSUER)
    return RegistrationUseCase(config, repo)


def test_registration_validates_and_roundtrips_mappings() -> None:
    """CRUD client : règles acceptées et relues ; cible dupliquée/transformation rejetées."""
    repo = InMemoryClientRepository()
    usecase = _usecase(repo)
    raw: dict[str, object] = {
        "redirect_uris": ["https://app.example/callback"],
        "token_endpoint_auth_method": "none",
        "claim_mappings": [
            {"source": "mail", "target": "email", "transform": "lowercase"},
            {"source": "", "target": "source", "transform": "", "value": "external"},
        ],
    }
    created = run(usecase.create_client(raw, client_id="mapped-app"))
    assert not isinstance(created, RegistrationError)
    assert created.claim_mappings == [
        {"source": "mail", "target": "email", "transform": "lowercase"},
        {"source": "", "target": "source", "transform": "", "value": "external"},
    ]
    stored = run(repo.find_by_id("mapped-app"))
    assert stored is not None
    assert stored.claim_mappings == (
        ClaimMapping(source="mail", target="email", transform="lowercase"),
        ClaimMapping(target="source", has_value=True, value="external"),
    )
    duplicate = run(
        usecase.create_client(
            {
                "redirect_uris": ["https://app.example/callback"],
                "token_endpoint_auth_method": "none",
                "claim_mappings": [
                    {"source": "a", "target": "email"},
                    {"source": "b", "target": "email"},
                ],
            },
            client_id="dup-app",
        )
    )
    assert isinstance(duplicate, RegistrationError)
    bad_transform = run(
        usecase.create_client(
            {
                "redirect_uris": ["https://app.example/callback"],
                "token_endpoint_auth_method": "none",
                "claim_mappings": [{"source": "a", "target": "email", "transform": "hash"}],
            },
            client_id="bad-app",
        )
    )
    assert isinstance(bad_transform, RegistrationError)


def test_sql_repository_roundtrip_mappings(tmp_path: Path) -> None:
    """Persistance SQL : les règles (dont constante) survivent au round-trip."""

    async def scenario() -> None:
        repo = SQLClientRepository(f"sqlite+aiosqlite:///{tmp_path / 'c.db'}")
        await repo.initialise()
        try:
            await repo.save(
                Client(
                    client_id="mapped-app",
                    claim_mappings=(
                        ClaimMapping(source="mail", target="email", transform="lowercase"),
                        ClaimMapping(target="source", has_value=True, value="external"),
                    ),
                )
            )
            found = await repo.find_by_id("mapped-app")
            assert found is not None
            assert found.claim_mappings == (
                ClaimMapping(source="mail", target="email", transform="lowercase"),
                ClaimMapping(target="source", has_value=True, value="external"),
            )
        finally:
            await repo.close()

    run(scenario())


def test_userinfo_applies_client_mapping_as_fusion() -> None:
    """Délivrance : mapping du client fusionné, profil inchangé, sans règle = historique."""
    token_manager = PyJWTTokenManager(DefaultKeyManager(InMemoryKeyPairRepository()))
    users = InMemoryUserRepository()
    run(
        users.save(
            UserClaims(
                subject="alice",
                claims={
                    "name": "Alice",
                    "mail": "ALICE@example.com",
                    "address": {"locality": "Lyon"},
                },
            )
        )
    )
    clients = InMemoryClientRepository()
    run(
        clients.save(
            Client(
                client_id="mapped-app",
                claim_mappings=(
                    ClaimMapping(source="mail", target="email", transform="lowercase"),
                    ClaimMapping(source="address.locality", target="city"),
                    ClaimMapping(target="source", has_value=True, value="external"),
                ),
            )
        )
    )
    run(clients.save(Client(client_id="plain-app")))
    usecase = UserInfoUseCase(
        UserInfoConfig(issuer=_ISSUER),
        token_manager,
        UserStoreClaimsProvider(users),
        InMemoryRevokedTokenRepository(),
        clients=clients,
    )

    def _token(client_id: str) -> str:
        return run(
            token_manager.create_access_token(
                algorithm=JWTAlgorithm.RS256,
                issuer=_ISSUER,
                subject="alice",
                audience=client_id,
                expires_at=9999999999,
                issued_at=1000000000,
                scopes=frozenset({Scope.OPENID, Scope.PROFILE}),
                additional_claims={"client_id": client_id},
            )
        )

    mapped = run(usecase.execute(UserInfoRequest(access_token=_token("mapped-app"))))
    assert mapped.claims["email"] == "alice@example.com"
    assert mapped.claims["city"] == "Lyon"
    assert mapped.claims["source"] == "external"
    assert mapped.claims["name"] == "Alice"
    plain = run(usecase.execute(UserInfoRequest(access_token=_token("plain-app"))))
    assert "email" not in plain.claims
    assert "city" not in plain.claims
    # Le profil stocké n'est pas muté par la délivrance.
    assert run(users.find_by_subject("alice")).claims["mail"] == "ALICE@example.com"
    # Helper direct : sans client / sans règle, rien.
    assert run(client_mapped_claims(None, "alice", UserStoreClaimsProvider(users))) == {}
