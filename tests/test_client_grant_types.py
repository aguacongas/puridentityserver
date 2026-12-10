"""Tests unitaires du contrôle des ``grant_types`` enregistrés (issue #344).

Le token endpoint n'acquitte un ``grant_type`` que s'il figure dans les
``grant_types`` du client (RFC 6749 §3.1.2), la DCR stocke les grants
déclarés (RFC 7591), les seeds de configuration les lisent avec le défaut
RFC 7591 et les clients fédérés héritent de ceux de leurs metadata RP.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Awaitable
from pathlib import Path
from typing import TypeVar

import pytest

from puridentityserver.application.token import (
    TokenConfig,
    TokenDependencies,
    TokenError,
    TokenRequest,
    TokenUseCase,
)
from puridentityserver.domain.authorization import (
    CIBA_GRANT_TYPE,
    SUPPORTED_GRANT_TYPES,
    Client,
    ClientType,
    Scope,
)
from puridentityserver.domain.federation import derive_client
from puridentityserver.domain.jwks import JWTAlgorithm
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.memory.clients import (
    InMemoryClientRepository,
)
from puridentityserver.infrastructure.persistence.memory.codes import (
    InMemoryAuthorizationCodeRepository,
)
from puridentityserver.infrastructure.persistence.memory.device_authorizations import (
    InMemoryDeviceAuthorizationRepository,
)
from puridentityserver.infrastructure.persistence.memory.keys import (
    InMemoryKeyPairRepository,
)
from puridentityserver.infrastructure.persistence.memory.refresh_tokens import (
    InMemoryRefreshTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.settings import _parse_grant_types
from puridentityserver.infrastructure.tokens import PyJWTTokenManager

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_CLIENT_SECRET = "super-secret"


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


def _client(grant_types: frozenset[str]) -> Client:
    """Construit un client confidentiel de test portant les grants donnés."""
    return Client(
        client_id="web-app",
        redirect_uris=frozenset({"https://app.example/callback"}),
        scopes=frozenset({Scope.OPENID}),
        grant_types=grant_types,
        client_type=ClientType.CONFIDENTIAL,
        client_secret_hash=hashlib.sha256(_CLIENT_SECRET.encode("utf-8")).hexdigest(),
    )


def _usecase(client: Client) -> TokenUseCase:
    """Construit un TokenUseCase en mémoire peuplé du client donné."""
    clients = InMemoryClientRepository()
    run(clients.save(client))
    token_manager = PyJWTTokenManager(DefaultKeyManager(InMemoryKeyPairRepository()))
    return TokenUseCase(
        TokenConfig(issuer=_ISSUER, signing_algorithm=JWTAlgorithm.RS256),
        clients,
        InMemoryAuthorizationCodeRepository(),
        token_manager,
        InMemoryRefreshTokenRepository(),
        InMemoryDeviceAuthorizationRepository(),
        dependencies=TokenDependencies(revoked_tokens=InMemoryRevokedTokenRepository()),
    )


class TestGrantTypesEnforcement:
    """Couvre le refus ``unauthorized_client`` des grants non enregistrés."""

    def test_client_credentials_refused_when_not_registered(self) -> None:
        uc = _usecase(_client(frozenset({"authorization_code"})))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type="client_credentials",
                    client_id="web-app",
                    client_secret=_CLIENT_SECRET,
                )
            )
        )

        assert result.error == "unauthorized_client"
        assert "client_credentials" in result.error_description

    def test_registered_grant_is_accepted(self) -> None:
        uc = _usecase(_client(frozenset({"client_credentials"})))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type="client_credentials",
                    client_id="web-app",
                    client_secret=_CLIENT_SECRET,
                )
            )
        )

        assert not isinstance(result, TokenError)
        assert result.access_token

    def test_refresh_refused_when_only_authorization_code_registered(self) -> None:
        uc = _usecase(_client(frozenset({"authorization_code"})))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type="refresh_token",
                    client_id="web-app",
                    client_secret=_CLIENT_SECRET,
                    refresh_token="jeton-inconnu",
                )
            )
        )

        assert result.error == "unauthorized_client"

    def test_empty_grant_set_refuses_every_grant(self) -> None:
        uc = _usecase(_client(frozenset()))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type="client_credentials",
                    client_id="web-app",
                    client_secret=_CLIENT_SECRET,
                )
            )
        )

        assert result.error == "unauthorized_client"

    def test_authentication_error_wins_over_grant_refusal(self) -> None:
        """Le contrôle des grants n'est opposé qu'après une auth valide."""
        uc = _usecase(_client(frozenset({"authorization_code"})))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type="client_credentials",
                    client_id="web-app",
                    client_secret="mauvais-secret",
                )
            )
        )

        assert result.error == "invalid_client"

    def test_ciba_grant_registered_is_accepted(self) -> None:
        uc = _usecase(_client(frozenset({CIBA_GRANT_TYPE})))

        result = run(
            uc.execute(
                TokenRequest(
                    grant_type=CIBA_GRANT_TYPE,
                    client_id="web-app",
                    client_secret=_CLIENT_SECRET,
                )
            )
        )

        assert result.error != "unauthorized_client"


class TestParseGrantTypesSeed:
    """Couvre la lecture des ``grant_types`` d'un seed de configuration."""

    def test_absent_falls_back_to_rfc7591_default(self) -> None:
        assert _parse_grant_types({}) == frozenset({"authorization_code"})

    def test_declared_list_is_honoured(self) -> None:
        assert _parse_grant_types(
            {"grant_types": ["client_credentials", "authorization_code"]}
        ) == frozenset({"client_credentials", "authorization_code"})

    def test_empty_list_is_allowed(self) -> None:
        assert _parse_grant_types({"grant_types": []}) == frozenset()

    def test_unknown_grant_raises(self) -> None:
        with pytest.raises(ValueError, match="non supporté"):
            _parse_grant_types({"grant_types": ["password"]})

    def test_malformed_value_raises(self) -> None:
        with pytest.raises(ValueError, match="liste de chaînes"):
            _parse_grant_types({"grant_types": "authorization_code"})

    def test_non_string_member_raises(self) -> None:
        with pytest.raises(ValueError, match="liste de chaînes"):
            _parse_grant_types({"grant_types": [1]})


class TestFederatedClientGrantTypes:
    """Couvre les grants dérivés des metadata RP fédérés (issue #344)."""

    def test_absent_metadata_falls_back_to_default(self) -> None:
        metadata = {
            "openid_relying_party": {
                "redirect_uris": ["https://rp.example/cb"],
                "jwks": {"keys": [{"kty": "RSA", "kid": "k1", "n": "n", "e": "AQAB"}]},
            }
        }

        client = derive_client("https://rp.example", metadata)

        assert client is not None
        assert client.grant_types == frozenset({"authorization_code"})

    def test_declared_supported_grants_are_kept(self) -> None:
        metadata = {
            "openid_relying_party": {
                "redirect_uris": ["https://rp.example/cb"],
                "grant_types": ["authorization_code", "refresh_token", "password"],
                "jwks": {"keys": [{"kty": "RSA", "kid": "k1", "n": "n", "e": "AQAB"}]},
            }
        }

        client = derive_client("https://rp.example", metadata)

        assert client is not None
        assert client.grant_types == frozenset({"authorization_code", "refresh_token"})

    def test_supported_grant_types_cover_token_endpoint(self) -> None:
        assert {
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            CIBA_GRANT_TYPE,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        } <= SUPPORTED_GRANT_TYPES


def test_seed_grants_from_default_config_are_declared() -> None:
    """Les seeds du ``config.toml`` racine déclarent explicitement leurs grants.

    La sémantique stricte (issue #344) impose que chaque seed déclare ses
    grants : un seed oublié serait limité au seul ``authorization_code`` et
    casserait silencieusement son flow.
    """
    config = Path(__file__).resolve().parents[1] / "config.toml"
    content = config.read_text(encoding="utf-8")

    # Marqueurs en début de ligne uniquement : un commentaire peut citer
    # ``[[settings.clients_seed]]`` dans son texte (config.toml ligne 236).
    blocks = re.split(r"(?m)^\[\[settings\.clients_seed\]\]", content)[1:]
    seeds = re.findall(r'(?m)^client_id = "([^"]+)"', content)
    assert blocks, "aucun bloc [[settings.clients_seed]] trouvé dans config.toml"
    assert seeds, "aucun seed client trouvé dans config.toml"

    assert len(blocks) == len(seeds)
    missing = [
        client_id
        for client_id, block in zip(seeds, blocks, strict=True)
        if "grant_types = [" not in block
    ]
    assert not missing, f"seeds sans grant_types : {missing}"
