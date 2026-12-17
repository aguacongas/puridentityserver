"""Tests de la feature Dynamic Client Registration (RFC 7591) + gestion (RFC 7592).

- Unitaires : ``RegistrationUseCase`` (création, lecture, mise à jour,
  suppression, rotation de secret, authentifications initial et de gestion).
- HTTP E2E : ``POST /register`` + ``GET/PUT/DELETE /register/{client_id}``
  via ``TestClient``, plus l'annonce du ``registration_endpoint`` au
  discovery (activé / désactivé).
"""

import asyncio
from collections.abc import Awaitable
from typing import TypeVar

from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.registration import (
    ClientRegistration,
    DeleteClientRequest,
    ReadClientRequest,
    RegisterRequest,
    RegistrationConfig,
    RegistrationError,
    RegistrationUseCase,
    UpdateClientRequest,
    hash_secret,
)
from puridentityserver.domain.authorization import URN_LOA1, URN_LOA2, ClientType
from puridentityserver.infrastructure.persistence.memory.clients import InMemoryClientRepository
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "http://id.example"

_INITIAL_TOKEN = "registrar-token"

_CONFIG = RegistrationConfig(
    issuer=_ISSUER,
    base_url=_ISSUER,
    requires_initial_access_token=True,
    initial_access_token_hashes=frozenset({hash_secret(_INITIAL_TOKEN)}),
)

_REGISTRATION = {
    "redirect_uris": ["https://app.example/callback"],
    "post_logout_redirect_uris": ["https://app.example/post-logout"],
    "web_origins": ["https://app.example", "https://cdn.example/"],
    "scope": "openid profile email",
}

_ENDPOINT_SETTINGS = Settings(
    issuer=_ISSUER,
    base_url=_ISSUER,
    jwks_algorithms=("RS256",),
    registration_enabled=True,
    registration_initial_access_tokens=(_INITIAL_TOKEN,),
)


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


def _usecase(
    *,
    requires_initial_access_token: bool = True,
    dcr_allow_full_grants: bool = False,
    client_attestation_enabled: bool = False,
) -> RegistrationUseCase:
    """Construit un RegistrationUseCase avec un registre clients en mémoire."""
    config = RegistrationConfig(
        issuer=_ISSUER,
        base_url=_ISSUER,
        requires_initial_access_token=requires_initial_access_token,
        initial_access_token_hashes=frozenset({hash_secret(_INITIAL_TOKEN)}),
        dcr_allow_full_grants=dcr_allow_full_grants,
        client_attestation_enabled=client_attestation_enabled,
    )
    return RegistrationUseCase(config, InMemoryClientRepository())


def _registered(usecase: RegistrationUseCase) -> ClientRegistration:
    """Enregistre un client confidentiel et retourne sa réponse complète."""
    result = run(
        usecase.register(RegisterRequest(_REGISTRATION, initial_access_token=_INITIAL_TOKEN))
    )
    assert isinstance(result, ClientRegistration)
    assert result.client_secret
    assert result.registration_access_token
    return result


class TestRegister:
    """Couvre la création d'un client (RFC 7591 §4)."""

    def test_creates_confidential_client(self) -> None:
        usecase = _usecase()

        result = _registered(usecase)

        assert result.client_id
        assert result.client_type is ClientType.CONFIDENTIAL
        assert result.token_endpoint_auth_method == "client_secret_basic"
        assert result.grant_types == ["authorization_code"]
        assert result.response_types == ["code"]
        assert result.scope == "email openid profile"
        assert result.redirect_uris == ["https://app.example/callback"]
        assert result.post_logout_redirect_uris == ["https://app.example/post-logout"]
        assert result.web_origins == ["https://app.example", "https://cdn.example"]
        assert result.registration_client_uri == f"{_ISSUER}/register/{result.client_id}"
        assert result.require_pushed_authorization_requests is False
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.client_secret_hash == hash_secret(result.client_secret)
        assert stored.registration_access_token_hash == hash_secret(
            result.registration_access_token
        )
        assert stored.web_origins == frozenset({"https://app.example", "https://cdn.example"})

    def test_registers_par_required_client(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "require_pushed_authorization_requests": True},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.require_pushed_authorization_requests is True
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.par_required is True

    def test_registers_signed_userinfo_client(self) -> None:
        """§5.3.1 : ``userinfo_signed_response_alg=RS256`` écho et stocké (RFC 7591 §3.2)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "userinfo_signed_response_alg": "RS256"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.userinfo_signed_response_alg == "RS256"
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.userinfo_signed_response_alg == "RS256"

    def test_registers_fapi_userinfo_signing_client(self) -> None:
        """Profil FAPI : ``PS256`` admis pour ``userinfo_signed_response_alg`` (§5.3.1)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "userinfo_signed_response_alg": "PS256"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.userinfo_signed_response_alg == "PS256"

    def test_registers_unsigned_userinfo_by_default(self) -> None:
        """§5.3.2 : sans déclaration, la réponse ``/userinfo`` reste en JSON non signé."""
        result = _registered(_usecase())

        assert result.userinfo_signed_response_alg == ""

    def test_rejects_unsupported_userinfo_signing_alg(self) -> None:
        """§5.3.1 : seul un algorithme publié (``RS256``) est admis (RFC 7591 §2.3)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "userinfo_signed_response_alg": "HS256"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "userinfo_signed_response_alg" in result.error_description

    def test_registered_web_origins_are_cors_allowed(self) -> None:
        usecase = _usecase()
        _registered(usecase)

        assert run(usecase._clients.is_cors_origin_allowed("https://app.example")) is True
        assert run(usecase._clients.is_cors_origin_allowed("https://cdn.example")) is True
        assert run(usecase._clients.is_cors_origin_allowed("https://evil.example")) is False

    def test_rejects_invalid_web_origins(self) -> None:
        usecase = _usecase()

        for bad in (
            ["https://app.example/path"],
            ["ftp://cdn.example"],
            ["not-an-origin"],
        ):
            result = run(
                usecase.register(
                    RegisterRequest(
                        {**_REGISTRATION, "web_origins": bad},
                        initial_access_token=_INITIAL_TOKEN,
                    )
                )
            )
            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_redirect_uri"

    def test_rejects_malformed_web_origins_field(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "web_origins": "https://app.example"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_rejects_non_boolean_par_requirement(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "require_pushed_authorization_requests": "yes"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_register_echoes_require_mfa(self) -> None:
        """La politique MFA par client est échoée et persistée (issue #373)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "require_mfa": True},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.require_mfa is True
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.require_mfa is True

    def test_rejects_non_boolean_require_mfa(self) -> None:
        """``require_mfa`` non booléen → ``invalid_client_metadata`` (RFC 7591 §3.2)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "require_mfa": "yes"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_register_echoes_default_acr_values(self) -> None:
        """``default_acr_values`` est échoé à la création et persisté (issue #374)."""
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "default_acr_values": [URN_LOA1, URN_LOA2]},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.default_acr_values == [URN_LOA1, URN_LOA2]
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.default_acr_values == (URN_LOA1, URN_LOA2)

    def test_rejects_malformed_default_acr_values(self) -> None:
        """``default_acr_values`` non tableau de chaînes → ``invalid_client_metadata``."""
        usecase = _usecase()
        malformed: tuple[dict[str, object], ...] = (
            {"default_acr_values": f"{URN_LOA1} {URN_LOA2}"},
            {"default_acr_values": [URN_LOA1, 5]},
        )

        for override in malformed:
            result = run(
                usecase.register(
                    RegisterRequest(
                        {**_REGISTRATION, **override},
                        initial_access_token=_INITIAL_TOKEN,
                    )
                )
            )

            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_client_metadata"

    def test_register_echoes_logout_channel_uris(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "frontchannel_logout_uri": "https://app.example/front-logout",
                        "frontchannel_logout_session_required": True,
                        "backchannel_logout_uri": "https://ssr.example/back-logout",
                        "backchannel_logout_session_required": True,
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.frontchannel_logout_uri == "https://app.example/front-logout"
        assert result.frontchannel_logout_session_required is True
        assert result.backchannel_logout_uri == "https://ssr.example/back-logout"
        assert result.backchannel_logout_session_required is True
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.frontchannel_logout_uri == result.frontchannel_logout_uri
        assert stored.backchannel_logout_session_required is True

    def test_register_rejects_invalid_logout_uri(self) -> None:
        usecase = _usecase()

        for bad in ("javascript:alert(1)", "ftp://evil.example/back", "//evil.example/x"):
            result = run(
                usecase.register(
                    RegisterRequest(
                        {**_REGISTRATION, "backchannel_logout_uri": bad},
                        initial_access_token=_INITIAL_TOKEN,
                    )
                )
            )
            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_redirect_uri"

    def test_register_rejects_non_bool_session_required(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "frontchannel_logout_session_required": "yes"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )
        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_register_issues_secret_only_once(self) -> None:
        usecase = _usecase()
        result = _registered(usecase)

        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.client_secret_hash != result.client_secret

    def test_creates_public_client_without_secret(self) -> None:
        usecase = _usecase()
        metadata = {**_REGISTRATION, "token_endpoint_auth_method": "none"}

        result = run(
            usecase.register(RegisterRequest(metadata, initial_access_token=_INITIAL_TOKEN))
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_type is ClientType.PUBLIC
        assert result.token_endpoint_auth_method == "none"
        assert result.client_secret == ""

    def test_accepts_client_secret_post(self) -> None:
        usecase = _usecase()
        metadata = {**_REGISTRATION, "token_endpoint_auth_method": "client_secret_post"}

        result = run(
            usecase.register(RegisterRequest(metadata, initial_access_token=_INITIAL_TOKEN))
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_type is ClientType.CONFIDENTIAL

    def test_defaults_scopes_and_metadata(self) -> None:
        usecase = _usecase()
        payload = {"redirect_uris": ["https://app.example/callback"]}

        result = run(
            usecase.register(RegisterRequest(payload, initial_access_token=_INITIAL_TOKEN))
        )

        assert isinstance(result, ClientRegistration)
        assert result.scope == "address email offline_access openid phone profile"
        assert result.grant_types == ["authorization_code"]
        assert result.response_types == ["code"]

    def test_requires_initial_access_token(self) -> None:
        usecase = _usecase()

        missing = run(usecase.register(RegisterRequest(_REGISTRATION)))
        wrong = run(usecase.register(RegisterRequest(_REGISTRATION, initial_access_token="wrong")))

        for result in (missing, wrong):
            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_client"
            assert result.status_code == 401

    def test_open_registration_without_token(self) -> None:
        usecase = _usecase(requires_initial_access_token=False)

        result = run(usecase.register(RegisterRequest(_REGISTRATION)))

        assert isinstance(result, ClientRegistration)
        assert result.client_id

    def test_rejects_missing_redirect_uris(self) -> None:
        usecase = _usecase()

        result = run(usecase.register(RegisterRequest({}, initial_access_token=_INITIAL_TOKEN)))

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "redirect_uris" in result.error_description

    def test_rejects_missing_redirect_uris_with_redirect_grants(self) -> None:
        usecase = _usecase()

        for grant in ("authorization_code", "implicit"):
            result = run(
                usecase.register(
                    RegisterRequest({"grant_types": [grant]}, initial_access_token=_INITIAL_TOKEN)
                )
            )

            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_client_metadata"
            assert "redirect_uris" in result.error_description

    def test_accepts_missing_redirect_uris_without_redirect_grants(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        "grant_types": ["urn:openid:params:grant-type:ciba"],
                        "response_types": [],
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_id
        assert result.redirect_uris == []

    def test_reports_grant_types_error_when_not_a_list(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {"grant_types": "authorization_code"}, initial_access_token=_INITIAL_TOKEN
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "grant_types" in result.error_description

    def test_rejects_invalid_redirect_uris(self) -> None:
        usecase = _usecase()
        for bad_uri in (
            "relative/uri",
            "https://app.example/cb#fragment",
            "ftp://app.example/cb",
        ):
            result = run(
                usecase.register(
                    RegisterRequest(
                        {"redirect_uris": [bad_uri]},
                        initial_access_token=_INITIAL_TOKEN,
                    )
                )
            )
            assert isinstance(result, RegistrationError)
            assert result.error == "invalid_redirect_uri"

    def test_rejects_unknown_scope(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "scope": "openid admin"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "scope" in result.error_description

    def test_rejects_unsupported_grant_types(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "grant_types": ["password"]},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "grant_types" in result.error_description

    def test_rejects_unsupported_response_types(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "response_types": ["code bogus"]},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_registers_implicit_grant(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "grant_types": ["implicit"],
                        "response_types": ["id_token"],
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert not isinstance(result, RegistrationError)
        assert result.client_id
        assert result.redirect_uris == ["https://app.example/callback"]

    def test_registers_hybrid_flow(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "grant_types": ["authorization_code", "implicit"],
                        "response_types": ["code id_token"],
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert not isinstance(result, RegistrationError)
        assert result.client_id
        assert result.scope == "email openid profile"

    def test_rejects_unsupported_auth_method(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "token_endpoint_auth_method": "private_key_jwt"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_rejects_malformed_redirect_uris_field(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {"redirect_uris": "https://app.example/cb"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"


class TestRead:
    """Couvre la lecture de la configuration (RFC 7592 §2)."""

    def test_reads_registered_configuration(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(
            usecase.read(
                ReadClientRequest(registered.client_id, registered.registration_access_token)
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_id == registered.client_id
        assert result.redirect_uris == ["https://app.example/callback"]
        assert result.web_origins == ["https://app.example", "https://cdn.example"]
        assert result.client_secret == ""
        assert result.registration_access_token == ""

    def test_rejects_wrong_registration_access_token(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(usecase.read(ReadClientRequest(registered.client_id, "wrong-token")))

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client"
        assert result.status_code == 401

    def test_rejects_unknown_client(self) -> None:
        usecase = _usecase()

        result = run(usecase.read(ReadClientRequest("ghost-client", _INITIAL_TOKEN)))

        assert isinstance(result, RegistrationError)
        assert result.status_code == 404


class TestUpdate:
    """Couvre le remplacement de la configuration (RFC 7592 §3)."""

    def test_replaces_metadata(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)
        new_metadata = {
            "redirect_uris": ["https://new.example/cb"],
            "web_origins": ["https://other.example"],
            "scope": "openid",
        }

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    new_metadata,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.redirect_uris == ["https://new.example/cb"]
        assert result.web_origins == ["https://other.example"]
        assert result.scope == "openid"
        assert result.client_secret == ""
        read = run(
            usecase.read(
                ReadClientRequest(registered.client_id, registered.registration_access_token)
            )
        )
        assert isinstance(read, ClientRegistration)
        assert read.redirect_uris == ["https://new.example/cb"]

    def test_update_echoes_default_acr_values(self) -> None:
        """RFC 7592 §3 : la mise à jour échoe et persiste ``default_acr_values`` (issue #374).

        Le remplacement intégral des métadonnées efface aussi la valeur
        quand le membre est absent de la mise à jour.
        """
        usecase = _usecase()
        registered = _registered(usecase)
        token = registered.registration_access_token

        updated = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    token,
                    {**_REGISTRATION, "default_acr_values": [URN_LOA1, URN_LOA2]},
                )
            )
        )

        assert isinstance(updated, ClientRegistration)
        assert updated.default_acr_values == [URN_LOA1, URN_LOA2]
        read = run(usecase.read(ReadClientRequest(registered.client_id, token)))
        assert isinstance(read, ClientRegistration)
        assert read.default_acr_values == [URN_LOA1, URN_LOA2]

        cleared = run(
            usecase.update(UpdateClientRequest(registered.client_id, token, dict(_REGISTRATION)))
        )
        assert isinstance(cleared, ClientRegistration)
        assert cleared.default_acr_values == []

    def test_rotates_secret_when_requested(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)
        new_secret = "a-brand-new-secret-value"
        new_metadata = {**_REGISTRATION, "client_secret": new_secret}

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    new_metadata,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_secret == new_secret
        stored = run(usecase._clients.find_by_id(registered.client_id))
        assert stored is not None
        assert stored.client_secret_hash == hash_secret(new_secret)

    def test_keeps_secret_without_rotation(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    _REGISTRATION,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_secret == ""
        stored = run(usecase._clients.find_by_id(registered.client_id))
        assert stored is not None
        assert stored.client_secret_hash == hash_secret(registered.client_secret)

    def test_switches_to_public_and_clears_secret(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    {**_REGISTRATION, "token_endpoint_auth_method": "none"},
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_type is ClientType.PUBLIC
        assert result.client_secret == ""
        stored = run(usecase._clients.find_by_id(registered.client_id))
        assert stored is not None
        assert stored.client_secret_hash == ""

    def test_switches_to_confidential_and_generates_secret(self) -> None:
        usecase = _usecase()
        registered = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "token_endpoint_auth_method": "none"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )
        assert isinstance(registered, ClientRegistration)

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    _REGISTRATION,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.client_type is ClientType.CONFIDENTIAL
        assert result.client_secret

    def test_rejects_weak_requested_secret(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(
            usecase.update(
                UpdateClientRequest(
                    registered.client_id,
                    registered.registration_access_token,
                    {**_REGISTRATION, "client_secret": "short"},
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"


class TestDelete:
    """Couvre la suppression d'un client (RFC 7592 §4)."""

    def test_deletes_client(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(
            usecase.delete(
                DeleteClientRequest(registered.client_id, registered.registration_access_token)
            )
        )

        assert result is None
        assert run(usecase._clients.find_by_id(registered.client_id)) is None
        read = run(
            usecase.read(
                ReadClientRequest(registered.client_id, registered.registration_access_token)
            )
        )
        assert isinstance(read, RegistrationError)
        assert read.status_code == 404

    def test_rejects_delete_without_token(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)

        result = run(usecase.delete(DeleteClientRequest(registered.client_id, "")))

        assert isinstance(result, RegistrationError)
        assert result.status_code == 401
        assert run(usecase._clients.find_by_id(registered.client_id)) is not None


class TestRegisterAttestMethod:
    """Couvre la méthode ``attest_jwt_client_auth`` en DCR (issue #304)."""

    def test_rejects_attest_method_without_attester(self) -> None:
        usecase = _usecase(client_attestation_enabled=False)

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "token_endpoint_auth_method": "attest_jwt_client_auth"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"
        assert "attester" in result.error_description

    def test_accepts_attest_method_with_attester(self) -> None:
        usecase = _usecase(client_attestation_enabled=True)

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "token_endpoint_auth_method": "attest_jwt_client_auth"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.token_endpoint_auth_method == "attest_jwt_client_auth"
        assert result.client_type is ClientType.CONFIDENTIAL
        assert result.client_secret == ""

    def test_attest_method_refuses_symmetric_id_token_alg(self) -> None:
        """Sans secret partagé, la signature HS* de l'id_token est impossible (§3.1.3.7)."""
        usecase = _usecase(client_attestation_enabled=True)

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "token_endpoint_auth_method": "attest_jwt_client_auth",
                        "id_token_signed_response_alg": "HS256",
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_attest_method_accepted_for_extended_grants(self) -> None:
        """L'attestation compte parmi les méthodes fortes des grants étendus (#176)."""
        usecase = _usecase(dcr_allow_full_grants=True, client_attestation_enabled=True)

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "token_endpoint_auth_method": "attest_jwt_client_auth",
                        "grant_types": ["client_credentials"],
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)


class TestRegistrationEndpoint:
    """Couvre les endpoints HTTP POST /register + gestion (RFC 7591/7592)."""

    def _app(self, *, enabled: bool = True, client_attestation: bool = False) -> FastAPI:
        attester_settings: dict[str, object] = {}
        if client_attestation:
            attester_settings = {
                "client_attestation_issuer": "https://client-attester.example.org/",
                "client_attestation_jwks": ({"kty": "EC", "kid": "attester"},),
            }
        return create_app(
            Settings(
                issuer=_ISSUER,
                base_url=_ISSUER,
                jwks_algorithms=("RS256",),
                registration_enabled=enabled,
                registration_initial_access_tokens=(_INITIAL_TOKEN,),
                **attester_settings,
            )
        )

    def test_registration_echoes_userinfo_signing_alg(self) -> None:
        """§5.3.1 : la métadonnée RS256 est échoée dans la réponse HTTP (RFC 7591 §3.2)."""
        with TestClient(self._app()) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "userinfo_signed_response_alg": "RS256"},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 201, response.text
        assert response.json()["userinfo_signed_response_alg"] == "RS256"

    def test_registration_echoes_require_mfa(self) -> None:
        """POST /register échoe ``require_mfa`` (métadonnée d'extension, issue #373)."""
        with TestClient(self._app()) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "require_mfa": True},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 201, response.text
        assert response.json()["require_mfa"] is True

    def test_registration_echoes_default_acr_values(self) -> None:
        """POST /register échoe ``default_acr_values`` (OIDC Registration 1.0 §2, issue #374)."""
        with TestClient(self._app()) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "default_acr_values": [URN_LOA2]},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 201, response.text
        assert response.json()["default_acr_values"] == [URN_LOA2]

    def test_attest_method_rejected_without_attester(self) -> None:
        """POST /register refuse attest_jwt_client_auth sans attester configuré (issue #304)."""
        with TestClient(self._app()) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "token_endpoint_auth_method": "attest_jwt_client_auth"},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 400, response.text
        assert response.json()["error"] == "invalid_client_metadata"

    def test_attest_method_accepted_with_attester(self) -> None:
        """POST /register accepte attest_jwt_client_auth dès que l'attester est configuré."""
        with TestClient(self._app(client_attestation=True)) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "token_endpoint_auth_method": "attest_jwt_client_auth"},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 201, response.text
        assert response.json()["token_endpoint_auth_method"] == "attest_jwt_client_auth"

    def test_full_registration_lifecycle(self) -> None:
        with TestClient(self._app()) as client:
            response = client.post("/register", json=_REGISTRATION)
            assert response.status_code == 401
            assert response.json()["error"] == "invalid_client"

            response = client.post(
                "/register",
                json=_REGISTRATION,
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )
            assert response.status_code == 201, response.text
            registration = response.json()
            assert registration["client_id"]
            assert registration["client_secret"]
            assert registration["client_secret_expires_at"] == 0
            assert registration["registration_access_token"]
            assert response.headers["location"] == registration["registration_client_uri"]

            auth = {"authorization": f"Bearer {registration['registration_access_token']}"}
            response = client.get(registration["registration_client_uri"], headers=auth)
            assert response.status_code == 200
            assert response.json()["client_id"] == registration["client_id"]
            assert "client_secret" not in response.json()

            response = client.put(
                registration["registration_client_uri"],
                json={
                    "redirect_uris": ["https://moved.example/cb"],
                    "scope": "openid",
                },
                headers=auth,
            )
            assert response.status_code == 200
            assert response.json()["redirect_uris"] == ["https://moved.example/cb"]

            response = client.delete(registration["registration_client_uri"], headers=auth)
            assert response.status_code == 204

            response = client.get(registration["registration_client_uri"], headers=auth)
            assert response.status_code == 404

    def test_rejects_malformed_metadata_over_http(self) -> None:
        with TestClient(self._app()) as client:
            response = client.post(
                "/register",
                content="not-json",
                headers={"content-type": "application/json"},
            )

        assert response.status_code == 400
        assert response.json()["error"] == "invalid_client_metadata"

    def test_rejects_registration_when_disabled(self) -> None:
        with TestClient(self._app(enabled=False)) as client:
            response = client.post("/register", json=_REGISTRATION)

        assert response.status_code == 404

    def test_discovery_advertises_registration_endpoint_when_enabled(self) -> None:
        with TestClient(self._app()) as client:
            metadata = client.get("/.well-known/openid-configuration").json()

        assert metadata["registration_endpoint"] == f"{_ISSUER}/register"

    def test_discovery_omits_registration_endpoint_when_disabled(self) -> None:
        with TestClient(self._app(enabled=False)) as client:
            metadata = client.get("/.well-known/openid-configuration").json()

        assert metadata.get("registration_endpoint") is None


class TestRegistrationDcrFullGrants:
    """Couvre les grants étendus et les profils FAPI en DCR (issue #176)."""

    def _metadata(
        self,
        usecase: RegistrationUseCase,
        metadata: dict[str, object],
    ) -> RegistrationError | object:
        return run(usecase.register(RegisterRequest(metadata, initial_access_token=_INITIAL_TOKEN)))

    def test_rejects_extended_grants_when_flag_disabled(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=False)
        result = self._metadata(
            usecase,
            {**_REGISTRATION, "grant_types": ["client_credentials"]},
        )
        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_rejects_extended_grants_with_weak_auth(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "client_secret_post",
                "grant_types": ["client_credentials"],
            },
        )
        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_accepts_extended_grants_with_flag_and_strong_auth(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["client_credentials"],
            },
        )
        assert isinstance(result, ClientRegistration)

    def test_fapi_flags_mutually_exclusive(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": {"keys": []},
                "fapi_enabled": True,
                "fapi2_enabled": True,
            },
        )
        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_fapi_profile_requires_strong_auth(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "client_secret_basic",
                "fapi2_enabled": True,
            },
        )
        assert isinstance(result, RegistrationError)
        assert result.error == "invalid_client_metadata"

    def test_fapi_profile_accepted_with_strong_auth(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_subject_dn": "CN=client",
                "fapi2_enabled": True,
            },
        )
        assert isinstance(result, ClientRegistration)
        assert result.fapi2_enabled is True
        assert result.fapi_enabled is False

    def test_extended_grants_with_private_key_jwt(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_subject_dn": "CN=client",
                "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            },
        )
        assert isinstance(result, ClientRegistration)

    def test_fapi1_profile_echoed(self) -> None:
        usecase = _usecase(dcr_allow_full_grants=True)
        result = self._metadata(
            usecase,
            {
                **_REGISTRATION,
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_subject_dn": "CN=client",
                "fapi_enabled": True,
            },
        )
        assert isinstance(result, ClientRegistration)
        assert result.fapi_enabled is True
        assert result.fapi2_enabled is False


class TestRegistrationDcrFullGrantsMatrix:
    """Matrice de couverture supplémentaire pour SonarCloud (issue #176)."""

    def test_grants_and_fapi_combinations(self) -> None:
        cases = (
            ({"grant_types": ["authorization_code"]}, ClientRegistration),
            (
                {
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
                ClientRegistration,
            ),
            (
                {
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
                RegistrationError,
            ),
            (
                {
                    "fapi_enabled": True,
                    "token_endpoint_auth_method": "tls_client_auth",
                    "tls_client_auth_subject_dn": "CN=client",
                },
                ClientRegistration,
            ),
            (
                {"fapi2_enabled": True, "token_endpoint_auth_method": "client_secret_basic"},
                RegistrationError,
            ),
            (
                {
                    "fapi_enabled": True,
                    "fapi2_enabled": False,
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": {"keys": [{"kty": "RSA", "n": "AQAB", "e": "AQAB", "kid": "k1"}]},
                },
                RegistrationError,
            ),
        )
        for extra, expected in cases:
            usecase = _usecase(
                dcr_allow_full_grants=True,
                requires_initial_access_token=True,
            )
            metadata = {**_REGISTRATION, **extra}
            result = run(
                usecase.register(RegisterRequest(metadata, initial_access_token=_INITIAL_TOKEN))
            )
            assert isinstance(result, expected), (extra, type(result))


class TestRegisterSseTransmitter:
    """Couvre le champ ``sse_transmitter`` de la DCR (issue #327)."""

    def test_registers_string_transmitter_and_persists_it(self) -> None:
        usecase = _usecase()

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "sse_transmitter": "https://tx.example"},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.sse_transmitter == {"issuer": "https://tx.example", "events": []}
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.sse_transmitter.issuer == "https://tx.example"
        assert stored.sse_transmitter.events == ()
        read = run(
            usecase.read(ReadClientRequest(result.client_id, result.registration_access_token))
        )
        assert isinstance(read, ClientRegistration)
        assert read.sse_transmitter == result.sse_transmitter

    def test_registers_table_transmitter_with_events(self) -> None:
        usecase = _usecase()
        event = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"

        result = run(
            usecase.register(
                RegisterRequest(
                    {
                        **_REGISTRATION,
                        "sse_transmitter": {"issuer": "https://tx.example", "events": [event]},
                    },
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        assert result.sse_transmitter == {"issuer": "https://tx.example", "events": [event]}
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.sse_transmitter.events == (event,)

    def test_accepts_full_metadata_url_as_issuer(self) -> None:
        usecase = _usecase()
        url = "https://tx.example/.well-known/ssf-configuration"

        result = run(
            usecase.register(
                RegisterRequest(
                    {**_REGISTRATION, "sse_transmitter": url},
                    initial_access_token=_INITIAL_TOKEN,
                )
            )
        )

        assert isinstance(result, ClientRegistration)
        stored = run(usecase._clients.find_by_id(result.client_id))
        assert stored is not None
        assert stored.sse_transmitter.metadata_url == url

    def test_rejects_invalid_transmitter_values(self) -> None:
        usecase = _usecase()

        for bad in (
            "ftp://tx.example",
            "https://tx.example/#frag",
            {"issuer": "https://tx.example", "unknown": True},
            {"issuer": ""},
            42,
            ["https://tx.example"],
        ):
            result = run(
                usecase.register(
                    RegisterRequest(
                        {**_REGISTRATION, "sse_transmitter": bad},
                        initial_access_token=_INITIAL_TOKEN,
                    )
                )
            )
            assert isinstance(result, RegistrationError), (bad, type(result))
            assert result.error == "invalid_client_metadata", bad

    def test_update_sets_then_clears_transmitter(self) -> None:
        usecase = _usecase()
        registered = _registered(usecase)
        token = registered.registration_access_token
        client_id = registered.client_id

        posed = run(
            usecase.update(
                UpdateClientRequest(
                    client_id,
                    token,
                    {**_REGISTRATION, "sse_transmitter": "https://tx.example"},
                )
            )
        )

        assert isinstance(posed, ClientRegistration)
        assert posed.sse_transmitter["issuer"] == "https://tx.example"
        stored = run(usecase._clients.find_by_id(client_id))
        assert stored is not None
        assert stored.sse_transmitter.is_configured is True

        cleared = run(usecase.update(UpdateClientRequest(client_id, token, dict(_REGISTRATION))))

        assert isinstance(cleared, ClientRegistration)
        assert cleared.sse_transmitter == {}
        stored = run(usecase._clients.find_by_id(client_id))
        assert stored is not None
        assert stored.sse_transmitter.is_configured is False

    def test_http_response_echoes_transmitter(self) -> None:
        settings = _ENDPOINT_SETTINGS

        with TestClient(create_app(settings)) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "sse_transmitter": "https://tx.example"},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 201, response.text
        body = response.json()
        assert body["sse_transmitter"] == {"issuer": "https://tx.example", "events": []}

    def test_http_rejects_invalid_transmitter(self) -> None:
        with TestClient(create_app(_ENDPOINT_SETTINGS)) as client:
            response = client.post(
                "/register",
                json={**_REGISTRATION, "sse_transmitter": "not-a-url"},
                headers={"authorization": f"Bearer {_INITIAL_TOKEN}"},
            )

        assert response.status_code == 400, response.text
        assert response.json()["error"] == "invalid_client_metadata"
