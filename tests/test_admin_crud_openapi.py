"""Tests des schémas OpenAPI des endpoints CRUD d'administration (issue #421).

Couvre la complétude de ``/openapi.json`` : entités déclarées dans
``components/schemas``, corps de requête documentés (inlinés), corps de
réponse référencés (listes comprises), erreurs OAuth, absence de ``$ref``
pendant et de secret en réponse — sans changer le comportement runtime
(validation domaine en 400, bornes de pagination en 422).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

import puridentityadmin
import puridentityfull
from puridentityserver.application.api_resource import ApiResourceData
from puridentityserver.application.identity_provider import IdentityProviderData
from puridentityserver.application.identity_resource import IdentityResourceData
from puridentityserver.application.language import LanguageData
from puridentityserver.application.registration import (
    ClientRegistration as ClientRegistrationData,
)
from puridentityserver.application.registration import ClientType
from puridentityserver.application.user_admin import (
    ConsentEntry as ConsentEntryData,
)
from puridentityserver.application.user_admin import (
    UserAccount as UserAccountData,
)
from puridentityserver.application.user_admin import (
    UserAdminError,
    _password_field,
    parse_patch,
)
from puridentityserver.domain.openid20 import (
    OpenID20Identifier as OpenID20IdentifierData,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.api.api_resources import (
    _data_json as api_resource_json,
)
from puridentityserver.interfaces.api.identity_providers import (
    _data_json as identity_provider_json,
)
from puridentityserver.interfaces.api.identity_resources import (
    _data_json as identity_resource_json,
)
from puridentityserver.interfaces.api.languages import (
    _data_json as language_json,
)
from puridentityserver.interfaces.api.openid20_identifiers import (
    _data_json as openid20_json,
)
from puridentityserver.interfaces.api.registration import registration_json
from puridentityserver.interfaces.api.signing_keys import signing_keys_router
from puridentityserver.interfaces.api.users import _consent_json, _user_json
from puridentityserver.interfaces.schemas.admin_crud import (
    ApiResource as ApiResourceSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    ClientRegistration as ClientRegistrationSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    ClientRegistrationRequest as ClientRegistrationRequestSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    ConsentEntry as ConsentEntrySchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    IdentityProvider as IdentityProviderSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    IdentityProviderRequest as IdentityProviderRequestSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    IdentityResource as IdentityResourceSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    Language as LanguageSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    LanguageCoverage,
    PasswordReset,
    RotatedKey,
    SigningKeysRotateResponse,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    OpenID20Identifier as OpenID20IdentifierSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    OpenID20IdentifierRequest as OpenID20IdentifierRequestSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    UserAccount as UserAccountSchema,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    UserPatch as UserPatchSchema,
)

_ISSUER = "https://id.example"

_ADMIN_API: dict[str, object] = {"name": "management", "scopes": ["admin"]}

_ADMIN_CLIENT: dict[str, object] = {
    "client_id": "admin-app",
    "client_secret": "admin-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

# Entités CRUD attendues dans components/schemas de l'app d'administration.
_EXPECTED_COMPONENTS = {
    "ApiResource",
    "ClientPage",
    "ClientRegistration",
    "ConsentEntry",
    "ConsentList",
    "IdentityProvider",
    "IdentityResource",
    "Language",
    "LanguageCoverage",
    "OAuthError",
    "RotatedKey",
    "SigningKeysRotateResponse",
    "UserAccount",
    "UserPage",
}


def _settings(**overrides: object) -> Settings:
    """Settings de test minimaux, surchargeables par mot-clé."""
    return Settings(issuer=_ISSUER, jwks_algorithms=("RS256",), **overrides)


def _admin_spec(**overrides: object) -> dict[str, Any]:
    """Document OpenAPI de l'app d'administration avec les réglages donnés."""
    with TestClient(puridentityadmin.server.create_app(_settings(**overrides))) as client:
        return client.get("/openapi.json").json()


def _operation(spec: dict[str, Any], path: str, method: str) -> dict[str, Any]:
    """Opération ``method`` du chemin ``path`` dans le document donné."""
    return spec["paths"][path][method]


def _response_schema(spec: dict[str, Any], path: str, method: str, code: str) -> dict[str, Any]:
    """Schéma de la réponse ``code`` de l'opération (assert présent)."""
    response = _operation(spec, path, method)["responses"][code]
    return response["content"]["application/json"]["schema"]


def _request_schema(spec: dict[str, Any], path: str, method: str) -> dict[str, Any]:
    """Schéma du corps de requête JSON de l'opération (assert présent)."""
    body = _operation(spec, path, method)["requestBody"]
    return body["content"]["application/json"]["schema"]


def _refs(node: object) -> Iterator[str]:
    """Noms de composants référencés par tous les ``$ref`` d'un nœud JSON."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value.rsplit("/", 1)[-1]
            else:
                yield from _refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from _refs(item)


class TestComponentSchemas:
    """Couvre les entités déclarées dans ``components/schemas``."""

    def test_crud_entities_are_declared(self) -> None:
        """Toutes les entités CRUD (et leurs imbriquées) sont des composants."""
        spec = _admin_spec()
        schemas = spec["components"]["schemas"]

        assert set(schemas) >= _EXPECTED_COMPONENTS
        assert set(schemas["OAuthError"]["properties"]) == {"error", "error_description"}
        assert "client_secret" not in schemas["IdentityProvider"]["properties"]
        assert "client_secret_configured" in schemas["IdentityProvider"]["properties"]
        client_props = set(schemas["ClientRegistration"]["properties"])
        # Options de login par client (issue #391) et champs émis une seule fois.
        assert {"local_login_enabled", "external_providers"} <= client_props
        assert "client_secret" in client_props
        assert "client_secret" not in schemas["ClientRegistration"].get("required", [])

    def test_no_dangling_ref(self) -> None:
        """Aucun ``$ref`` du document ne pointe hors des composants déclarés."""
        spec = _admin_spec()
        schemas = spec["components"]["schemas"]

        assert set(_refs(spec)) <= set(schemas)


class TestRequestBodies:
    """Couvre les corps de requête JSON documentés des POST/PUT CRUD."""

    @pytest.mark.parametrize(
        ("path", "method", "fields"),
        [
            ("/identity-resources", "post", {"name", "user_claims"}),
            ("/identity-resources/{name}", "put", {"display_name"}),
            ("/api-resources", "post", {"name", "scopes", "indicator"}),
            (
                "/clients",
                "post",
                {"redirect_uris", "local_login_enabled", "external_providers"},
            ),
            ("/clients/{client_id}", "put", {"client_type"}),
            ("/identity-providers", "post", {"client_secret", "type"}),
            ("/identity-providers/{name}", "put", {"issuer"}),
            ("/users/{subject}", "put", {"email", "roles"}),
            ("/users/{subject}/password", "post", {"password"}),
        ],
    )
    def test_json_body_schema(self, path: str, method: str, fields: set[str]) -> None:
        """Le corps de requête est inliné avec ses propriétés métier."""
        spec = _admin_spec()

        schema = _request_schema(spec, path, method)

        assert fields <= set(schema["properties"])

    def test_languages_keep_multipart_body(self) -> None:
        """Les téléversements de catalogues gardent leur corps multipart généré."""
        spec = _admin_spec()
        body = _operation(spec, "/languages", "post")["requestBody"]

        assert "multipart/form-data" in body["content"]


class TestResponseSchemas:
    """Couvre les corps de réponse référencés, listes et erreurs comprises."""

    @pytest.mark.parametrize(
        ("path", "method", "code", "ref"),
        [
            ("/identity-resources", "post", "201", "IdentityResource"),
            ("/identity-resources/{name}", "get", "200", "IdentityResource"),
            ("/api-resources", "post", "201", "ApiResource"),
            ("/clients", "get", "200", "ClientPage"),
            ("/clients/{client_id}", "get", "200", "ClientRegistration"),
            ("/users", "get", "200", "UserPage"),
            ("/users/{subject}", "get", "200", "UserAccount"),
            ("/users/{subject}/consents", "get", "200", "ConsentList"),
            ("/identity-providers", "post", "201", "IdentityProvider"),
            ("/languages", "post", "201", "Language"),
            ("/languages/{code}", "get", "200", "Language"),
            ("/signing-keys/rotate", "post", "200", "SigningKeysRotateResponse"),
            ("/identity-resources/{name}", "get", "404", "OAuthError"),
            ("/clients", "post", "409", "OAuthError"),
        ],
    )
    def test_response_ref(self, path: str, method: str, code: str, ref: str) -> None:
        """La réponse documentée référence le composant de l'entité attendue."""
        spec = _admin_spec()

        assert _response_schema(spec, path, method, code) == {"$ref": f"#/components/schemas/{ref}"}

    @pytest.mark.parametrize(
        ("path", "ref"),
        [
            ("/identity-resources", "IdentityResource"),
            ("/api-resources", "ApiResource"),
            ("/identity-providers", "IdentityProvider"),
            ("/languages", "Language"),
        ],
    )
    def test_list_responses_are_arrays(self, path: str, ref: str) -> None:
        """Les listes non paginées sont des tableaux du composant de l'entité."""
        spec = _admin_spec()

        schema = _response_schema(spec, path, "get", "200")

        assert schema["type"] == "array"
        assert schema["items"] == {"$ref": f"#/components/schemas/{ref}"}

    def test_no_content_on_no_content_responses(self) -> None:
        """Les réponses 204 documentées ne portent aucun corps (ni fantôme 200)."""
        spec = _admin_spec()
        deletes = [
            ("/identity-resources/{name}", "delete"),
            ("/api-resources/{name}", "delete"),
            ("/clients/{client_id}", "delete"),
            ("/users/{subject}", "delete"),
            ("/users/{subject}/consents", "delete"),
            ("/languages/{code}", "delete"),
            ("/identity-providers/{name}", "delete"),
        ]

        for path, method in deletes:
            responses = _operation(spec, path, method)["responses"]
            assert "content" not in responses["204"]
            assert "200" not in responses


class TestRuntimeUnchanged:
    """Vérifie que la documentation ne change pas la validation à l'exécution."""

    def _app(self) -> FastAPI:
        """App complète seedée avec un client d'administration (JWT requis)."""
        return puridentityfull.server.create_app(
            _settings(api_resources_seed=(_ADMIN_API,), clients_seed=(_ADMIN_CLIENT,))
        )

    def _token(self, client: TestClient) -> dict[str, str]:
        """Émet un access token ``client_credentials`` portant le scope ``admin``."""
        response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "admin-app",
                "client_secret": "admin-secret",
                "scope": "openid admin",
            },
        )
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def test_invalid_json_stays_domain_400_not_fastapi_422(self) -> None:
        """Un corps non-JSON reste un 400 du domaine, pas un 422 FastAPI."""
        with TestClient(self._app()) as client:
            headers = self._token(client)
            response = client.post(
                "/identity-resources",
                headers={**headers, "Content-Type": "application/json"},
                content="not json",
            )

        assert response.status_code == 400
        assert response.json()["error"] == "invalid_identity_resource"

    def test_pagination_bounds_stay_fastapi_422(self) -> None:
        """Les bornes de pagination des listes restent validées en 422."""
        with TestClient(self._app()) as client:
            headers = self._token(client)

            assert client.get("/clients", params={"limit": 0}, headers=headers).status_code == 422
            assert client.get("/users", params={"offset": -1}, headers=headers).status_code == 422


class TestOpenID20Schemas:
    """Couvre les schémas du routeur conditionnel de migration OpenID 2.0."""

    def test_schemas_when_migration_enabled(self) -> None:
        """Activée, la migration expose ses corps et sa réponse documentés."""
        spec = _admin_spec(openid20_migration_enabled=True)

        assert "subject" in _request_schema(spec, "/openid20-identifiers", "post")["properties"]
        assert _response_schema(spec, "/openid20-identifiers", "post", "201") == {
            "$ref": "#/components/schemas/OpenID20Identifier"
        }
        assert "OpenID20Identifier" in spec["components"]["schemas"]


_REPO_ROOT = Path(__file__).resolve().parents[1]


def _source(relative: str) -> str:
    """Lit le source d'un module du dépôt (audit statique des parseurs)."""
    return (_REPO_ROOT / relative).read_text(encoding="utf-8")


def _function_body(source: str, name: str) -> str:
    """Corps source de la fonction ``name`` (jusqu'à la fonction suivante)."""
    lines = source.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"def {name}("))
    followers = [
        i for i in range(start + 1, len(lines)) if lines[i].startswith(("def ", "async def "))
    ]
    end = followers[0] if followers else len(lines)
    return "\n".join(lines[start:end])


def _payload_keys(body: str) -> set[str]:
    """Clés lues par un parseur de corps : ``payload.get`` et ``_tokens``."""
    keys = set(re.findall(r'payload\.get\(\s*"(\w+)"', body))
    keys |= set(re.findall(r'_tokens\(\w+,\s*"(\w+)"', body))
    return keys


def _fields(model: type[BaseModel]) -> set[str]:
    """Noms de champs d'un schéma Pydantic (vue ensemble pour les égalités)."""
    return set(model.model_fields)


class TestSerializerSchemaEquality:
    """Verrouille l'égalité exhaustive sérialiseur de réponse ↔ schéma documenté."""

    def test_identity_resource(self) -> None:
        """Les clés émises pour une IdentityResource égalent le schéma."""
        sample = IdentityResourceData(
            name="profile",
            display_name="Profil",
            user_claims=["name"],
            show_in_discovery_document=True,
        )
        assert set(identity_resource_json(sample)) == _fields(IdentityResourceSchema)

    def test_api_resource(self) -> None:
        """Les clés émises pour une ApiResource égalent le schéma."""
        sample = ApiResourceData(
            name="api",
            display_name="API",
            scopes=["read"],
            allowed_access_token_signing_algos=["RS256"],
            indicator="https://api.example",
        )
        assert set(api_resource_json(sample)) == _fields(ApiResourceSchema)

    def test_language_and_coverage(self) -> None:
        """Les clés émises pour une Language (et sa couverture) égalent les schémas."""
        sample = LanguageData(
            code="fr",
            origin="custom",
            status="active",
            version=2,
            reference_count=10,
            translated_count=8,
            missing_count=2,
            discarded_unknown=1,
            updated_at="2026-01-01T00:00:00+00:00",
        )
        payload = language_json(sample)
        assert set(payload) == _fields(LanguageSchema)
        assert set(payload["coverage"]) == _fields(LanguageCoverage)

    def test_identity_provider_never_emits_secret(self) -> None:
        """Les clés émises pour un provider égalent le schéma, sans le secret."""
        sample = IdentityProviderData(
            name="idp",
            provider_type="oidc",
            issuer="https://idp.example",
            discovery_url="https://idp.example/.well-known/openid-configuration",
            client_id="web",
            client_secret_configured=True,
            scopes=["openid"],
            requested_claims=[],
            enabled=True,
            button_label="",
            button_icon="",
            authorization_endpoint="",
            token_endpoint="",
            userinfo_endpoint="",
            saml_entity_id="",
            saml_sso_url="",
            saml_certificate_pem="",
            metadata_url="",
        )
        payload = identity_provider_json(sample)
        assert set(payload) == _fields(IdentityProviderSchema)
        assert "client_secret" not in payload

    def test_openid20_identifier(self) -> None:
        """Les clés émises pour un identifiant OpenID 2.0 égalent le schéma."""
        sample = OpenID20IdentifierData(
            subject="alice",
            identifier="https://old.example/alice",
            realm="",
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
        assert set(openid20_json(sample)) == _fields(OpenID20IdentifierSchema)

    def test_user_account_and_consent_entry(self) -> None:
        """Les clés émises pour un compte et un consentement égalent les schémas."""
        account = UserAccountData(
            subject="s1",
            email="a@b.example",
            is_active=True,
            is_verified=False,
            roles=("admin",),
            mfa_enabled=False,
            claims={"name": "Alice A", "address": {"locality": "Paris"}},
        )
        consent = ConsentEntryData(
            client_id="app",
            scopes=("openid",),
            granted_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
        assert set(_user_json(account)) == _fields(UserAccountSchema)
        assert set(_consent_json(consent)) == _fields(ConsentEntrySchema)

    def test_client_registration_all_fields_emitted(self) -> None:
        """Un client entièrement peuplé émet exactement les champs du schéma."""
        sample = ClientRegistrationData(
            client_id="app",
            client_id_issued_at=1,
            client_type=ClientType.CONFIDENTIAL,
            token_endpoint_auth_method="client_secret_basic",
            grant_types=["authorization_code"],
            response_types=["code"],
            scope="openid",
            redirect_uris=["https://app.example/cb"],
            post_logout_redirect_uris=["https://app.example/logout"],
            web_origins=["https://app.example"],
            jwks_uri="https://app.example/jwks.json",
            jwks='{"keys": [{"kty": "RSA"}]}',
            tls_client_auth_subject_dn="CN=app",
            tls_client_certificate_hash="hash",
            client_secret="secret",
            client_secret_expires_at=0,
            registration_access_token="rat",
            registration_client_uri="https://id.example/register/app",
            require_pushed_authorization_requests=True,
            require_consent=True,
            require_mfa=True,
            default_acr_values=["phr"],
            id_token_signed_response_alg="RS256",
            userinfo_signed_response_alg="RS256",
            id_token_encrypted_response_alg="RSA-OAEP",
            id_token_encrypted_response_enc="A128CBC-HS256",
            frontchannel_logout_uri="https://app.example/fc",
            frontchannel_logout_session_required=True,
            backchannel_logout_uri="https://app.example/bc",
            backchannel_logout_session_required=True,
            dpop_bound_access_tokens=True,
            tls_client_certificate_bound_access_tokens=True,
            backchannel_token_delivery_mode="poll",
            backchannel_client_notification_endpoint="https://app.example/notify",
            backchannel_authentication_request_signing_alg="RS256",
            subject_type="public",
            sector_identifier_uri="https://app.example/sector",
            fapi_enabled=False,
            fapi2_enabled=True,
            sse_transmitter={"issuer": "https://tx.example", "events": ["urn:example:event"]},
            external_providers=["idp"],
            local_login_enabled=False,
            claim_mappings=[{"source": "mail", "target": "email", "transform": "lowercase"}],
        )
        assert set(registration_json(sample)) == _fields(ClientRegistrationSchema)

    def test_signing_keys_rotate_response(self) -> None:
        """La rotation émet exactement les champs des schémas de réponse."""
        payload = _rotate_payload()
        assert set(payload) == _fields(SigningKeysRotateResponse)
        assert set(payload["rotated"][0]) == _fields(RotatedKey)


class _StubKeyUseCase:
    """Use case factice de rotation : une clé ``kid``/``alg``."""

    async def rotate_signing_keys(self) -> list[SimpleNamespace]:
        """Retourne une fausse clé pivotée au format attendu par la route."""
        return [SimpleNamespace(kid="k1", algorithm=SimpleNamespace(value="RS256"))]


def _rotate_payload() -> dict[str, Any]:
    """Réponse JSON du stub de rotation, via le routeur réel."""
    app = FastAPI()
    app.include_router(signing_keys_router(_StubKeyUseCase()))  # type: ignore[arg-type]
    with TestClient(app) as client:
        response = client.post("/signing-keys/rotate")
    assert response.status_code == 200, response.text
    return response.json()


class TestRequestParserSchemaEquality:
    """Verrouille l'égalité exhaustive parseur de requête ↔ schéma documenté."""

    @pytest.mark.parametrize(
        ("relative", "schema"),
        [
            (
                "src/puridentityserver/interfaces/api/identity_resources.py",
                IdentityResourceSchema,
            ),
            ("src/puridentityserver/interfaces/api/api_resources.py", ApiResourceSchema),
            (
                "src/puridentityserver/interfaces/api/identity_providers.py",
                IdentityProviderRequestSchema,
            ),
        ],
    )
    def test_parse_payload_keys(self, relative: str, schema: type[BaseModel]) -> None:
        """Les clés lues par ``_parse_payload`` égalent les champs du schéma."""
        body = _function_body(_source(relative), "_parse_payload")
        assert _payload_keys(body) == _fields(schema)

    def test_openid20_payload_keys(self) -> None:
        """Les clés lues à la liaison OpenID 2.0 égalent le schéma de requête."""
        source = _source("src/puridentityserver/interfaces/api/openid20_identifiers.py")
        assert _payload_keys(source) == _fields(OpenID20IdentifierRequestSchema)

    def test_user_patch_fields(self) -> None:
        """Chaque champ du schéma est accepté par ``parse_patch``, les autres non."""
        samples: dict[str, object] = {
            "email": "a@b.example",
            "is_active": True,
            "password": "secret123",
            "roles": ["admin"],
        }
        for field in _fields(UserPatchSchema):
            result = parse_patch({field: samples[field]})
            assert not isinstance(result, UserAdminError), field
        for rejected in ("subject", "is_verified", "mfa_enabled"):
            result = parse_patch({rejected: True})
            assert isinstance(result, UserAdminError)
            assert "Champ inconnu" in result.error_description

    def test_password_reset_field(self) -> None:
        """Le reset de mot de passe n'accepte que le champ du schéma."""
        assert _fields(PasswordReset) == {"password"}
        assert _password_field({"password": "secret123"}) == "secret123"
        assert isinstance(_password_field({"bogus": 1}), UserAdminError)

    def test_client_registration_request_keys(self) -> None:
        """Les métadonnées lues par registration.py égalent le schéma de requête."""
        source = _source("src/puridentityserver/application/registration.py")
        keys = set(re.findall(r'raw\.get\(\s*"(\w+)"', source))
        keys |= set(re.findall(r'_parse_bool_flag\(raw,\s*"(\w+)"', source))
        keys |= set(re.findall(r'_parse_members\(\s*raw,\s*"(\w+)"', source))
        keys |= set(re.findall(r'_parse_uri_list\(raw,\s*"(\w+)"', source))
        keys |= set(re.findall(r'_parse_logout_uri\(raw,\s*"(\w+)"', source))
        keys |= set(re.findall(r'_parse_session_required\(\s*raw,\s*"(\w+)"', source))

        assert keys <= _fields(ClientRegistrationRequestSchema)
        # client_id est lu par l'administration (pas le parseur) ; client_type est
        # dérivé de token_endpoint_auth_method — aucun autre champ documenté
        # n'est ignoré par la validation.
        assert _fields(ClientRegistrationRequestSchema) - keys == {"client_id", "client_type"}
