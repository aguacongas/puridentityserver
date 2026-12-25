"""Tests des schémas OpenAPI des endpoints CRUD d'administration (issue #421).

Couvre la complétude de ``/openapi.json`` : entités déclarées dans
``components/schemas``, corps de requête documentés (inlinés), corps de
réponse référencés (listes comprises), erreurs OAuth, absence de ``$ref``
pendant et de secret en réponse — sans changer le comportement runtime
(validation domaine en 400, bornes de pagination en 422).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import puridentityadmin
import puridentityfull
from puridentityserver.infrastructure.settings import Settings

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
