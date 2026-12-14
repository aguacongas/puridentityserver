"""Tests unitaires de la validation d'audience (RFC 9068 §4, issue #342).

Couvre la normalisation du claim ``aud``, la résolution de la liste
d'audiences attendues (explicite vs défaut documenté) et le test
d'appartenance partagés par ``/userinfo``, ``/protected-resource`` et SSF.
"""

import asyncio
from collections.abc import Awaitable
from typing import TypeVar

from puridentityserver.application.audience import (
    aud_values,
    audience_matches,
    expected_audience_set,
)
from puridentityserver.domain.api_resource import ApiResource

_T = TypeVar("_T")

_ISSUER = "https://id.example"


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


class _StubApiResourceReader:
    """Lecteur d'ApiResources factice pour les tests de résolution d'audiences."""

    def __init__(self, resources: list[ApiResource]) -> None:
        self._resources = resources

    async def find_by_name(self, name: str) -> ApiResource | None:
        """Retourne la resource portant ``name``, ou ``None``."""
        for resource in self._resources:
            if resource.name == name:
                return resource
        return None

    async def find_all(self) -> list[ApiResource]:
        """Retourne toutes les resources enregistrées."""
        return list(self._resources)


class TestAudValues:
    """Couvre la normalisation du claim ``aud`` (chaîne, liste, formes invalides)."""

    def test_single_string(self) -> None:
        assert aud_values("sample-api") == ("sample-api",)

    def test_empty_string(self) -> None:
        assert aud_values("") == ()

    def test_list_filters_non_strings_and_empty(self) -> None:
        assert aud_values(["a", "", 42, None, "b"]) == ("a", "b")

    def test_tuple(self) -> None:
        assert aud_values(("a", "b")) == ("a", "b")

    def test_unexpected_forms(self) -> None:
        assert aud_values(None) == ()
        assert aud_values(42) == ()
        assert aud_values(True) == ()


class TestAudienceMatches:
    """Couvre le test d'appartenance de l'audience reçue aux audiences attendues."""

    def test_matching_value(self) -> None:
        assert audience_matches("sample-api", {"sample-api"})

    def test_non_matching_value(self) -> None:
        assert not audience_matches("other-app", {"sample-api"})

    def test_empty_expected_never_matches(self) -> None:
        assert not audience_matches("sample-api", ())

    def test_missing_audience_never_matches(self) -> None:
        assert not audience_matches(None, {"sample-api"})


class TestExpectedAudienceSet:
    """Couvre la résolution explicite vs défaut documenté des audiences attendues."""

    def test_configured_list_replaces_default(self) -> None:
        expected = run(
            expected_audience_set(
                ("explicit-app",),
                issuer=_ISSUER,
                client_id="web-app",
                api_resources=_StubApiResourceReader([ApiResource(name="sample-api")]),
            )
        )

        assert expected == frozenset({"explicit-app"})

    def test_default_combines_issuer_client_and_api_resources(self) -> None:
        expected = run(
            expected_audience_set(
                (),
                issuer=_ISSUER,
                client_id="web-app",
                api_resources=_StubApiResourceReader(
                    [
                        ApiResource(name="sample-api", indicator="https://api.example/protected"),
                        ApiResource(name="", indicator="https://api.example/other"),
                    ]
                ),
            )
        )

        assert expected == frozenset(
            {
                _ISSUER,
                "web-app",
                "sample-api",
                "https://api.example/protected",
                "https://api.example/other",
            }
        )

    def test_default_ignores_missing_issuer_and_client_id(self) -> None:
        expected = run(expected_audience_set((), issuer="", client_id=None, api_resources=None))

        assert expected == frozenset()

    def test_default_ignores_non_string_client_id(self) -> None:
        expected = run(expected_audience_set((), issuer=_ISSUER, client_id=42, api_resources=None))

        assert expected == frozenset({_ISSUER})
