"""Tests de l'administration des langues à chaud (issue #382).

Couvre :

- le domaine (normalisation BCP 47 restreinte) ;
- le usecase sur repository mémoire : validation `.po` (illisible, en-tête
  `Language` incohérent, placeholders, clé inconnue/fuzzy/plurielle
  écartées, `msgstr` vide = repli), conflits 409 (livrée/doublon), 404,
  couverture et version incrémentée au remplacement ;
- le repository SQL (round-trip sqlite) ;
- le renderer + registre : langue administrée servie immédiatement,
  repli `fr` des clés absentes, retour au livré après suppression ;
- l'intégration HTTP sur l'app complète : authorizer admin (401), CRUD
  `/languages`, rendu immédiat (sélecteur, cookie `/lang/<code>`) ;
- le déploiement séparé : deux apps sur le même magasin SQL, la langue
  ajoutée via l'app admin/full est servie par l'app protocole seule.
"""

from __future__ import annotations

import asyncio
import io
from collections.abc import Awaitable, Iterator
from pathlib import Path
from typing import TypeVar

import httpx
import pytest
from babel.messages import Catalog
from babel.messages.pofile import write_po
from fastapi.testclient import TestClient

from puridentityserver.application.language import LanguageError, LanguageUseCase
from puridentityserver.domain.language import (
    LanguageCatalog,
    normalize_language_code,
)
from puridentityserver.i18n import LanguageRegistry
from puridentityserver.infrastructure.persistence.memory.languages import (
    InMemoryLanguageRepository,
)
from puridentityserver.infrastructure.persistence.sql.languages import SQLLanguageRepository
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app
from puridentityserver.templating import Renderer

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-demo-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}
_PLAIN_CLIENT = {
    "client_id": "plain-app",
    "client_secret": "plain-demo-secret",
    "scopes": "openid api.read",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}
_MANAGEMENT_RESOURCE = {
    "name": "management",
    "display_name": "API de gestion",
    "scopes": ["admin"],
}


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


def _make_po(code: str, entries: dict[str, str]) -> bytes:
    """Construit un catalogue `.po` binaire pour ``code``."""
    catalog = Catalog(locale=code)
    for msgid, msgstr in entries.items():
        catalog.add(msgid, msgstr)
    out = io.BytesIO()
    write_po(out, catalog)
    return out.getvalue()


def _entries(marker: str) -> dict[str, str]:
    """Entrées de démonstration (sentinelles) pour un code donné."""
    return {
        "Mot de passe": f"Passwort-{marker}",
        "Se connecter": f"Anmelden-{marker}",
        "Connexion à %(service_name)s": f"Anmeldung-{marker} %(service_name)s",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Domaine + usecase (repository mémoire)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("de", "de"),
        ("DE", "de"),
        ("pt-BR", "pt-BR"),
        ("PT-br", "pt-BR"),
        ("zh-Hans-CN", "zh-Hans-CN"),
        ("d", None),
        ("deutsch", None),
        ("d!", None),
        ("", None),
        (" de ", "de"),
    ],
)
def test_normalize_language_code(value: str, expected: str | None) -> None:
    assert normalize_language_code(value) == expected


@pytest.fixture
def usecase() -> LanguageUseCase:
    return LanguageUseCase(InMemoryLanguageRepository())


def test_create_and_read_custom_language(usecase: LanguageUseCase) -> None:
    created = run(usecase.create("de", _make_po("de", _entries("de"))))
    assert not isinstance(created, LanguageError)
    assert created.code == "de"
    assert created.origin == "custom"
    assert created.version == 1
    assert created.translated_count == 3
    assert created.missing_count == created.reference_count - 3
    assert created.discarded_unknown == 0
    read = run(usecase.read("de"))
    assert not isinstance(read, LanguageError)
    assert read.translated_count == 3
    listed = run(usecase.list())
    codes = [language.code for language in listed]
    assert codes[:3] == ["fr", "en", "es"]
    assert "de" in codes
    bundled = next(language for language in listed if language.code == "fr")
    assert bundled.origin == "bundled"
    assert bundled.translated_count == bundled.reference_count


def test_create_discards_unknown_fuzzy_and_plural(usecase: LanguageUseCase) -> None:
    raw_lines = [
        'msgid ""',
        'msgstr ""',
        '"Language: de\\n"',
        '"Content-Type: text/plain; charset=UTF-8\\n"',
        "",
        "#, fuzzy",
        'msgid "Mot de passe"',
        'msgstr "PasswortFuzzy"',
        "",
        'msgid "Se connecter"',
        'msgstr "Anmelden"',
        "",
        'msgid "cle-inconnue"',
        'msgstr "egal"',
        "",
        'msgid "Code"',
        'msgid_plural "Codes"',
        'msgstr[0] "CodeX"',
        'msgstr[1] "CodesX"',
    ]
    raw = "\n".join(raw_lines) + "\n"
    created = run(usecase.create("de", raw.encode("utf-8")))
    assert not isinstance(created, LanguageError)
    # fuzzy + inconnu + pluriel écartés ; seule « Se connecter » est retenue.
    assert created.translated_count == 1
    assert created.discarded_unknown == 3


def test_create_rejects_invalid_inputs(usecase: LanguageUseCase) -> None:
    bad_code = run(usecase.create("d!", _make_po("de", _entries("x"))))
    assert isinstance(bad_code, LanguageError)
    assert bad_code.status_code == 400
    assert "Code de langue invalide" in bad_code.error_description
    unreadable = run(usecase.create("de", b"ceci n'est pas un catalogue"))
    assert isinstance(unreadable, LanguageError)
    assert unreadable.status_code == 400
    assert "illisible" in unreadable.error_description
    empty = run(usecase.create("de", b""))
    assert isinstance(empty, LanguageError)
    assert empty.status_code == 400
    too_big = run(usecase.create("de", b"x" * 1_000_001))
    assert isinstance(too_big, LanguageError)
    assert "trop volumineux" in too_big.error_description
    wrong_header = run(usecase.create("de", _make_po("it", _entries("it"))))
    assert isinstance(wrong_header, LanguageError)
    assert "incompatible" in wrong_header.error_description


def test_create_rejects_placeholder_mismatch(usecase: LanguageUseCase) -> None:
    po = _make_po("de", {"Connexion à %(service_name)s": "Anmeldung ohne Platzhalter"})
    result = run(usecase.create("de", po))
    assert isinstance(result, LanguageError)
    assert result.status_code == 400
    assert "Placeholders" in result.error_description


def test_create_conflicts(usecase: LanguageUseCase) -> None:
    bundled = run(usecase.create("fr", _make_po("fr", _entries("fr"))))
    assert isinstance(bundled, LanguageError)
    assert bundled.status_code == 409
    created = run(usecase.create("de", _make_po("de", _entries("de"))))
    assert not isinstance(created, LanguageError)
    duplicate = run(usecase.create("DE", _make_po("de", _entries("de"))))
    assert isinstance(duplicate, LanguageError)
    assert duplicate.status_code == 409


def test_update_delete_and_not_found(usecase: LanguageUseCase) -> None:
    created = run(usecase.create("de", _make_po("de", _entries("v1"))))
    assert not isinstance(created, LanguageError)
    entries_v2 = {**_entries("v2"), "Email": "E-Mail"}
    updated = run(usecase.update("de", _make_po("de", entries_v2)))
    assert not isinstance(updated, LanguageError)
    assert updated.version == 2
    assert updated.translated_count == 4
    bundled_update = run(usecase.update("fr", _make_po("fr", _entries("fr"))))
    assert isinstance(bundled_update, LanguageError)
    assert bundled_update.status_code == 409
    unknown_update = run(usecase.update("it", _make_po("it", _entries("it"))))
    assert isinstance(unknown_update, LanguageError)
    assert unknown_update.status_code == 404
    bundled_delete = run(usecase.delete("es"))
    assert isinstance(bundled_delete, LanguageError)
    assert bundled_delete.status_code == 409
    unknown_delete = run(usecase.delete("it"))
    assert isinstance(unknown_delete, LanguageError)
    assert unknown_delete.status_code == 404
    unknown_read = run(usecase.read("it"))
    assert isinstance(unknown_read, LanguageError)
    assert unknown_read.status_code == 404
    assert run(usecase.delete("de")) is None
    assert isinstance(run(usecase.read("de")), LanguageError)


def test_sql_repository_roundtrip(tmp_path: Path) -> None:
    async def scenario() -> None:
        repo = SQLLanguageRepository(f"sqlite+aiosqlite:///{tmp_path / 'languages.db'}")
        await repo.initialise()
        try:
            await repo.save(LanguageCatalog(code="de", po_content=b"po-de", version=1))
            found = await repo.find_by_code("de")
            assert found is not None
            assert found.po_content == b"po-de"
            assert [item.code for item in await repo.find_all()] == ["de"]
            await repo.save(LanguageCatalog(code="de", po_content=b"po-de-2", version=2))
            replaced = await repo.find_by_code("de")
            assert replaced is not None
            assert replaced.version == 2
            await repo.delete("de")
            assert await repo.find_by_code("de") is None
        finally:
            await repo.close()

    run(scenario())


def test_registry_ignores_bundled_codes() -> None:
    async def scenario() -> None:
        repo = InMemoryLanguageRepository()
        await repo.save(LanguageCatalog(code="fr", po_content=b"tampered", version=9))
        registry = LanguageRegistry()
        await registry.refresh(repo)
        assert registry.supported_codes() == ("fr", "en", "es")
        assert registry.version_of("fr") is None

    run(scenario())


def test_renderer_dynamic_language_and_fallback() -> None:
    async def scenario() -> Renderer:
        repo = InMemoryLanguageRepository()
        usecase = LanguageUseCase(repo)
        created = await usecase.create("de", _make_po("de", _entries("unit")))
        assert not isinstance(created, LanguageError)
        registry = LanguageRegistry()
        await registry.refresh(repo)
        return Renderer(registry=registry)

    renderer = run(scenario())
    login = renderer.render(
        "login.html",
        {"next": "", "error": "", "client_hidden": "", "title_label": "connexion"},
        locale="de",
    )
    assert '<html lang="de">' in login
    assert "Passwort-unit" in login
    assert "Anmeldung-unit PurIdentityServer" in login
    # Clé absente du catalogue administré : repli français (jamais la clé brute).
    assert renderer.gettext("Adresse email", locale="de") == "Adresse email"
    assert '<a href="/lang/de?next=/" class="active">DE</a>' in login


# ─────────────────────────────────────────────────────────────────────────────
# Intégration HTTP (app complète + authorizer admin)
# ─────────────────────────────────────────────────────────────────────────────


def _settings(**overrides: object) -> Settings:
    """Réglages d'app complète avec clients admin/plain seedés."""
    base: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "cookie_secure": False,
        "clients_seed": (_ADMIN_CLIENT, _PLAIN_CLIENT),
        "api_resources_seed": (
            _MANAGEMENT_RESOURCE,
            {"name": "sample-api", "display_name": "API de démonstration", "scopes": ["api.read"]},
        ),
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    with TestClient(create_app(_settings())) as test_client:
        yield test_client


def _token(client: TestClient, *, client_id: str, secret: str, scope: str) -> str:
    """Jeton `client_credentials` pour le client seedé."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
            "scope": scope,
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _admin_token(client: TestClient) -> str:
    return _token(client, client_id="admin-app", secret="admin-demo-secret", scope="admin")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _add_language(
    client: TestClient, token: str, code: str, entries: dict[str, str]
) -> httpx.Response:
    return client.post(
        "/languages",
        data={"code": code},
        files={"file": (f"{code}.po", _make_po(code, entries), "text/plain")},
        headers=_auth(token),
    )


def test_languages_requires_admin_token(client: TestClient) -> None:
    anonymous = client.get("/languages")
    assert anonymous.status_code == 401
    plain = _token(client, client_id="plain-app", secret="plain-demo-secret", scope="api.read")
    assert client.get("/languages", headers=_auth(plain)).status_code == 401


def test_languages_crud_and_conflicts(client: TestClient) -> None:
    token = _admin_token(client)
    client.delete("/languages/nl", headers=_auth(token))
    listing = client.get("/languages", headers=_auth(token))
    assert listing.status_code == 200
    codes = {item["code"]: item for item in listing.json()}
    assert codes["fr"]["origin"] == "bundled"
    assert codes["en"]["origin"] == "bundled"
    assert codes["es"]["origin"] == "bundled"
    assert "nl" not in codes
    created = _add_language(client, token, "nl", {**_entries("nl"), "cle-inconnue": "x"})
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["code"] == "nl"
    assert body["origin"] == "custom"
    assert body["version"] == 1
    assert body["coverage"]["translated"] == 3
    assert body["discarded_unknown"] == 1
    assert created.headers["location"] == "/languages/nl"
    duplicate = _add_language(client, token, "nl", _entries("nl"))
    assert duplicate.status_code == 409
    bundled = _add_language(client, token, "fr", _entries("fr"))
    assert bundled.status_code == 409
    invalid = client.post(
        "/languages",
        data={"code": "sv"},
        files={"file": ("sv.po", b"pas un catalogue", "text/plain")},
        headers=_auth(token),
    )
    assert invalid.status_code == 400
    assert "illisible" in invalid.json()["error_description"]
    read = client.get("/languages/nl", headers=_auth(token))
    assert read.status_code == 200
    assert read.json()["coverage"]["translated"] == 3
    assert client.get("/languages/sv", headers=_auth(token)).status_code == 404
    assert client.delete("/languages/nl", headers=_auth(token)).status_code == 204
    assert client.get("/languages/nl", headers=_auth(token)).status_code == 404


def test_added_language_rendered_immediately(client: TestClient) -> None:
    token = _admin_token(client)
    client.delete("/languages/sv", headers=_auth(token))
    created = _add_language(client, token, "sv", _entries("sv"))
    assert created.status_code == 201, created.text
    try:
        login = client.get("/login", headers={"Accept-Language": "sv"})
        assert login.status_code == 200
        assert '<html lang="sv">' in login.text
        assert "Passwort-sv" in login.text
        assert "Anmeldung-sv PurIdentityServer" in login.text
        # Clé absente du catalogue administré : repli français.
        signup = client.get("/signup", headers={"Accept-Language": "sv"})
        assert '<html lang="sv">' in signup.text
        assert "Adresse email" in signup.text
        # Le sélecteur liste la langue administrée, active sur la page.
        assert '<a href="/lang/sv?next=/login" class="active">SV</a>' in login.text
        # La route du sélecteur accepte le code administré.
        switch = client.get("/lang/sv", params={"next": "/login"}, follow_redirects=False)
        assert switch.status_code == 302
        assert "puridentityserver_locale=sv" in switch.headers["set-cookie"]
        # Remplacement à chaud : version 2, nouvelle traduction servie sans restart.
        entries_v2 = {**_entries("sv"), "Email": "Epost-sv"}
        updated = client.put(
            "/languages/sv",
            files={"file": ("sv.po", _make_po("sv", entries_v2), "text/plain")},
            headers=_auth(token),
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["version"] == 2
        login_v2 = client.get("/login", headers={"Accept-Language": "sv"})
        assert "Epost-sv" in login_v2.text
        # Langue livrée : immuable.
        assert client.delete("/languages/fr", headers=_auth(token)).status_code == 409
        bundled_put = client.put(
            "/languages/fr",
            files={"file": ("fr.po", _make_po("fr", _entries("fr")), "text/plain")},
            headers=_auth(token),
        )
        assert bundled_put.status_code == 409
    finally:
        assert client.delete("/languages/sv", headers=_auth(token)).status_code == 204
    # Suppression à chaud : retour au repli livré, sélecteur sans la langue.
    login_after = client.get("/login", headers={"Accept-Language": "sv"})
    assert '<html lang="fr">' in login_after.text
    assert "/lang/sv" not in login_after.text


def test_separate_deployment_shared_sql_store(tmp_path: Path) -> None:
    """Admin (app full A) ajoute `fi` ; le protocole seul (app B, même DSN) le sert."""
    from puridentityprotocol.server import create_app as protocol_create_app

    dsn = f"sqlite+aiosqlite:///{tmp_path / 'shared.db'}"
    settings_a = _settings(storage_type="sql", storage_dsn=dsn)
    settings_b = _settings(storage_type="sql", storage_dsn=dsn)
    with (
        TestClient(create_app(settings_a)) as client_a,
        TestClient(protocol_create_app(settings_b)) as client_b,
    ):
        token = _admin_token(client_a)
        created = _add_language(client_a, token, "fi", _entries("fi"))
        assert created.status_code == 201, created.text
        login_b = client_b.get("/login", headers={"Accept-Language": "fi"})
        assert '<html lang="fi">' in login_b.text
        assert "Passwort-fi" in login_b.text
        assert client_a.delete("/languages/fi", headers=_auth(token)).status_code == 204
