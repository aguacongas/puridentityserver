"""Tests de l'internationalisation des pages HTML (issue #381).

Trois niveaux :

- unitaires purs : ``supported_locale`` / ``locale_from_header`` /
  ``resolve_locale`` (cookie > ``Accept-Language`` > ``default_locale``,
  repli sur langue non supportée), ``LocaleMiddleware`` (``request.state``
  + contexte, réinitialisé après la requête) ;
- renderer : catalogue par langue, ``<html lang>`` dynamique, titres
  traduits, repli ``default_locale``, fail-fast si catalogue absent,
  parité des trois catalogues ``.po`` (mêmes msgids, fr = identité,
  placeholders appariés, aucun ``fuzzy``) ;
- intégration HTTP sur l'app complète : pages rendues fr/en/es, sélecteur
  ``/lang/<code>`` (cookie ``SameSite=Lax; Path=/``, ``next`` assaini anti
  open-redirect), et non-traduction des erreurs dynamiques affichées
  (bloc d'erreur du login passé en query, verbatim).
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from babel.messages.pofile import read_po
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

from puridentityserver import templating
from puridentityserver.application.authorize import AuthorizeRequest
from puridentityserver.i18n import (
    LOCALE_COOKIE,
    LocaleMiddleware,
    current_locale,
    current_next_path,
    locale_from_header,
    locale_of,
    next_path_for,
    next_path_of,
    resolve_locale,
    supported_locale,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.api.consent import _render_page
from puridentityserver.interfaces.api.lang import lang_router
from puridentityserver.server import create_app
from puridentityserver.templating import Renderer

_LOCALE_DIR = Path(__file__).resolve().parent.parent / "src" / "puridentityserver" / "locale"
_ISSUER = "https://id.example"


def _request(
    headers: list[tuple[bytes, bytes]] | None = None,
    *,
    path: str = "/",
    query_string: bytes = b"",
) -> Request:
    """Requête Starlette minimale pour tester les helpers purs."""
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": query_string,
            "headers": headers or [],
            "client": ("testclient", 50000),
            "server": ("testserver", 80),
        }
    )


# ─────────────────────────────────────────────────────────────────────────────
# Résolution de la langue (helpers purs)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("fr", "fr"),
        ("EN", "en"),
        ("es", "es"),
        ("fr-CA", "fr"),
        ("en-US", "en"),
        (" ES-es ", "es"),
        ("de", "fr"),
        ("", "fr"),
        (None, "fr"),
    ],
)
def test_supported_locale(value: str | None, expected: str) -> None:
    assert supported_locale(value) == expected


def test_supported_locale_custom_fallback() -> None:
    assert supported_locale("de", fallback="en") == "en"
    assert supported_locale("pt-BR", fallback="es") == "es"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("en-US,en;q=0.9,fr;q=0.8", "en"),
        ("fr;q=0.5,en;q=0.9", "en"),
        ("es-MX", "es"),
        ("de-DE,de;q=0.9", "fr"),
        ("*;q=0.1,es;q=0.5", "es"),
        ("*", "fr"),
        ("en;q=abc,fr;q=0.5", "fr"),
        ("en;level=1", "en"),
        (";q=0.9,en;q=0.1", "en"),
        ("", "fr"),
        (None, "fr"),
    ],
)
def test_locale_from_header(header: str | None, expected: str) -> None:
    assert locale_from_header(header) == expected


def test_resolve_locale_cookie_wins_over_header() -> None:
    request = _request(
        [
            (b"cookie", b"puridentityserver_locale=es"),
            (b"accept-language", b"en"),
        ]
    )
    assert resolve_locale(request) == "es"


def test_resolve_locale_invalid_cookie_falls_back_to_header() -> None:
    request = _request(
        [
            (b"cookie", b"puridentityserver_locale=de"),
            (b"accept-language", b"en-US"),
        ]
    )
    assert resolve_locale(request) == "en"


def test_resolve_locale_header_then_default() -> None:
    assert resolve_locale(_request([(b"accept-language", b"es")])) == "es"
    assert resolve_locale(_request([(b"accept-language", b"de")]), fallback="en") == "en"
    assert resolve_locale(_request(), fallback="es") == "es"


def test_next_path_for_includes_query_string() -> None:
    request = _request(path="/login", query_string=b"next=%2Fconsent")
    assert next_path_for(request) == "/login?next=%2Fconsent"
    assert next_path_for(_request(path="/")) == "/"


def test_locale_of_and_next_path_of() -> None:
    request = _request()
    request.scope["state"] = {"locale": "en", "next_path": "/device?user_code=X"}
    assert locale_of(request) == "en"
    assert next_path_of(request) == "/device?user_code=X"
    assert locale_of(_request()) is None
    assert next_path_of(_request()) is None
    assert locale_of(None) is None
    assert next_path_of(None) is None


def test_locale_middleware_poses_state_and_resets_context() -> None:
    seen: list[dict[str, object]] = []

    async def dummy_app(scope: object, receive: object, send: object) -> None:
        await asyncio.sleep(0)
        seen.append(dict(scope.get("state", {})))  # type: ignore[attr-defined]

    middleware = LocaleMiddleware(dummy_app, default_locale="fr")  # type: ignore[arg-type]
    scope = {
        "type": "http",
        "path": "/login",
        "query_string": b"",
        "headers": [(b"cookie", b"puridentityserver_locale=es")],
    }
    asyncio.run(middleware(scope, None, None))  # type: ignore[arg-type]
    assert seen == [{"locale": "es", "next_path": "/login"}]
    # Le contexte est réinitialisé après la requête (pas de fuite inter-requêtes).
    assert current_locale() is None
    assert current_next_path() is None


def test_locale_middleware_ignores_non_http_scopes() -> None:
    calls: list[str] = []

    async def dummy_app(scope: dict[str, object], receive: object, send: object) -> None:
        await asyncio.sleep(0)
        calls.append(str(scope["type"]))

    middleware = LocaleMiddleware(dummy_app)  # type: ignore[arg-type]
    asyncio.run(middleware({"type": "lifespan"}, None, None))  # type: ignore[arg-type]
    assert calls == ["lifespan"]


# ─────────────────────────────────────────────────────────────────────────────
# Réglage default_locale
# ─────────────────────────────────────────────────────────────────────────────


def test_settings_default_locale_validated() -> None:
    assert Settings(default_locale="en").default_locale == "en"
    assert Settings(default_locale="ES").default_locale == "es"
    with pytest.raises(ValidationError, match="non supporté"):
        Settings(default_locale="de")


# ─────────────────────────────────────────────────────────────────────────────
# Renderer + catalogues
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def renderer() -> Renderer:
    return Renderer()


def test_renderer_renders_each_language(renderer: Renderer) -> None:
    context = {"next": "", "error": "", "client_hidden": "", "title_label": "connexion"}
    fr = renderer.render("login.html", context, locale="fr")
    en = renderer.render("login.html", context, locale="en")
    es = renderer.render("login.html", context, locale="es")
    assert '<html lang="fr">' in fr
    assert '<html lang="en">' in en
    assert '<html lang="es">' in es
    assert "Mot de passe" in fr
    assert "Password" in en
    assert "Contraseña" in es
    # Titres traduits via title_label.
    title = en.split("<title>")[1].split("</title>")[0]
    assert title == "PurIdentityServer - sign in"


def test_renderer_unknown_locale_falls_back_to_default(renderer: Renderer) -> None:
    html = renderer.render(
        "login.html", {"next": "", "error": "", "client_hidden": ""}, locale="de"
    )
    assert '<html lang="fr">' in html


def test_renderer_default_locale_setting() -> None:
    en_renderer = Renderer(default_locale="en")
    html = en_renderer.render("login.html", {"next": "", "error": "", "client_hidden": ""})
    assert '<html lang="en">' in html
    assert "Password" in html


def test_renderer_gettext_known_unknown_and_override(renderer: Renderer) -> None:
    assert renderer.gettext("Mot de passe", locale="en") == "Password"
    assert renderer.gettext("Mot de passe", locale="es") == "Contraseña"
    # Chaîne dynamique absente du catalogue : inchangée (jamais traduite).
    assert renderer.gettext("identifiants invalides", locale="en") == "identifiants invalides"


def test_renderer_variable_headings_translated(renderer: Renderer) -> None:
    status = renderer.render(
        "status_page.html",
        {"title_label": "résultat", "heading": "Demande inconnue", "detail": ""},
        locale="en",
    )
    assert "Unknown request" in status
    decision = renderer.render(
        "device_decision.html",
        {"title_label": "appareil", "css": "ok", "heading": "Appareil autorisé", "message": "ok"},
        locale="es",
    )
    assert "Dispositivo autorizado" in decision
    # Message dynamique (usecase) : transmis verbatim.
    assert ">ok<" in decision


def test_missing_parameters_marker_spacing(renderer: Renderer) -> None:
    # Marqueur exact attendu par capture_screenshots.py (issue #406) : le bloc
    # trans trimmed ne doit pas manger l'espace avant la liste des paramètres.
    fr = renderer.render(
        "missing_parameters.html",
        {"title_label": "x", "missing": ["redirect_uri"]},
        locale="fr",
    )
    assert "manquants : redirect_uri" in fr
    en = renderer.render(
        "missing_parameters.html",
        {"title_label": "x", "missing": ["redirect_uri"]},
        locale="en",
    )
    assert "missing: redirect_uri" in en


def test_oid4vp_result_empty_detail_does_not_crash(renderer: Renderer) -> None:
    # `_(detail)` sur chaîne vide résoudrait l'en-tête du catalogue (issue #406) :
    # le paragraphe est omis, comme sur status_page.
    for locale in ("fr", "en"):
        page = renderer.render(
            "oid4vp_result.html",
            {
                "title_label": "résultat",
                "heading": "Presentation acceptee",
                "detail": "",
                "claims_html": "",
                "request_id": "r1",
            },
            locale=locale,
        )
        assert "<h1>Presentation acceptee</h1>" in page or "Presentation accepted" in page


def test_consent_page_scope_labels_translated() -> None:
    request = AuthorizeRequest(
        response_type="code",
        client_id="app",
        redirect_uri="https://app.example/callback",
        scope="openid profile",
    )
    response = _render_page(request, renderer=Renderer(default_locale="en"))
    body = response.body.decode("utf-8")
    assert '<html lang="en">' in body
    assert "View your profile" in body
    assert "a list of permissions" in body
    assert "<code>profile</code>" in body


def test_renderer_missing_catalog_fails_fast(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(templating, "_LOCALE_DIR", tmp_path)
    with pytest.raises(ValueError, match="Catalogue de traduction introuvable"):
        Renderer()


def _catalog_messages(locale: str) -> dict[str, str]:
    path = _LOCALE_DIR / locale / "LC_MESSAGES" / "puridentityserver.po"
    with path.open("rb") as stream:
        catalog = read_po(stream)
    return {
        message.id: message.string
        for message in catalog
        if message.id and not isinstance(message.id, tuple)
    }


def test_catalogs_in_parity_and_french_is_identity() -> None:
    fr = _catalog_messages("fr")
    en = _catalog_messages("en")
    es = _catalog_messages("es")
    assert len(fr) >= 80
    assert set(en) == set(fr)
    assert set(es) == set(fr)
    placeholders = re.compile(r"%\([^)]+\)s")
    for msgid, fr_string in fr.items():
        assert fr_string == msgid, f"fr non-identité : {msgid!r}"
        assert "\ufffd" not in msgid
        assert "\ufffd" not in fr_string
        for translated in (en[msgid], es[msgid]):
            assert placeholders.findall(msgid) == placeholders.findall(translated), msgid
            assert "\ufffd" not in translated


def test_catalogs_have_no_fuzzy_flags() -> None:
    for locale in ("fr", "en", "es"):
        path = _LOCALE_DIR / locale / "LC_MESSAGES" / "puridentityserver.po"
        with path.open("rb") as stream:
            catalog = read_po(stream)
        for message in catalog:
            assert "fuzzy" not in message.flags


# ─────────────────────────────────────────────────────────────────────────────
# Intégration HTTP (app complète)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    settings = Settings(issuer=_ISSUER, base_url=_ISSUER, cookie_secure=False)
    with TestClient(create_app(settings)) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def _clean_cookies(client: TestClient) -> Iterator[None]:
    client.cookies.clear()
    yield
    client.cookies.clear()


def test_landing_defaults_to_french(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert '<html lang="fr">' in response.text
    assert "Comptes démo" in response.text
    # Sélecteur FR | EN | ES, FR actif sur la page par défaut.
    assert '<a href="/lang/fr?next=/" class="active">FR</a>' in response.text
    assert 'href="/lang/en?next=/"' in response.text
    assert 'href="/lang/es?next=/"' in response.text


def test_landing_english_from_accept_language(client: TestClient) -> None:
    response = client.get("/", headers={"Accept-Language": "en-US,en;q=0.9"})
    assert '<html lang="en">' in response.text
    assert "Demo accounts" in response.text
    assert '<a href="/lang/en?next=/" class="active">EN</a>' in response.text


def test_login_spanish_from_accept_language(client: TestClient) -> None:
    response = client.get("/login", headers={"Accept-Language": "es"})
    assert '<html lang="es">' in response.text
    assert "Contraseña" in response.text
    title = response.text.split("<title>")[1].split("</title>")[0]
    assert "inicio de sesión" in title


def test_cookie_wins_over_accept_language(client: TestClient) -> None:
    client.cookies.set(LOCALE_COOKIE, "es")
    response = client.get("/login", headers={"Accept-Language": "en"})
    assert '<html lang="es">' in response.text
    assert "Contraseña" in response.text


def test_invalid_cookie_falls_back_to_header_then_default(client: TestClient) -> None:
    client.cookies.set(LOCALE_COOKIE, "de")
    via_header = client.get("/login", headers={"Accept-Language": "en"})
    assert '<html lang="en">' in via_header.text
    via_default = client.get("/login")
    assert '<html lang="fr">' in via_default.text


def test_unsupported_accept_language_falls_back_to_default(client: TestClient) -> None:
    response = client.get("/login", headers={"Accept-Language": "de-DE,de;q=0.9"})
    assert '<html lang="fr">' in response.text


def test_default_locale_setting_serves_english() -> None:
    settings = Settings(issuer=_ISSUER, base_url=_ISSUER, cookie_secure=False, default_locale="en")
    with TestClient(create_app(settings)) as en_client:
        response = en_client.get("/")
    assert '<html lang="en">' in response.text
    assert "Demo accounts" in response.text


def test_selector_preserves_current_page_as_next(client: TestClient) -> None:
    response = client.get("/login?next=%2Fconsent", headers={"Accept-Language": "en"})
    assert "/lang/es?next=/login%3Fnext%3D%252Fconsent" in response.text


def test_device_page_english(client: TestClient) -> None:
    response = client.get("/device?user_code=WDJB-MJHT", headers={"Accept-Language": "en"})
    assert response.status_code == 200
    assert "Authorize this device" in response.text
    assert 'href="/login?next=/device?user_code=WDJB-MJHT"' in response.text


def test_login_error_message_stays_verbatim(client: TestClient) -> None:
    # Les messages d'erreur dynamiques (query `error=`) ne sont pas traduits :
    # la page est anglaise, le message reste celui fourni au formulaire.
    response = client.get(
        "/login",
        params={"error": "identifiants invalides"},
        headers={"Accept-Language": "en"},
    )
    assert '<html lang="en">' in response.text
    assert "identifiants invalides" in response.text


def test_lang_route_sets_cookie_and_redirects(client: TestClient) -> None:
    response = client.get("/lang/en?next=/login", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/login"
    set_cookie = response.headers["set-cookie"]
    assert f"{LOCALE_COOKIE}=en" in set_cookie
    assert "Path=/" in set_cookie
    assert "SameSite=lax" in set_cookie
    assert "Secure" not in set_cookie  # cookie_secure=False sur cette app de test
    # Le cookie posé par le sélecteur est honoré à la visite suivante.
    follow_up = client.get("/login")
    assert '<html lang="en">' in follow_up.text


def test_lang_route_preserves_query_string_target(client: TestClient) -> None:
    response = client.get(
        "/lang/es", params={"next": "/device?user_code=WDJB-MJHT"}, follow_redirects=False
    )
    assert response.headers["location"] == "/device?user_code=WDJB-MJHT"
    assert f"{LOCALE_COOKIE}=es" in response.headers["set-cookie"]


def test_lang_route_blocks_open_redirect(client: TestClient) -> None:
    for evil in ("https://evil.example/phish", "//evil.example/phish", "/\\evil.example"):
        response = client.get("/lang/en", params={"next": evil}, follow_redirects=False)
        assert response.headers["location"] == "/", evil


def test_lang_route_no_self_loop(client: TestClient) -> None:
    response = client.get("/lang/en", params={"next": "/lang/es"}, follow_redirects=False)
    assert response.headers["location"] == "/"


def test_lang_route_unsupported_code_falls_back_to_default(client: TestClient) -> None:
    response = client.get("/lang/de?next=/login", follow_redirects=False)
    assert response.headers["location"] == "/login"
    assert f"{LOCALE_COOKIE}=fr" in response.headers["set-cookie"]


def test_lang_route_secure_flag_mirrors_setting() -> None:
    for secure, expected in ((True, "Secure"), (False, "")):
        app = FastAPI()
        app.include_router(lang_router(cookie_secure=secure, default_locale="fr"))
        with TestClient(app) as mini:
            response = mini.get("/lang/en?next=/", follow_redirects=False)
        set_cookie = response.headers["set-cookie"]
        assert f"{LOCALE_COOKIE}=en" in set_cookie
        assert ("Secure" in set_cookie) == bool(expected)
        assert "SameSite=lax" in set_cookie
