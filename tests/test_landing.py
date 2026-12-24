"""Tests de la feature Pages publiques (landing, robots, sitemap, favicon).

La landing est servie par l'app FastAPI elle-même (servie derrière le proxy
nginx mTLS) : elle porte la page d'accueil, la politique robots.txt, le
sitemap XML et l'icône SVG. Le paragraphe de comptes de démonstration y
a été déplacé depuis la page de connexion (issue #367).
"""

from fastapi.testclient import TestClient

from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_BASE_URL = "https://id.example"


def _client(base_url: str = _BASE_URL, **kwargs: object) -> TestClient:
    settings = Settings(issuer=_ISSUER, base_url=base_url, **kwargs)  # type: ignore[arg-type]
    return TestClient(create_app(settings))


def test_landing_page_serves_public_surface_with_demo_accounts() -> None:
    with _client() as client:
        response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "public, max-age=60"
    body = response.text
    assert "PurIdentityServer" in body
    assert 'href="/.well-known/openid-configuration"' in body
    assert 'href="/.well-known/jwks.json"' in body
    assert 'href="/sitemap.xml"' in body
    # Paragraphe de comptes de démonstration déplacé de la page de connexion.
    assert "Comptes démo" in body
    assert "alice@example.com" in body
    assert "bob@example.com" in body


def test_landing_page_varies_by_locale_cookie_and_accept_language() -> None:
    """La landing cacheable déclare ``Vary`` (issue #410).

    Sans ``Vary``, un cache (navigateur ou partagé) ressert pendant 60 s la
    variante rendue avant le clic du sélecteur FR | EN | ES : la nouvelle
    langue semble inopérante. Les réponses indépendantes de la langue
    (CSS) ne portent pas de ``Vary``.
    """
    with _client() as client:
        landing = client.get("/", headers={"Accept-Language": "en"})
        css = client.get("/static/css/base.css")

    assert landing.headers["vary"] == "Cookie, Accept-Language"
    assert "vary" not in css.headers


def test_robots_txt_denies_by_default_and_declares_sitemap() -> None:
    with _client() as client:
        response = client.get("/robots.txt")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.headers["cache-control"] == "public, max-age=60"
    assert "User-agent: *" in response.text
    assert "Disallow: /" in response.text
    assert "Allow:" not in response.text
    assert f"Sitemap: {_BASE_URL}/sitemap.xml" in response.text


def test_sitemap_xml_lists_root_url() -> None:
    with _client() as client:
        response = client.get("/sitemap.xml")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/xml")
    assert response.headers["cache-control"] == "public, max-age=60"
    assert '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' in response.text
    assert f"<loc>{_BASE_URL}/</loc>" in response.text


def test_sitemap_xml_escapes_base_url() -> None:
    # Un base_url portant un caractère XML (&) doit être échappé dans <loc>.
    with _client(base_url="https://id.example/a?b=1&c=2") as client:
        response = client.get("/sitemap.xml")

    assert response.status_code == 200
    assert "&amp;" in response.text
    assert "?b=1&c=2" not in response.text


def test_favicon_svg_serves_inline_icon() -> None:
    with _client() as client:
        response = client.get("/favicon.svg")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/svg+xml")
    assert response.headers["cache-control"] == "public, max-age=60"
    assert "<svg" in response.text


def test_favicon_ico_returns_204() -> None:
    with _client() as client:
        response = client.get("/favicon.ico")

    assert response.status_code == 204
    assert response.headers["cache-control"] == "public, max-age=60"


def test_landing_routes_are_excluded_from_openapi_schema() -> None:
    with _client() as client:
        schema = client.get("/openapi.json").json()

    assert "/" not in schema["paths"]
    assert "/robots.txt" not in schema["paths"]
    assert "/sitemap.xml" not in schema["paths"]
    assert "/favicon.svg" not in schema["paths"]
    assert "/favicon.ico" not in schema["paths"]


def test_login_page_no_longer_serves_demo_accounts() -> None:
    """Le paragraphe de comptes de démonstration a quitté la page de connexion."""
    with _client() as client:
        response = client.get("/login")

    assert response.status_code == 200
    assert "alice@example.com" not in response.text
    assert "bob@example.com" not in response.text
    assert "Comptes démo" not in response.text


def test_landing_falls_back_to_issuer_when_base_url_is_empty() -> None:
    settings = Settings(issuer=_ISSUER, base_url="")
    with TestClient(create_app(settings)) as client:
        robots = client.get("/robots.txt").text
        sitemap = client.get("/sitemap.xml").text

    assert f"Sitemap: {_ISSUER}/sitemap.xml" in robots
    assert f"<loc>{_ISSUER}/</loc>" in sitemap
