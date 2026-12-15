"""Smoke test du sample ``landing-client`` (pages publiques de l'OP).

Lance **un** serveur PurIdentityServer (port 8131) et vérifie que les pages
publiques servies par l'app FastAPI répondent :

1. ``GET /`` sert la page d'accueil HTML (surface publique, comptes démo) ;
2. ``GET /robots.txt`` rend ``User-agent: *`` / ``Allow: /`` / ``Sitemap:`` ;
3. ``GET /sitemap.xml`` rend un XML valide listant la racine ;
4. ``GET /favicon.svg`` sert l'icône SVG ; ``GET /favicon.ico`` rend 204 ;
5. ``GET /`` est accessible sans connexion et décrit les liens de la surface
   publique (discovery, JWKS, sitemap) ;
6. ``GET /login`` n'expose **plus** les comptes de démo (déplacés sur ``/``) ;
7. ``GET /openapi.json`` ne liste **pas** les pages publiques.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/landing-client/smoke_test.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8131
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

_HTTP_TIMEOUT = 10
_DEADLINE = 60


def _run_scenario() -> None:
    """Vérifie les pages publiques de l'OP servies par l'app FastAPI."""
    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        landing = http.get(f"{SERVER_URL}/")
        assert landing.status_code == 200, landing.text
        assert landing.headers["content-type"].startswith("text/html")
        assert "PurIdentityServer" in landing.text
        assert 'href="/.well-known/openid-configuration"' in landing.text
        assert 'href="/.well-known/jwks.json"' in landing.text
        assert 'href="/sitemap.xml"' in landing.text
        assert "Comptes démo" in landing.text
        assert "alice@example.com" in landing.text
        assert "bob@example.com" in landing.text
        assert landing.headers["cache-control"] == "public, max-age=60"
        print("  [1/7] / : page d'accueil HTML 200 (surface + comptes démo)")

        robots = http.get(f"{SERVER_URL}/robots.txt")
        assert robots.status_code == 200, robots.text
        assert "User-agent: *" in robots.text
        assert "Allow: /" in robots.text
        assert f"Sitemap: {SERVER_URL}/sitemap.xml" in robots.text
        print("  [2/7] /robots.txt : User-agent/Allow/Sitemap OK")

        sitemap = http.get(f"{SERVER_URL}/sitemap.xml")
        assert sitemap.status_code == 200, sitemap.text
        assert sitemap.headers["content-type"].startswith("application/xml")
        assert "<urlset" in sitemap.text
        assert f"<loc>{SERVER_URL}/</loc>" in sitemap.text
        print("  [3/7] /sitemap.xml : XML valide listant la racine")

        favicon_svg = http.get(f"{SERVER_URL}/favicon.svg")
        assert favicon_svg.status_code == 200, favicon_svg.text
        assert favicon_svg.headers["content-type"].startswith("image/svg+xml")
        assert "<svg" in favicon_svg.text
        favicon_ico = http.get(f"{SERVER_URL}/favicon.ico")
        assert favicon_ico.status_code == 204, favicon_ico.text
        print("  [4/7] /favicon.svg : 200 image/svg+xml, /favicon.ico : 204")

        discovery = http.get(f"{SERVER_URL}/.well-known/openid-configuration")
        assert discovery.status_code == 200, discovery.text
        print("  [5/7] /.well-known/openid-configuration : 200 (lien de la landing)")

        login = http.get(f"{SERVER_URL}/login")
        assert login.status_code == 200, login.text
        assert "alice@example.com" not in login.text
        assert "bob@example.com" not in login.text
        print("  [6/7] /login : 200 sans comptes démo (déplacés sur /)")

        schema = http.get(f"{SERVER_URL}/openapi.json").json()
        for path in ("/", "/robots.txt", "/sitemap.xml", "/favicon.svg", "/favicon.ico"):
            assert path not in schema["paths"], f"{path} doit être hors du schéma"
        print("  [7/7] /openapi.json : pages publiques exclues de la surface API")
    print()


def main() -> None:
    """Lance le serveur puis le scénario des pages publiques."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(port=SERVER_PORT, clients=()) as _url,
    ):
        print(f"\nScénario Pages publiques (deadline={_DEADLINE}s)...")
        _run_scenario()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
