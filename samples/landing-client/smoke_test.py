"""Smoke test du sample ``landing-client`` (pages publiques + marque blanche).

Lance **deux** serveurs PurIdentityServer et vérifie que les pages publiques
servies par l'app FastAPI répondent selon la configuration :

1. **Scénario par défaut** (port 8131) : landing, robots.txt (deny-by-default),
   sitemap, favicon, surface API exclue — comportement identique à l'existant,
   sauf robots.txt (``Disallow: /`` servi sans ``Allow:``) ;
2. **Scénario marque blanche** (port 8132) : landing + robots configurés via
   ``branding_*`` / ``robots_*`` (nom de service, couleur primaire, logo SVG,
   pied de page, CSS personnalisé, politique robots personnalisée) ;
3. **Fail-fast** : un réglage de marque invalide lève une ``ValueError``
   claire (jamais une 500 à l'exécution).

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

CUSTOM_SERVER_PORT = 8132
CUSTOM_SERVER_URL = f"http://{HOST}:{CUSTOM_SERVER_PORT}"

_HTTP_TIMEOUT = 10
_DEADLINE = 60

# Marque blanche + robots configurés pour le scénario 2.
CUSTOM_BRANDING = {
    "branding_service_name": "Acme Identity",
    "branding_page_title": "",
    "branding_primary_color": "#0ea5e9",
    "branding_custom_css": "body { font-family: Georgia, serif; }",
    "branding_logo_svg": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
        '<circle cx="5" cy="5" r="4"/></svg>'
    ),
    "branding_footer": "© 2026 Acme Identity",
}
CUSTOM_ROBOTS = {
    "robots_user_agent": "AcmeBot",
    "robots_allow": ("/public", "/blog"),
    "robots_disallow": ("/internal",),
    "robots_include_sitemap": True,
}


def _check_default_scenario() -> None:
    """Vérifie les pages publiques du serveur par défaut (comportement inchangé)."""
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
        assert "Disallow: /" in robots.text
        assert "Allow: /" not in robots.text
        assert f"Sitemap: {SERVER_URL}/sitemap.xml" in robots.text
        print("  [2/7] /robots.txt : deny-by-default (Disallow: /, Sitemap)")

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


def _check_custom_branding_scenario() -> None:
    """Vérifie la marque blanche et robots.txt configurés."""
    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        landing = http.get(f"{CUSTOM_SERVER_URL}/")
        assert landing.status_code == 200, landing.text
        assert "Acme Identity" in landing.text
        assert "© 2026 Acme Identity" in landing.text
        assert "<circle" in landing.text
        assert "PurIdentityServer" not in landing.text
        assert "<style" not in landing.text
        print("  [1/4] / : marque blanche affichée (nom, footer, logo, servie)")

        branding_css = http.get(f"{CUSTOM_SERVER_URL}/branding.css")
        assert branding_css.status_code == 200, branding_css.text
        assert branding_css.headers["content-type"].startswith("text/css")
        assert "--primary-color: #0ea5e9;" in branding_css.text
        assert "font-family: Georgia, serif;" in branding_css.text
        print("  [2/4] /branding.css : couleur primaire + CSS personnalisé")

        robots = http.get(f"{CUSTOM_SERVER_URL}/robots.txt")
        assert robots.status_code == 200, robots.text
        assert "User-agent: AcmeBot" in robots.text
        assert "Disallow: /internal" in robots.text
        assert "Allow: /public" in robots.text
        assert "Allow: /blog" in robots.text
        assert f"Sitemap: {CUSTOM_SERVER_URL}/sitemap.xml" in robots.text
        print("  [3/4] /robots.txt : politique configurée (AcmeBot, Allow/Disallow)")

        base_css = http.get(f"{CUSTOM_SERVER_URL}/static/css/base.css")
        assert base_css.status_code == 200, base_css.text
        assert "--primary-color" in base_css.text
        print("  [4/4] /static/css/base.css : feuille statique servie")


def _check_fail_fast() -> None:
    """Vérifie que un réglage de marque invalide lève ValueError (fail-fast)."""
    from puridentityserver.infrastructure.settings import Settings
    from puridentityserver.templating import Branding, RobotsPolicy

    for bad_settings, label in [
        (Settings(branding_primary_color="not-a-color"), "couleur primaire malformée"),
        (Settings(branding_custom_css="</style><script>evil()</script>"), "CSS invalide"),
        (Settings(branding_logo_svg="<html></html>"), "SVG non-SVG"),
    ]:
        try:
            Branding.from_settings(bad_settings)
        except ValueError:
            continue
        raise AssertionError(f"Le réglage invalide attendu fail-fast : {label}")

    try:
        RobotsPolicy.from_settings(Settings(robots_disallow=("internal",)))
    except ValueError:
        pass
    else:
        raise AssertionError("Le réglage invalide attendu fail-fast : chemin robots non absolu")

    print("  [fail-fast] réglages de marque invalides -> ValueError claire")


def main() -> None:
    """Lance les serveurs puis les scénarios."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(port=SERVER_PORT, clients=()) as _url,
        run_server(
            port=CUSTOM_SERVER_PORT,
            clients=(),
            extra_settings={**CUSTOM_BRANDING, **CUSTOM_ROBOTS},
        ) as _custom_url,
    ):
        print(f"\nScénario défaut (port {SERVER_PORT})...")
        _check_default_scenario()
        print()
        print(f"Scénario marque blanche configurée (port {CUSTOM_SERVER_PORT})...")
        _check_custom_branding_scenario()
        print()
        print("Scénario fail-fast (in-process)...")
        _check_fail_fast()
        print()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
