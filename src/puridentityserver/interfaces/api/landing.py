"""Pages publiques de l'OP : landing, robots.txt, sitemap.xml, favicon.

Ces pages sont servies par l'application FastAPI elle-même (et non par le
proxy nginx), comme tout le reste du serveur. Le spider OWASP ZAP pivote sur
la racine (``/``) : sans page 200, il n'explore pas la surface réelle. Elles
rendent la surface publique de l'OP visible et navigable — discovery, JWKS,
sitemap — et portent le paragraphe de comptes de démonstration (déplacé de la
page de connexion, issue #367).

La feuille de style statique (``static/css/base.css``) et la feuille de style
de marque générée (``/branding.css`` : couleur primaire + CSS personnalisé)
sont également servies ici : elles sont publiques et cachables.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from fastapi import APIRouter, Response

from puridentityserver.templating import Renderer, RobotsPolicy, default_renderer

_CACHE_CONTROL = "public, max-age=60"

_STATIC_CSS_DIR = Path(__file__).resolve().parent.parent.parent / "static" / "css"
_BASE_CSS_SOURCE = _STATIC_CSS_DIR / "base.css"

# Icône de l'OP en SVG inline : aucune dépendance d'image (Pillow, ...),
# servie en quelques octets, sans paquet binaire à committer.
_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#1d4ed8"/>'
    '<path d="M32 10l16 7v11c0 11-7 20-16 25-9-5-16-14-16-25V17l16-7z" fill="#ffffff"/>'
    '<circle cx="32" cy="30" r="5" fill="#1d4ed8"/>'
    '<rect x="29.5" y="33" width="5" height="13" rx="2.5" fill="#1d4ed8"/>'
    "</svg>"
)


def _cacheable(content: str, media_type: str, *, vary: bool = False) -> Response:
    """Réponse publique idempotente, cacheable 60 s (lue par les CDNs et ZAP).

    ``vary=True`` (landing HTML uniquement) : la langue rendue dépend du
    cookie ``puridentityserver_locale`` et de ``Accept-Language`` (#381) —
    sans ``Vary``, un cache ressert la variante précédente après un clic
    du sélecteur, la nouvelle langue semblant inopérante (#410).
    """
    headers = {"Cache-Control": _CACHE_CONTROL}
    if vary:
        headers["Vary"] = "Cookie, Accept-Language"
    return Response(
        content=content,
        media_type=media_type,
        headers=headers,
    )


def _load_base_css() -> str:
    """Lit la feuille statique (fail-fast au démarrage, jamais à l'exécution)."""
    try:
        return _BASE_CSS_SOURCE.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Feuille de style introuvable : {_BASE_CSS_SOURCE}") from exc


def _sitemap_xml(base_url: str) -> str:
    """Rend le sitemap XML (une URL, racine servie à 200)."""
    loc = escape(base_url, quote=True)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{loc}/</loc></url>\n"
        "</urlset>\n"
    )


def landing_router(
    base_url: str,
    *,
    renderer: Renderer | None = None,
    robots: RobotsPolicy | None = None,
) -> APIRouter:
    """Construit le routeur des pages publiques (landing, robots, sitemap, favicon).

    ``base_url`` est l'URL publique de l'OP (base des URLs absolues des
    robots.txt / sitemap.xml) — à passer en ``settings.base_url or settings.issuer``.
    ``renderer`` porte la marque blanche (landing) ; ``robots`` la politique
    robots.txt. Les deux sont optionnels et retombent sur la marque/politique
    par défaut pour préserver le comportement d'origine.
    """
    renderer = renderer if renderer is not None else default_renderer()
    robots = robots if robots is not None else RobotsPolicy()
    base_css = _load_base_css()
    router = APIRouter(tags=["public"])

    @router.get("/", include_in_schema=False)
    async def landing() -> Response:
        """Sert la page d'accueil : surface publique + comptes de démonstration."""
        return _cacheable(renderer.render("landing.html"), "text/html; charset=utf-8", vary=True)

    @router.get("/static/css/base.css", include_in_schema=False)
    async def base_css_route() -> Response:
        """Sert la feuille de style statique des pages HTML."""
        return _cacheable(base_css, "text/css; charset=utf-8")

    @router.get("/branding.css", include_in_schema=False)
    async def branding_css() -> Response:
        """Sert la feuille de style de marque (couleur primaire + CSS personnalisé)."""
        return _cacheable(renderer.branding.css(), "text/css; charset=utf-8")

    @router.get("/robots.txt", include_in_schema=False)
    async def robots_txt() -> Response:
        """Sert robots.txt selon la politique configurée."""
        return _cacheable(robots.render(base_url), "text/plain; charset=utf-8")

    @router.get("/sitemap.xml", include_in_schema=False)
    async def sitemap() -> Response:
        """Sert sitemap.xml : la racine, seule page publique connue."""
        return _cacheable(_sitemap_xml(base_url), "application/xml; charset=utf-8")

    @router.get("/favicon.svg", include_in_schema=False)
    async def favicon_svg() -> Response:
        """Sert l'icône de l'OP en SVG (quelques octets, sans dépendance d'image)."""
        return _cacheable(_FAVICON_SVG, "image/svg+xml")

    @router.get("/favicon.ico", include_in_schema=False)
    async def favicon_ico() -> Response:
        """Pas d'icône ICO : 204 (l'icône est le SVG ci-dessus)."""
        return Response(
            status_code=204,
            headers={"Cache-Control": _CACHE_CONTROL},
        )

    return router
