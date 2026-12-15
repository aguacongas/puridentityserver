"""Pages publiques de l'OP : landing, robots.txt, sitemap.xml, favicon.

Ces pages sont servies par l'application FastAPI elle-même (et non par le
proxy nginx), comme tout le reste du serveur. Le spider OWASP ZAP pivote sur
la racine (``/``) : sans page 200, il n'explore pas la surface réelle. Elles
rendent la surface publique de l'OP visible et navigable — discovery, JWKS,
sitemap — et portent le paragraphe de comptes de démonstration (déplacé de la
page de connexion, issue #367).
"""

from __future__ import annotations

from html import escape

from fastapi import APIRouter, Response

_CACHE_CONTROL = "public, max-age=60"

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

# Aucune interpolation : la base_url n'est pas utilisée dans la page (liens
# relatifs), seuls robots.txt / sitemap.xml embarquent l'URL absolue.
_LANDING_PAGE = """<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PurIdentityServer</title>
  <style>
    body { font-family: sans-serif; margin: 2rem; max-width: 44rem; }
    h1 { font-size: 1.6rem; margin-bottom: 0.5rem; }
    ul { padding-left: 1.4rem; }
  </style>
</head>
<body>
  <h1>PurIdentityServer</h1>
  <p>Serveur <strong>OpenID Connect</strong> (OIDC) conforme aux specs OIDC / OAuth 2.0 :
     flows Authorization Code + PKCE, découverte, JWKS, sessions de navigateur.</p>
  <ul>
    <li><a href="/.well-known/openid-configuration">Discovery (RFC 8414)</a></li>
    <li><a href="/.well-known/jwks.json">JWKS (RFC 7517)</a></li>
    <li><a href="/sitemap.xml">Sitemap</a></li>
  </ul>
  <p><small>Comptes démo : <code>alice@example.com</code> / <code>password</code> (admin)
    &nbsp;·&nbsp; <code>bob@example.com</code> / <code>password</code> (user)</small></p>
</body>
</html>
"""


def _cacheable(content: str, media_type: str) -> Response:
    """Réponse publique idempotente, cacheable 60 s (lue par les CDNs et ZAP)."""
    return Response(
        content=content,
        media_type=media_type,
        headers={"Cache-Control": _CACHE_CONTROL},
    )


def _robots_txt(base_url: str) -> str:
    """Rend la politique d'exploration (robots.txt)."""
    return f"User-agent: *\nAllow: /\n\nSitemap: {escape(base_url)}/sitemap.xml\n"


def _sitemap_xml(base_url: str) -> str:
    """Rend le sitemap XML (une URL, racine servie à 200)."""
    loc = escape(base_url, quote=True)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{loc}/</loc></url>\n"
        "</urlset>\n"
    )


def landing_router(base_url: str) -> APIRouter:
    """Construit le routeur des pages publiques (landing, robots, sitemap, favicon).

    ``base_url`` est l'URL publique de l'OP (base des URLs absolues des
    robots.txt / sitemap.xml) — à passer en ``settings.base_url or settings.issuer``.
    """
    router = APIRouter(tags=["public"])

    @router.get("/", include_in_schema=False)
    async def landing() -> Response:
        """Sert la page d'accueil : surface publique + comptes de démonstration."""
        return _cacheable(_LANDING_PAGE, "text/html; charset=utf-8")

    @router.get("/robots.txt", include_in_schema=False)
    async def robots() -> Response:
        """Sert robots.txt : tout autorisé, sitemap déclaré."""
        return _cacheable(_robots_txt(base_url), "text/plain; charset=utf-8")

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
