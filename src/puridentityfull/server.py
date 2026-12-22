"""Composition root du serveur ``full`` — protocole ⊕ administration.

Assemble en un seul process les serveurs **protocole** et
**administration** par-dessus **les mêmes instances de stockage**
(``Stores`` construit une seule fois) : un déploiement mémoire seule ou
mono-serveur où les écritures de l'administration (IdentityResources,
ApiResources, Dynamic Client Registration) sont immédiatement visibles
du protocole, et réciproquement.

Chaque sous-serveur reste une brique autonome (``ProtocolDependencies``
/ ``AdminDependencies``) : le code n'est pas dupliqué, on compose les
deux compositions roots.
"""

from __future__ import annotations

from fastapi import FastAPI

from puridentityadmin.server import AdminDependencies
from puridentityprotocol.server import ProtocolDependencies
from puridentityserver.i18n import LocaleMiddleware
from puridentityserver.infrastructure.persistence.stores import build_stores
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.api.cors import DynamicCORSMiddleware
from puridentityserver.interfaces.api.same_origin import SameOriginFormGuardMiddleware
from puridentityserver.interfaces.api.security_headers import SecurityHeadersMiddleware

_PACKAGE_VERSION = "0.1.0"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Assemble l'application FastAPI complète (protocole + administration).

    Les stores sont construits une seule fois et partagés entre les deux
    sous-serveurs ; le cycle de vie complet (resources + protocole) est
    porté par le serveur protocole.
    """
    settings = settings if settings is not None else Settings()
    stores = build_stores(settings)
    protocol = ProtocolDependencies(settings, stores)
    admin = AdminDependencies(settings, stores)

    app = FastAPI(
        title="PurIdentityServer",
        version=_PACKAGE_VERSION,
        description="Serveur OpenID Connect conforme aux specs OIDC Core 1.0, "
        "avec administration intégrée.",
        lifespan=protocol.lifespan,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        swagger_ui_oauth2_redirect_url=settings.swagger_ui_oauth2_redirect_url,
        swagger_ui_init_oauth=(
            settings.swagger_ui_init_oauth if settings.swagger_ui_oauth2_enabled else None
        ),
    )
    app.add_middleware(DynamicCORSMiddleware, client_repository=protocol.readers.client)
    app.add_middleware(
        SameOriginFormGuardMiddleware,
        trust_proxy_headers=settings.trust_proxy_headers,
    )
    # Langue des pages HTML (issue #381) : pose request.state.locale/next_path
    # avant les handlers (le contexte est lu par le renderer).
    app.add_middleware(
        LocaleMiddleware,
        default_locale=settings.default_locale,
        registry=protocol.locale_registry,
        store=protocol.stores.language,
    )
    # Ajouté en dernier donc le plus externe (Starlette) : couvre aussi les
    # réponses des middlewares CORS et same-origin (issues #332/#396).
    app.add_middleware(
        SecurityHeadersMiddleware,
        docs_enabled=settings.docs_enabled,
    )
    protocol.mount(app)
    admin.mount(app)
    return app


app = create_app()
