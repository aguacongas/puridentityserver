"""Composition root du serveur administration — gestion des resources.

Assemble l'application FastAPI du serveur **administration** : les
endpoints CRUD des IdentityResources, des ApiResources, des clients
OAuth/OIDC (issue #384) et des comptes utilisateurs (issue #385),
protégés par un JWT portant le claim administrateur configuré. Ce
serveur écrit dans les stores des resources (partagés avec le
protocole en déploiement ``full``, ou un magasin commun en déploiement
séparé) ; il n'expose **aucun** endpoint OIDC/OAuth.

Déployé seul (``puridentityadmin.server:app``), il construit ses propres
stores depuis la configuration ; le serveur ``full`` le compose
par-dessus des stores partagés (``puridentityfull.server``).
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI

from puridentityserver.application.api_resource import ApiResourceUseCase
from puridentityserver.application.claim_authorizer import (
    AdminRoleAuthorizer,
    BearerClaimAuthorizer,
    ClaimRule,
)
from puridentityserver.application.client_admin import ClientUseCase
from puridentityserver.application.identity_provider import IdentityProviderUseCase
from puridentityserver.application.identity_resource import IdentityResourceUseCase
from puridentityserver.application.jwks import JWKSetConfig, JWKSetUseCase
from puridentityserver.application.language import LanguageUseCase
from puridentityserver.application.openid20_migration import OpenID20MigrationUseCase
from puridentityserver.application.user_admin import UserAdminUseCase
from puridentityserver.domain.jwks import KeyUse
from puridentityserver.infrastructure.accounts import IdentityAccountRepository
from puridentityserver.infrastructure.bearer import build_bearer_verifier
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.stores import (
    Stores,
    build_stores,
    close_admin_stores,
    close_resources,
    initialise_admin_stores,
    initialise_resources,
)
from puridentityserver.infrastructure.registration import build_registration_usecase
from puridentityserver.infrastructure.secrets import AsymmetricSecretCipher, load_seal_key_pair
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.ssf_transmitter import build_ssf_transmitter
from puridentityserver.infrastructure.tokens import PyJWTTokenManager
from puridentityserver.interfaces.api.api_resources import api_resources_router
from puridentityserver.interfaces.api.clients import clients_router
from puridentityserver.interfaces.api.cors import DynamicCORSMiddleware
from puridentityserver.interfaces.api.identity_providers import identity_providers_router
from puridentityserver.interfaces.api.identity_resources import identity_resources_router
from puridentityserver.interfaces.api.languages import languages_router
from puridentityserver.interfaces.api.openid20_identifiers import openid20_identifiers_router
from puridentityserver.interfaces.api.security import swagger_oauth2_dependencies
from puridentityserver.interfaces.api.security_headers import SecurityHeadersMiddleware
from puridentityserver.interfaces.api.signing_keys import signing_keys_router
from puridentityserver.interfaces.api.ssf import ssf_admin_router
from puridentityserver.interfaces.api.users import users_router

_PACKAGE_VERSION = "0.1.0"


class AdminDependencies:
    """Conteneur des dépendances du serveur administration.

    Construit l'autorisation Bearer (local si l'issuer de gestion est
    celui du serveur, JWKS distant sinon) et les usecases CRUD des
    resources et des clients à partir des ``Settings`` et des ``Stores``
    partagés.
    """

    def __init__(self, settings: Settings, stores: Stores) -> None:
        """Construit le vérificateur, l'autoriseur et les usecases CRUD."""
        self.settings = settings
        self.stores = stores
        self.key_manager = DefaultKeyManager(stores.key_pair)
        self.token_manager = PyJWTTokenManager(self.key_manager)
        self.bearer_verifier = build_bearer_verifier(settings, self.token_manager, stores.revoked)
        self.admin_authorizer = (
            BearerClaimAuthorizer(
                self.bearer_verifier,
                ClaimRule(
                    settings.admin_required_claim,
                    frozenset(settings.admin_required_claim_values),
                ),
                # Rôle utilisateur exigé en plus du claim pour un jeton émis à
                # un compte (issue #345) ; le jeton machine reste sur le claim.
                role_authorizer=AdminRoleAuthorizer(stores.user),
            )
            if settings.admin_protected
            else None
        )
        self.identity_resources_usecase = IdentityResourceUseCase(stores.identity_resource)
        self.api_resources_usecase = ApiResourceUseCase(stores.api_resource)
        self.languages_usecase = LanguageUseCase(stores.language)
        # Chiffrement des secrets clients (même clé de scellement que le
        # protocole sur le store partagé) et cœur DCR partagé : la
        # validation des métadonnées est implémentée une seule fois
        # (issue #384).
        self.secret_cipher = AsymmetricSecretCipher(
            DefaultKeyManager(stores.key_pair, use=KeyUse.SECRET)
        )
        self.registration_usecase = build_registration_usecase(
            settings,
            stores,
            secret_cipher=self.secret_cipher,
        )
        self.clients_usecase = ClientUseCase(self.registration_usecase, stores.client)
        # Administration des comptes (issue #385) : comptes fastapi-users,
        # profils (rôles), consentements, MFA, refresh tokens et denylist.
        # Le store MFA n'est branché que si la fonction est activée (révocation
        # refusée sinon, listes avec ``mfa_enabled = False``) ; la fenêtre de
        # révocation des sessions suit ``access_token_ttl_seconds`` (« login
        # ni token » à la désactivation, pattern SSF issue #327).
        self.users_usecase = UserAdminUseCase(
            IdentityAccountRepository(),
            stores.user,
            stores.consent,
            stores.mfa if settings.mfa_enabled else None,
            stores.refresh,
            stores.revoked,
            timedelta(seconds=settings.access_token_ttl_seconds),
        )
        # Providers d'identité externes (issue #391) : secrets scellés avec la
        # même clé que les secrets clients, suppression en cascade des liens.
        self.identity_providers_usecase = IdentityProviderUseCase(
            stores.identity_provider,
            stores.external_identity,
            cipher=self.secret_cipher,
        )
        # Rotation à la demande des clés de signature : le magasin de clés est
        # partagé avec l'OP, la rotation est visible à sa prochaine
        # publication du JWKS.
        self.jwks_usecase = JWKSetUseCase(
            JWKSetConfig(
                key_size=settings.jwks_key_size,
                algorithms=settings.jwks_signing_algorithms,
                rotation_days=settings.jwks_rotation_days,
                grace_period_days=settings.jwks_grace_period_days,
                rotation_seconds=settings.jwks_rotation_seconds,
                rotation_algorithms=settings.jwks_rotation_signing_algorithms,
                retained_keys=settings.jwks_retained_keys,
            ),
            self.key_manager,
        )
        # Administration Shared Signals (issue #386) : le déclenchement
        # d'événements CAEP vit sur ce serveur, avec l'auteur au claim
        # commun — le transmitter n'est construit que si la feature est
        # activée (la route n'existe alors jamais sans protection).
        self.ssf_usecase = build_ssf_transmitter(
            settings,
            stores,
            self.token_manager,
            self.key_manager,
            self.jwks_usecase.rotate_signing_keys,
        )

    @asynccontextmanager
    async def lifespan(self, _app: FastAPI) -> AsyncGenerator[None, None]:
        """Prépare les stores des resources puis les libère à l'arrêt."""
        await initialise_resources(self.stores, self.settings)
        await initialise_admin_stores(self.stores, self.settings)
        await self._initialise_seal_key()
        try:
            yield
        finally:
            await close_admin_stores(self.stores)
            await close_resources(self.stores)
            await self.stores.key_pair.close()

    async def _initialise_seal_key(self) -> None:
        """Prépare la clé de scellement des secrets HMAC (``KeyUse.SECRET``).

        Miroir du serveur protocole : sans cette étape, la création d'un
        client ``client_secret_jwt`` (ou à algorithme symétrique) échouerait
        en déploiement administration seule, dont le lifespan n'ouvre pas
        les stores privés du protocole (issue #384). Un seed PEM configuré
        est enregistré si la famille est vide, puis la clé active est
        générée / tourne suivant ``jwks_rotation_days``.
        """
        await self.stores.key_pair.initialise()
        if self.settings.client_secret_seal_key_pem:
            existing = await DefaultKeyManager(
                self.stores.key_pair, use=KeyUse.SECRET
            ).get_active_keys()
            if not existing:
                seed = load_seal_key_pair(self.settings.client_secret_seal_key_pem)
                await self.stores.key_pair.save(seed)
        await self.secret_cipher.rotate_if_stale(
            self.settings.jwks_key_size, self.settings.jwks_rotation_days
        )

    def mount(self, app: FastAPI) -> None:
        """Monte les endpoints de gestion des resources et des clients sur ``app``.

        Les dépendances Swagger OAuth2 (liste vide si désactivées) déclarent le
        schéma « Authorize » sur chaque route montée.
        """
        oauth2 = swagger_oauth2_dependencies(self.settings)
        app.include_router(
            identity_resources_router(
                self.identity_resources_usecase,
                authorizer=self.admin_authorizer,
            ),
            dependencies=oauth2,
        )
        app.include_router(
            api_resources_router(self.api_resources_usecase, authorizer=self.admin_authorizer),
            dependencies=oauth2,
        )
        app.include_router(
            languages_router(self.languages_usecase, authorizer=self.admin_authorizer),
            dependencies=oauth2,
        )
        app.include_router(
            clients_router(self.clients_usecase, authorizer=self.admin_authorizer),
            dependencies=oauth2,
        )
        app.include_router(
            users_router(self.users_usecase, authorizer=self.admin_authorizer),
            dependencies=oauth2,
        )
        app.include_router(
            identity_providers_router(
                self.identity_providers_usecase, authorizer=self.admin_authorizer
            ),
            dependencies=oauth2,
        )
        if self.settings.openid20_migration_enabled:
            # Associations OpenID 2.0 (spec de migration) : les routes ne
            # sont montées que si le support est activé — sans lui, aucun
            # chemin n'est exposé.
            app.include_router(
                openid20_identifiers_router(
                    OpenID20MigrationUseCase(self.stores.openid20_identifier, enabled=True),
                    authorizer=self.admin_authorizer,
                ),
                dependencies=oauth2,
            )
        app.include_router(
            signing_keys_router(self.jwks_usecase, authorizer=self.admin_authorizer),
            dependencies=oauth2,
        )
        if self.ssf_usecase is not None and self.admin_authorizer is not None:
            # Déclenchement d'événements CAEP (issue #386) : monté avec
            # l'auteur commun — jamais sans protection (identique au
            # montage protocole d'avant le déplacement).
            app.include_router(
                ssf_admin_router(self.ssf_usecase, authorizer=self.admin_authorizer),
                dependencies=oauth2,
            )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Assemble l'application FastAPI du serveur administration."""
    settings = settings if settings is not None else Settings()
    deps = AdminDependencies(settings, build_stores(settings))
    app = FastAPI(
        title="PurIdentityServer — administration",
        version=_PACKAGE_VERSION,
        description="Gestion des IdentityResources, ApiResources et clients de PurIdentityServer.",
        lifespan=deps.lifespan,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        swagger_ui_oauth2_redirect_url=settings.swagger_ui_oauth2_redirect_url,
        swagger_ui_init_oauth=(
            settings.swagger_ui_init_oauth if settings.swagger_ui_oauth2_enabled else None
        ),
    )
    app.add_middleware(DynamicCORSMiddleware, client_repository=deps.stores.client)
    # Ajouté en dernier donc le plus externe (Starlette) : couvre aussi les
    # réponses du middleware CORS (issues #332/#396).
    app.add_middleware(
        SecurityHeadersMiddleware,
        docs_enabled=settings.docs_enabled,
    )
    deps.mount(app)
    return app


app = create_app()
