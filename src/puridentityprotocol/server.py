"""Composition root du serveur protocole OIDC/OAuth — accès en lecture seule.

Assemble l'application FastAPI du serveur **protocole** : endpoints
OIDC/OAuth, identité (``/auth/*``, ``/login``), discovery, JWKS et ses
stores privés (clés, codes, refresh/revoked tokens, consentements,
sessions d'appareil, requêtes PAR). Les resources administrées (clients,
utilisateurs, IdentityResources, ApiResources) ne sont **jamais
modifiées** par ce serveur : il y accède exclusivement via les ports de
lecture seule ``Readers`` (exception : la Dynamic Client Registration,
RFC 7591, qui crée des clients et reçoit donc le port d'écriture
``ClientRepository``).

Déployé seul (``puridentityprotocol.server:app``), il construit ses
propres stores depuis la configuration ; le serveur ``full`` le compose
par-dessus des stores partagés (``puridentityfull.server``) en
l'instanciant avec les mêmes instances qu'en déploiement séparé.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import cast

from fastapi import FastAPI

from puridentityserver.application.authorize import AuthorizeConfig, AuthorizeUseCase
from puridentityserver.application.authorize_api import AuthorizeApiUseCase
from puridentityserver.application.backchannel_authorize import (
    BackchannelAuthenticationConfig,
    BackchannelAuthenticationUseCase,
    CibaApprovalUseCase,
)
from puridentityserver.application.claim_authorizer import (
    AdminRoleAuthorizer,
    BearerClaimAuthorizer,
    ClaimRule,
)
from puridentityserver.application.consent import ConsentUseCase
from puridentityserver.application.device_authorize import (
    DeviceAuthorizationUseCase,
    DeviceConfig,
)
from puridentityserver.application.discovery import (
    MTLS_TOKEN_ENDPOINT_PATH,
    DiscoveryConfig,
    DiscoveryUseCase,
)
from puridentityserver.application.dpop import DpopGrantGuard
from puridentityserver.application.federated_client import TrustChainClientResolver
from puridentityserver.application.federation import (
    DiscoveryFederationMetadataProvider,
    FederationConfig,
    FederationUseCase,
)
from puridentityserver.application.identity_assurance import IdentityAssuranceUseCase
from puridentityserver.application.introspect import IntrospectConfig, IntrospectUseCase
from puridentityserver.application.jarm import JarmSigner
from puridentityserver.application.jwks import JWKSetConfig, JWKSetUseCase
from puridentityserver.application.logout import LogoutConfig, LogoutUseCase
from puridentityserver.application.oid4vci import (
    CREDENTIAL_KEY_SIZE,
    CredentialOfferUseCase,
    OID4VCIIssuerUseCase,
)
from puridentityserver.application.oid4vp import OID4VPVerifierUseCase
from puridentityserver.application.openid20_migration import OpenID20MigrationUseCase
from puridentityserver.application.openid20_provider import OpenID20ProviderUseCase
from puridentityserver.application.par import PushedAuthorizationConfig, PushedAuthorizationUseCase
from puridentityserver.application.protected_resource import (
    ProtectedResourceConfig,
    ProtectedResourceUseCase,
)
from puridentityserver.application.registration import RegistrationConfig, RegistrationUseCase
from puridentityserver.application.request_object import RequestObjectConfig, RequestObjectResolver
from puridentityserver.application.revocation import RevocationConfig, RevocationUseCase
from puridentityserver.application.scope_registry import ScopeRegistry
from puridentityserver.application.session_management import SessionManagementUseCase
from puridentityserver.application.ssf import SsfConfig, SsfTransmitterUseCase
from puridentityserver.application.ssf_receiver import SsfReceiverConfig, SsfReceiverUseCase
from puridentityserver.application.token import TokenConfig, TokenDependencies, TokenUseCase
from puridentityserver.application.userinfo import UserInfoConfig, UserInfoUseCase
from puridentityserver.domain.authorization import URN_LOA2, Scope, TokenEndpointAuthMethod
from puridentityserver.domain.jwks import SYMMETRIC_ALGORITHMS, JWTAlgorithm, KeyUse
from puridentityserver.domain.password_policy import PasswordPolicy
from puridentityserver.domain.ssf import SCOPE_SSF_MANAGE, SCOPE_SSF_READ
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.i18n import LanguageRegistry, LocaleMiddleware
from puridentityserver.identity.config import (
    auth_router,
    configure_identity,
    login_router,
    mfa_router,
    register_router,
    seed_users,
    signup_router,
)
from puridentityserver.infrastructure.backchannel import (
    HTTPBackchannelNotifier,
    HTTPCibaPingNotifier,
    HTTPCibaPushNotifier,
)
from puridentityserver.infrastructure.bearer import build_bearer_verifier
from puridentityserver.infrastructure.claims import UserStoreClaimsProvider
from puridentityserver.infrastructure.client_assertions import PyJWTClientAssertionVerifier
from puridentityserver.infrastructure.client_attestation import PyJWTClientAttestationVerifier
from puridentityserver.infrastructure.client_tls import ClientCertificateHeaderNames
from puridentityserver.infrastructure.credential_pki import FileCredentialPKIRepository
from puridentityserver.infrastructure.dpop import PyJWTDpopProofValidator
from puridentityserver.infrastructure.federation import (
    ClientRegistrySubordinateSource,
    HTTPFederationEntityFetcher,
    KeyManagerFederationKeyProvider,
    PyJWTFederationTokenManager,
)
from puridentityserver.infrastructure.jarm import PyJarmEnvelopeSigner
from puridentityserver.infrastructure.jwe import JWEIdTokenEncrypter, JWERequestObjectDecrypter
from puridentityserver.infrastructure.jwks import (
    DefaultKeyManager,
    load_credential_key_pair,
    rotate_if_stale,
)
from puridentityserver.infrastructure.mdoc_storage import FileMdocPKIRepository
from puridentityserver.infrastructure.oid4vp_pki import (
    FileVerifierPKIRepository,
    InMemoryVerifierPKIRepository,
)
from puridentityserver.infrastructure.persistence.readers import build_readers_from_stores
from puridentityserver.infrastructure.persistence.stores import (
    Stores,
    build_stores,
    close_protocol_stores,
    close_resources,
    initialise_protocol_stores,
    initialise_resources,
)
from puridentityserver.infrastructure.request_object import (
    HTTPRequestObjectFetcher,
    loopback_bind,
)
from puridentityserver.infrastructure.secrets import AsymmetricSecretCipher, load_seal_key_pair
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.signed_request_object import (
    PyJWTSignedRequestObjectVerifier,
)
from puridentityserver.infrastructure.ssf_delivery import HTTPSetPushNotifier
from puridentityserver.infrastructure.ssf_receiver import HttpSsfMetadataFetcher, JwksSetVerifier
from puridentityserver.infrastructure.status_list import StatusListFetcher
from puridentityserver.infrastructure.tokens import PyJWTTokenManager
from puridentityserver.interfaces.api.authorize import _TrustChainRedirectResolver, authorize_router
from puridentityserver.interfaces.api.authorize_api import authorize_api_router
from puridentityserver.interfaces.api.backchannel_authorize import (
    backchannel_authorization_router,
    ciba_approval_router,
)
from puridentityserver.interfaces.api.consent import consent_router
from puridentityserver.interfaces.api.cors import DynamicCORSMiddleware
from puridentityserver.interfaces.api.device_authorize import device_authorization_router
from puridentityserver.interfaces.api.device_page import device_page_router
from puridentityserver.interfaces.api.discovery import discovery_router
from puridentityserver.interfaces.api.federation import federation_router
from puridentityserver.interfaces.api.introspect import introspect_router
from puridentityserver.interfaces.api.jwks import jwk_set_router
from puridentityserver.interfaces.api.landing import landing_router
from puridentityserver.interfaces.api.lang import lang_router
from puridentityserver.interfaces.api.logout import logout_router
from puridentityserver.interfaces.api.oid4vci import oid4vci_router
from puridentityserver.interfaces.api.oid4vp import oid4vp_router
from puridentityserver.interfaces.api.openid20_provider import openid20_provider_router
from puridentityserver.interfaces.api.par import par_router
from puridentityserver.interfaces.api.protected_resource import protected_resource_router
from puridentityserver.interfaces.api.registration import registration_router
from puridentityserver.interfaces.api.revocation import revocation_router
from puridentityserver.interfaces.api.same_origin import SameOriginFormGuardMiddleware
from puridentityserver.interfaces.api.security_headers import SecurityHeadersMiddleware
from puridentityserver.interfaces.api.session_management import session_management_router
from puridentityserver.interfaces.api.ssf import ssf_router
from puridentityserver.interfaces.api.ssf_receiver import ssf_receiver_router
from puridentityserver.interfaces.api.token import token_router
from puridentityserver.interfaces.api.userinfo import userinfo_router
from puridentityserver.interfaces.domain.bearer import BearerTokenVerifier
from puridentityserver.interfaces.domain.dpop import DpopProofValidator
from puridentityserver.interfaces.domain.tokens import TokenManager
from puridentityserver.interfaces.repositories.dpop_replay_repository import DpopReplayRepository
from puridentityserver.interfaces.repositories.readers import ClientReader
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)
from puridentityserver.templating import Branding, Renderer, RobotsPolicy

_PACKAGE_VERSION = "0.1.0"


def _primary_algorithm(settings: Settings) -> JWTAlgorithm:
    """Algorithme asymétrique de signature principal, ou RS256 sinon.

    La famille HS* signe l'``id_token`` avec le secret partagé du client :
    elle ne fournit jamais la clé de serveur signant l'access_token et le
    reste des jetons — premier algorithme asymétrique configuré.
    """
    for algorithm in settings.jwks_signing_algorithms:
        if algorithm not in SYMMETRIC_ALGORITHMS:
            return algorithm
    return JWTAlgorithm.RS256


def _mdoc_pki_repository(settings: Settings) -> FileMdocPKIRepository | None:
    """Résout le dépôt persistant de la PKI mdoc, ou ``None`` (ephémère)."""
    if not settings.oid4vci_enabled or not settings.mdoc_pki_path:
        return None
    return FileMdocPKIRepository(settings.mdoc_pki_path)


def _credential_pki_repository(settings: Settings) -> FileCredentialPKIRepository | None:
    """Résout le dépôt de la PKI d'émission SD-JWT, ou ``None`` (sans x5c)."""
    if not settings.oid4vci_enabled or not settings.credential_pki_path:
        return None
    return FileCredentialPKIRepository(settings.credential_pki_path)


def _oid4vci_usecase(
    settings: Settings,
    key_manager: DefaultKeyManager,
    token_manager: TokenManager,
    dpop_validator: DpopProofValidator | None,
    revoked_tokens: RevokedTokenRepository | None = None,
    encryption_key_manager: DefaultKeyManager | None = None,
) -> OID4VCIIssuerUseCase | None:
    """Construit l émetteur OID4VCI si activé, ``None`` sinon.

    ``revoked_tokens`` porte la denylist des access tokens (RFC 6749 §5.2)
    opposée à l'usage du jeton sur les endpoints de l'émetteur ;
    ``encryption_key_manager`` gère la famille ``KeyUse.CREDENTIAL`` —
    clés ECDH-ES provisionnées à la première usage et mises en rotation
    au démarrage (issue #310) quand ``oid4vci_encryption_enabled`` est
    actif (store ``key_pair`` partagé entre instances).
    """
    if not settings.oid4vci_enabled:
        return None
    return OID4VCIIssuerUseCase(
        issuer=settings.issuer,
        key_manager=key_manager,
        algorithm=_primary_algorithm(settings),
        token_manager=token_manager,
        dpop=dpop_validator,
        mdoc_pki_repository=_mdoc_pki_repository(settings),
        credential_pki_repository=_credential_pki_repository(settings),
        revoked_tokens=revoked_tokens,
        encryption_enabled=settings.oid4vci_encryption_enabled,
        encryption_key_manager=encryption_key_manager,
    )


def _oid4vp_usecase(
    settings: Settings, *, renderer: Renderer | None = None
) -> OID4VPVerifierUseCase | None:
    """Construit le verifier OpenID4VP si activé, ``None`` sinon.

    La PKI du verifier (CA + leaf de signature du ``client_id`` x509_hash)
    est persistée quand `oid4vp_pki_path` est renseigné, éphémère sinon.
    ``renderer`` porte la marque blanche des pages de résultat HTML.
    """
    if not settings.oid4vp_enabled:
        return None
    repository = (
        FileVerifierPKIRepository(settings.oid4vp_pki_path)
        if settings.oid4vp_pki_path
        else InMemoryVerifierPKIRepository()
    )
    return OID4VPVerifierUseCase(
        issuer=settings.issuer,
        pki_repository=repository,
        credential_jwks=settings.oid4vp_credential_jwks,
        credential_trust_anchor_pem=settings.oid4vp_credential_trust_anchor_pem,
        status_list_fetcher=StatusListFetcher(
            allow_local_targets=loopback_bind(settings.host)
            or settings.oid4vp_status_list_allow_local_targets
        ),
        renderer=renderer,
    )


def _client_attestation_enabled(settings: Settings) -> bool:
    """L'attestation client est-elle configurée (issuer + clés attester) ?"""
    return bool(settings.client_attestation_issuer) and bool(settings.client_attestation_jwks)


def _client_attestation_algs(settings: Settings) -> tuple[str, ...]:
    """Algorithmes d'attestation client publiés au discovery (§10.1).

    Dérivés des ``alg`` des clés de l'attester de confiance ; à défaut de
    ``alg`` déclaré sur les clés, les trois familles signantes majeures
    sont annoncées. Renvoie ``()`` sans attester configuré — la méthode
    ``attest_jwt_client_auth`` n'est alors pas publiée non plus.
    """
    if not _client_attestation_enabled(settings):
        return ()
    algorithms = sorted(
        {str(key["alg"]) for key in settings.client_attestation_jwks if key.get("alg")}
    )
    return tuple(algorithms) if algorithms else ("ES256", "PS256", "RS256")


def _client_attestation_verifier(
    settings: Settings, replays: DpopReplayRepository
) -> PyJWTClientAttestationVerifier | None:
    """Vérificateur des en-têtes d'attestation client, ou ``None`` si non configuré."""
    if not _client_attestation_enabled(settings):
        return None
    return PyJWTClientAttestationVerifier(
        issuer=settings.client_attestation_issuer,
        as_issuer=settings.issuer,
        jwks=settings.client_attestation_jwks,
        replays=replays,
    )


def _identity_trusted_origin(settings: Settings) -> str:
    """Origine acceptée dans les URL de retour ``next`` (anti open-redirect).

    ``base_url`` fait foi s'il est renseigné (URL publique reconstruite
    derrière un proxy), sinon l'``issuer`` — les deux décrivent l'origine
    de l'OP telle que les flux ``/authorize`` la produisent.
    """
    return settings.base_url or settings.issuer


def _discovery_config(
    settings: Settings, token_endpoint_auth_methods: tuple[str, ...]
) -> DiscoveryConfig:
    """Manifeste ``/.well-known/openid-configuration`` (OpenID Connect Discovery 1.0).

    Les champs ``client_registration_types_supported`` et
    ``federation_registration_endpoint`` ne sont renseignés que si le support
    OpenID Federation est activé (§12.1.2).
    """
    import puridentityserver.application.authorize as _authorize

    acr_values = settings.acr_values_supported
    if settings.mfa_enabled and URN_LOA2 not in acr_values:
        # EAP ACR Values 1.0 : loa2 n'est atteignable qu'avec l'authentification
        # forte active (issue #373) — publié uniquement alors, sinon le control
        # `unmet_authentication_requirements` et le claim `acr` seraient trompeurs.
        acr_values = (*acr_values, URN_LOA2)
    _authorize.SUPPORTED_ACR_VALUES = acr_values
    client_attestation_algs = _client_attestation_algs(settings)
    return DiscoveryConfig(
        issuer=settings.issuer,
        base_url=settings.base_url,
        acr_values_supported=acr_values,
        registration_enabled=settings.registration_enabled,
        par_enabled=settings.par_enabled,
        par_required=settings.par_required,
        ciba_enabled=settings.ciba_enabled,
        signing_algorithms=settings.jwks_algorithms,
        encryption_algorithms=settings.jwks_encryption_algorithms,
        encryption_methods=settings.jwks_encryption_methods,
        request_object_encryption_algorithms=settings.request_object_encryption_algorithms,
        request_object_encryption_methods=settings.request_object_encryption_methods,
        token_endpoint_auth_methods=token_endpoint_auth_methods,
        client_attestation_signing_algorithms=client_attestation_algs,
        client_attestation_pop_signing_algorithms=client_attestation_algs,
        client_registration_types_supported=(
            ("automatic", "explicit") if settings.federation_enabled else ()
        ),
        extra_scopes=(
            ((Scope.OPENID20,) if settings.openid20_migration_enabled else ())
            + ((Scope.OID4VCI,) if settings.oid4vci_enabled else ())
            + ((Scope(SCOPE_SSF_READ), Scope(SCOPE_SSF_MANAGE)) if settings.ssf_enabled else ())
        ),
        authorization_details_types=(("openid_credential",) if settings.oid4vci_enabled else ()),
        federation_registration_endpoint=(
            f"{(settings.base_url or settings.issuer).rstrip('/')}/federation/register"
            if settings.federation_enabled
            else ""
        ),
    )


def _federation_usecase(
    settings: Settings,
    *,
    key_manager: DefaultKeyManager,
    encryption_key_manager: DefaultKeyManager,
    discovery_usecase: DiscoveryUseCase,
    client_reader: ClientReader,
) -> FederationUseCase | None:
    """Cas d'usage ``Federation`` (OpenID Federation 1.1 §12), ou ``None`` si inactif.

    ``key_manager`` est le ``DefaultKeyManager`` dédié aux ``entity_statement``
    (``KeyUse.FEDERATION``) ; ``encryption_key_manager`` porte la clé RSA
    ``KeyUse.ENC`` publiée dans le ``jwks`` de l'entity statement (OIDC
    Core 1.0 §10.1, issue #204) — le matériel de chiffrement d'un request
    object lus par la suite de certification. Le fetcher accepte les
    cibles loopback si la liaison ``host`` est locale ou si
    ``federation_allow_local_targets`` l'autorise explicitement.
    """
    if not settings.federation_enabled:
        return None
    algorithm = JWTAlgorithm(settings.federation_signing_alg)
    return FederationUseCase(
        config=FederationConfig(
            entity_identifier=(settings.federation_entity_identifier or settings.issuer).rstrip(
                "/"
            ),
            trust_anchors=settings.federation_trust_anchors,
            statement_ttl_seconds=settings.federation_statement_ttl_seconds,
            algorithm=algorithm,
            registration_types=("automatic", "explicit"),
        ),
        token_manager=PyJWTFederationTokenManager(key_manager, algorithm),
        key_provider=KeyManagerFederationKeyProvider(
            key_manager, encryption_key_manager=encryption_key_manager
        ),
        fetcher=HTTPFederationEntityFetcher(
            allow_local_targets=loopback_bind(settings.host)
            or settings.federation_allow_local_targets
        ),
        metadata_provider=DiscoveryFederationMetadataProvider(
            discovery_usecase, (settings.base_url or settings.issuer)
        ),
        subordinate_source=ClientRegistrySubordinateSource(client_reader),
    )


@dataclass(frozen=True)
class _ParMountOptions:
    """Options du sous-système PAR regroupées pour le montage des routeurs.

    Le routeur ``/par`` (issue #318) exige le certificat client mTLS
    ``tls_certificate`` transmis par ``client_certificate_headers`` ;
    ``enabled`` / ``required`` pilotent le montage de ``/par`` et le
    paramètre ``par_required`` de ``/authorize``. Regrouper ces quatre
    valeurs maintient le nombre de paramètres de
    ``_mount_authorization_routers`` sous le seuil S107 (13).
    """

    usecase: PushedAuthorizationUseCase
    enabled: bool
    required: bool
    client_certificate_headers: ClientCertificateHeaderNames | None = None


def _mount_authorization_routers(
    app: FastAPI,
    *,
    authorize_usecase: AuthorizeUseCase,
    par: _ParMountOptions,
    client_reader: ClientReader,
    consent_usecase: ConsentUseCase,
    request_object_resolver: RequestObjectResolver,
    require_login: bool,
    mfa_enabled: bool,
    base_url: str,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
) -> None:
    """Monte ``/authorize`` (+ ``/par`` + ``/consent`` selon la configuration).

    ``issuer`` (identifiant d'émetteur publié par discovery) est réfléchi en
    ``iss`` dans les erreurs ``response_mode=form_post`` (RFC 9207 §2).
    ``mfa_enabled`` active le step-up ACR ``loa2`` (issue #373).
    """
    app.include_router(
        authorize_router(
            authorize_usecase,
            par_usecase=par.usecase if par.enabled else None,
            client_repository=client_reader,
            consent_usecase=consent_usecase,
            request_object_resolver=request_object_resolver,
            par_required=par.required,
            require_login=require_login,
            mfa_enabled=mfa_enabled,
            base_url=base_url,
            jarm_signer=jarm_signer,
            issuer=issuer,
            federated_redirect_resolver=federated_redirect_resolver,
            renderer=renderer,
        )
    )
    app.include_router(
        consent_router(
            consent_usecase,
            authorize_usecase,
            client_reader,
            par_usecase=par.usecase if par.enabled else None,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    )
    if par.enabled:
        app.include_router(par_router(par.usecase, par.client_certificate_headers))


def _ssf_extra_scopes(settings: Settings) -> frozenset[Scope]:
    """Scopes additionnels du registre selon les features activées (issue #326).

    ``ssf.read`` / ``ssf.manage`` ne sont enregistrés que si le
    transmitter Shared Signals est monté — sinon ``/token`` les refuserait
    comme scopes non enregistrés.
    """
    if not settings.ssf_enabled:
        return frozenset()
    return frozenset({Scope(SCOPE_SSF_READ), Scope(SCOPE_SSF_MANAGE)})


def _ssf_transmitter(
    settings: Settings,
    stores: Stores,
    token_manager: TokenManager,
    key_manager: DefaultKeyManager,
    bearer_verifier: BearerTokenVerifier,
    rotate_signing_keys: Callable[[], Awaitable[object]],
) -> tuple[SsfTransmitterUseCase, BearerClaimAuthorizer | None]:
    """Construit le transmitter SSF et son autorisateur d'administration (issue #326).

    L'auteur ``/admin/ssf/events`` n'est fourni que si l'administration est
    protégée (claim configuré) ; le route n'est alors jamais monté sans lui.
    """
    usecase = SsfTransmitterUseCase(
        SsfConfig(issuer=settings.issuer, api_resources=stores.api_resource),
        stores.ssf_stream,
        token_manager,
        stores.revoked,
        key_manager,
        push_notifier=HTTPSetPushNotifier(
            allow_local_targets=loopback_bind(settings.host)
            or settings.ssf_push_allow_local_targets
        ),
        rotate_signing_keys=rotate_signing_keys,
    )
    authorizer = (
        BearerClaimAuthorizer(
            bearer_verifier,
            ClaimRule(
                settings.admin_required_claim,
                frozenset(settings.admin_required_claim_values),
            ),
            # Rôle utilisateur exigé en plus du claim pour un jeton émis à un
            # compte (issue #345) ; le jeton machine reste sur le claim.
            role_authorizer=AdminRoleAuthorizer(stores.user),
        )
        if settings.admin_protected
        else None
    )
    return usecase, authorizer


def _ssf_receiver_enabled(settings: Settings) -> bool:
    """Active le receiver si ``ssf_enabled`` et au moins un client le déclare (issue #327).

    Le montage dépend des clients seedés (seule source lisible
    synchroniquement au montage des routes) : un ``sse_transmitter``
    enregistré par DCR est honoré dès qu'au moins un client seed
    déclare la configuration — voir ``docs/ssf.md``.
    """
    if not settings.ssf_enabled:
        return False
    return any(client.sse_transmitter.is_configured for client in settings.seed_clients)


def _authorize_api_usecase(settings: Settings, clients: ClientReader) -> AuthorizeApiUseCase | None:
    """Construit le PDP AuthZEN si la feature est activée (issue #174).

    Le seed des règles est validé ici : une configuration invalide refuse
    le démarrage plutôt que de refuser silencieusement en production.
    Retourne ``None`` sinon — les routes ne sont alors pas montées.
    """
    if not settings.authzen_enabled:
        return None
    return AuthorizeApiUseCase(
        settings.authzen_rules,
        clients,
        base_url=settings.base_url or settings.issuer,
    )


def _mount_authorize_api(app: FastAPI, usecase: AuthorizeApiUseCase | None) -> None:
    """Monte l'API AuthZEN et son well-known, seulement si le PDP est monté (issue #174)."""
    if usecase is None:
        return
    app.include_router(authorize_api_router(usecase))


class ProtocolDependencies:
    """Conteneur des dépendances du serveur protocole (repos, managers, usecases).

    Construit la chaîne d'injection du protocole à partir des
    ``Settings`` et des ``Stores`` partagés (construits localement en
    déploiement séparé, fournis par le serveur ``full`` sinon) ; expose le
    cycle de vie (seed + libération) et les réglages par client (durée de
    session, politique de mots de passe).
    """

    def __init__(self, settings: Settings, stores: Stores) -> None:
        """Construit les manifestes, lecteurs et usecases pour ``settings``."""
        self.settings = settings
        self.stores = stores
        # Registre des langues administrées (issue #382) : partagé entre le
        # middleware (rafraîchi depuis le store à chaque requête) et le
        # renderer (environnements compilés à la demande, sans redémarrage).
        self.locale_registry = LanguageRegistry()
        # Marque blanche + politique robots.txt : validation fail-fast au
        # démarrage (un réglage invalide lève une erreur claire, jamais une
        # 500 à l'exécution).
        self.renderer = Renderer(
            Branding.from_settings(settings),
            default_locale=settings.default_locale,
            registry=self.locale_registry,
        )
        self.robots = RobotsPolicy.from_settings(settings)

        self.key_manager = DefaultKeyManager(stores.key_pair)
        self.session_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.SESSION)
        self.reset_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.RESET)
        self.verify_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.VERIFY)
        self.secret_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.SECRET)
        # Clé RSA de déchiffrement des request objects (OIDC Core 1.0
        # §10.1, issue #204) : publiée au JWKS et dans l'entity statement
        # fédéré, la clé privée ne quitte jamais le serveur.
        self.encryption_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.ENC)
        # Clés ECDH-ES du chiffrement des credential requests/réponses
        # OID4VCI (1.0 §8.2, issues #304/#310) : famille dédiée du store
        # ``key_pair``, mise en rotation au démarrage, jamais purgée (drain).
        self.credential_encryption_key_manager = DefaultKeyManager(
            stores.key_pair, use=KeyUse.CREDENTIAL
        )
        configure_identity(
            session_key_manager=self.session_key_manager,
            reset_token_key_manager=self.reset_key_manager,
            verification_token_key_manager=self.verify_key_manager,
            cookie_lifetime_seconds=settings.identity_jwt_lifetime_seconds,
            session_rotation_days=settings.jwks_rotation_days,
            session_grace_period_days=settings.jwks_grace_period_days,
            password_policy=settings.password_policy,
            cookie_secure=settings.cookie_secure,
            trusted_origin=_identity_trusted_origin(settings),
            trust_proxy_headers=settings.trust_proxy_headers,
        )
        self.config = _discovery_config(settings, self._token_endpoint_auth_methods(settings))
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
            encryption_key_manager=self.encryption_key_manager,
        )
        self.token_manager = PyJWTTokenManager(self.key_manager)
        self.secret_cipher = AsymmetricSecretCipher(self.secret_key_manager)
        self.id_token_encrypter = JWEIdTokenEncrypter()
        self.client_assertions = PyJWTClientAssertionVerifier(self.secret_cipher)
        self.client_attestations = _client_attestation_verifier(settings, stores.dpop_replay)
        self.client_certificate_headers = ClientCertificateHeaderNames(
            certificate=settings.client_certificate_header,
            subject_dn=settings.client_certificate_dn_header,
            proxy_secret=settings.client_certificate_proxy_secret,
        )
        self.bearer_verifier = build_bearer_verifier(settings, self.token_manager, stores.revoked)
        self.dpop_validator = PyJWTDpopProofValidator(stores.dpop_replay)
        self.signed_request_objects = PyJWTSignedRequestObjectVerifier(stores.dpop_replay)
        self.registration_authorizer = BearerClaimAuthorizer(
            self.bearer_verifier,
            ClaimRule(
                settings.registration_required_claim,
                frozenset(settings.registration_required_claim_values),
            ),
        )
        self.federated_resolver = (
            TrustChainClientResolver(lambda: self.federation_usecase)
            if settings.federation_enabled
            else None
        )
        self.readers = build_readers_from_stores(
            client=stores.client,
            user=stores.user,
            identity_resource=stores.identity_resource,
            api_resource=stores.api_resource,
            # Enregistrement automatique (OpenID Federation 1.1 §12.1) : le
            # resolveur est résolu paresseusement, le cas d'usage de la
            # Fédération n'étant construit qu'après le discovery.
            federated_resolver=self.federated_resolver,
        )
        self.scope_registry = ScopeRegistry(
            self.readers.identity_resource,
            self.readers.api_resource,
            extra_scopes=(
                frozenset({Scope.OPENID20}) if settings.openid20_migration_enabled else frozenset()
            )
            | (frozenset({Scope.OID4VCI}) if settings.oid4vci_enabled else frozenset())
            | _ssf_extra_scopes(settings),
        )
        self.openid20_migration = OpenID20MigrationUseCase(
            stores.openid20_identifier,
            enabled=settings.openid20_migration_enabled,
        )
        self.openid20_provider = OpenID20ProviderUseCase(
            self.key_manager,
            self.openid20_migration,
            issuer=settings.issuer,
            base_url=settings.base_url or settings.issuer,
            enabled=settings.openid20_migration_enabled,
            algorithm=_primary_algorithm(settings),
        )
        self.oid4vci_usecase = _oid4vci_usecase(
            settings,
            self.key_manager,
            self.token_manager,
            self.dpop_validator,
            stores.revoked,
            self.credential_encryption_key_manager,
        )
        self.oid4vci_offer_usecase = (
            CredentialOfferUseCase(
                issuer=settings.issuer,
                offer_repository=stores.credential_offer,
                code_repository=stores.code,
                token_manager=self.token_manager,
                revoked_tokens=stores.revoked,
            )
            if settings.oid4vci_enabled
            else None
        )
        self.oid4vp_usecase = _oid4vp_usecase(settings, renderer=self.renderer)
        self.session_management = SessionManagementUseCase()
        self.claims_provider = UserStoreClaimsProvider(self.readers.user)
        self.identity_assurance = IdentityAssuranceUseCase(self.claims_provider, self.readers.user)
        self.discovery_usecase = DiscoveryUseCase(
            self.config,
            identity_resources=self.readers.identity_resource,
            api_resources=self.readers.api_resource,
            identity_assurance=self.identity_assurance,
        )

        self.federation_key_manager = DefaultKeyManager(stores.key_pair, use=KeyUse.FEDERATION)
        self.federation_usecase: FederationUseCase | None = _federation_usecase(
            settings,
            key_manager=self.federation_key_manager,
            encryption_key_manager=self.encryption_key_manager,
            discovery_usecase=self.discovery_usecase,
            client_reader=self.readers.client,
        )
        self.request_object_resolver = RequestObjectResolver(
            RequestObjectConfig(
                issuer=settings.issuer,
                encryption_algorithms=settings.request_object_encryption_algorithms,
                encryption_methods=settings.request_object_encryption_methods,
            ),
            HTTPRequestObjectFetcher(
                allow_local_targets=loopback_bind(settings.host)
                or settings.request_uri_allow_local_targets
            ),
            clients=self.readers.client,
            signed=self.signed_request_objects,
            decryption=JWERequestObjectDecrypter(self.encryption_key_manager),
        )

        self.jarm_signer = JarmSigner(
            PyJarmEnvelopeSigner(self.key_manager, settings.issuer),
            self.readers.client,
        )
        self.authorize_usecase = AuthorizeUseCase(
            AuthorizeConfig(
                code_ttl_seconds=settings.authorization_code_ttl_seconds,
                access_token_ttl_seconds=settings.access_token_ttl_seconds,
                signing_algorithm=_primary_algorithm(settings),
                issuer=settings.issuer,
                secret_cipher=self.secret_cipher,
                id_token_encrypter=self.id_token_encrypter,
                subject_seed=settings.subject_pairwise_seed,
            ),
            self.readers.client,
            stores.code,
            self.token_manager,
            self.scope_registry,
            session_management=self.session_management,
            claims_provider=self.claims_provider,
            identity_resources=self.readers.identity_resource,
            jarm_signer=self.jarm_signer,
            openid20_migration=self.openid20_migration,
            identity_assurance=self.identity_assurance,
        )
        self.ssf_usecase: SsfTransmitterUseCase | None = None
        self.ssf_admin_authorizer: BearerClaimAuthorizer | None = None
        if settings.ssf_enabled:
            # Transmitter Shared Signals (issue #173, sous-issue #326) :
            # monte uniquement si la feature est activée (désactivée par
            # défaut) — sans elle, aucune route SSF n'existe.
            self.ssf_usecase, self.ssf_admin_authorizer = _ssf_transmitter(
                settings,
                stores,
                self.token_manager,
                self.key_manager,
                self.bearer_verifier,
                self.jwks_usecase.rotate_signing_keys,
            )
        self.ssf_receiver_usecase: SsfReceiverUseCase | None = None
        if _ssf_receiver_enabled(settings):
            # Receiver Shared Signals (issue #173, sous-issue #327) :
            # reçoit les SET poussés par les transmitters de confiance
            # déclarés et révoque localement les sujets concernés.
            self.ssf_receiver_usecase = SsfReceiverUseCase(
                SsfReceiverConfig(
                    issuer=settings.issuer,
                    access_token_ttl_seconds=settings.access_token_ttl_seconds,
                ),
                self.readers.client,
                self.readers.user,
                stores.revoked,
                stores.refresh,
                stores.dpop_replay,
                metadata_fetcher=HttpSsfMetadataFetcher(),
                set_verifier=JwksSetVerifier(),
            )
        self.token_usecase = TokenUseCase(
            TokenConfig(
                issuer=settings.issuer,
                signing_algorithm=_primary_algorithm(settings),
                access_token_ttl_seconds=settings.access_token_ttl_seconds,
                refresh_token_ttl_seconds=settings.refresh_token_ttl_seconds,
                token_endpoint=f"{settings.base_url or settings.issuer}".rstrip("/") + "/token",
                mtls_token_endpoint=(
                    f"{(settings.base_url or settings.issuer).rstrip('/')}"
                    f"{MTLS_TOKEN_ENDPOINT_PATH}"
                ),
                secret_cipher=self.secret_cipher,
                id_token_encrypter=self.id_token_encrypter,
                subject_seed=settings.subject_pairwise_seed,
            ),
            self.readers.client,
            stores.code,
            self.token_manager,
            stores.refresh,
            stores.device,
            stores.backchannel,
            self.scope_registry,
            self.client_assertions,
            TokenDependencies(
                claims_provider=self.claims_provider,
                revoked_tokens=stores.revoked,
                dpop=DpopGrantGuard(self.dpop_validator),
                openid20_migration=self.openid20_migration,
                identity_assurance=self.identity_assurance,
                ssf=self.ssf_usecase,
            ),
            client_attestations=self.client_attestations,
        )
        self.device_usecase = DeviceAuthorizationUseCase(
            DeviceConfig(
                issuer=settings.issuer,
                base_url=settings.base_url,
                ttl_seconds=settings.device_code_ttl_seconds,
                interval_seconds=settings.device_code_interval_seconds,
            ),
            self.readers.client,
            stores.device,
            self.scope_registry,
        )
        protocol_base_url = (settings.base_url or settings.issuer).rstrip("/")
        self.backchannel_authorize_usecase = BackchannelAuthenticationUseCase(
            BackchannelAuthenticationConfig(
                issuer=settings.issuer,
                base_url=settings.base_url,
                ttl_seconds=settings.ciba_ttl_seconds,
                min_ttl_seconds=settings.ciba_min_ttl_seconds,
                interval_seconds=settings.ciba_interval_seconds,
                token_endpoint=f"{protocol_base_url}/token",
                bc_authorize_endpoint=f"{protocol_base_url}/bc-authorize",
                binding_message_max_length=settings.ciba_binding_message_max_length,
            ),
            self.readers.client,
            self.readers.user,
            stores.backchannel,
            self.scope_registry,
            client_assertions=self.client_assertions,
            token_manager=self.token_manager,
            request_objects=self.signed_request_objects,
        )
        self.ciba_approval_usecase = CibaApprovalUseCase(
            stores.backchannel,
            ping_notifier=HTTPCibaPingNotifier(),
            push_notifier=HTTPCibaPushNotifier(),
            token_usecase=self.token_usecase,
        )
        self.userinfo_usecase = UserInfoUseCase(
            UserInfoConfig(
                issuer=settings.issuer,
                subject_seed=settings.subject_pairwise_seed,
                api_resources=self.readers.api_resource,
            ),
            self.token_manager,
            self.claims_provider,
            stores.revoked,
            self.readers.identity_resource,
            dpop=self.dpop_validator,
            clients=self.readers.client,
            identity_assurance=self.identity_assurance,
        )
        self.protected_resource_usecase: ProtectedResourceUseCase | None = None
        if settings.protected_resource_enabled:
            self.protected_resource_usecase = ProtectedResourceUseCase(
                ProtectedResourceConfig(
                    issuer=settings.issuer,
                    expected_audiences=settings.protected_resource_expected_audiences,
                    api_resources=self.readers.api_resource,
                ),
                self.token_manager,
                stores.revoked,
                dpop=self.dpop_validator,
            )
        # PDP AuthZEN 1.0 (issue #174) : monté seulement si `authzen_enabled`,
        # le seed des règles étant validé à la construction.
        self.authorize_api_usecase = _authorize_api_usecase(settings, self.readers.client)
        self.introspect_usecase = IntrospectUseCase(
            IntrospectConfig(issuer=settings.issuer),
            self.readers.client,
            self.token_manager,
            stores.revoked,
        )
        self.revocation_usecase = RevocationUseCase(
            RevocationConfig(issuer=settings.issuer),
            self.readers.client,
            self.token_manager,
            stores.revoked,
            ssf=self.ssf_usecase,
        )
        self.logout_usecase = LogoutUseCase(
            LogoutConfig(issuer=settings.issuer, subject_seed=settings.subject_pairwise_seed),
            self.readers.client,
            self.token_manager,
            HTTPBackchannelNotifier(),
        )
        self.registration_usecase = RegistrationUseCase(
            RegistrationConfig(
                issuer=settings.issuer,
                base_url=settings.base_url,
                requires_initial_access_token=settings.registration_requires_initial_access_token,
                initial_access_token_hashes=settings.registration_initial_access_token_hashes,
                initial_access_token_mode=settings.registration_initial_access_token_mode,
                subject_seed=settings.subject_pairwise_seed,
                dcr_allow_full_grants=settings.dcr_allow_full_grants,
                pkce_required_for_public_clients=settings.pkce_required_for_public_clients,
                client_attestation_enabled=_client_attestation_enabled(settings),
            ),
            stores.client,
            self.scope_registry,
            self.registration_authorizer,
            self.secret_cipher,
            sector_fetcher=HTTPRequestObjectFetcher(
                allow_local_targets=loopback_bind(settings.host)
                or settings.request_uri_allow_local_targets,
                content_type="application/json",
            ),
        )
        self.par_usecase = PushedAuthorizationUseCase(
            PushedAuthorizationConfig(
                ttl_seconds=settings.par_ttl_seconds,
                par_endpoint=(f"{settings.base_url or settings.issuer}".rstrip("/") + "/par"),
                issuer=settings.issuer,
                token_endpoint=(f"{settings.base_url or settings.issuer}".rstrip("/") + "/token"),
            ),
            self.readers.client,
            stores.pushed,
            self.scope_registry,
            dpop=self.dpop_validator,
            client_assertions=self.client_assertions,
            request_object_resolver=self.request_object_resolver,
            client_attestations=self.client_attestations,
        )
        self.consent_usecase = ConsentUseCase(stores.consent)

    @staticmethod
    def _token_endpoint_auth_methods(settings: Settings) -> tuple[str, ...]:
        """Méthodes d'auth du token endpoint publiées au discovery.

        La clé de scellement des secrets HMAC (``KeyUse.SECRET``) étant
        générée automatiquement, ``client_secret_jwt`` est toujours annoncé.
        ``attest_jwt_client_auth`` n'est publiée que si un attester de
        confiance est configuré (§10.1 : les deux listes d'algorithmes
        doivent alors l'accompagner, exigées par la suite de certification).
        """
        methods = tuple(method.value for method in TokenEndpointAuthMethod)
        if _client_attestation_enabled(settings):
            return methods
        return tuple(
            method
            for method in methods
            if method != TokenEndpointAuthMethod.ATTEST_JWT_CLIENT_AUTH.value
        )

    async def resolve_session_lifetime(self, client_id: str) -> int | None:
        """Retourne la durée de session cookie configurée pour le client, si présente."""
        client = await self.readers.client.find_by_id(client_id)
        return client.session_lifetime_seconds if client is not None else None

    async def resolve_password_policy(self, client_id: str) -> PasswordPolicy:
        """Politique de mots de passe effective : surcharge du client, sinon défaut.

        La table partielle ``password_policy`` du client (``clients_seed``)
        écrase les seules clés qu'elle renseigne sur la politique serveur
        (``[settings.password_policy]``) ; client inconnu → défaut pur.
        """
        client = await self.readers.client.find_by_id(client_id)
        if client is None:
            return self.settings.password_policy
        return client.password_policy.apply(self.settings.password_policy)

    @asynccontextmanager
    async def lifespan(self, _app: FastAPI) -> AsyncGenerator[None, None]:
        """Prépare les stockages (resources + protocole) puis libère à l'arrêt."""
        await initialise_resources(self.stores, self.settings)
        await self._start_protocol()
        try:
            yield
        finally:
            await close_resources(self.stores)
            await close_protocol_stores(self.stores)

    async def _start_protocol(self) -> None:
        """Alimente clients + user store et génère les clés (protocole/full)."""
        identity_users = await seed_users(self.settings.identity_seed_users)
        await initialise_protocol_stores(self.stores, self.settings)
        if self.federation_usecase is not None:
            # Fédération : une clé de signature dédiée aux entity statements
            # (distincte des clés `sig` du JWKS OIDC, OpenID Federation 1.1
            # §2.1) doit exister avant la publication du statement.
            await self.federation_key_manager.ensure_active_key(
                2048, JWTAlgorithm(self.settings.federation_signing_alg)
            )
        await self.stores.user.save_all(
            [
                UserClaims(subject=subject, claims=claims)
                for subject, claims in self.settings.users_seed.items()
                if subject not in identity_users  # profils d'identité → pont sous UUID ci-dessous
            ]
        )
        for subject, user in identity_users.items():
            profile = self.settings.users_seed.get(subject)
            if profile is not None:
                await self.stores.user.save(UserClaims(subject=str(user.id), claims=profile))
        await self.jwks_usecase.initialise()
        for manager in (
            self.session_key_manager,
            self.reset_key_manager,
            self.verify_key_manager,
        ):
            await manager.ensure_active_key(2048, JWTAlgorithm.RS256)
        await self._initialise_seal_key()
        await self._rotate_credential_encryption_key()

    async def _initialise_seal_key(self) -> None:
        """Prépare la clé de scellement des secrets HMAC (``KeyUse.SECRET``).

        Un seed PEM configuré est enregistré si aucune clé de scellement
        n'existe encore (déterminisme des serveurs en mémoire) puis la
        clé active est générée / tourne suivant ``jwks_rotation_days``.
        """
        if self.settings.client_secret_seal_key_pem:
            existing = await self.secret_key_manager.get_active_keys()
            if not existing:
                seed = load_seal_key_pair(self.settings.client_secret_seal_key_pem)
                await self.stores.key_pair.save(seed)
        await self.secret_cipher.rotate_if_stale(
            self.settings.jwks_key_size, self.settings.jwks_rotation_days
        )

    async def _rotate_credential_encryption_key(self) -> None:
        """Fait tourner les clés de chiffrement OID4VCI (issue #310).

        Enregistre d'abord le seed PEM optionnel si la famille
        ``KeyUse.CREDENTIAL`` est encore vide, puis génère une première
        clé si elle l'est toujours, ou en ajoute une quand la plus
        récente dépasse ``jwks_rotation_days`` — uniquement quand le
        chiffrement des credential requests est activé. Les clés
        antérieures restent en place (drain, jamais purgées) : elles
        restent déchiffrables et publiées dans le ``jwks`` des métadonnées
        de l'émetteur.
        """
        if not self.settings.oid4vci_enabled or not self.settings.oid4vci_encryption_enabled:
            return
        await self._register_credential_encryption_seed()
        await rotate_if_stale(
            self.credential_encryption_key_manager,
            CREDENTIAL_KEY_SIZE,
            JWTAlgorithm.ES256,
            self.settings.jwks_rotation_days,
        )

    async def _register_credential_encryption_seed(self) -> None:
        """Enregistre le seed PEM de chiffrement si la famille est vide.

        Miroir de ``_initialise_seal_key`` : le seed n'est consommé qu'au
        premier démarrage sur famille vide, son ``kid`` dérivant de la clé
        publique (issue #310). Un PEM invalide fait échouer le démarrage.
        """
        if not self.settings.oid4vci_encryption_key_pem:
            return
        existing = await self.credential_encryption_key_manager.get_active_keys()
        if existing:
            return
        seed = load_credential_key_pair(self.settings.oid4vci_encryption_key_pem)
        await self.stores.key_pair.save(seed)

    def _mount_ssf(self, app: FastAPI) -> None:
        """Monte transmitter et receiver Shared Signals (issues #326 et #327).

        Le transmitter s'il est construit (``ssf_enabled``), le receiver
        s'il l'est aussi (``ssf_enabled`` + client seed déclarant un
        ``sse_transmitter``) : sans feature, aucune route SSF n'existe.
        """
        if self.ssf_usecase is not None:
            app.include_router(
                ssf_router(self.ssf_usecase, admin_authorizer=self.ssf_admin_authorizer)
            )
        if self.ssf_receiver_usecase is not None:
            app.include_router(ssf_receiver_router(self.ssf_receiver_usecase))

    def mount(self, app: FastAPI) -> None:
        """Monte les endpoints de protocole OIDC/OAuth sur ``app``."""
        # Pages publiques (landing, robots, sitemap, favicon) : le spider ZAP
        # pivote sur la racine - une page 200 est requise pour decouvrir /.
        app.include_router(
            landing_router(
                self.settings.base_url or self.settings.issuer,
                renderer=self.renderer,
                robots=self.robots,
            )
        )
        # Sélecteur de langue des pages HTML (issue #381) : pose le cookie
        # de préférence puis revient à la page courante (next assaini).
        app.include_router(
            lang_router(
                cookie_secure=self.settings.cookie_secure,
                default_locale=self.settings.default_locale,
                registry=self.locale_registry,
            )
        )
        app.include_router(discovery_router(self.discovery_usecase))
        app.include_router(jwk_set_router(self.jwks_usecase))
        if self.federation_usecase is not None:
            # Fédération (OpenID Federation 1.1) : l'entity configuration de
            # l'OP. Les routes ne sont montées que si le support est activé —
            # sans lui, aucun chemin n'est exposé.
            app.include_router(federation_router(self.federation_usecase))
        app.include_router(login_router(self.resolve_session_lifetime, renderer=self.renderer))
        if self.settings.mfa_enabled:
            # Authentification forte (issue #286) : enrollment TOTP + codes
            # de secours. Les routes ne sont montées que si la feature est
            # activée — sans elle, aucune page /mfa n'est exposée.
            app.include_router(
                mfa_router(
                    self.stores.mfa,
                    secret_cipher=self.secret_cipher,
                    factors=self.settings.mfa_factors,
                    issuer=self.settings.issuer,
                    resolve_session_lifetime=self.resolve_session_lifetime,
                    renderer=self.renderer,
                )
            )
        app.include_router(
            signup_router(
                self.resolve_session_lifetime,
                resolve_password_policy=self.resolve_password_policy,
                default_password_policy=self.settings.password_policy,
                renderer=self.renderer,
            )
        )
        app.include_router(auth_router)
        app.include_router(register_router, prefix="/auth")
        if self.settings.openid20_migration_enabled:
            # Rôle OpenID 2.0 de l'OP (spec de migration) : les routes ne
            # sont montées que si le support est activé — sans lui, aucun
            # chemin n'est exposé.
            app.include_router(
                openid20_provider_router(self.openid20_provider, issuer=self.settings.issuer)
            )
        if self.settings.oid4vci_enabled:
            # OpenID4VCI (issue #172) - surface minime + issuance via access token.
            app.include_router(
                oid4vci_router(
                    issuer=self.settings.issuer,
                    oid4vci_usecase=self.oid4vci_usecase,
                    offer_usecase=self.oid4vci_offer_usecase,
                    discovery_usecase=self.discovery_usecase,
                    trust_proxy_headers=self.settings.trust_proxy_headers,
                )
            )
        if self.settings.oid4vp_enabled:
            # OpenID4VP (issue #172) - demande de présentation + réception.
            app.include_router(
                oid4vp_router(
                    oid4vp_usecase=self.oid4vp_usecase,
                    renderer=self.renderer,
                )
            )

        _mount_authorization_routers(
            app,
            authorize_usecase=self.authorize_usecase,
            par=_ParMountOptions(
                usecase=self.par_usecase,
                enabled=self.settings.par_enabled,
                required=self.settings.par_required,
                client_certificate_headers=self.client_certificate_headers,
            ),
            client_reader=self.readers.client,
            consent_usecase=self.consent_usecase,
            request_object_resolver=self.request_object_resolver,
            require_login=self.settings.require_login,
            mfa_enabled=self.settings.mfa_enabled,
            base_url=self.settings.base_url or self.settings.issuer,
            jarm_signer=self.jarm_signer,
            issuer=self.settings.issuer,
            federated_redirect_resolver=cast(
                _TrustChainRedirectResolver | None,
                self.federated_resolver,
            ),
            renderer=self.renderer,
        )
        protocol_token_router = token_router(self.token_usecase, self.client_certificate_headers)
        app.include_router(protocol_token_router)
        # Alias mTLS du token endpoint (RFC 8705 §5) : le même routeur servi
        # sous ``/mtls/token``, URL publiée dans ``mtls_endpoint_aliases``
        # (issue #318) — aucune logique dupliquée, seule l'URL change.
        app.include_router(protocol_token_router, prefix="/mtls")
        app.include_router(device_authorization_router(self.device_usecase))
        app.include_router(device_page_router(self.device_usecase, renderer=self.renderer))
        if self.settings.ciba_enabled:
            app.include_router(
                backchannel_authorization_router(
                    self.backchannel_authorize_usecase, self.client_certificate_headers
                )
            )
        if self.settings.ciba_approval_enabled:
            app.include_router(ciba_approval_router(self.ciba_approval_usecase))
        app.include_router(
            userinfo_router(
                self.userinfo_usecase,
                self.client_certificate_headers,
                trust_proxy_headers=self.settings.trust_proxy_headers,
            )
        )
        if self.protected_resource_usecase is not None:
            app.include_router(
                protected_resource_router(
                    self.protected_resource_usecase,
                    self.client_certificate_headers,
                    trust_proxy_headers=self.settings.trust_proxy_headers,
                )
            )
        # PDP AuthZEN 1.0 (issue #174) : POST /access/v1/evaluation +
        # /.well-known/authzen-configuration, montés si et seulement si le
        # usecase existe (feature désactivée = 404 sur les deux chemins).
        _mount_authorize_api(app, self.authorize_api_usecase)
        app.include_router(introspect_router(self.introspect_usecase))
        app.include_router(revocation_router(self.revocation_usecase))
        self._mount_ssf(app)
        app.include_router(logout_router(self.logout_usecase, renderer=self.renderer))
        app.include_router(
            session_management_router(
                self.session_management, self.readers.client, renderer=self.renderer
            )
        )
        if self.settings.registration_enabled:
            app.include_router(registration_router(self.registration_usecase))


def create_app(settings: Settings | None = None) -> FastAPI:
    """Assemble l'application FastAPI du serveur protocole."""
    settings = settings if settings is not None else Settings()
    deps = ProtocolDependencies(settings, build_stores(settings))
    app = FastAPI(
        title="PurIdentityServer — protocole",
        version=_PACKAGE_VERSION,
        description="Serveur OpenID Connect conforme aux specs OIDC Core 1.0 (protocole).",
        lifespan=deps.lifespan,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        swagger_ui_oauth2_redirect_url=settings.swagger_ui_oauth2_redirect_url,
        swagger_ui_init_oauth=(
            settings.swagger_ui_init_oauth if settings.swagger_ui_oauth2_enabled else None
        ),
    )
    app.add_middleware(DynamicCORSMiddleware, client_repository=deps.readers.client)
    app.add_middleware(
        SameOriginFormGuardMiddleware,
        trust_proxy_headers=settings.trust_proxy_headers,
    )
    # Langue des pages HTML (issue #381) : pose request.state.locale/next_path
    # avant les handlers (le contexte est lu par le renderer).
    app.add_middleware(
        LocaleMiddleware,
        default_locale=settings.default_locale,
        registry=deps.locale_registry,
        store=deps.stores.language,
    )
    # Ajouté en dernier donc le plus externe (Starlette) : couvre aussi les
    # réponses des middlewares CORS et same-origin (issues #332/#396).
    app.add_middleware(
        SecurityHeadersMiddleware,
        docs_enabled=settings.docs_enabled,
    )
    deps.mount(app)
    return app


app = create_app()
