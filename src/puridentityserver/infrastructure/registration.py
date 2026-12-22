"""Construction du cas d'utilisation de registration (RFC 7591/7592).

Partagé par le serveur protocole (Dynamic Client Registration) et par le
serveur d'administration (CRUD ``/clients``, issue #384) : une seule
construction ``RegistrationUseCase`` garantit des règles de validation
des métadonnées client strictement identiques des deux chemins.
"""

from __future__ import annotations

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.registration import (
    RegistrationConfig,
    RegistrationUseCase,
)
from puridentityserver.application.scope_registry import ScopeRegistry
from puridentityserver.domain.authorization import Scope
from puridentityserver.domain.ssf import SCOPE_SSF_MANAGE, SCOPE_SSF_READ
from puridentityserver.infrastructure.persistence.readers import build_readers_from_stores
from puridentityserver.infrastructure.persistence.stores import Stores
from puridentityserver.infrastructure.request_object import (
    HTTPRequestObjectFetcher,
    loopback_bind,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.domain.secrets import SecretCipher


def client_attestation_enabled(settings: Settings) -> bool:
    """L'attestation client est-elle configurée (issuer + clés attester) ?"""
    return bool(settings.client_attestation_issuer) and bool(settings.client_attestation_jwks)


def registration_extra_scopes(settings: Settings) -> frozenset[Scope]:
    """Scopes additionnels du registre selon les features activées.

    ``openid20`` / ``oid4vci`` / ``ssf.read`` + ``ssf.manage`` ne sont
    enregistrés que si leur feature est montée — sinon ``/token`` les
    refuserait comme scopes non enregistrés (issues #326 et suivantes).
    """
    extras: set[Scope] = set()
    if settings.openid20_migration_enabled:
        extras.add(Scope.OPENID20)
    if settings.oid4vci_enabled:
        extras.add(Scope.OID4VCI)
    if settings.ssf_enabled:
        extras.update((Scope(SCOPE_SSF_READ), Scope(SCOPE_SSF_MANAGE)))
    return frozenset(extras)


def build_registration_usecase(
    settings: Settings,
    stores: Stores,
    *,
    secret_cipher: SecretCipher | None = None,
    initial_access_authorizer: BearerClaimAuthorizer | None = None,
    scope_registry: ScopeRegistry | None = None,
) -> RegistrationUseCase:
    """Construit le usecase de registration avec la configuration partagée.

    Args:
        settings: configuration dont est dérivée la config DCR (issuer,
            PKCE, grants complets, seed de subject, attestation…).
        stores: stores partagés (port ``ClientRepository`` + registres de
            resources pour les scopes connus).
        secret_cipher: chiffreur des secrets clients (scellement RSA-OAEP) ;
            ``None`` refuse les méthodes qui exigent un scellement.
        initial_access_authorizer: autoriseur du ``initial access token``
            (RFC 7591 §4.1) pour ``POST /register`` ; ignoré des chemins
            sans gate (administration, issue #384).
        scope_registry: registre de scopes déjà construit (le serveur
            protocole en possède un) ; sinon un registre dédié est monté
            depuis les stores.

    Returns:
        Le usecase ``RegistrationUseCase`` prêt à l'emploi.
    """
    registry = scope_registry
    if registry is None:
        readers = build_readers_from_stores(
            client=stores.client,
            user=stores.user,
            identity_resource=stores.identity_resource,
            api_resource=stores.api_resource,
        )
        registry = ScopeRegistry(
            readers.identity_resource,
            readers.api_resource,
            extra_scopes=registration_extra_scopes(settings),
        )
    return RegistrationUseCase(
        RegistrationConfig(
            issuer=settings.issuer,
            base_url=settings.base_url,
            requires_initial_access_token=settings.registration_requires_initial_access_token,
            initial_access_token_hashes=settings.registration_initial_access_token_hashes,
            initial_access_token_mode=settings.registration_initial_access_token_mode,
            subject_seed=settings.subject_pairwise_seed,
            dcr_allow_full_grants=settings.dcr_allow_full_grants,
            pkce_required_for_public_clients=settings.pkce_required_for_public_clients,
            client_attestation_enabled=client_attestation_enabled(settings),
        ),
        stores.client,
        registry,
        initial_access_authorizer,
        secret_cipher,
        sector_fetcher=HTTPRequestObjectFetcher(
            allow_local_targets=loopback_bind(settings.host)
            or settings.request_uri_allow_local_targets,
            content_type="application/json",
        ),
    )
