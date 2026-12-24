"""Conteneur des stores partagés et cycle de vie des stockages.

``Stores`` regroupe les vingt-et-un repositories de persistance du serveur,
construits une seule fois par ``build_stores`` depuis les ``Settings``.
Le serveur ``full`` partage ces instances entre l'administration et le
protocole ; les serveurs ``admin`` et ``protocol`` isolés les construisent
chacun de leur côté (déploiement séparé sur un magasin partagé).

Le cycle de vie est décomposé en deux étages :

- ``initialise_resources`` / ``close_resources`` : stockages des
  resources administrées (clients, IdentityResources, ApiResources),
  communs à l'administration et au protocole ;
- ``initialise_protocol_stores`` / ``close_protocol_stores`` : stockages
  privés du protocole (clés, codes, jetons, sessions d'appareil…).
"""

from __future__ import annotations

from dataclasses import dataclass

from puridentityserver.identity.config import apply_schema
from puridentityserver.infrastructure.persistence.factory import (
    build_api_resource_repository,
    build_authorization_code_repository,
    build_backchannel_authentication_repository,
    build_client_repository,
    build_consent_repository,
    build_credential_offer_repository,
    build_device_authorization_repository,
    build_dpop_replay_repository,
    build_external_identity_repository,
    build_external_login_transaction_repository,
    build_identity_provider_repository,
    build_identity_resource_repository,
    build_key_pair_repository,
    build_language_repository,
    build_mfa_repository,
    build_openid20_identifier_repository,
    build_pushed_authorization_repository,
    build_refresh_token_repository,
    build_revoked_token_repository,
    build_ssf_stream_repository,
    build_user_repository,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.repositories.api_resource_repository import (
    ApiResourceRepository,
)
from puridentityserver.interfaces.repositories.authorization_code_repository import (
    AuthorizationCodeRepository,
)
from puridentityserver.interfaces.repositories.backchannel_authentication_repository import (
    BackchannelAuthenticationRepository,
)
from puridentityserver.interfaces.repositories.client_repository import ClientRepository
from puridentityserver.interfaces.repositories.consent_repository import ConsentRepository
from puridentityserver.interfaces.repositories.credential_offer_repository import (
    CredentialOfferRepository,
)
from puridentityserver.interfaces.repositories.device_authorization_repository import (
    DeviceAuthorizationRepository,
)
from puridentityserver.interfaces.repositories.dpop_replay_repository import (
    DpopReplayRepository,
)
from puridentityserver.interfaces.repositories.identity_provider_repository import (
    ExternalIdentityRepository,
    ExternalLoginTransactionRepository,
    IdentityProviderRepository,
)
from puridentityserver.interfaces.repositories.identity_resource_repository import (
    IdentityResourceRepository,
)
from puridentityserver.interfaces.repositories.key_pair_repository import KeyPairRepository
from puridentityserver.interfaces.repositories.language_repository import LanguageRepository
from puridentityserver.interfaces.repositories.mfa_repository import MfaRepository
from puridentityserver.interfaces.repositories.openid20_identifier_repository import (
    OpenID20IdentifierRepository,
)
from puridentityserver.interfaces.repositories.pushed_authorization_repository import (
    PushedAuthorizationRepository,
)
from puridentityserver.interfaces.repositories.refresh_token_repository import (
    RefreshTokenRepository,
)
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)
from puridentityserver.interfaces.repositories.ssf_stream_repository import (
    SsfStreamRepository,
)
from puridentityserver.interfaces.repositories.user_repository import UserRepository


@dataclass(slots=True)
class Stores:
    """Instances des repositories de persistance du serveur."""

    key_pair: KeyPairRepository
    client: ClientRepository
    code: AuthorizationCodeRepository
    user: UserRepository
    revoked: RevokedTokenRepository
    refresh: RefreshTokenRepository
    device: DeviceAuthorizationRepository
    backchannel: BackchannelAuthenticationRepository
    pushed: PushedAuthorizationRepository
    consent: ConsentRepository
    credential_offer: CredentialOfferRepository
    identity_resource: IdentityResourceRepository
    api_resource: ApiResourceRepository
    dpop_replay: DpopReplayRepository
    openid20_identifier: OpenID20IdentifierRepository
    ssf_stream: SsfStreamRepository
    mfa: MfaRepository
    language: LanguageRepository
    identity_provider: IdentityProviderRepository
    external_identity: ExternalIdentityRepository
    external_login_transaction: ExternalLoginTransactionRepository


def build_stores(settings: Settings) -> Stores:
    """Construit les vingt-et-un repositories selon ``STORAGE_TYPE``/``STORAGE_DSN``."""
    return Stores(
        key_pair=build_key_pair_repository(settings),
        client=build_client_repository(settings),
        code=build_authorization_code_repository(settings),
        user=build_user_repository(settings),
        revoked=build_revoked_token_repository(settings),
        refresh=build_refresh_token_repository(settings),
        device=build_device_authorization_repository(settings),
        backchannel=build_backchannel_authentication_repository(settings),
        pushed=build_pushed_authorization_repository(settings),
        consent=build_consent_repository(settings),
        credential_offer=build_credential_offer_repository(settings),
        identity_resource=build_identity_resource_repository(settings),
        api_resource=build_api_resource_repository(settings),
        dpop_replay=build_dpop_replay_repository(settings),
        openid20_identifier=build_openid20_identifier_repository(settings),
        ssf_stream=build_ssf_stream_repository(settings),
        mfa=build_mfa_repository(settings),
        language=build_language_repository(settings),
        identity_provider=build_identity_provider_repository(settings),
        external_identity=build_external_identity_repository(settings),
        external_login_transaction=build_external_login_transaction_repository(settings),
    )


async def initialise_resources(stores: Stores, settings: Settings) -> None:
    """Ouvre les stockages des resources et applique les seeds administrés.

    Commun à l'administration, au protocole et au serveur ``full`` : initialise
    le backend identité (``memory`` sans driver SQL, ``sql`` avec la table
    ``user``), initialise les stores clients et resources, puis alimente les
    IdentityResources/ApiResources seedées et les clients seedés.

    Le seed clients est **insert-if-absent** (issue #384) : un client déjà
    présent dans le store — créé ou modifié via l'API d'administration ou le
    DCR — n'est jamais écrasé au redémarrage. Le store reste la source de
    vérité à l'exécution.
    """
    await apply_schema(settings.identity_storage_type)
    await stores.client.initialise()
    await stores.identity_resource.initialise()
    await stores.api_resource.initialise()
    await stores.language.initialise()
    await stores.identity_provider.initialise()
    await stores.external_identity.initialise()
    await stores.external_login_transaction.initialise()
    for resource in settings.seed_identity_resources:
        await stores.identity_resource.save(resource)
    for api_resource in settings.seed_api_resources:
        await stores.api_resource.save(api_resource)
    for client in settings.seed_clients:
        if await stores.client.find_by_id(client.client_id) is None:
            await stores.client.save(client)


async def initialise_protocol_stores(stores: Stores, settings: Settings) -> None:
    """Ouvre les stockages privés du protocole (clés, jetons, sessions)."""
    await stores.key_pair.initialise()
    await stores.code.initialise()
    await stores.user.initialise()
    await stores.revoked.initialise()
    await stores.refresh.initialise()
    await stores.device.initialise()
    await stores.backchannel.initialise()
    await stores.pushed.initialise()
    await stores.consent.initialise()
    await stores.credential_offer.initialise()
    await stores.dpop_replay.initialise()
    await stores.openid20_identifier.initialise()
    await stores.ssf_stream.initialise()
    if settings.mfa_enabled:
        # Authentification forte (issue #286) : le store MFA n'est ouvert
        # que si la feature est activée — flag off = aucune table créée.
        await stores.mfa.initialise()


async def close_resources(stores: Stores) -> None:
    """Ferme les stockages des resources administrées."""
    await stores.client.close()
    await stores.identity_resource.close()
    await stores.api_resource.close()
    await stores.language.close()
    await stores.identity_provider.close()
    await stores.external_identity.close()
    await stores.external_login_transaction.close()


async def initialise_admin_stores(stores: Stores, settings: Settings) -> None:
    """Ouvre les stores nécessaires à l'administration des comptes (issue #385).

    Le lifespan administration seule n'appelle pas
    ``initialise_protocol_stores`` : comptes (profils), consentements,
    refresh tokens et denylist doivent pourtant être lisibles pour le
    CRUD ``/users`` (liste, cascade de suppression, listing des
    consentements, révocation des sessions à la désactivation). Le store
    MFA n'est ouvert que si la feature est activée, comme côté protocole.
    """
    await stores.user.initialise()
    await stores.consent.initialise()
    await stores.refresh.initialise()
    await stores.revoked.initialise()
    if settings.mfa_enabled:
        await stores.mfa.initialise()
    if settings.ssf_enabled:
        # Déclenchement d'événements CAEP (issue #386) : les streams sont
        # lus/écrits par le routeur d'administration SSF monté ici.
        await stores.ssf_stream.initialise()


async def close_admin_stores(stores: Stores) -> None:
    """Ferme les stores ouverts par ``initialise_admin_stores``."""
    await stores.user.close()
    await stores.consent.close()
    await stores.refresh.close()
    await stores.revoked.close()
    await stores.mfa.close()
    await stores.ssf_stream.close()


async def close_protocol_stores(stores: Stores) -> None:
    """Ferme les stockages privés du protocole."""
    await stores.key_pair.close()
    await stores.code.close()
    await stores.user.close()
    await stores.revoked.close()
    await stores.refresh.close()
    await stores.device.close()
    await stores.backchannel.close()
    await stores.pushed.close()
    await stores.consent.close()
    await stores.credential_offer.close()
    await stores.dpop_replay.close()
    await stores.openid20_identifier.close()
    await stores.ssf_stream.close()
    await stores.mfa.close()
