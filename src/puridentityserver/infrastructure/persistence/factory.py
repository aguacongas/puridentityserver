"""Fabrique des repositories persistance — choisit l'implémentation selon la config.

Le choix du backend (``memory`` ou ``sql``) est commun à l'ensemble des
stores (clés, clients, codes, utilisateurs, jetons révoqués, refresh
tokens, sessions d'appareil) : il est dérivé de ``storage_type`` /
``storage_dsn``. Chaque
fabrique retourne le port correspondant, ce qui permet à la composition
root d'injecter des implémentations différentes sans toucher aux
usecases.
"""

from __future__ import annotations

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


def build_key_pair_repository(settings: Settings) -> KeyPairRepository:
    """Retourne le repository de clés correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.keys import (
            InMemoryKeyPairRepository,
        )

        return InMemoryKeyPairRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.keys import SQLKeyPairRepository

        return SQLKeyPairRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_client_repository(settings: Settings) -> ClientRepository:
    """Retourne le repository de clients correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.clients import (
            InMemoryClientRepository,
        )

        return InMemoryClientRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.clients import SQLClientRepository

        return SQLClientRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_authorization_code_repository(settings: Settings) -> AuthorizationCodeRepository:
    """Retourne le repository de codes correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.codes import (
            InMemoryAuthorizationCodeRepository,
        )

        return InMemoryAuthorizationCodeRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.codes import (
            SQLAuthorizationCodeRepository,
        )

        return SQLAuthorizationCodeRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_user_repository(settings: Settings) -> UserRepository:
    """Retourne le repository utilisateurs correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.users import (
            InMemoryUserRepository,
        )

        return InMemoryUserRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.users import SQLUserRepository

        return SQLUserRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_revoked_token_repository(settings: Settings) -> RevokedTokenRepository:
    """Retourne le denylist de jetons révoqués correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
            InMemoryRevokedTokenRepository,
        )

        return InMemoryRevokedTokenRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.revoked_tokens import (
            SQLRevokedTokenRepository,
        )

        return SQLRevokedTokenRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_ssf_stream_repository(settings: Settings) -> SsfStreamRepository:
    """Retourne le magasin de streams Shared Signals selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.ssf_streams import (
            InMemorySsfStreamRepository,
        )

        return InMemorySsfStreamRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.ssf_streams import (
            SQLSsfStreamRepository,
        )

        return SQLSsfStreamRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_mfa_repository(settings: Settings) -> MfaRepository:
    """Retourne le magasin de credentials MFA selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.mfa import (
            InMemoryMfaRepository,
        )

        return InMemoryMfaRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.mfa import SQLMfaRepository

        return SQLMfaRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_language_repository(settings: Settings) -> LanguageRepository:
    """Retourne le repository des langues administrées selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.languages import (
            InMemoryLanguageRepository,
        )

        return InMemoryLanguageRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.languages import (
            SQLLanguageRepository,
        )

        return SQLLanguageRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_identity_provider_repository(settings: Settings) -> IdentityProviderRepository:
    """Retourne le repository des providers externes selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.identity_providers import (
            InMemoryIdentityProviderRepository,
        )

        return InMemoryIdentityProviderRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.identity_providers import (
            SQLIdentityProviderRepository,
        )

        return SQLIdentityProviderRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_external_identity_repository(settings: Settings) -> ExternalIdentityRepository:
    """Retourne le repository des identités liées selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.identity_providers import (
            InMemoryExternalIdentityRepository,
        )

        return InMemoryExternalIdentityRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.identity_providers import (
            SQLExternalIdentityRepository,
        )

        return SQLExternalIdentityRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_external_login_transaction_repository(
    settings: Settings,
) -> ExternalLoginTransactionRepository:
    """Retourne le repository des transactions de flux selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.identity_providers import (
            InMemoryExternalLoginTransactionRepository,
        )

        return InMemoryExternalLoginTransactionRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.identity_providers import (
            SQLExternalLoginTransactionRepository,
        )

        return SQLExternalLoginTransactionRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_refresh_token_repository(settings: Settings) -> RefreshTokenRepository:
    """Retourne le repository de refresh tokens correspondant à ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.refresh_tokens import (
            InMemoryRefreshTokenRepository,
        )

        return InMemoryRefreshTokenRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.refresh_tokens import (
            SQLRefreshTokenRepository,
        )

        return SQLRefreshTokenRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_device_authorization_repository(settings: Settings) -> DeviceAuthorizationRepository:
    """Retourne le repository de sessions appareil selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.device_authorizations import (
            InMemoryDeviceAuthorizationRepository,
        )

        return InMemoryDeviceAuthorizationRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.device_authorizations import (
            SQLDeviceAuthorizationRepository,
        )

        return SQLDeviceAuthorizationRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_backchannel_authentication_repository(
    settings: Settings,
) -> BackchannelAuthenticationRepository:
    """Retourne le repository des demandes CIBA selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory import (
            backchannel_authentications,
        )

        return backchannel_authentications.InMemoryBackchannelAuthenticationRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.backchannel_authentications import (
            SQLBackchannelAuthenticationRepository,
        )

        return SQLBackchannelAuthenticationRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_pushed_authorization_repository(settings: Settings) -> PushedAuthorizationRepository:
    """Retourne le repository de requêtes poussées PAR selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.pushed_authorizations import (
            InMemoryPushedAuthorizationRepository,
        )

        return InMemoryPushedAuthorizationRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.pushed_authorizations import (
            SQLPushedAuthorizationRepository,
        )

        return SQLPushedAuthorizationRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_dpop_replay_repository(settings: Settings) -> DpopReplayRepository:
    """Retourne le store anti-replay DPoP selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.dpop_replays import (
            InMemoryDpopReplayRepository,
        )

        return InMemoryDpopReplayRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.dpop_replays import (
            SQLDpopReplayRepository,
        )

        return SQLDpopReplayRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_openid20_identifier_repository(
    settings: Settings,
) -> OpenID20IdentifierRepository:
    """Retourne le repository des associations OpenID 2.0 selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.openid20_identifiers import (
            InMemoryOpenID20IdentifierRepository,
        )

        return InMemoryOpenID20IdentifierRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.openid20_identifiers import (
            SQLOpenID20IdentifierRepository,
        )

        return SQLOpenID20IdentifierRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_consent_repository(settings: Settings) -> ConsentRepository:
    """Retourne le repository de consentements selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.consents import (
            InMemoryConsentRepository,
        )

        return InMemoryConsentRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.consents import (
            SQLConsentRepository,
        )

        return SQLConsentRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_credential_offer_repository(settings: Settings) -> CredentialOfferRepository:
    """Retourne le repository des offres de credential selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.credential_offers import (
            InMemoryCredentialOfferRepository,
        )

        return InMemoryCredentialOfferRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.credential_offers import (
            SQLCredentialOfferRepository,
        )

        return SQLCredentialOfferRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_identity_resource_repository(settings: Settings) -> IdentityResourceRepository:
    """Retourne le repository d'IdentityResources selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.identity_resources import (
            InMemoryIdentityResourceRepository,
        )

        return InMemoryIdentityResourceRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.identity_resources import (
            SQLIdentityResourceRepository,
        )

        return SQLIdentityResourceRepository(
            settings.storage_dsn, settings.storage_lock_wait_timeout_ms
        )
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")


def build_api_resource_repository(settings: Settings) -> ApiResourceRepository:
    """Retourne le repository d'ApiResources selon ``storage_type``."""
    if settings.storage_type == "memory":
        from puridentityserver.infrastructure.persistence.memory.api_resources import (
            InMemoryApiResourceRepository,
        )

        return InMemoryApiResourceRepository()
    if settings.storage_type == "sql":
        from puridentityserver.infrastructure.persistence.sql.api_resources import (
            SQLApiResourceRepository,
        )

        return SQLApiResourceRepository(settings.storage_dsn, settings.storage_lock_wait_timeout_ms)
    raise ValueError(f"Type de stockage non supporté : {settings.storage_type}")
