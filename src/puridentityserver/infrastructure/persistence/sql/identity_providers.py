"""Repositories provider externe SQL — registres partagés (issue #391).

Implémentations asynchrones bâties sur SQLAlchemy 2.0, compatibles
SQLite, PostgreSQL et MySQL (dialecte dérivé du DSN fourni). Le secret
client n'existe en base qu'en forme chiffrée (sceau RSA du store).
"""

from __future__ import annotations

from sqlalchemy import JSON, Boolean, Integer, String, Text, delete, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.identity_provider import (
    ExternalIdentity,
    ExternalLoginTransaction,
    IdentityProvider,
)

from .base import (
    DEFAULT_LOCK_WAIT_TIMEOUT_MS,
    PersistenceBase,
    create_engine,
    migrate_add_missing_columns,
)


class IdentityProviderRow(PersistenceBase):
    """Table des configurations de providers d'identité externes."""

    __tablename__ = "identity_providers"

    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    provider_type: Mapped[str] = mapped_column(
        String(16), default="oidc", server_default=text("'oidc'")
    )
    issuer: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    discovery_url: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    client_id: Mapped[str] = mapped_column(String(256), default="", server_default=text("''"))
    client_secret_ciphertext: Mapped[str] = mapped_column(
        Text, default="", server_default=text("''")
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list, server_default=text("'[]'"))
    requested_claims: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("1"))
    button_label: Mapped[str] = mapped_column(String(255), default="", server_default=text("''"))
    button_icon: Mapped[str] = mapped_column(Text, default="", server_default=text("''"))
    authorization_endpoint: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    token_endpoint: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    userinfo_endpoint: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    saml_entity_id: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    saml_sso_url: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    saml_certificate_pem: Mapped[str] = mapped_column(Text, default="", server_default=text("''"))
    metadata_url: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))


class ExternalIdentityRow(PersistenceBase):
    """Table des liens ``(provider, sub)`` vers les comptes locaux."""

    __tablename__ = "external_identities"

    provider: Mapped[str] = mapped_column(String(128), primary_key=True)
    sub: Mapped[str] = mapped_column(String(512), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), default="", server_default=text("''"))
    created_at: Mapped[str] = mapped_column(String(64), default="", server_default=text("''"))


class ExternalLoginTransactionRow(PersistenceBase):
    """Table des transactions de connexion externe en cours (TTL applicatif)."""

    __tablename__ = "external_login_transactions"

    state: Mapped[str] = mapped_column(String(128), primary_key=True)
    provider: Mapped[str] = mapped_column(String(128), default="", server_default=text("''"))
    code_verifier: Mapped[str] = mapped_column(String(256), default="", server_default=text("''"))
    nonce: Mapped[str] = mapped_column(String(128), default="", server_default=text("''"))
    next_url: Mapped[str] = mapped_column(String(2048), default="/", server_default=text("'/'"))
    expires_at: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))


def _session_factory(
    dsn: str, lock_wait_timeout_ms: int
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Fabrique de sessions asynchrones pour un DSN (moteur neuf par appel)."""
    engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
    return engine, async_sessionmaker(engine, expire_on_commit=False)


async def _initialise(engine: AsyncEngine, row_type: type) -> None:
    """Crée le schéma commun puis migre les colonnes manquantes de ``row_type``."""
    async with engine.begin() as connection:
        await connection.run_sync(PersistenceBase.metadata.create_all)
        await connection.run_sync(lambda sync: migrate_add_missing_columns(sync, row_type))


class SQLIdentityProviderRepository:
    """Persiste les configurations de providers dans une table partagée."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine, self._session_factory = _session_factory(dsn, lock_wait_timeout_ms)

    async def initialise(self) -> None:
        """Crée la table ``identity_providers`` si nécessaire puis migre le schéma."""
        await _initialise(self._engine, IdentityProviderRow)

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, provider: IdentityProvider) -> None:
        """Insère ou remplace le provider identifié par ``name`` (atomique)."""
        async with self._session_factory() as session:
            await session.merge(_provider_to_row(provider))
            await session.commit()

    async def find_by_name(self, name: str) -> IdentityProvider | None:
        """Retourne le provider identifié par ``name``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(IdentityProviderRow, name)
        return _provider_from_row(row) if row is not None else None

    async def find_all(self) -> list[IdentityProvider]:
        """Retourne tous les providers enregistrés."""
        async with self._session_factory() as session:
            rows = (await session.execute(select(IdentityProviderRow))).scalars().all()
        return [_provider_from_row(row) for row in rows]

    async def delete(self, name: str) -> None:
        """Supprime le provider identifié par ``name`` (idempotent)."""
        async with self._session_factory() as session:
            row = await session.get(IdentityProviderRow, name)
            if row is not None:
                await session.delete(row)
                await session.commit()


class SQLExternalIdentityRepository:
    """Persiste les liens ``(provider, sub)`` dans une table partagée."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine, self._session_factory = _session_factory(dsn, lock_wait_timeout_ms)

    async def initialise(self) -> None:
        """Crée la table ``external_identities`` si nécessaire puis migre le schéma."""
        await _initialise(self._engine, ExternalIdentityRow)

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, identity: ExternalIdentity) -> None:
        """Enregistre le lien (insertion ou remplacement par ``(provider, sub)``)."""
        async with self._session_factory() as session:
            await session.merge(_identity_to_row(identity))
            await session.commit()

    async def find_by_provider_sub(self, provider: str, sub: str) -> ExternalIdentity | None:
        """Retourne le lien ``(provider, sub)``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(ExternalIdentityRow, (provider, sub))
        return _identity_from_row(row) if row is not None else None

    async def delete_by_provider(self, provider: str) -> None:
        """Supprime tous les liens d'un provider."""
        async with self._session_factory() as session:
            await session.execute(
                delete(ExternalIdentityRow).where(ExternalIdentityRow.provider == provider)
            )
            await session.commit()


class SQLExternalLoginTransactionRepository:
    """Persiste les transactions de flux en cours dans une table partagée."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine, self._session_factory = _session_factory(dsn, lock_wait_timeout_ms)

    async def initialise(self) -> None:
        """Crée la table ``external_login_transactions`` si nécessaire puis migre le schéma."""
        await _initialise(self._engine, ExternalLoginTransactionRow)

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, transaction: ExternalLoginTransaction) -> None:
        """Enregistre la transaction identifiée par son ``state``."""
        async with self._session_factory() as session:
            await session.merge(_transaction_to_row(transaction))
            await session.commit()

    async def find_by_state(self, state: str) -> ExternalLoginTransaction | None:
        """Retourne la transaction de ``state``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(ExternalLoginTransactionRow, state)
        return _transaction_from_row(row) if row is not None else None

    async def delete(self, state: str) -> None:
        """Supprime la transaction (consommation à usage unique, idempotent)."""
        async with self._session_factory() as session:
            row = await session.get(ExternalLoginTransactionRow, state)
            if row is not None:
                await session.delete(row)
                await session.commit()


def _provider_to_row(provider: IdentityProvider) -> IdentityProviderRow:
    """Convertit un provider domaine en ligne de persistance."""
    return IdentityProviderRow(
        name=provider.name,
        provider_type=provider.provider_type,
        issuer=provider.issuer,
        discovery_url=provider.discovery_url,
        client_id=provider.client_id,
        client_secret_ciphertext=provider.client_secret_ciphertext,
        scopes=list(provider.scopes),
        requested_claims=list(provider.requested_claims),
        enabled=provider.enabled,
        button_label=provider.button_label,
        button_icon=provider.button_icon,
        authorization_endpoint=provider.authorization_endpoint,
        token_endpoint=provider.token_endpoint,
        userinfo_endpoint=provider.userinfo_endpoint,
        saml_entity_id=provider.saml_entity_id,
        saml_sso_url=provider.saml_sso_url,
        saml_certificate_pem=provider.saml_certificate_pem,
        metadata_url=provider.metadata_url,
    )


def _column_text(value: str | None, default: str = "") -> str:
    """Texte de colonne tolérant au NULL des bases migrées (défaut sinon)."""
    return value or default


def _provider_from_row(row: IdentityProviderRow) -> IdentityProvider:
    """Reconstruit un provider domaine depuis une ligne persistée."""
    return IdentityProvider(
        name=row.name,
        provider_type=_column_text(row.provider_type, "oidc"),
        issuer=_column_text(row.issuer),
        discovery_url=_column_text(row.discovery_url),
        client_id=_column_text(row.client_id),
        client_secret_ciphertext=_column_text(row.client_secret_ciphertext),
        scopes=tuple(row.scopes or ()),
        requested_claims=tuple(row.requested_claims or ()),
        enabled=bool(row.enabled),
        button_label=_column_text(row.button_label),
        button_icon=_column_text(row.button_icon),
        authorization_endpoint=_column_text(row.authorization_endpoint),
        token_endpoint=_column_text(row.token_endpoint),
        userinfo_endpoint=_column_text(row.userinfo_endpoint),
        saml_entity_id=_column_text(row.saml_entity_id),
        saml_sso_url=_column_text(row.saml_sso_url),
        saml_certificate_pem=_column_text(row.saml_certificate_pem),
        metadata_url=_column_text(row.metadata_url),
    )


def _identity_to_row(identity: ExternalIdentity) -> ExternalIdentityRow:
    """Convertit un lien domaine en ligne de persistance."""
    return ExternalIdentityRow(
        provider=identity.provider,
        sub=identity.sub,
        user_id=identity.user_id,
        created_at=identity.created_at,
    )


def _identity_from_row(row: ExternalIdentityRow) -> ExternalIdentity:
    """Reconstruit un lien domaine depuis une ligne persistée."""
    return ExternalIdentity(
        provider=row.provider,
        sub=row.sub,
        user_id=row.user_id or "",
        created_at=row.created_at or "",
    )


def _transaction_to_row(transaction: ExternalLoginTransaction) -> ExternalLoginTransactionRow:
    """Convertit une transaction domaine en ligne de persistance."""
    return ExternalLoginTransactionRow(
        state=transaction.state,
        provider=transaction.provider,
        code_verifier=transaction.code_verifier,
        nonce=transaction.nonce,
        next_url=transaction.next_url,
        expires_at=transaction.expires_at,
    )


def _transaction_from_row(row: ExternalLoginTransactionRow) -> ExternalLoginTransaction:
    """Reconstruit une transaction domaine depuis une ligne persistée."""
    return ExternalLoginTransaction(
        state=row.state,
        provider=row.provider or "",
        code_verifier=row.code_verifier or "",
        nonce=row.nonce or "",
        next_url=row.next_url or "/",
        expires_at=int(row.expires_at or 0),
    )
