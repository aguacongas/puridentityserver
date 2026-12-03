"""Repository SQL des codes d'autorisation — persistance partagée.

Implémentation asynchrone bâtie sur SQLAlchemy 2.0, compatible SQLite,
PostgreSQL et MySQL. Permet aux instances d'un cluster de partager les
codes (load balancing) et de survivre aux redémarrages.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.authorization import AuthorizationCode, Scope

from .base import (
    DEFAULT_LOCK_WAIT_TIMEOUT_MS,
    PersistenceBase,
    create_engine,
    migrate_add_missing_columns,
)


class AuthorizationCodeRow(PersistenceBase):
    """Table stockant un code d'autorisation à usage unique."""

    __tablename__ = "authorization_codes"

    code: Mapped[str] = mapped_column(String(128), primary_key=True)
    client_id: Mapped[str] = mapped_column(String(128), index=True)
    redirect_uri: Mapped[str] = mapped_column(String(1024), default="")
    subject: Mapped[str] = mapped_column(String(256), default="")
    session_id: Mapped[str] = mapped_column(String(256), default="")
    subject_material: Mapped[str] = mapped_column(
        String(256), default="", server_default=text("''")
    )
    scopes: Mapped[list[str]] = mapped_column(JSON)
    code_challenge: Mapped[str] = mapped_column(String(512), default="")
    code_challenge_method: Mapped[str] = mapped_column(String(8), default="S256")
    nonce: Mapped[str] = mapped_column(String(256), default="")
    auth_time: Mapped[int] = mapped_column(Integer, default=0)
    acr: Mapped[str] = mapped_column(String(256), default="")
    claims: Mapped[str] = mapped_column(Text, default="")
    openid2_realm: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    is_consumed: Mapped[bool] = mapped_column(Boolean, default=False)
    access_token_hash: Mapped[str] = mapped_column(String(64), default="")
    access_token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    refresh_token_hash: Mapped[str] = mapped_column(String(64), default="")
    dpop_jkt: Mapped[str] = mapped_column(String(80), default="", server_default=text("''"))
    resource_uris: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    pre_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    tx_code_hash: Mapped[str] = mapped_column(String(64), default="")
    authorization_details: Mapped[str] = mapped_column(Text, default="", server_default=text("''"))


class SQLAuthorizationCodeRepository:
    """Persiste les codes d'autorisation dans une table relationnelle partagée."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    async def initialise(self) -> None:
        """Crée la table ``authorization_codes`` si nécessaire puis migre le schéma."""
        async with self._engine.begin() as connection:
            await connection.run_sync(PersistenceBase.metadata.create_all)
            await connection.run_sync(
                lambda sync: migrate_add_missing_columns(sync, AuthorizationCodeRow)
            )

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, code: AuthorizationCode) -> None:
        """Insère ou remplace le code identifié par ``code``."""
        async with self._session_factory() as session:
            await session.merge(_to_row(code))
            await session.commit()

    async def find_by_code(self, code: str) -> AuthorizationCode | None:
        """Retourne le code identifié par ``code``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(AuthorizationCodeRow, code)
        return _from_row(row) if row is not None else None

    async def consume(self, code: str) -> None:
        """Marque le code comme déjà consommé (usage unique)."""
        async with self._session_factory() as session:
            row = await session.get(AuthorizationCodeRow, code)
            if row is not None:
                row.is_consumed = True
                await session.commit()

    async def delete(self, code: str) -> None:
        """Supprime le code identifié par ``code``."""
        async with self._session_factory() as session:
            row = await session.get(AuthorizationCodeRow, code)
            if row is not None:
                await session.delete(row)
                await session.commit()


def _to_row(code: AuthorizationCode) -> AuthorizationCodeRow:
    """Convertit un AuthorizationCode domaine en ligne de persistance."""
    return AuthorizationCodeRow(
        code=code.code,
        client_id=code.client_id,
        redirect_uri=code.redirect_uri,
        subject=code.subject,
        session_id=code.session_id,
        subject_material=code.subject_material,
        scopes=sorted(scope.value for scope in code.scopes),
        code_challenge=code.code_challenge,
        code_challenge_method=code.code_challenge_method,
        nonce=code.nonce,
        auth_time=code.auth_time,
        acr=code.acr,
        claims=code.claims,
        openid2_realm=code.openid2_realm,
        expires_at=code.expires_at,
        is_consumed=code.is_consumed,
        access_token_hash=code.access_token_hash,
        access_token_expires_at=code.access_token_expires_at,
        refresh_token_hash=code.refresh_token_hash,
        dpop_jkt=code.dpop_jkt,
        resource_uris=list(code.resource_uris),
        pre_authorized=code.pre_authorized,
        tx_code_hash=code.tx_code_hash,
        authorization_details=code.authorization_details,
    )


def _from_row(row: AuthorizationCodeRow) -> AuthorizationCode:
    """Reconstruit un AuthorizationCode domaine depuis une ligne persistée."""
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    access_expires = row.access_token_expires_at
    if access_expires is not None and access_expires.tzinfo is None:
        access_expires = access_expires.replace(tzinfo=timezone.utc)
    return AuthorizationCode(
        code=row.code,
        client_id=row.client_id,
        redirect_uri=row.redirect_uri,
        subject=row.subject,
        session_id=row.session_id or "",
        subject_material=row.subject_material or "",
        scopes=frozenset(Scope(value) for value in row.scopes),
        code_challenge=row.code_challenge,
        code_challenge_method=row.code_challenge_method,
        nonce=row.nonce,
        auth_time=row.auth_time or 0,
        acr=row.acr or "",
        claims=row.claims or "",
        openid2_realm=row.openid2_realm or "",
        expires_at=expires_at,
        is_consumed=row.is_consumed,
        access_token_hash=row.access_token_hash or "",
        access_token_expires_at=access_expires,
        refresh_token_hash=row.refresh_token_hash or "",
        dpop_jkt=row.dpop_jkt or "",
        resource_uris=tuple(row.resource_uris or ()),
        pre_authorized=bool(row.pre_authorized),
        tx_code_hash=row.tx_code_hash or "",
        authorization_details=row.authorization_details or "",
    )
