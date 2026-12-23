"""Repository SQL des credentials MFA — persistance partagée.

Les enrollments survivent aux redémarrages et sont visibles de toutes
les instances du cluster. Les secrets sont chiffrés par l'appelant avant
d'atteindre cette couche ; les empreintes des codes de secours sont
persistées en JSON au sein de la ligne (liste de chaînes).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import String
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.mfa import MfaCredential

from .base import PersistenceBase, create_engine, migrate_add_missing_columns

_TABLE_NAME = "mfa_credential"


class MfaCredentialRow(PersistenceBase):
    """Table des enrollments MFA (une ligne par utilisateur)."""

    __tablename__ = _TABLE_NAME

    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    totp_secret_ciphertext: Mapped[str] = mapped_column(String(4096), default="")
    pending_secret_ciphertext: Mapped[str] = mapped_column(String(4096), default="")
    backup_code_hashes_json: Mapped[str] = mapped_column(String(8192), default="[]")
    last_totp_step: Mapped[int] = mapped_column(default=-1)


class SQLMfaRepository:
    """Implémentation SQL du port ``MfaRepository``."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    async def initialise(self) -> None:
        """Crée la table ``mfa_credential`` si nécessaire puis migre le schéma."""
        async with self._engine.begin() as connection:
            await connection.run_sync(PersistenceBase.metadata.create_all)
            await connection.run_sync(
                lambda sync: migrate_add_missing_columns(sync, MfaCredentialRow)
            )

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def get(self, user_id: str) -> MfaCredential | None:
        """Charge le credential par sa clé primaire, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(MfaCredentialRow, user_id)
            return _from_row(row) if row is not None else None

    async def save(self, credential: MfaCredential) -> None:
        """Insère ou remplace le credential identifié par ``user_id``."""
        async with self._session_factory() as session:
            await session.merge(_to_row(credential))
            await session.commit()

    async def delete(self, user_id: str) -> None:
        """Révoque l'enrollment de ``user_id`` (idempotent si absent)."""
        async with self._session_factory() as session:
            row = await session.get(MfaCredentialRow, user_id)
            if row is not None:
                await session.delete(row)
                await session.commit()


def _to_row(credential: MfaCredential) -> MfaCredentialRow:
    """Projette un credential domaine sur sa ligne de persistance."""
    return MfaCredentialRow(
        user_id=credential.user_id,
        totp_secret_ciphertext=credential.totp_secret_ciphertext,
        pending_secret_ciphertext=credential.pending_secret_ciphertext,
        backup_code_hashes_json=json.dumps(list(credential.backup_code_hashes)),
        last_totp_step=credential.last_totp_step,
    )


def _from_row(row: MfaCredentialRow) -> MfaCredential:
    """Reconstruit le domaine depuis une ligne de persistance."""
    data: Any = json.loads(row.backup_code_hashes_json) if row.backup_code_hashes_json else []
    hashes = tuple(item for item in data if isinstance(item, str)) if isinstance(data, list) else ()
    return MfaCredential(
        user_id=row.user_id,
        totp_secret_ciphertext=row.totp_secret_ciphertext,
        pending_secret_ciphertext=row.pending_secret_ciphertext,
        backup_code_hashes=hashes,
        last_totp_step=row.last_totp_step,
    )
