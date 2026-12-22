"""Repository des langues administrées SQL — registre partagé (issue #382).

Implémentation asynchrone bâtie sur SQLAlchemy 2.0, compatible SQLite,
PostgreSQL et MySQL (dialecte dérivé du DSN fourni). Le contenu ``.po``
est stocké tel quel (octets sources) : c'est la seule source de vérité,
les serveurs protocole compilent en mémoire à la demande.
"""

from __future__ import annotations

from sqlalchemy import Integer, LargeBinary, String, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.language import LanguageCatalog

from .base import (
    DEFAULT_LOCK_WAIT_TIMEOUT_MS,
    PersistenceBase,
    create_engine,
    migrate_add_missing_columns,
)


class LanguageRow(PersistenceBase):
    """Table enregistrant les catalogues de langues administrées."""

    __tablename__ = "language_catalogs"

    code: Mapped[str] = mapped_column(String(35), primary_key=True)
    po_content: Mapped[bytes] = mapped_column(LargeBinary, default=b"", server_default=text("''"))
    version: Mapped[int] = mapped_column(Integer, default=1, server_default=text("1"))
    created_at: Mapped[str] = mapped_column(String(64), default="", server_default=text("''"))
    updated_at: Mapped[str] = mapped_column(String(64), default="", server_default=text("''"))


class SQLLanguageRepository:
    """Persiste les catalogues administrés dans une table relationnelle partagée.

    Grâce au stockage centralisé, une langue ajoutée par le serveur
    d'administration est vue immédiatement par le protocole en
    déploiement séparé (magasin commun, aucun disque partagé requis).
    """

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    async def initialise(self) -> None:
        """Crée la table ``language_catalogs`` si nécessaire puis migre le schéma."""
        async with self._engine.begin() as connection:
            await connection.run_sync(PersistenceBase.metadata.create_all)
            await connection.run_sync(lambda sync: migrate_add_missing_columns(sync, LanguageRow))

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, catalog: LanguageCatalog) -> None:
        """Insère ou remplace le catalogue identifié par ``code`` (atomique)."""
        async with self._session_factory() as session:
            await session.merge(_to_row(catalog))
            await session.commit()

    async def find_by_code(self, code: str) -> LanguageCatalog | None:
        """Retourne le catalogue identifié par ``code``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(LanguageRow, code)
        return _from_row(row) if row is not None else None

    async def find_all(self) -> list[LanguageCatalog]:
        """Retourne tous les catalogues administrés."""
        async with self._session_factory() as session:
            rows = (await session.execute(select(LanguageRow))).scalars().all()
        return [_from_row(row) for row in rows]

    async def delete(self, code: str) -> None:
        """Supprime le catalogue identifié par ``code`` (idempotent)."""
        async with self._session_factory() as session:
            row = await session.get(LanguageRow, code)
            if row is not None:
                await session.delete(row)
                await session.commit()


def _to_row(catalog: LanguageCatalog) -> LanguageRow:
    """Convertit un catalogue domaine en ligne de persistance."""
    return LanguageRow(
        code=catalog.code,
        po_content=catalog.po_content,
        version=catalog.version,
        created_at=catalog.created_at,
        updated_at=catalog.updated_at,
    )


def _from_row(row: LanguageRow) -> LanguageCatalog:
    """Reconstruit un catalogue domaine depuis une ligne persistée."""
    return LanguageCatalog(
        code=row.code,
        po_content=bytes(row.po_content or b""),
        version=int(row.version or 1),
        created_at=row.created_at or "",
        updated_at=row.updated_at or "",
    )
