"""Repository SQL des streams Shared Signals — persistance partagée.

Les streams survivent aux redémarrages et sont visibles de toutes les
instances du cluster : la file de SET en attente est sérialisée en JSON
au sein de la ligne du stream (RFC 8936 §2.4).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, cast

from sqlalchemy import CursorResult, String, delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.ssf import (
    SsfDelivery,
    SsfPendingSet,
    SsfStream,
    events_delivered,
)

from .base import PersistenceBase, create_engine, migrate_add_missing_columns

_TABLE_NAME = "ssf_stream"


def _utcnow() -> datetime:
    """Horodatage UTC courant pour la colonne ``created_at``."""
    return datetime.now(timezone.utc)


class SsfStreamRow(PersistenceBase):
    """Table des streams de signaux (une ligne par stream)."""

    __tablename__ = _TABLE_NAME

    stream_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    issuer: Mapped[str] = mapped_column(String(512))
    audience: Mapped[str] = mapped_column(String(512))
    description: Mapped[str] = mapped_column(String(512), default="")
    status: Mapped[str] = mapped_column(String(32), default="enabled")
    delivery_method: Mapped[str] = mapped_column(String(64))
    delivery_endpoint_url: Mapped[str] = mapped_column(String(1024), default="")
    delivery_authorization_header: Mapped[str] = mapped_column(String(1024), default="")
    events_requested_json: Mapped[str] = mapped_column(String(4096), default="[]")
    pending_sets_json: Mapped[str] = mapped_column(String(65536), default="[]")
    created_at: Mapped[datetime] = mapped_column(default=_utcnow)


class SQLSsfStreamRepository:
    """Implémentation SQL du port ``SsfStreamRepository`` (motif denylist)."""

    def __init__(self, dsn: str, lock_wait_timeout_ms: int) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    async def initialise(self) -> None:
        """Crée la table ``ssf_stream`` si nécessaire puis migre le schéma."""
        async with self._engine.begin() as connection:
            await connection.run_sync(PersistenceBase.metadata.create_all)
            await connection.run_sync(lambda sync: migrate_add_missing_columns(sync, SsfStreamRow))

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, stream: SsfStream) -> None:
        """Insère ou remplace le stream identifié par ``stream_id``."""
        async with self._session_factory() as session:
            await session.merge(_to_row(stream))
            await session.commit()

    async def get(self, stream_id: str) -> SsfStream | None:
        """Charge un stream par sa clé primaire, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(SsfStreamRow, stream_id)
            return _from_row(row) if row is not None else None

    async def list_all(self) -> list[SsfStream]:
        """Charge tous les streams, triés par identifiant."""
        async with self._session_factory() as session:
            result = await session.execute(select(SsfStreamRow).order_by(SsfStreamRow.stream_id))
            return [_from_row(row) for row in result.scalars().all()]

    async def delete(self, stream_id: str) -> bool:
        """Supprime le stream ; ``True`` s'il existait (OIDSSF-8.1.1.5)."""
        async with self._session_factory() as session:
            result = await session.execute(
                delete(SsfStreamRow).where(SsfStreamRow.stream_id == stream_id)
            )
            await session.commit()
            return bool(cast(CursorResult[Any], result).rowcount)


def _to_row(stream: SsfStream) -> SsfStreamRow:
    """Projette un stream domaine sur sa ligne de persistance."""
    return SsfStreamRow(
        stream_id=stream.stream_id,
        issuer=stream.issuer,
        audience=stream.audience,
        description=stream.description,
        status=stream.status,
        delivery_method=stream.delivery.method,
        delivery_endpoint_url=stream.delivery.endpoint_url,
        delivery_authorization_header=stream.delivery.authorization_header,
        events_requested_json=json.dumps(list(stream.events_requested)),
        pending_sets_json=json.dumps([_dump_set(item) for item in stream.pending_sets]),
        created_at=datetime.now(timezone.utc),
    )


def _from_row(row: SsfStreamRow) -> SsfStream:
    """Reconstruit le domaine depuis une ligne de persistance."""
    requested = tuple(cast(list[str], json.loads(row.events_requested_json)))
    return SsfStream(
        stream_id=row.stream_id,
        issuer=row.issuer,
        audience=row.audience,
        delivery=SsfDelivery(
            method=row.delivery_method,
            endpoint_url=row.delivery_endpoint_url,
            authorization_header=row.delivery_authorization_header,
        ),
        events_requested=requested,
        events_delivered=events_delivered(requested),
        description=row.description,
        status=row.status,
        pending_sets=_loads_sets(row.pending_sets_json),
    )


def _dump_set(item: SsfPendingSet) -> dict[str, object]:
    """Projette un SET en attente sur son dict JSON."""
    return {
        "jti": item.jti,
        "token": item.token,
        "event_type": item.event_type,
        "issued_at": item.issued_at,
    }


def _loads_sets(raw: str) -> list[SsfPendingSet]:
    """Reconstruit la file de SET depuis son JSON persisté."""
    data: Any = json.loads(raw) if raw else []
    if not isinstance(data, list):
        return []
    return [
        SsfPendingSet(
            jti=str(item.get("jti", "")),
            token=str(item.get("token", "")),
            event_type=str(item.get("event_type", "")),
            issued_at=int(item.get("issued_at", 0)),
        )
        for item in data
        if isinstance(item, dict)
    ]
