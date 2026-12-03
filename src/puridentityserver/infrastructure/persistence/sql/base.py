"""Fondations communes aux repositories SQL (SQLAlchemy 2.0 asynchrone)."""

from __future__ import annotations

from functools import partial
from typing import cast

import sqlalchemy as sa
from sqlalchemy import event, make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import ConnectionPoolEntry

_ASYNC_DIALECTS = {
    "sqlite": "aiosqlite",
    "postgresql": "asyncpg",
    "mysql": "aiomysql",
}

DEFAULT_LOCK_WAIT_TIMEOUT_MS = 30_000
"""Attente maximale sur un verrou avant échec, en millisecondes (défaut)."""


class PersistenceBase(DeclarativeBase):
    """Base déclarative partagée par toutes les tables de persistance SQL."""


def async_dsn(dsn: str) -> str:
    """Adapte un DSN SQLAlchemy synchrone vers son dialecte asynchrone."""
    url = make_url(dsn)
    driver = _ASYNC_DIALECTS.get(url.get_backend_name())
    if driver is not None and url.drivername == url.get_backend_name():
        async_url = url.set(drivername=f"{url.get_backend_name()}+{driver}")
        return async_url.render_as_string(hide_password=False)
    return dsn


def create_engine(
    dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS
) -> AsyncEngine:
    """Crée le moteur asynchrone en bornant l'attente sur verrou du dialecte.

    Sans réglage, SQLite renvoie ``database is locked`` (HTTP 500) dès la
    première contention d'écriture et PostgreSQL attend un verrou
    indéfiniment. Le réglage est appliqué à chaque connexion (voir
    ``_lock_wait_statement``) ; SQLite reçoit en plus le mode WAL, qui
    autorise les lectures pendant une écriture. Les dialectes inconnus sont
    laissés tels quels.
    """
    engine = create_async_engine(async_dsn(dsn))
    statement = _lock_wait_statement(engine.dialect.name, lock_wait_timeout_ms)
    if statement is not None:
        event.listen(
            engine.sync_engine,
            "connect",
            partial(_configure_connection, dialect=engine.dialect.name, statement=statement),
        )
    return engine


def _lock_wait_statement(dialect: str, lock_wait_timeout_ms: int) -> str | None:
    """Requête d'attente sur verrou propre au dialecte, ou ``None`` si inconnu."""
    if dialect == "sqlite":
        return f"PRAGMA busy_timeout={lock_wait_timeout_ms}"
    if dialect == "postgresql":
        return f"SET lock_timeout = '{lock_wait_timeout_ms}ms'"
    if dialect == "mysql":
        seconds = max(1, lock_wait_timeout_ms // 1000)
        return f"SET SESSION innodb_lock_wait_timeout = {seconds}"
    return None


def _configure_connection(
    dbapi_connection: DBAPIConnection,
    _connection_record: ConnectionPoolEntry,
    *,
    dialect: str,
    statement: str,
) -> None:
    """Applique la configuration d'ouverture de connexion du dialecte."""
    cursor = dbapi_connection.cursor()
    try:
        if dialect == "sqlite":
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute(statement)
    finally:
        cursor.close()


def migrate_add_missing_columns(connection: sa.Connection, model: type[PersistenceBase]) -> None:
    """Ajoute les colonnes du modèle absentes de la table existante (migration légère).

    ``create_all(checkfirst=True)`` ne modifie jamais une table présente : une base
    créée avec un schéma antérieur provoquerait un ``OperationalError: no such
    column`` à la lecture. On complète l'écart via ``ALTER TABLE ADD COLUMN``,
    sans toucher aux données.
    """
    table = cast(sa.Table, model.__table__)
    existing = {column["name"] for column in sa.inspect(connection).get_columns(table.name)}
    for column in table.columns:
        if column.name in existing:
            continue
        column_type = column.type.compile(dialect=connection.dialect)
        default = _column_default_for_migration(column)
        default_clause = f" DEFAULT {default}" if default else ""
        null_clause = " NOT NULL" if column.nullable is False else ""
        add_column_sql = (
            f"ALTER TABLE {table.name} ADD COLUMN {column.name} "
            f"{column_type}{null_clause}{default_clause}"
        )
        connection.exec_driver_sql(add_column_sql)


def _column_default_for_migration(column: sa.Column[object]) -> str:
    """Littéral SQL du défaut d'une colonne ajoutée par ``ALTER TABLE``.

    Priorité au défaut Python (booléen, entier, chaîne) ; un défaut Python
    appelable (ex. ``list``) n'est pas rendable en DDL : on bascule alors sur
    le ``server_default``, dont une clause SQL (ex. ``'[]'`` pour une colonne
    JSON) est reprise telle quelle.
    """
    default = getattr(column.default, "arg", None) if column.default is not None else None
    if default is not None and not callable(default):
        return _sql_literal(default)
    server = (
        getattr(column.server_default, "arg", None) if column.server_default is not None else None
    )
    if isinstance(server, sa.sql.elements.TextClause):
        return server.text
    return ""


def _sql_literal(value: object) -> str:
    """Rend un littéral SQL portable (booléens, entiers, chaînes)."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    return str(value)
