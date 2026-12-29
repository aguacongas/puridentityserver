"""Repository clients SQL — registre partagé (multi-instance / reprise).

Implémentation asynchrone bâtie sur SQLAlchemy 2.0, compatible SQLite,
PostgreSQL et MySQL (dialecte dérivé du DSN fourni).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Mapped, mapped_column

from puridentityserver.domain.authorization import (
    Client,
    ClientType,
    Scope,
    SubjectType,
    TokenEndpointAuthMethod,
)
from puridentityserver.domain.claim_mapping import ClaimMapping
from puridentityserver.domain.ssf import SseTransmitter, parse_sse_transmitter

from .base import (
    DEFAULT_LOCK_WAIT_TIMEOUT_MS,
    PersistenceBase,
    create_engine,
    migrate_add_missing_columns,
)


class ClientRow(PersistenceBase):
    """Table enregistrant les clients OAuth/OIDC du serveur."""

    __tablename__ = "clients"

    client_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    redirect_uris: Mapped[list[str]] = mapped_column(JSON)
    post_logout_redirect_uris: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    web_origins: Mapped[list[str]] = mapped_column(JSON, default=list, server_default=text("'[]'"))
    scopes: Mapped[list[str]] = mapped_column(JSON)
    #: Grants enregistrés du client (issue #344) : JSON liste de chaînes.
    #: Défaut serveur RFC 7591 — les lignes migrées par
    #: ``migrate_add_missing_columns`` ne conservent que
    #: ``authorization_code`` (les grants non déclarés ne pouvant plus
    #: s'échanger, un client dynamique antérieur re-seme ses grants par
    #: une registration RFC 7592).
    grant_types: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("""'["authorization_code"]'""")
    )
    client_type: Mapped[str] = mapped_column(String(16))
    client_secret_hash: Mapped[str] = mapped_column(String(64), default="")
    client_secret_ciphertext: Mapped[str] = mapped_column(
        Text, default="", server_default=text("''")
    )
    token_endpoint_auth_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    jwks_uri: Mapped[str] = mapped_column(String(512), default="", server_default=text("''"))
    jwks: Mapped[list[dict[str, object]]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    tls_client_auth_subject_dn: Mapped[str] = mapped_column(
        String(1024), default="", server_default=text("''")
    )
    tls_client_certificate_hash: Mapped[str] = mapped_column(
        String(64), default="", server_default=text("''")
    )
    tls_client_certificate_bound_access_tokens: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("0")
    )
    id_token_signed_response_alg: Mapped[str] = mapped_column(
        String(32), default="", server_default=text("''")
    )
    userinfo_signed_response_alg: Mapped[str] = mapped_column(
        String(32), default="", server_default=text("''")
    )
    authorization_signed_response_alg: Mapped[str] = mapped_column(
        String(32), default="", server_default=text("''")
    )
    id_token_encrypted_response_alg: Mapped[str] = mapped_column(
        String(32), default="", server_default=text("''")
    )
    id_token_encrypted_response_enc: Mapped[str] = mapped_column(
        String(32), default="", server_default=text("''")
    )
    frontchannel_logout_uri: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    frontchannel_logout_session_required: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("0")
    )
    backchannel_logout_uri: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    backchannel_logout_session_required: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("0")
    )
    backchannel_token_delivery_mode: Mapped[str] = mapped_column(
        String(16), default="", server_default=text("''")
    )
    backchannel_client_notification_endpoint: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    backchannel_authentication_request_signing_alg: Mapped[str] = mapped_column(
        String(16), default="", server_default=text("''")
    )
    binding_message_max_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    registration_access_token_hash: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    session_lifetime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    access_token_lifetime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    authorization_code_lifetime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    refresh_token_lifetime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    device_code_lifetime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    device_code_interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    par_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    pkce_required: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("1"))
    require_consent: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    require_mfa: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    #: Valeurs ACR par défaut du client (issue #374) : JSON liste de
    #: chaînes, ordre de préférence conservé ; ``[]`` = aucun défaut.
    default_acr_values: Mapped[list[str]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )
    require_dpop: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    fapi_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    fapi2_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    subject_type: Mapped[str] = mapped_column(
        String(16), default="public", server_default=text("'public'")
    )
    sector_identifier_uri: Mapped[str] = mapped_column(
        String(512), default="", server_default=text("''")
    )
    #: Transmitter de confiance déclaré par le client (issue #327) :
    #: ``{issuer, events}`` ou ``{}`` — colonne auto-migrée à
    #: l'initialisation (`migrate_add_missing_columns`).
    sse_transmitter: Mapped[dict[str, object]] = mapped_column(
        JSON, default=dict, server_default=text("'{}'")
    )
    #: Providers externes autorisés pour ce client (issue #391) : liste JSON
    #: de noms, ``NULL`` = tous les providers actifs (défaut historique).
    external_providers: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    local_login_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=text("1")
    )
    #: Projection du profil vers la délivrance (issue #425) : liste JSON de
    #: règles ``{source, target, transform, has_value, value}`` (auto-migrée).
    claim_mappings: Mapped[list[dict[str, object]]] = mapped_column(
        JSON, default=list, server_default=text("'[]'")
    )


class SQLClientRepository:
    """Persiste les clients dans une table relationnelle partagée.

    Grâce au stockage centralisé, plusieurs instances du serveur voient
    les mêmes clients (load balancing) et le registre survit aux
    redémarrages.
    """

    def __init__(self, dsn: str, lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS) -> None:
        """Prépare le moteur asynchrone pour le DSN fourni."""
        self._engine: AsyncEngine = create_engine(dsn, lock_wait_timeout_ms)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    async def initialise(self) -> None:
        """Crée la table ``clients`` si elle n'existe pas encore puis migre le schéma."""
        async with self._engine.begin() as connection:
            await connection.run_sync(PersistenceBase.metadata.create_all)
            await connection.run_sync(lambda sync: migrate_add_missing_columns(sync, ClientRow))

    async def close(self) -> None:
        """Ferme proprement le moteur (libère les connexions)."""
        await self._engine.dispose()

    async def save(self, client: Client) -> None:
        """Insère ou remplace le client identifié par ``client_id``."""
        async with self._session_factory() as session:
            await session.merge(_to_row(client))
            await session.commit()

    async def find_by_id(self, client_id: str) -> Client | None:
        """Retourne le client identifié par ``client_id``, ou ``None``."""
        async with self._session_factory() as session:
            row = await session.get(ClientRow, client_id)
        return _from_row(row) if row is not None else None

    async def find_all(self) -> list[Client]:
        """Retourne tous les clients enregistrés."""
        async with self._session_factory() as session:
            rows = (await session.execute(select(ClientRow))).scalars().all()
        return [_from_row(row) for row in rows]

    async def delete(self, client_id: str) -> None:
        """Supprime le client identifié par ``client_id`` (idempotent)."""
        async with self._session_factory() as session:
            row = await session.get(ClientRow, client_id)
            if row is None:
                return
            await session.delete(row)
            await session.commit()

    async def is_cors_origin_allowed(self, origin: str) -> bool:
        """Vrai si un client actif autorise cette origine en CORS."""
        async with self._session_factory() as session:
            rows = (await session.execute(select(ClientRow))).scalars().all()
        return any(row.is_active and origin in _cors_origins(row) for row in rows)


def _to_row(client: Client) -> ClientRow:
    """Convertit un Client domaine en ligne de persistance."""
    return ClientRow(
        client_id=client.client_id,
        redirect_uris=sorted(client.redirect_uris),
        post_logout_redirect_uris=sorted(client.post_logout_redirect_uris),
        web_origins=sorted(client.web_origins),
        scopes=sorted(scope.value for scope in client.scopes),
        grant_types=sorted(client.grant_types),
        client_type=client.client_type.value,
        client_secret_hash=client.client_secret_hash,
        client_secret_ciphertext=client.client_secret_ciphertext,
        token_endpoint_auth_method=(
            client.token_endpoint_auth_method.value
            if client.token_endpoint_auth_method is not None
            else None
        ),
        jwks_uri=client.jwks_uri,
        jwks=list(client.jwks),
        tls_client_auth_subject_dn=client.tls_client_auth_subject_dn,
        tls_client_certificate_hash=client.tls_client_certificate_hash,
        tls_client_certificate_bound_access_tokens=client.tls_client_certificate_bound_access_tokens,
        id_token_signed_response_alg=client.id_token_signed_response_alg,
        userinfo_signed_response_alg=client.userinfo_signed_response_alg,
        authorization_signed_response_alg=client.authorization_signed_response_alg,
        id_token_encrypted_response_alg=client.id_token_encrypted_response_alg,
        id_token_encrypted_response_enc=client.id_token_encrypted_response_enc,
        frontchannel_logout_uri=client.frontchannel_logout_uri,
        frontchannel_logout_session_required=client.frontchannel_logout_session_required,
        backchannel_logout_uri=client.backchannel_logout_uri,
        backchannel_logout_session_required=client.backchannel_logout_session_required,
        backchannel_token_delivery_mode=client.backchannel_token_delivery_mode,
        backchannel_client_notification_endpoint=client.backchannel_client_notification_endpoint,
        backchannel_authentication_request_signing_alg=(
            client.backchannel_authentication_request_signing_alg
        ),
        binding_message_max_length=client.binding_message_max_length,
        registration_access_token_hash=client.registration_access_token_hash,
        created_at=client.created_at,
        is_active=client.is_active,
        session_lifetime_seconds=client.session_lifetime_seconds,
        access_token_lifetime_seconds=client.access_token_lifetime_seconds,
        authorization_code_lifetime_seconds=client.authorization_code_lifetime_seconds,
        refresh_token_lifetime_seconds=client.refresh_token_lifetime_seconds,
        device_code_lifetime_seconds=client.device_code_lifetime_seconds,
        device_code_interval_seconds=client.device_code_interval_seconds,
        par_required=client.par_required,
        pkce_required=client.pkce_required,
        require_consent=client.require_consent,
        require_mfa=client.require_mfa,
        default_acr_values=list(client.default_acr_values),
        require_dpop=client.require_dpop,
        fapi_enabled=client.fapi_enabled,
        fapi2_enabled=client.fapi2_enabled,
        subject_type=client.subject_type.value,
        sector_identifier_uri=client.sector_identifier_uri,
        sse_transmitter=_sse_to_row(client.sse_transmitter),
        external_providers=(
            list(client.external_providers) if client.external_providers is not None else None
        ),
        local_login_enabled=client.local_login_enabled,
        claim_mappings=[_mapping_to_row(m) for m in client.claim_mappings],
    )


def _mapping_to_row(mapping: ClaimMapping) -> dict[str, object]:
    """Sérialise une règle de mapping (constante portée par ``value``)."""
    return {
        "source": mapping.source,
        "target": mapping.target,
        "transform": mapping.transform,
        "has_value": mapping.has_value,
        "value": mapping.value,
    }


def _mapping_from_row(raw: object) -> ClaimMapping:
    """Reconstruit une règle de mapping depuis son JSON persisté."""
    if not isinstance(raw, dict):
        return ClaimMapping()
    return ClaimMapping(
        source=str(raw.get("source") or ""),
        target=str(raw.get("target") or ""),
        transform=str(raw.get("transform") or ""),
        has_value=bool(raw.get("has_value")),
        value=raw.get("value"),
    )


def _sse_to_row(transmitter: SseTransmitter) -> dict[str, object]:
    """Serialise le transmitter de confiance d'une ligne (vide si non déclaré)."""
    if not transmitter.is_configured:
        return {}
    return {"issuer": transmitter.issuer, "events": list(transmitter.events)}


def _sse_from_row(raw: object) -> SseTransmitter:
    """Reconstruit le transmitter de confiance persisté (``{}`` = non déclaré)."""
    if not isinstance(raw, dict) or not raw.get("issuer"):
        return SseTransmitter()
    return parse_sse_transmitter(raw)


def _cors_origins(row: ClientRow) -> frozenset[str]:
    """Origines CORS d'une ligne persistée (``redirect_uris`` + ``web_origins``).

    Délègue au domaine la normalisation (ports par défaut élidés,
    origines déduites des ``redirect_uris`` complétées des
    ``web_origins`` déclarées).
    """
    client = Client(
        client_id=row.client_id,
        redirect_uris=frozenset(row.redirect_uris),
        web_origins=frozenset(row.web_origins or ()),
    )
    return client.cors_allowed_origins()


def _text(value: str | None) -> str:
    """Texte optionnel d'une colonne (``None`` → ``""``)."""
    return value or ""


def _utc(value: datetime) -> datetime:
    """Horodatage naïf interprété en UTC (colonnes SQLite sans fuseau)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _auth_method(value: str | None) -> TokenEndpointAuthMethod | None:
    """Méthode d'authentification de domaine, ``None`` si colonne vide."""
    return TokenEndpointAuthMethod(value) if value else None


def _subject_type(value: str | None) -> SubjectType:
    """Type de subject identifier de domaine, ``public`` si colonne vide.

    Les lignes antérieures au support des subject types sont migrées avec
    la valeur par défaut ``public`` : leur ``sub`` émise reste identique.
    """
    return SubjectType(value) if value else SubjectType.PUBLIC


def _from_row(row: ClientRow) -> Client:
    """Reconstruit un Client domaine depuis une ligne persistée."""
    return Client(
        client_id=row.client_id,
        redirect_uris=frozenset(row.redirect_uris),
        post_logout_redirect_uris=frozenset(row.post_logout_redirect_uris or ()),
        web_origins=frozenset(row.web_origins or ()),
        scopes=frozenset(Scope(value) for value in row.scopes),
        grant_types=frozenset(row.grant_types or ()),
        client_type=ClientType(row.client_type),
        client_secret_hash=row.client_secret_hash,
        client_secret_ciphertext=_text(row.client_secret_ciphertext),
        token_endpoint_auth_method=_auth_method(row.token_endpoint_auth_method),
        jwks_uri=_text(row.jwks_uri),
        jwks=tuple(dict(key) for key in (row.jwks or ())),
        tls_client_auth_subject_dn=_text(row.tls_client_auth_subject_dn),
        tls_client_certificate_hash=_text(row.tls_client_certificate_hash),
        tls_client_certificate_bound_access_tokens=row.tls_client_certificate_bound_access_tokens,
        id_token_signed_response_alg=_text(row.id_token_signed_response_alg),
        userinfo_signed_response_alg=_text(row.userinfo_signed_response_alg),
        authorization_signed_response_alg=_text(row.authorization_signed_response_alg),
        id_token_encrypted_response_alg=_text(row.id_token_encrypted_response_alg),
        id_token_encrypted_response_enc=_text(row.id_token_encrypted_response_enc),
        frontchannel_logout_uri=_text(row.frontchannel_logout_uri),
        frontchannel_logout_session_required=row.frontchannel_logout_session_required,
        backchannel_logout_uri=_text(row.backchannel_logout_uri),
        backchannel_logout_session_required=row.backchannel_logout_session_required,
        backchannel_token_delivery_mode=_text(row.backchannel_token_delivery_mode),
        backchannel_client_notification_endpoint=_text(
            row.backchannel_client_notification_endpoint
        ),
        backchannel_authentication_request_signing_alg=_text(
            row.backchannel_authentication_request_signing_alg
        ),
        binding_message_max_length=row.binding_message_max_length,
        registration_access_token_hash=_text(row.registration_access_token_hash),
        created_at=_utc(row.created_at),
        is_active=row.is_active,
        session_lifetime_seconds=row.session_lifetime_seconds,
        access_token_lifetime_seconds=row.access_token_lifetime_seconds,
        authorization_code_lifetime_seconds=row.authorization_code_lifetime_seconds,
        refresh_token_lifetime_seconds=row.refresh_token_lifetime_seconds,
        device_code_lifetime_seconds=row.device_code_lifetime_seconds,
        device_code_interval_seconds=row.device_code_interval_seconds,
        par_required=row.par_required,
        pkce_required=row.pkce_required,
        require_consent=row.require_consent,
        require_mfa=row.require_mfa,
        default_acr_values=tuple(row.default_acr_values or ()),
        require_dpop=row.require_dpop,
        fapi_enabled=row.fapi_enabled,
        fapi2_enabled=row.fapi2_enabled,
        subject_type=_subject_type(row.subject_type),
        sector_identifier_uri=_text(row.sector_identifier_uri),
        sse_transmitter=_sse_from_row(row.sse_transmitter),
        external_providers=(
            tuple(row.external_providers) if row.external_providers is not None else None
        ),
        local_login_enabled=(
            bool(row.local_login_enabled) if row.local_login_enabled is not None else True
        ),
        claim_mappings=tuple(_mapping_from_row(item) for item in (row.claim_mappings or ())),
    )
