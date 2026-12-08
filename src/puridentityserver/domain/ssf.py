"""Entités du périmètre Shared Signals — rôles transmitter et receiver (SSF 1.0).

Modélise les streams de signaux de sécurité, les SET (Security Event
Token, RFC 8417) émis vers les receivers, la configuration de
transmitter de confiance consommée par le receiver et le contrat des
événements recevables : entités pures, sans dépendance vers FastAPI,
SQLAlchemy ou PyJWT. Les URI d'événements reprennent les constantes de
la suite de certification (CAEP 1.0, RISC 1.0, SSF 1.0) ; le domaine
décide quel événement est livré à quel stream, l'infrastructure se
charge de la signature et du transport.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit
from uuid import uuid4

# Méthodes de livraison (SSF 1.0 §6.1, RFC 8935 / RFC 8936).
DELIVERY_PUSH = "urn:ietf:rfc:8935"
DELIVERY_POLL = "urn:ietf:rfc:8936"
DELIVERY_METHODS = frozenset({DELIVERY_PUSH, DELIVERY_POLL})

# Types d'événements supportés par l'OP transmitter.
EVENT_VERIFICATION = "https://schemas.openid.net/secevent/ssf/event-type/verification"
EVENT_SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
EVENT_CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
EVENT_SESSIONS_REVOKED = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"
#: Événement RISC émis par un transmitter tiers : jamais publié dans
#: ``events_supported`` (le receiver local le consomme, issue #327).
EVENT_TOKENS_REVOKED = "https://schemas.openid.net/secevent/risc/event-type/tokens-revoked"

#: Events publiés au document de metadata (``events_supported``).
SUPPORTED_EVENTS: tuple[str, ...] = (
    EVENT_VERIFICATION,
    EVENT_SESSION_REVOKED,
    EVENT_CREDENTIAL_CHANGE,
    EVENT_SESSIONS_REVOKED,
)

#: Événements qu'un receiver local sait traiter (RISC 1.0, CAEP 1.0) :
#: ils déclenchent la révocation du sujet concerné. ``credential-change``
#: et ``verification`` en sont exclus (aucun effet local attendu).
RECEIVABLE_EVENTS: tuple[str, ...] = (
    EVENT_SESSION_REVOKED,
    EVENT_SESSIONS_REVOKED,
    EVENT_TOKENS_REVOKED,
)

#: Statuts admis d'un stream (SSF 1.0 §8.1.2).
STREAM_ENABLED = "enabled"
STREAM_STATUSES = frozenset({STREAM_ENABLED, "paused", "disabled"})

#: Media type d'un SET (RFC 8417 §2.3) et ``typ`` JWS associé.
SET_CONTENT_TYPE = "application/secevent+jwt"
SET_TYP = "secevent+jwt"


#: Scopes d'accès à l'API transmitter (CAEPIOP-2.7.3).
SCOPE_SSF_READ = "ssf.read"
SCOPE_SSF_MANAGE = "ssf.manage"


@dataclass(frozen=True, slots=True)
class SseTransmitter:
    """Transmitter de confiance déclaré par un client (issue #327, §5).

    ``issuer`` accepte l'issuer du transmitter **ou** l'URL complète de
    son document de metadata ``/.well-known/ssf-configuration`` ;
    ``events`` liste les événements souscrits. Une liste vide vaut
    ``RECEIVABLE_EVENTS`` entiers : configurer l'issuer seul suffit à
    s'abonner à tous les événements localement traitables.
    """

    issuer: str = ""
    events: tuple[str, ...] = ()

    @property
    def is_configured(self) -> bool:
        """Indique qu'un transmitter de confiance est déclaré."""
        return bool(self.issuer)

    @property
    def subscribed_events(self) -> frozenset[str]:
        """Événements effectivement souscrits (défaut : tous les recevables)."""
        return frozenset(self.events) if self.events else frozenset(RECEIVABLE_EVENTS)

    @property
    def metadata_url(self) -> str:
        """URL du document de metadata SSF du transmitter (issue #327).

        ``issuer`` peut être l'issuer lui-même (on y append le chemin
        well-known) ou l'URL du document (reprise telle quelle).
        """
        base = self.issuer.rstrip("/")
        if base.endswith("/.well-known/ssf-configuration"):
            return base
        return f"{base}/.well-known/ssf-configuration"


#: Clés admises dans une déclaration ``sse_transmitter`` sous forme de table.
SSE_TRANSMITTER_KEYS = frozenset({"issuer", "events"})


def parse_sse_transmitter(raw: object) -> SseTransmitter:
    """Interprète la valeur d'un champ ``sse_transmitter`` (issue #327).

    ``raw`` est ``None`` (absent), une chaîne (issuer ou URL de metadata
    SSF) ou une table ``{issuer, events}``. Toute valeur incohérente —
    clé inconnue, type erroné, issuer sans schéma http(s), fragment —
    lève ``ValueError`` : le seed TOML échoue au démarrage et la DCR y
    répond ``invalid_client_metadata``.
    """
    if raw is None:
        return SseTransmitter()
    if isinstance(raw, str):
        return SseTransmitter(issuer=_sse_transmitter_issuer(raw))
    if not isinstance(raw, dict):
        raise ValueError("sse_transmitter doit être une chaîne (issuer) ou une table")
    unknown = set(raw) - SSE_TRANSMITTER_KEYS
    if unknown:
        raise ValueError(
            f"sse_transmitter contient des clés inconnues : {', '.join(sorted(unknown))}"
        )
    events = raw.get("events", ())
    if not isinstance(events, (list, tuple)):
        raise ValueError("sse_transmitter.events doit être un tableau d'URI d'événements")
    return SseTransmitter(
        issuer=_sse_transmitter_issuer(str(raw.get("issuer", ""))),
        events=tuple(str(event) for event in events),
    )


def _sse_transmitter_issuer(value: str) -> str:
    """Valide l'issuer/URL du transmitter : absolu http(s), sans fragment."""
    if not value:
        raise ValueError("sse_transmitter.issuer est requis")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("sse_transmitter.issuer doit être une URI http(s) absolue")
    if parts.fragment:
        raise ValueError("sse_transmitter.issuer ne doit pas porter de fragment")
    return value


@dataclass(frozen=True, slots=True)
class SsfDelivery:
    """Configuration de livraison d'un stream (SSF 1.0 §6.1).

    ``endpoint_url`` est fourni par le receiver en push (recopié tel
    quel dans la réponse) et par le transmitter en poll (URL unique par
    stream). ``authorization_header`` porte la valeur exacte à présenter
    au endpoint push du receiver, le cas échéant.
    """

    method: str
    endpoint_url: str = ""
    authorization_header: str = ""


@dataclass(frozen=True, slots=True)
class SsfPendingSet:
    """SET en attente de récupération ou d'acquittement (RFC 8936 §2.4)."""

    jti: str
    token: str
    event_type: str
    issued_at: int


@dataclass(slots=True)
class SsfStream:
    """Configuration d'un stream de signaux (SSF 1.0 §8.1).

    ``events_delivered`` est l'intersection des événements supportés par
    l'OP et de ceux demandés par le receiver : c'est lui qui sert de
    contrat à la suite de certification (CAEPIOP-3). ``pending_sets``
    porte la file de SET non encore récupérés en poll.
    """

    stream_id: str
    issuer: str
    audience: str
    delivery: SsfDelivery
    events_requested: tuple[str, ...]
    events_delivered: frozenset[str]
    description: str = ""
    status: str = STREAM_ENABLED
    pending_sets: list[SsfPendingSet] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class SsfEvent:
    """Événement de sécurité à émettre vers tous les streams éligibles.

    ``event_type`` est l'URI CAEP/RISC/SSF, ``subject`` l'identifiant de
    l'utilisateur concerné (``sub_id`` du SET) et ``payload`` les claims
    propres à l'événement (``reason_admin``, ``change_type``…).
    """

    event_type: str
    subject: str
    payload: dict[str, object]
    reason_admin: str = ""


def events_delivered(
    requested: tuple[str, ...], supported: tuple[str, ...] = SUPPORTED_EVENTS
) -> frozenset[str]:
    """Calcule les événements livrables : supportés ∩ demandés, dans l'ordre.

    Les types d'événements inconnus (ex. type propriétaire de la suite)
    sont ignorés sans erreur : ils ne doivent apparaître ni dans
    ``events_delivered`` ni dans ``events_supported`` (OIDSSF-8.1.1).
    """
    supported_set = frozenset(supported)
    delivered = [event for event in dict.fromkeys(requested) if event in supported_set]
    return frozenset(delivered)


def new_stream_id() -> str:
    """Identifiant d'un stream (UUID v4 opaque, SSF 1.0 §8.1.1)."""
    return str(uuid4())


def new_jti() -> str:
    """Identifiant unique d'un SET (RFC 8417 §2.2, ``jti`` requis)."""
    return str(uuid4())


def opaque_subject(stream_id: str) -> dict[str, str]:
    """``sub_id`` d'un événement de vérification : ``opaque`` = stream (§8.1.4.1)."""
    return {"format": "opaque", "id": stream_id}


def iss_sub_subject(issuer: str, subject: str) -> dict[str, str]:
    """``sub_id`` d'un événement CAEP/RISC : format ``iss_sub`` (RFC 9493 §3).

    Le profil CAEP Interop n'admet que ``email`` ou ``iss_sub``
    (CAEPIOP-2.5) : ``iss_sub`` convient à tout sujet, y compris un
    ``client_id`` issu d'un token ``client_credentials``.
    """
    return {"format": "iss_sub", "iss": issuer, "sub": subject}


def event_body(event: SsfEvent) -> dict[str, object]:
    """Assemble le corps JSON de l'événement porté par ``event``.

    Les événements CAEP exigent ``reason_admin`` non vide
    (CAEPIOP-3.1/3.2) : il n'est émis que si ``reason_admin`` est
    renseigné. ``event_timestamp`` est laissé à 0 puis remplacé à la
    seconde courante par :func:`set_payload`.
    """
    if event.event_type == EVENT_SESSION_REVOKED:
        return _session_revoked_body(event)
    if event.event_type == EVENT_CREDENTIAL_CHANGE:
        return _credential_change_body(event)
    if event.event_type == EVENT_VERIFICATION:
        return dict(event.payload)
    return _default_body(event)


def _session_revoked_body(event: SsfEvent) -> dict[str, object]:
    """Corps CAEP ``session-revoked`` (CAEP 1.0 §3.1, CAEPIOP-3.1)."""
    payload: dict[str, object] = {"event_timestamp": 0, "initiating_entity": "admin"}
    if event.reason_admin:
        payload["reason_admin"] = {"en": event.reason_admin}
    payload.update(event.payload)
    return payload


def _credential_change_body(event: SsfEvent) -> dict[str, object]:
    """Corps CAEP ``credential-change`` (CAEP 1.0 §3.2, CAEPIOP-3.2).

    ``credential_type`` et ``change_type`` (ensemble fermé
    ``create``/``revoke``/``update``/``delete``) sont requis. La valeur
    retenue pour ``credential_type`` est ``x509`` : c'est la seule valeur
    standard couvrant une credential asymétrique côté transmitter
    (scénarios CAEP « certificate enrollment, renewal… ») — une valeur
    d'extension déclencherait l'avertissement
    ``OIDSSFWarnNonStandardCaepCredentialChangeValues`` de la suite de
    certification.
    """
    payload: dict[str, object] = {
        "event_timestamp": 0,
        "credential_type": "x509",
        "change_type": "create",
    }
    if event.reason_admin:
        payload["reason_admin"] = {"en": event.reason_admin}
    payload.update(event.payload)
    return payload


def _default_body(event: SsfEvent) -> dict[str, object]:
    """Corps des événements RISC et vérification (aucun champ imposé par la suite)."""
    payload: dict[str, object] = {"event_timestamp": 0}
    payload.update(event.payload)
    return payload


def set_payload(
    *,
    issuer: str,
    audience: str,
    subject_id: dict[str, str],
    event_type: str,
    event_body: dict[str, object],
    issued_at: int,
    jti: str,
) -> dict[str, object]:
    """Assemble le payload d'un SET (RFC 8417 §2.2).

    Les claims ``sub`` et ``exp`` sont **interdits** dans un SET
    (OIDSSF-4.1.2 / 4.1.7) ; ``aud`` reprend l'audience du stream,
    ``jti`` et ``iat`` sont requis, ``txn`` est émis (SHOULD).
    ``event_body`` est l'objet JSON unique du member ``events``, dont
    ``event_timestamp`` est renseigné à la seconde courante.
    """
    body = dict(event_body)
    body["event_timestamp"] = body.get("event_timestamp") or issued_at
    return {
        "iss": issuer,
        "aud": audience,
        "iat": issued_at,
        "jti": jti,
        "txn": str(uuid4()),
        "sub_id": subject_id,
        "events": {event_type: body},
    }
