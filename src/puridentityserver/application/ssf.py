"""Cas d'utilisation : transmitter Shared Signals (SSF 1.0, rôle émetteur).

L'OP expose la metadata ``/.well-known/ssf-configuration``, le cycle de
vie des streams (création, lecture, statut, suppression), l'endpoint de
vérification et les deux modes de livraison — push RFC 8935 et poll
RFC 8936. Chaque événement de sécurité (CAEP/RISC) est mis en file pour
chaque stream ``enabled`` dont ``events_delivered`` contient le type,
puis poussé vers le receiver ou rendu par le endpoint de poll.

L'accès à l'API se fait par access token portant les scopes
``ssf.read``/``ssf.manage`` (CAEPIOP-2.7.3) ; les défis
``WWW-Authenticate`` reprennent la matrice RFC 6750 §3 (401 sans
``error=`` quand aucune credential n'est présentée, ``invalid_token``
pour un jeton refusé, ``insufficient_scope`` en 403).

Les streams sont **cloisonnés par présentateur** (issue #346) : leur
``audience`` est le ``sub`` du jeton qui les a créés et lecture, liste,
statut, suppression, vérification et poll n'agissent que sur les streams
dont l'audience est ce présentateur — un stream d'un autre client répond
``404`` comme un stream inconnu, sans révéler son existence. Le
déclencheur d'administration (``admin_required_claim``) reste exempt du
cloisonnement.

Le claim ``aud`` des jetons présentés est validé contre la liste
d'audiences attendues (RFC 9068 §4) : une liste explicite de la
configuration prime ; à défaut, la liste par défaut documentée vaut
l'issuer, le ``client_id`` émettant dans le jeton (RFC 9068 §2.2)
et les noms/indicators des ApiResources enregistrées. Un jeton dont
l'``aud`` n'intersecte aucune audience attendue est rejeté
(``invalid_token``).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Protocol, cast

import jwt as pyjwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jwt.algorithms import AllowedPrivateKeys

from puridentityserver.application.audience import audience_matches, expected_audience_set
from puridentityserver.domain.jwks import JWTAlgorithm
from puridentityserver.domain.revocation import token_hash
from puridentityserver.domain.ssf import (
    DELIVERY_METHODS,
    DELIVERY_POLL,
    DELIVERY_PUSH,
    EVENT_CREDENTIAL_CHANGE,
    EVENT_SESSION_REVOKED,
    EVENT_VERIFICATION,
    SET_TYP,
    STREAM_ENABLED,
    SUPPORTED_EVENTS,
    SsfDelivery,
    SsfEvent,
    SsfPendingSet,
    SsfStream,
    event_body,
    events_delivered,
    iss_sub_subject,
    new_jti,
    new_stream_id,
    opaque_subject,
    set_payload,
)
from puridentityserver.infrastructure.jwks import first_active_key
from puridentityserver.interfaces.domain.jwks import KeyManager
from puridentityserver.interfaces.domain.tokens import TokenManager
from puridentityserver.interfaces.repositories.readers import ApiResourceReader
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)
from puridentityserver.interfaces.repositories.ssf_stream_repository import (
    SsfStreamRepository,
)

#: Durée maximale de rétention d'un poll long (RFC 8936 §2.5).
_LONG_POLL_SECONDS = 20.0
#: Granularité de réveil du poll long en attente d'un SET.
_POLL_CHECK_SECONDS = 0.5
#: ``spec_version`` du document de metadata (format ``major_minor``, CAEPIOP-2.3.1).
_SPEC_VERSION = "1_0"
#: Schéma d'autorisation annoncé : OAuth 2.0 (CAEPIOP-2.3.7).
_AUTHORIZATION_SPEC_URN = "urn:ietf:rfc:6749"


class SetPushNotifier(Protocol):
    """Transport push d'un SET vers un receiver (RFC 8935)."""

    def accepts_url(self, url: str) -> bool:
        """True si ``url`` est une destination push autorisée (anti-SSRF)."""
        ...

    async def push(self, *, url: str, set_token: str, authorization_header: str) -> bool:
        """Pousse le SET ; ``True`` si le receiver a répondu 2xx."""
        ...


@dataclass(frozen=True, slots=True)
class SsfConfig:
    """Paramètres du transmitter (issuer = base de toutes les URLs publiées).

    ``expected_audiences`` porte la liste des audiences attendues pour
    valider le claim ``aud`` du jeton présenté (RFC 9068 §4). Une liste
    explicite prime et remplace la liste par défaut documentée (issuer,
    ``client_id`` du jeton, noms/indicators des ApiResources) —
    ``api_resources`` alimente la liste par défaut et n'est utilisé que
    lorsque ``expected_audiences`` est vide.
    """

    issuer: str
    expected_audiences: tuple[str, ...] = ()
    api_resources: ApiResourceReader | None = None


@dataclass(frozen=True, slots=True)
class SsfError:
    """Erreur de l'API transmitter (statut HTTP + défi ``WWW-Authenticate``)."""

    error: str
    error_description: str = ""
    status_code: int = 400
    challenge: str = ""


@dataclass(frozen=True, slots=True)
class SsfPrincipal:
    """Appelant authentifié : sujet du jeton présenté (audience du stream)."""

    subject: str


@dataclass(frozen=True, slots=True)
class SsfCreateStreamRequest:
    """Corps de création de stream (SSF 1.0 §8.1.1)."""

    description: str = ""
    events_requested: tuple[str, ...] = ()
    delivery_method: str = ""
    delivery_endpoint_url: str = ""
    delivery_authorization_header: str = ""


@dataclass(frozen=True, slots=True)
class SsfVerificationRequest:
    """Corps de déclenchement de vérification (SSF 1.0 §8.1.4.2)."""

    stream_id: str
    state: str = ""


@dataclass(frozen=True, slots=True)
class SsfPollRequest:
    """Corps d'appel du endpoint de poll (RFC 8936 §2.2)."""

    max_events: int = 10
    return_immediately: bool = True
    ack: tuple[str, ...] = ()


def invalid_token() -> SsfError:
    """Construit un ``401 invalid_token`` avec défi ``WWW-Authenticate`` (RFC 6750 §3)."""
    return SsfError(
        error="invalid_token",
        error_description="Access token invalide, expiré, révoqué ou de l'émetteur inattendu",
        status_code=401,
        challenge='Bearer error="invalid_token"',
    )


def unrecognized_audience() -> SsfError:
    """Construit un ``401 invalid_token`` pour une audience inattendue (RFC 9068 §4)."""
    return SsfError(
        error="invalid_token",
        error_description="Access token dont l'audience est inattendue",
        status_code=401,
        challenge='Bearer error="invalid_token"',
    )


def missing_credentials() -> SsfError:
    """Construit un ``401`` sans ``error=`` : aucune credential présentée (RFC 6750 §3.1)."""
    return SsfError(
        error="invalid_request",
        error_description="En-tête Authorization Bearer attendu",
        status_code=401,
        challenge="Bearer",
    )


def insufficient_scope() -> SsfError:
    """Construit un ``403 insufficient_scope`` (RFC 6750 §3.1, CAEPIOP-2.7.3)."""
    return SsfError(
        error="insufficient_scope",
        error_description="Scope ssf.read ou ssf.manage manquant sur le jeton présenté",
        status_code=403,
        challenge='Bearer error="insufficient_scope"',
    )


def stream_not_found(stream_id: str) -> SsfError:
    """Construit le ``404`` d'un stream inconnu (OIDSSF-8.1.1.2 / .5)."""
    return SsfError(
        error="not_found",
        error_description=f"Stream inconnu : {stream_id}",
        status_code=404,
    )


def _owned_stream(stream: SsfStream | None, principal: SsfPrincipal) -> SsfStream | None:
    """Le stream n'est accessible que si son audience est le présentateur (issue #346).

    ``None`` pour un stream absent **ou** appartenant à un autre client :
    les deux cas rendent le même ``404``, qui ne révèle jamais
    l'existence d'un stream tiers.
    """
    if stream is None or stream.audience != principal.subject:
        return None
    return stream


class SsfTransmitterUseCase:
    """Expose le transmitter SSF : metadata, streams, vérification, livraison."""

    def __init__(
        self,
        config: SsfConfig,
        streams: SsfStreamRepository,
        token_manager: TokenManager,
        revoked_tokens: RevokedTokenRepository,
        key_manager: KeyManager,
        push_notifier: SetPushNotifier | None = None,
        rotate_signing_keys: Callable[[], Awaitable[object]] | None = None,
    ) -> None:
        """Injection des dépôts, du validateur de jetons et des clés de signature.

        ``push_notifier`` transporte les SET en mode push ; ``rotate_signing_keys``
        exécute la rotation réelle des clés (déclencheur ``credential-change``).
        """
        self._config = config
        self._streams = streams
        self._token_manager = token_manager
        self._revoked_tokens = revoked_tokens
        self._key_manager = key_manager
        self._push_notifier = push_notifier
        self._rotate_signing_keys = rotate_signing_keys

    # -- Metadata -------------------------------------------------------

    def metadata(self) -> dict[str, object]:
        """Document de metadata transmitter (``/.well-known/ssf-configuration``).

        Champs requis CAEPIOP-2.3.1 à 2.3.7 ; aucun tableau n'y est vide
        (OIDSSF-7.2.3) et toutes les URLs sont celles de l'issuer (https
        en environment de certification, CAEPIOP-2.1).
        """
        base = self._config.issuer.rstrip("/")
        return {
            "issuer": self._config.issuer,
            "spec_version": _SPEC_VERSION,
            "jwks_uri": f"{base}/.well-known/jwks.json",
            "configuration_endpoint": f"{base}/sse",
            "status_endpoint": f"{base}/sse/status",
            "verification_endpoint": f"{base}/sse/verification",
            "delivery_methods_supported": [DELIVERY_PUSH, DELIVERY_POLL],
            "events_supported": list(SUPPORTED_EVENTS),
            "authorization_schemes": [{"spec_urn": _AUTHORIZATION_SPEC_URN}],
        }

    def poll_endpoint(self, stream_id: str) -> str:
        """URL de poll d'un stream — unique par stream (SSF 1.0 §6.1.2)."""
        return f"{self._config.issuer.rstrip('/')}/sse/{stream_id}/events"

    # -- Authentification ------------------------------------------------

    async def authenticate(
        self, authorization: str, required_scope: str
    ) -> SsfPrincipal | SsfError:
        """Valide l'en-tête ``Authorization`` et l'objet du jeton exigé.

        Le jeton n'est accepté que présenté en ``Bearer`` d'un en-tête
        (RFC 6750 §2.1 : le jeton en query string est ignoré, donc
        refusé), valide, non révoqué, porteur du scope demandé et dont
        l'``aud`` intersecte une audience attendue (RFC 9068 §4).
        """
        scheme, _, token = authorization.partition(" ")
        if scheme.strip().lower() != "bearer" or not token.strip():
            return missing_credentials()
        claims = await self._token_manager.validate_access_token(
            token=token.strip(), issuer=self._config.issuer
        )
        if claims is None:
            return invalid_token()
        expected = await expected_audience_set(
            self._config.expected_audiences,
            issuer=self._config.issuer,
            client_id=claims.get("client_id"),
            api_resources=self._config.api_resources,
        )
        if not audience_matches(claims.get("aud"), expected):
            return unrecognized_audience()
        if await self._revoked_tokens.is_revoked(token_hash(token.strip())):
            return invalid_token()
        if await self._revoked_tokens.is_subject_revoked(str(claims.get("sub", ""))):
            return invalid_token()
        if required_scope not in str(claims.get("scope", "")).split():
            return insufficient_scope()
        return SsfPrincipal(subject=str(claims.get("sub", "")) or self._config.issuer)

    # -- Cycle de vie des streams ----------------------------------------

    async def create_stream(
        self, request: SsfCreateStreamRequest, principal: SsfPrincipal
    ) -> dict[str, object] | SsfError:
        """Crée un stream et renvoie sa configuration (201, SSF 1.0 §8.1.1).

        Une méthode de livraison absente vaut poll (OIDSSF-8.1.1.1) ;
        une méthode inconnue, un push sans ``endpoint_url`` ou une
        destination refusée (schéma ou adresse privée, issue #347) vaut
        400.
        """
        method = request.delivery_method or DELIVERY_POLL
        if method not in DELIVERY_METHODS:
            return _bad_request(f"Méthode de livraison non supportée : {method}")
        if method == DELIVERY_PUSH and not request.delivery_endpoint_url:
            return _bad_request("delivery.endpoint_url est requis en livraison push")
        if (
            method == DELIVERY_PUSH
            and self._push_notifier is not None
            and not self._push_notifier.accepts_url(request.delivery_endpoint_url)
        ):
            return _bad_request(
                "delivery.endpoint_url refusée : schéma http(s) sans identifiants "
                "et destination publique attendus"
            )
        stream_id = new_stream_id()
        delivered = events_delivered(request.events_requested)
        stream = SsfStream(
            stream_id=stream_id,
            issuer=self._config.issuer,
            audience=principal.subject,
            delivery=self._delivery(method, request, stream_id),
            events_requested=request.events_requested,
            events_delivered=delivered,
            description=request.description,
        )
        await self._streams.save(stream)
        return stream_document(stream)

    async def read_stream(
        self, stream_id: str, principal: SsfPrincipal
    ) -> dict[str, object] | SsfError:
        """Lit la configuration d'un stream (200) ou 404 (inconnu ou d'un autre client)."""
        stream = _owned_stream(await self._streams.get(stream_id), principal)
        if stream is None:
            return stream_not_found(stream_id)
        return stream_document(stream)

    async def list_streams(self, principal: SsfPrincipal) -> list[dict[str, object]]:
        """Liste les streams du présentateur (200, ``[]`` si aucun ; issue #346)."""
        return [
            stream_document(stream)
            for stream in await self._streams.list_all()
            if stream.audience == principal.subject
        ]

    async def delete_stream(self, stream_id: str, principal: SsfPrincipal) -> SsfError | None:
        """Supprime un stream du présentateur (204) ou 404 (inconnu ou d'un autre client)."""
        if _owned_stream(await self._streams.get(stream_id), principal) is None:
            return stream_not_found(stream_id)
        await self._streams.delete(stream_id)
        return None

    async def stream_status(
        self, stream_id: str, principal: SsfPrincipal
    ) -> dict[str, object] | SsfError:
        """Rend le statut d'un stream (200, shape OIDSSF-8.1.2.1) ou 404 hors périmètre."""
        stream = _owned_stream(await self._streams.get(stream_id), principal)
        if stream is None:
            return stream_not_found(stream_id)
        return {"stream_id": stream.stream_id, "status": stream.status}

    # -- Vérification -----------------------------------------------------

    async def verify(
        self, request: SsfVerificationRequest, principal: SsfPrincipal
    ) -> SsfError | None:
        """Déclenche un événement de vérification puis répond 204 (§8.1.4.2).

        L'événement porte ``sub_id`` ``opaque`` égal au ``stream_id`` et
        écho du ``state`` reçu — absent pour une vérification non
        sollicitée. Le SET est immédiatement mis en file (et poussé si le
        stream est en push) avant la réponse. Un stream d'un autre
        présentateur répond 404 (issue #346).
        """
        stream = _owned_stream(await self._streams.get(request.stream_id), principal)
        if stream is None:
            return stream_not_found(request.stream_id)
        event = SsfEvent(
            event_type=EVENT_VERIFICATION,
            subject=request.stream_id,
            payload={"state": request.state} if request.state else {},
        )
        await self._enqueue(stream, event)
        return None

    # -- Poll -------------------------------------------------------------

    async def poll(
        self, stream_id: str, request: SsfPollRequest, principal: SsfPrincipal
    ) -> dict[str, object] | SsfError:
        """Récupère les SET en attente (RFC 8936 §2.3) ou 404 si hors périmètre.

        Les SET rendus sont retirés de la file ; ``ack`` retire les
        ``jti`` acquittés. En ``returnImmediately=false``, la requête est
        retenue jusqu'à l'arrivée d'un SET ou l'expiration du délai (§2.5).
        Un stream inconnu ou appartenant à un autre présentateur répond
        404 (issue #346).
        """
        stream = _owned_stream(await self._streams.get(stream_id), principal)
        if stream is None:
            return stream_not_found(stream_id)
        if request.ack:
            _apply_ack(stream, request.ack)
            await self._streams.save(stream)
        if request.max_events <= 0:
            return {"sets": {}, "moreAvailable": bool(stream.pending_sets)}
        if not request.return_immediately:
            stream = await self._hold_for_sets(stream)
        return await self._drain(stream, request.max_events)

    # -- Émission ---------------------------------------------------------

    async def emit(self, event: SsfEvent) -> None:
        """Émet un événement vers tous les streams éligibles.

        Un stream reçoit l'événement s'il est ``enabled`` et si son
        ``events_delivered`` contient le type — le contrat de la suite de
        certification (CAEPIOP-3). La vérification passe par :meth:`verify`.
        """
        for stream in await self._streams.list_all():
            if stream.status != STREAM_ENABLED:
                continue
            if event.event_type not in stream.events_delivered:
                continue
            await self._enqueue(stream, event)

    async def trigger_credential_change(self, subject: str, reason: str) -> SsfError | None:
        """Exécute une rotation réelle des clés puis émet ``credential-change``.

        L'action est concrète (rotation des clés de signature, OIDC Core
        1.0 §10.1) : l'événement CAEP décrit un changement survenu, pas
        une notification vide. ``sub`` du sujet est requis (CAEPIOP-2.5).
        """
        if not subject:
            return _bad_request("Le champ 'sub' du sujet touché est requis")
        if self._rotate_signing_keys is None:
            return SsfError(
                error="server_error",
                error_description="Rotation des clés de signature indisponible",
                status_code=500,
            )
        await self._rotate_signing_keys()
        await self.emit(
            SsfEvent(
                event_type=EVENT_CREDENTIAL_CHANGE,
                subject=subject,
                payload={},
                reason_admin=reason or "OP signing key rotation",
            )
        )
        return None

    async def trigger_session_revoked(self, subject: str, reason: str) -> SsfError | None:
        """Émet ``session-revoked`` sur commande de l'administration.

        Déclencheur sans action concrète attachée (contrairement à
        :meth:`trigger_credential_change`, qui fait pivoter les clés) : le
        SET porte ``initiating_entity: admin`` et un ``reason_admin`` non
        vide exigés par CAEPIOP-3.1. ``sub`` du sujet est requis
        (CAEPIOP-2.5).
        """
        if not subject:
            return _bad_request("Le champ 'sub' du sujet touché est requis")
        await self.emit(
            SsfEvent(
                event_type=EVENT_SESSION_REVOKED,
                subject=subject,
                payload={},
                reason_admin=reason or "Révocation de session administrative",
            )
        )
        return None

    # -- Internes ---------------------------------------------------------

    def _delivery(
        self, method: str, request: SsfCreateStreamRequest, stream_id: str
    ) -> SsfDelivery:
        """Construit la livraison : push recopié à l'identique, poll auto-attribué."""
        if method == DELIVERY_PUSH:
            return SsfDelivery(
                method=method,
                endpoint_url=request.delivery_endpoint_url,
                authorization_header=request.delivery_authorization_header,
            )
        return SsfDelivery(method=method, endpoint_url=self.poll_endpoint(stream_id))

    async def _hold_for_sets(self, stream: SsfStream) -> SsfStream:
        """Retient le poll jusqu'à un SET ou l'expiration du délai (RFC 8936 §2.5)."""
        deadline = time.monotonic() + _LONG_POLL_SECONDS
        while time.monotonic() < deadline:
            current = await self._streams.get(stream.stream_id)
            if current is None:
                return stream
            if current.pending_sets:
                return current
            await asyncio.sleep(_POLL_CHECK_SECONDS)
        return await self._streams.get(stream.stream_id) or stream

    async def _drain(self, stream: SsfStream, max_events: int) -> dict[str, object]:
        """Retire jusqu'à ``max_events`` SET de la file et les rend (§2.3)."""
        taken = stream.pending_sets[:max_events]
        if taken:
            stream.pending_sets = stream.pending_sets[len(taken) :]
            await self._streams.save(stream)
        return {
            "sets": {item.jti: item.token for item in taken},
            "moreAvailable": bool(stream.pending_sets),
        }

    async def _enqueue(self, stream: SsfStream, event: SsfEvent) -> None:
        """Signe le SET, l'empile sur le stream puis tente une livraison push."""
        issued_at = int(time.time())
        jti = new_jti()
        payload = set_payload(
            issuer=stream.issuer,
            audience=stream.audience,
            subject_id=_subject_id(stream, event),
            event_type=event.event_type,
            event_body=event_body(event),
            issued_at=issued_at,
            jti=jti,
        )
        pending = SsfPendingSet(
            jti=jti,
            token=await self._sign(payload),
            event_type=event.event_type,
            issued_at=issued_at,
        )
        stream.pending_sets.append(pending)
        await self._streams.save(stream)
        if stream.delivery.method == DELIVERY_PUSH:
            await self._push_pending(stream)

    async def _push_pending(self, stream: SsfStream) -> None:
        """Pousse la file en ordre ; au premier échec, le reste reste en file."""
        remaining: list[SsfPendingSet] = []
        failed = False
        for pending in stream.pending_sets:
            if not failed and await self._push_one(stream, pending):
                continue
            failed = True
            remaining.append(pending)
        if len(remaining) == len(stream.pending_sets):
            return
        stream.pending_sets = remaining
        await self._streams.save(stream)

    async def _push_one(self, stream: SsfStream, pending: SsfPendingSet) -> bool:
        """Pousse un SET vers l'endpoint du receiver ; ``False`` = échec/bouchon."""
        if self._push_notifier is None:
            return False
        return await self._push_notifier.push(
            url=stream.delivery.endpoint_url,
            set_token=pending.token,
            authorization_header=stream.delivery.authorization_header,
        )

    async def _sign(self, payload: dict[str, object]) -> str:
        """Signe un SET en RS256 avec la clé active (CAEPIOP-2.6, ≥ 2048 bits)."""
        key = await first_active_key(self._key_manager, JWTAlgorithm.RS256)
        private_key = cast(
            AllowedPrivateKeys, load_pem_private_key(key.private_key_pem.encode("ascii"), None)
        )
        return pyjwt.encode(
            payload,
            private_key,
            algorithm=JWTAlgorithm.RS256.value,
            headers={"typ": SET_TYP, "kid": key.kid},
        )


def stream_document(stream: SsfStream) -> dict[str, object]:
    """Configuration de stream rendue à l'appelant (champs OIDSSF-8.1.1)."""
    return {
        "stream_id": stream.stream_id,
        "iss": stream.issuer,
        "aud": stream.audience,
        "events_requested": list(stream.events_requested),
        "events_delivered": sorted(stream.events_delivered),
        "events_supported": list(SUPPORTED_EVENTS),
        "delivery": {
            "method": stream.delivery.method,
            "endpoint_url": stream.delivery.endpoint_url,
            **(
                {"authorization_header": stream.delivery.authorization_header}
                if stream.delivery.authorization_header
                else {}
            ),
        },
        **({"description": stream.description} if stream.description else {}),
    }


def _subject_id(stream: SsfStream, event: SsfEvent) -> dict[str, str]:
    """``sub_id`` du SET : ``opaque``=stream pour la vérification, ``iss_sub`` sinon."""
    if event.event_type == EVENT_VERIFICATION:
        return opaque_subject(stream.stream_id)
    return iss_sub_subject(stream.issuer, event.subject)


def _apply_ack(stream: SsfStream, ack: tuple[str, ...]) -> None:
    """Retire de la file les ``jti`` acquittés par le receiver (RFC 8936 §2.6)."""
    acknowledged = set(ack)
    stream.pending_sets = [item for item in stream.pending_sets if item.jti not in acknowledged]


def _bad_request(description: str) -> SsfError:
    """Construit une erreur ``400 invalid_request`` (corps ou paramètre refusé)."""
    return SsfError(error="invalid_request", error_description=description, status_code=400)
