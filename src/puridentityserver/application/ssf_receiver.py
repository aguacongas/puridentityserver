"""Cas d'utilisation : receiver Shared Signals (SSF 1.0, rôle récepteur).

Reçoit les SET (Security Event Token, RFC 8417) poussés vers l'OP
(RFC 8935) par un transmitter tiers déclaré dans la configuration d'un
client (``sse_transmitter``, issue #327) :

- signature vérifiée à la ``jwks_uri`` publiée par la metadata SSF du
  transmitter (``/.well-known/ssf-configuration``, repli sur la
  discovery OIDC), ``iss`` égal à l'issuer résolu et ``aud`` égal à
  l'issuer local ;
- anti-replay ``jti`` sur fenêtre glissante (store partagé des ``jti``
  sous namespace dédié, motif de ``signed_request_object``) ;
- ``sub_id`` au format ``iss_sub`` rapproché d'un profil local
  (``UserReader.find_by_subject``) ;
- les événements souscrits et localement traitables (RISC
  ``sessions-revoked`` / ``tokens-revoked``, CAEP ``session-revoked``)
  révoquent le sujet : index ``revoked_subjects`` + purge de ses
  refresh tokens.

Aucun refus ne produit un 500 : corps ou claims invalides, signature
non vérifiable ou issuer non configuré répondent ``400
invalid_request``. Un SET valide mais sans effet local (événement
inconnu ou non souscrit, SET déjà acquitté) est ack silencieusement en
200 pour ne pas déclencher les rejeux du transmitter.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

import jwt as pyjwt

from puridentityserver.application.ssf import SsfError
from puridentityserver.domain.authorization import Client
from puridentityserver.domain.dpop import DPoPReplay, jti_hash
from puridentityserver.domain.revocation import RevokedSubject
from puridentityserver.domain.ssf import RECEIVABLE_EVENTS
from puridentityserver.interfaces.repositories.dpop_replay_repository import (
    DpopReplayRepository,
)
from puridentityserver.interfaces.repositories.readers import ClientReader, UserReader
from puridentityserver.interfaces.repositories.refresh_token_repository import (
    RefreshTokenRepository,
)
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)

#: Namespace d'empreinte des ``jti`` de SET reçus (cloisonne le store partagé).
_SET_JTI_NAMESPACE = "ssf-set:"
#: Fenêtre glissante anti-replay d'un SET, en secondes.
_REPLAY_WINDOW_SECONDS = 600
#: Dérive d'horloge encore admise sur le claim ``iat`` (secondes vers le futur).
_CLOCK_SKEW_SECONDS = 60


@dataclass(frozen=True, slots=True)
class SsfReceiverConfig:
    """Paramètres du receiver (issuer = valeur attendue du claim ``aud``)."""

    issuer: str
    access_token_ttl_seconds: int = 900


@dataclass(frozen=True, slots=True)
class SsfTransmitterMetadata:
    """Metadata résolue d'un transmitter de confiance (SSF 1.0 §7.2)."""

    issuer: str
    jwks_uri: str


class SsfMetadataFetcher(Protocol):
    """Résolution de la metadata SSF d'un transmitter (issuer + ``jwks_uri``)."""

    async def fetch(self, metadata_url: str) -> SsfTransmitterMetadata | None:
        """Résout la metadata à ``metadata_url`` ; ``None`` si inaccessible."""
        ...


class SetSignatureVerifier(Protocol):
    """Vérifie la signature et les claims d'un SET reçu (RFC 8417)."""

    async def verify(
        self, token: str, *, issuer: str, audience: str, jwks_uri: str
    ) -> dict[str, object] | None:
        """Retourne les claims si signature, ``iss``, ``aud`` et exigés sont valides."""
        ...


class SsfReceiverUseCase:
    """Réception des SET poussés et révocation locale du sujet concerné."""

    def __init__(
        self,
        config: SsfReceiverConfig,
        clients: ClientReader,
        users: UserReader,
        revoked_tokens: RevokedTokenRepository,
        refresh_tokens: RefreshTokenRepository,
        replays: DpopReplayRepository,
        *,
        metadata_fetcher: SsfMetadataFetcher,
        set_verifier: SetSignatureVerifier,
    ) -> None:
        """Injection de la configuration, des lecteurs et des magasins de réception.

        ``metadata_fetcher`` résout la metadata du transmitter (réseau,
        cachée côté infrastructure) et ``set_verifier`` vérifie la
        signature du SET à sa ``jwks_uri`` : les deux sont injectés afin
        que les tests pilotent la résolution sans accès réseau.
        """
        self._config = config
        self._clients = clients
        self._users = users
        self._revoked_tokens = revoked_tokens
        self._refresh_tokens = refresh_tokens
        self._replays = replays
        self._metadata_fetcher = metadata_fetcher
        self._set_verifier = set_verifier

    async def receive(self, token: str) -> SsfError | None:
        """Traite un SET poussé (RFC 8935 §2.2).

        ``None`` = acquitté (200) : SET traité, événement sans effet
        local ou déjà vu. Une ``SsfError`` = refus ``400`` (aucun 500).
        """
        unverified = _unverified_claims(token)
        if unverified is None:
            return _invalid("SET illisible (JWT attendu)")
        declared = unverified.get("iss")
        if not isinstance(declared, str) or not declared:
            return _invalid("claim iss absente ou invalide")
        resolved = await self._resolve_transmitter(declared)
        if resolved is None:
            return _invalid("issuer du SET non déclaré comme transmitter de confiance")
        client, metadata = resolved
        claims = await self._set_verifier.verify(
            token,
            issuer=metadata.issuer,
            audience=self._config.issuer,
            jwks_uri=metadata.jwks_uri,
        )
        if claims is None:
            return _invalid("SET non signé par le transmitter déclaré (signature, iss ou aud)")
        if not _fresh(claims):
            return _invalid("claim iat hors fenêtre horaire admise")
        if await self._replayed(claims):
            return None
        if not _subscribed(client, claims):
            return None
        subject = await self._subject(claims, metadata)
        if isinstance(subject, SsfError):
            return subject
        if not await self._remember(claims):
            return None
        await self._revoke(subject)
        return None

    async def _resolve_transmitter(
        self, declared: str
    ) -> tuple[Client, SsfTransmitterMetadata] | None:
        """Résout le client dont le transmitter déclaré publie ``declared``.

        La comparaison porte sur l'``issuer`` **résolu** depuis la
        metadata : la valeur configurée peut être l'URL du document et
        non l'issuer lui-même (issue #327, §5).
        """
        for client in await self._clients.find_all():
            transmitter = client.sse_transmitter
            if not transmitter.is_configured:
                continue
            metadata = await self._metadata_fetcher.fetch(transmitter.metadata_url)
            if metadata is not None and metadata.issuer == declared:
                return client, metadata
        return None

    async def _replayed(self, claims: dict[str, object]) -> bool:
        """Indique que le ``jti`` du SET a déjà été acquitté (fenêtre glissante)."""
        return await self._replays.is_used(_replay_digest(claims))

    async def _remember(self, claims: dict[str, object]) -> bool:
        """Trace le ``jti`` d'un SET accepté (anti-replay, expiration glissante).

        Un SET refusé en amont n'est **pas** tracé : sa prochaine
        livraison subira la même validation et restera rejouable.
        Retourne ``False`` si une livraison concurrente a déjà tracé ce
        ``jti`` : l'appelant doit alors s'abstenir d'agir (issue #350).
        """
        digest = _replay_digest(claims)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=_REPLAY_WINDOW_SECONDS)
        replay = DPoPReplay(jti_hash=digest, expires_at=expires_at)
        if not await self._replays.save_if_absent(replay):
            return False
        await self._replays.purge_expired()
        return True

    async def _subject(
        self, claims: dict[str, object], metadata: SsfTransmitterMetadata
    ) -> str | SsfError:
        """Rapproche le ``sub_id`` reçu d'un profil local (400 sinon)."""
        sub_id = claims.get("sub_id")
        if not isinstance(sub_id, dict) or sub_id.get("format") != "iss_sub":
            return _invalid("sub_id doit être au format iss_sub")
        if sub_id.get("iss") not in (self._config.issuer, metadata.issuer):
            return _invalid("sub_id.iss inattendu (issuer local ou transmitter attendu)")
        subject = sub_id.get("sub")
        if not isinstance(subject, str) or not subject:
            return _invalid("claim sub_id.sub absente ou invalide")
        if await self._users.find_by_subject(subject) is None:
            return _invalid("sub_id.sub ne correspond à aucun profil local")
        return subject

    async def _revoke(self, subject: str) -> None:
        """Révoque le sujet : index dédié + purge de ses refresh tokens (issue #327).

        La fenêtre de révocation couvre tout access token émis avant
        elle (``access_token_ttl_seconds``) ; aucun SET n'est réémis vers
        nos propres streams (une révocation reçue ne déclenche pas de
        boucle locale).
        """
        expires_at = datetime.now(timezone.utc) + timedelta(
            seconds=self._config.access_token_ttl_seconds
        )
        await self._revoked_tokens.save_subject(
            RevokedSubject(subject=subject, expires_at=expires_at)
        )
        await self._refresh_tokens.delete_by_subject(subject)


def _unverified_claims(token: str) -> dict[str, object] | None:
    """Décode le payload d'un SET **sans** vérifier sa signature (lecture ``iss``)."""
    try:
        claims: object = pyjwt.decode(
            token,
            options={  # NOSONAR(S5659) — décodage non vérifié volontaire, vérif. ensuite
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except pyjwt.PyJWTError:
        return None
    return claims if isinstance(claims, dict) else None


def _replay_digest(claims: dict[str, object]) -> str:
    """Empreinte cloisonnée du ``jti`` d'un SET (store partagé, namespace dédié)."""
    return jti_hash(f"{_SET_JTI_NAMESPACE}{claims.get('jti', '')}")


def _fresh(claims: dict[str, object]) -> bool:
    """Contrôle le ``iat`` du SET : fenêtre glissante symétrique autour de maintenant."""
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool):
        return False
    now = time.time()
    return -_CLOCK_SKEW_SECONDS <= now - int(iat) <= _REPLAY_WINDOW_SECONDS


def _subscribed(client: Client, claims: dict[str, object]) -> bool:
    """Indique que le SET porte un événement souscrit et localement traitable."""
    events = claims.get("events")
    if not isinstance(events, dict):
        return False
    accepted = client.sse_transmitter.subscribed_events & frozenset(RECEIVABLE_EVENTS)
    received = frozenset(str(name) for name in events)
    return bool(received & accepted)


def _invalid(description: str) -> SsfError:
    """Refus ``400 invalid_request`` d'un SET (aucune erreur serveur)."""
    return SsfError(error="invalid_request", error_description=description, status_code=400)
