"""Tests du receiver Shared Signals (SSF 1.0, RISC/CAEP — issue #327).

Couvre le domaine (interprétation de ``sse_transmitter``), les dépôts
dénysujets et de refresh tokens (mémoire + SQL), le cas d'utilisation
(résolution du transmitter, vérification, anti-replay, rapprochement
``sub_id`` → profil local, révocation), l'infrastructure (vérification
JWKS, résolution de metadata avec repli discovery OIDC) et les routes
HTTP (montage conditionnel, matrice 400, réception de bout en bout :
SET poussé → ``/introspect`` passe de ``active`` à inactif).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar, TypeVar

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from httpx import Response
from jwt.algorithms import RSAAlgorithm

from puridentityserver.application.ssf_receiver import (
    SsfReceiverConfig,
    SsfReceiverUseCase,
    SsfTransmitterMetadata,
)
from puridentityserver.domain.authorization import Client, RefreshToken
from puridentityserver.domain.revocation import RevokedSubject
from puridentityserver.domain.ssf import (
    EVENT_SESSION_REVOKED,
    EVENT_SESSIONS_REVOKED,
    EVENT_TOKENS_REVOKED,
    EVENT_VERIFICATION,
    RECEIVABLE_EVENTS,
    SET_TYP,
    SseTransmitter,
    parse_sse_transmitter,
)
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.infrastructure.persistence.memory.clients import (
    InMemoryClientRepository,
)
from puridentityserver.infrastructure.persistence.memory.dpop_replays import (
    InMemoryDpopReplayRepository,
)
from puridentityserver.infrastructure.persistence.memory.refresh_tokens import (
    InMemoryRefreshTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.users import (
    InMemoryUserRepository,
)
from puridentityserver.infrastructure.persistence.sql.refresh_tokens import (
    SQLRefreshTokenRepository,
)
from puridentityserver.infrastructure.persistence.sql.revoked_tokens import (
    SQLRevokedTokenRepository,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.ssf_receiver import (
    HttpSsfMetadataFetcher,
    JwksSetVerifier,
)
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"

#: Issuer du transmitter tiers en tests unitaires (aucun réseau).
_TX_ISSUER = "https://tx.example"

_TX_METADATA = SsfTransmitterMetadata(issuer=_TX_ISSUER, jwks_uri=f"{_TX_ISSUER}/jwks.json")

_KID = "tx-key-1"

_CAROL_SECRET = "carol-secret"

_DAVE_SECRET = "dave-secret"

_FUTURE = datetime.now(timezone.utc) + timedelta(hours=1)

_PAST = datetime.now(timezone.utc) - timedelta(hours=1)

#: Sujets ``carol``/``dave`` : absents d'``identity_seed_users``
#: (config.toml ne ponte qu'``alice``/``bob`` sous UUID), leur profil
#: local reste donc indexé sous un ``sub`` lisible pour les tests e2e.
_CAROL_CLIENT = {
    "client_id": "carol",
    "client_secret": _CAROL_SECRET,
    "scopes": "openid profile",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

_DAVE_CLIENT = {
    "client_id": "dave",
    "client_secret": _DAVE_SECRET,
    "scopes": "openid profile",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

#: Clé de signature du transmitter de test (générée une fois pour le module).
_TX_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


# ---------------------------------------------------------------------------
# Domaine : interprétation du champ `sse_transmitter`
# ---------------------------------------------------------------------------


class TestSseTransmitterConfig:
    """Couvre ``parse_sse_transmitter``, ``metadata_url`` et la souscription."""

    def test_absent_returns_unconfigured(self) -> None:
        transmitter = parse_sse_transmitter(None)

        assert transmitter.is_configured is False
        assert transmitter.events == ()
        assert transmitter.subscribed_events == frozenset(RECEIVABLE_EVENTS)
        assert transmitter.metadata_url == "/.well-known/ssf-configuration"

    def test_issuer_string_is_accepted(self) -> None:
        transmitter = parse_sse_transmitter(_TX_ISSUER)

        assert transmitter.issuer == _TX_ISSUER
        assert transmitter.is_configured is True

    def test_metadata_url_keeps_explicit_document(self) -> None:
        transmitter = parse_sse_transmitter(f"{_TX_ISSUER}/.well-known/ssf-configuration")

        assert transmitter.metadata_url == f"{_TX_ISSUER}/.well-known/ssf-configuration"

    def test_table_with_events(self) -> None:
        transmitter = parse_sse_transmitter(
            {"issuer": _TX_ISSUER, "events": [EVENT_SESSIONS_REVOKED]}
        )

        assert transmitter.events == (EVENT_SESSIONS_REVOKED,)
        assert transmitter.subscribed_events == frozenset({EVENT_SESSIONS_REVOKED})

    @pytest.mark.parametrize(
        "value",
        [
            42,
            ["issuer"],
            {"issuer": _TX_ISSUER, "unknown": True},
            {"issuer": "ftp://tx.example"},
            {"issuer": "https://tx.example/#frag"},
            {"issuer": _TX_ISSUER, "events": "sessions-revoked"},
            {"issuer": ""},
        ],
    )
    def test_invalid_values_raise(self, value: object) -> None:
        with pytest.raises(ValueError):
            parse_sse_transmitter(value)

    def test_receivable_events_are_the_three_local_effects(self) -> None:
        assert RECEIVABLE_EVENTS == (
            EVENT_SESSION_REVOKED,
            EVENT_SESSIONS_REVOKED,
            EVENT_TOKENS_REVOKED,
        )
        assert EVENT_VERIFICATION not in RECEIVABLE_EVENTS


# ---------------------------------------------------------------------------
# Persistance : denylist des sujets + purge des refresh tokens
# ---------------------------------------------------------------------------


class TestSubjectRevocationRepositories:
    """Couvre les implémentations mémoire et SQL des deux ports touchés."""

    def test_memory_subject_round_trip_and_purge(self) -> None:
        repo = InMemoryRevokedTokenRepository()

        run(repo.save_subject(RevokedSubject(subject="alice", expires_at=_FUTURE)))
        run(repo.save_subject(RevokedSubject(subject="ghost", expires_at=_PAST)))

        assert run(repo.is_subject_revoked("alice")) is True
        assert run(repo.is_subject_revoked("unknown")) is False
        assert run(repo.is_subject_revoked("ghost")) is False
        assert run(repo.purge_expired()) == 1

    def test_sql_subject_round_trip_and_purge(self, tmp_path: Path) -> None:
        repo = SQLRevokedTokenRepository(f"sqlite+aiosqlite:///{tmp_path / 'revoked.db'}")
        run(repo.initialise())

        run(repo.save_subject(RevokedSubject(subject="alice", expires_at=_FUTURE)))
        run(repo.save_subject(RevokedSubject(subject="ghost", expires_at=_PAST)))

        assert run(repo.is_subject_revoked("alice")) is True
        assert run(repo.is_subject_revoked("unknown")) is False
        assert run(repo.is_subject_revoked("ghost")) is False
        assert run(repo.purge_expired()) == 1
        run(repo.close())

    def test_sql_purge_counts_tokens_and_subjects(self, tmp_path: Path) -> None:
        from puridentityserver.domain.revocation import RevokedToken

        repo = SQLRevokedTokenRepository(f"sqlite+aiosqlite:///{tmp_path / 'revoked.db'}")
        run(repo.initialise())

        run(repo.save(RevokedToken(token_hash="expired-hash", expires_at=_PAST)))
        run(repo.save_subject(RevokedSubject(subject="ghost", expires_at=_PAST)))

        assert run(repo.purge_expired()) == 2
        run(repo.close())

    def test_memory_delete_by_subject(self) -> None:
        repo = InMemoryRefreshTokenRepository()
        run(repo.save(RefreshToken(token_hash="h1", subject="alice", expires_at=_FUTURE)))
        run(repo.save(RefreshToken(token_hash="h2", subject="bob", expires_at=_FUTURE)))

        assert run(repo.delete_by_subject("alice")) == 1
        assert run(repo.find_by_token_hash("h1")) is None
        assert run(repo.find_by_token_hash("h2")) is not None

    def test_sql_delete_by_subject(self, tmp_path: Path) -> None:
        repo = SQLRefreshTokenRepository(f"sqlite+aiosqlite:///{tmp_path / 'refresh.db'}")
        run(repo.initialise())
        run(repo.save(RefreshToken(token_hash="h1", subject="alice", expires_at=_FUTURE)))
        run(repo.save(RefreshToken(token_hash="h2", subject="bob", expires_at=_FUTURE)))

        assert run(repo.delete_by_subject("alice")) == 1
        assert run(repo.delete_by_subject("ghost")) == 0
        assert run(repo.find_by_token_hash("h1")) is None
        assert run(repo.find_by_token_hash("h2")) is not None
        run(repo.close())


# ---------------------------------------------------------------------------
# Cas d'utilisation (fakes : réseau et signature pilotés par le test)
# ---------------------------------------------------------------------------


class _StaticFetcher:
    """Metadata fixe (ou ``None``) retournée quel que soit l'URL demandé."""

    def __init__(self, metadata: SsfTransmitterMetadata | None) -> None:
        """Capture la réponse à servir."""
        self._metadata = metadata
        self.calls = 0

    async def fetch(self, metadata_url: str) -> SsfTransmitterMetadata | None:
        """Retourne la metadata statique."""
        self.calls += 1
        return self._metadata


class _StaticVerifier:
    """Claims fixe (ou ``None``) retourné quelle que soit la signature."""

    def __init__(self, claims: dict[str, object] | None) -> None:
        """Capture les claims à servir."""
        self._claims = claims

    async def verify(
        self, token: str, *, issuer: str, audience: str, jwks_uri: str
    ) -> dict[str, object] | None:
        """Retourne les claims statiques (les arguments sont ignorés)."""
        return self._claims


def _claims(**overrides: object) -> dict[str, object]:
    """Construit des claims de SET valides, surchargeables par test."""
    payload: dict[str, object] = {
        "iss": _TX_ISSUER,
        "aud": _ISSUER,
        "iat": int(time.time()),
        "jti": str(uuid.uuid4()),
        "sub_id": {"format": "iss_sub", "iss": _ISSUER, "sub": "alice"},
        "events": {EVENT_SESSIONS_REVOKED: {"event_timestamp": int(time.time())}},
    }
    payload.update(overrides)
    return payload


def _token(claims: dict[str, object]) -> str:
    """Encode des claims en JWT (la signature n'est pas vérifiée en entrée)."""
    return pyjwt.encode(claims, "cle-de-encodage-de-test-32-octets-min", algorithm="HS256")


#: Marqueur « claims valides par défaut » (distingue d'un vérificateur ``None``).
_DEFAULT_CLAIMS: object = object()


def _usecase(
    claims: object = _DEFAULT_CLAIMS,
    *,
    metadata: SsfTransmitterMetadata | None = _TX_METADATA,
    transmitter: SseTransmitter | None = None,
    fetcher: _StaticFetcher | None = None,
) -> tuple[SsfReceiverUseCase, InMemoryRefreshTokenRepository, InMemoryRevokedTokenRepository]:
    """Construit le receiver avec des dépôts en mémoire et des fakes sans réseau.

    ``claims=None`` rend la vérification de signature impossible (le
    vérificateur factice retourne ``None``) ; omis, il sert des claims
    valides par défaut.
    """
    verified: dict[str, object] | None
    if claims is _DEFAULT_CLAIMS:
        verified = _claims()
    elif isinstance(claims, dict):
        verified = claims
    else:
        verified = None
    clients = InMemoryClientRepository()
    run(
        clients.save(
            Client(
                client_id="receiver-app",
                sse_transmitter=transmitter or SseTransmitter(issuer=_TX_ISSUER),
            )
        )
    )
    users = InMemoryUserRepository()
    run(users.save(_user("alice")))
    run(users.save(_user("bob")))
    revoked = InMemoryRevokedTokenRepository()
    refresh = InMemoryRefreshTokenRepository()
    run(refresh.save(RefreshToken(token_hash="alice-refresh", client_id="alice", subject="alice")))
    usecase = SsfReceiverUseCase(
        SsfReceiverConfig(issuer=_ISSUER),
        clients,
        users,
        revoked,
        refresh,
        InMemoryDpopReplayRepository(),
        metadata_fetcher=fetcher or _StaticFetcher(metadata),
        set_verifier=_StaticVerifier(verified),
    )
    return usecase, refresh, revoked


def _user(subject: str) -> UserClaims:
    """Profil local minimal (motif ``UserClaims``)."""
    return UserClaims(subject=subject, claims={"name": subject.title()})


class TestSsfReceiverUseCase:
    """Couvre la matrice de réception : révocation, ack, refus 400."""

    def test_revokes_subject_and_purges_refresh_tokens(self) -> None:
        usecase, refresh, revoked = _usecase(_claims())

        error = run(usecase.receive(_token(_claims())))

        assert error is None
        assert run(revoked.is_subject_revoked("alice")) is True
        assert run(refresh.find_by_token_hash("alice-refresh")) is None

    @pytest.mark.parametrize("event", [EVENT_SESSIONS_REVOKED, EVENT_SESSION_REVOKED])
    def test_receivable_events_revoke(self, event: str) -> None:
        usecase, _, revoked = _usecase(_claims(events={event: {}}))

        error = run(usecase.receive(_token(_claims(events={event: {}}))))

        assert error is None
        assert run(revoked.is_subject_revoked("alice")) is True

    def test_acknowledges_unsubscribed_event_without_effect(self) -> None:
        unsubscribed = _claims(events={EVENT_TOKENS_REVOKED: {"event_timestamp": 1}})
        usecase, refresh, revoked = _usecase(
            unsubscribed,
            transmitter=SseTransmitter(issuer=_TX_ISSUER, events=(EVENT_SESSIONS_REVOKED,)),
        )

        error = run(usecase.receive(_token(unsubscribed)))

        assert error is None
        assert run(revoked.is_subject_revoked("alice")) is False
        assert run(refresh.find_by_token_hash("alice-refresh")) is not None

    def test_acknowledges_unknown_event_without_effect(self) -> None:
        usecase, _, revoked = _usecase(_claims(events={"https://example.com/unknown": {}}))

        error = run(usecase.receive(_token(_claims(events={"https://example.com/unknown": {}}))))

        assert error is None
        assert run(revoked.is_subject_revoked("alice")) is False

    def test_acknowledges_non_object_events_without_effect(self) -> None:
        usecase, _, revoked = _usecase(_claims(events="not-an-object"))

        error = run(usecase.receive(_token(_claims(events="not-an-object"))))

        assert error is None
        assert run(revoked.is_subject_revoked("alice")) is False

    def test_second_delivery_is_acked_without_reprocessing(self) -> None:
        usecase, refresh, revoked = _usecase()
        claims = _claims()
        assert run(usecase.receive(_token(claims))) is None
        run(
            refresh.save(
                RefreshToken(token_hash="issued-after", client_id="alice", subject="alice")
            )
        )

        error = run(usecase.receive(_token(claims)))

        assert error is None
        assert run(refresh.find_by_token_hash("issued-after")) is not None
        assert run(revoked.is_subject_revoked("alice")) is True

    def test_remember_refuses_second_trace_of_same_jti(self) -> None:
        """Le second tracé d'un même ``jti`` échoue : la course est tranchée (issue #350)."""
        usecase, _, _ = _usecase()
        claims = _claims()

        first = run(usecase._remember(claims))
        second = run(usecase._remember(claims))

        assert first is True
        assert second is False

    def test_concurrent_deliveries_are_both_acked(self) -> None:
        """Deux livraisons simultanées du même SET : acquittées, sans exception (issue #350)."""
        usecase, _, revoked = _usecase()
        claims = _claims()
        token = _token(claims)

        async def _race() -> list[object]:
            results = await asyncio.gather(
                usecase.receive(token),
                usecase.receive(token),
            )
            return list(results)

        results = run(_race())

        assert results == [None, None]
        assert run(revoked.is_subject_revoked("alice")) is True

    @pytest.mark.parametrize(
        "claims",
        [
            {},
            {"iss": ""},
            _claims(sub_id={"format": "opaque", "id": "stream"}),
            _claims(sub_id={"format": "iss_sub", "iss": "https://evil.example", "sub": "alice"}),
            _claims(sub_id={"format": "iss_sub", "iss": _ISSUER, "sub": "carol"}),
            _claims(sub_id={"format": "iss_sub", "iss": _ISSUER, "sub": ""}),
            _claims(sub_id="not-an-object"),
            _claims(iat="now"),
        ],
    )
    def test_invalid_sets_are_rejected_without_500(self, claims: dict[str, object]) -> None:
        usecase, _, _ = _usecase(claims)

        error = run(usecase.receive(_token(claims)))

        assert error is not None
        assert error.status_code == 400
        assert error.error == "invalid_request"

    @pytest.mark.parametrize(
        ("offset", "accepted"),
        [
            (-3600, False),
            (-30, True),
            (30, True),
            (600, False),
        ],
    )
    def test_iat_freshness_window(self, offset: int, accepted: bool) -> None:
        """Le ``iat`` est admis dans une fenêtre glissante [-60 s, +600 s].

        Les décalages sont calculés **au moment de l'exécution** : une
        valeur figée à la collecte des paramètres serait rattrapée par la
        durée du run et ferait basculer un SET futur hors fenêtre (un
        ``iat`` de +600 s évalué au démarrage devient « frais » si le
        test s'exécute plus de 540 s plus tard).
        """
        claims = _claims(iat=int(time.time()) + offset)
        usecase, _, _ = _usecase(claims)

        error = run(usecase.receive(_token(claims)))

        assert (error is None) is accepted
        if error is not None:
            assert error.status_code == 400
            assert error.error == "invalid_request"

    def test_rejects_unreadable_token(self) -> None:
        usecase, _, _ = _usecase()

        error = run(usecase.receive("pas-un-jwt"))

        assert error is not None
        assert error.status_code == 400

    def test_rejects_undeclared_transmitter(self) -> None:
        usecase, _, _ = _usecase(_claims(iss="https://intruder.example"))

        error = run(usecase.receive(_token(_claims(iss="https://intruder.example"))))

        assert error is not None
        assert error.status_code == 400
        assert "transmitter" in error.error_description

    def test_rejects_when_metadata_unreachable(self) -> None:
        usecase, _, _ = _usecase(_claims(), metadata=None)

        error = run(usecase.receive(_token(_claims())))

        assert error is not None
        assert error.status_code == 400

    def test_rejects_when_signature_unverifiable(self) -> None:
        usecase, _, _ = _usecase(None)

        error = run(usecase.receive(_token(_claims())))

        assert error is not None
        assert error.status_code == 400

    def test_rejected_set_is_not_replayed(self) -> None:
        usecase, _, _ = _usecase(
            _claims(sub_id={"format": "iss_sub", "iss": _ISSUER, "sub": "carol"})
        )
        claims = _claims(sub_id={"format": "iss_sub", "iss": _ISSUER, "sub": "carol"})

        first = run(usecase.receive(_token(claims)))
        second = run(usecase.receive(_token(claims)))

        assert first is not None
        assert first.status_code == 400
        assert second is not None
        assert second.status_code == 400

    def test_metadata_fetcher_receives_document_url(self) -> None:
        fetcher = _StaticFetcher(_TX_METADATA)
        usecase, _, _ = _usecase(fetcher=fetcher)

        assert run(usecase.receive(_token(_claims()))) is None
        assert fetcher.calls >= 1


# ---------------------------------------------------------------------------
# Infrastructure : vérification JWKS et résolution de metadata
# ---------------------------------------------------------------------------


class _MetadataHandler(BaseHTTPRequestHandler):
    """Sert la metadata SSF, la discovery OIDC et le JWKS du transmitter."""

    ssf_doc: ClassVar[object] = None
    oidc_doc: ClassVar[object] = None
    jwks: ClassVar[object] = None

    def do_GET(self) -> None:
        """Rend le document demandé (404 si non servi)."""
        document: object = None
        if self.path == "/.well-known/ssf-configuration":
            document = type(self).ssf_doc
        elif self.path == "/.well-known/openid-configuration":
            document = type(self).oidc_doc
        elif self.path == "/jwks.json":
            document = type(self).jwks
        if document is None:
            self.send_response(404)
            self.end_headers()
            return
        payload = json.dumps(document).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:
        """Silence les logs du serveur de test."""


def _jwks() -> dict[str, object]:
    """JWKS public du transmitter de test, porteur du ``kid`` attendu."""
    jwk = RSAAlgorithm.to_jwk(_TX_KEY.public_key(), as_dict=True)
    jwk.update({"kid": _KID, "alg": "RS256", "use": "sig"})
    return {"keys": [jwk]}


def _serve_document(
    ssf_doc: object | Callable[[str], object] = None,
    oidc_doc: object | Callable[[str], object] = None,
    jwks: object = None,
) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    """Démarre le serveur statique sur un port libre et renvoie son issuer.

    Les documents peuvent être des callables recevant l'``issuer``
    résolu (une metadata ne peut connaître son propre issuer
    qu'après réservation du port).
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MetadataHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    issuer = f"http://127.0.0.1:{server.server_address[1]}"
    _MetadataHandler.ssf_doc = ssf_doc(issuer) if callable(ssf_doc) else ssf_doc
    _MetadataHandler.oidc_doc = oidc_doc(issuer) if callable(oidc_doc) else oidc_doc
    _MetadataHandler.jwks = jwks
    return server, thread, issuer


def _sign(payload: dict[str, object], *, key: object | None = None, kid: str = _KID) -> str:
    """Signe un SET en RS256 avec la clé du transmitter (ou une clé tierce)."""
    return pyjwt.encode(
        payload,
        key if key is not None else _TX_KEY,
        algorithm="RS256",
        headers={"kid": kid, "typ": SET_TYP},
    )


class TestJwksSetVerifier:
    """Couvre la vérification de signature et des claims exigés (RFC 8417)."""

    def _claims(self, **overrides: object) -> dict[str, object]:
        payload = _claims()
        payload.update(overrides)
        return payload

    def test_accepts_validly_signed_set(self) -> None:
        server, _, issuer = _serve_document(jwks=_jwks())
        verifier = JwksSetVerifier()
        claims = self._claims(iss=issuer, aud=_ISSUER)
        try:
            result = run(
                verifier.verify(
                    _sign(claims),
                    issuer=issuer,
                    audience=_ISSUER,
                    jwks_uri=f"{issuer}/jwks.json",
                )
            )
        finally:
            server.shutdown()

        assert result is not None
        assert result["iss"] == issuer

    @pytest.mark.parametrize(
        "overrides",
        [
            {"aud": "https://other.example"},
            {"iss": "https://other.example"},
            {"jti": None},
        ],
    )
    def test_rejects_invalid_claims(self, overrides: dict[str, object]) -> None:
        server, _, issuer = _serve_document(jwks=_jwks())
        verifier = JwksSetVerifier()
        claims = _claims(iss=issuer, aud=_ISSUER)
        claims.update(overrides)
        try:
            result = run(
                verifier.verify(
                    _sign(claims),
                    issuer=issuer,
                    audience=_ISSUER,
                    jwks_uri=f"{issuer}/jwks.json",
                )
            )
        finally:
            server.shutdown()

        assert result is None

    def test_rejects_signature_from_another_key(self) -> None:
        server, _, issuer = _serve_document(jwks=_jwks())
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        verifier = JwksSetVerifier()
        claims = self._claims(iss=issuer, aud=_ISSUER)
        try:
            result = run(
                verifier.verify(
                    _sign(claims, key=other_key),
                    issuer=issuer,
                    audience=_ISSUER,
                    jwks_uri=f"{issuer}/jwks.json",
                )
            )
        finally:
            server.shutdown()

        assert result is None

    def test_rejects_disallowed_algorithm(self) -> None:
        server, _, issuer = _serve_document(jwks=_jwks())
        verifier = JwksSetVerifier()
        claims = self._claims(iss=issuer, aud=_ISSUER)
        token = pyjwt.encode(claims, "cle-hmac-de-test-32-octets-minimum", algorithm="HS256")
        try:
            result = run(
                verifier.verify(
                    token,
                    issuer=issuer,
                    audience=_ISSUER,
                    jwks_uri=f"{issuer}/jwks.json",
                )
            )
        finally:
            server.shutdown()

        assert result is None

    def test_returns_none_when_jwks_unreachable(self) -> None:
        verifier = JwksSetVerifier()
        claims = self._claims(iss=_TX_ISSUER, aud=_ISSUER)

        result = run(
            verifier.verify(
                _sign(claims),
                issuer=_TX_ISSUER,
                audience=_ISSUER,
                jwks_uri="http://127.0.0.1:1/jwks.json",
            )
        )

        assert result is None

    def test_returns_none_for_unreadable_token(self) -> None:
        server, _, issuer = _serve_document(jwks=_jwks())
        verifier = JwksSetVerifier()
        try:
            result = run(
                verifier.verify(
                    "pas-un-jwt",
                    issuer=issuer,
                    audience=_ISSUER,
                    jwks_uri=f"{issuer}/jwks.json",
                )
            )
        finally:
            server.shutdown()

        assert result is None


class TestHttpSsfMetadataFetcher:
    """Couvre la résolution de metadata et son repli sur la discovery OIDC."""

    def test_resolves_ssrf_document_and_caches_it(self) -> None:
        server, _, issuer = _serve_document(
            ssf_doc=lambda url: {"issuer": url, "jwks_uri": f"{url}/jwks.json"},
            jwks=_jwks(),
        )
        fetcher = HttpSsfMetadataFetcher()
        try:
            first = run(fetcher.fetch(f"{issuer}/.well-known/ssf-configuration"))
            server.shutdown()
            second = run(fetcher.fetch(f"{issuer}/.well-known/ssf-configuration"))
        finally:
            server.shutdown()

        assert first is not None
        assert first.issuer == issuer
        assert first.jwks_uri == f"{issuer}/jwks.json"
        assert second == first

    def test_falls_back_to_oidc_discovery(self) -> None:
        server, _, issuer = _serve_document(
            oidc_doc=lambda url: {"issuer": url, "jwks_uri": f"{url}/jwks.json"}
        )
        fetcher = HttpSsfMetadataFetcher()
        try:
            metadata = run(fetcher.fetch(f"{issuer}/.well-known/ssf-configuration"))
        finally:
            server.shutdown()

        assert metadata is not None
        assert metadata.issuer == issuer

    @pytest.mark.parametrize(
        "ssf_doc, oidc_doc",
        [
            (None, None),
            ({"jwks_uri": "https://tx.example/jwks.json"}, None),
            ({"issuer": "https://tx.example"}, None),
            (["not", "an", "object"], None),
        ],
    )
    def test_incomplete_documents_render_none(self, ssf_doc: object, oidc_doc: object) -> None:
        server, _, issuer = _serve_document(ssf_doc=ssf_doc, oidc_doc=oidc_doc)
        fetcher = HttpSsfMetadataFetcher()
        try:
            metadata = run(fetcher.fetch(f"{issuer}/.well-known/ssf-configuration"))
        finally:
            server.shutdown()

        assert metadata is None


# ---------------------------------------------------------------------------
# Routes HTTP : montage conditionnel + réception de bout en bout
# ---------------------------------------------------------------------------


def _settings(
    tx_issuer: str | None, *, receiver: bool = True, ssf_enabled: bool = True
) -> Settings:
    """Paramètres du receiver : clients carol/dave, transmitter déclaré, profils seedés."""
    clients: list[dict[str, object]] = [_CAROL_CLIENT, _DAVE_CLIENT]
    if receiver:
        clients.append(
            {
                "client_id": "receiver-app",
                "client_secret": "receiver-secret",
                "scopes": "openid",
                "grant_types": ["client_credentials"],
                "client_type": "confidential",
                "sse_transmitter": {"issuer": tx_issuer},
            }
        )
    return Settings(
        issuer=_ISSUER,
        base_url=_ISSUER,
        jwks_algorithms=("RS256",),
        clients_seed=tuple(clients),
        users_seed={"carol": {"name": "Carol"}, "dave": {"name": "Dave"}},
        ssf_enabled=ssf_enabled,
    )


def _client_token(client: TestClient, client_id: str, secret: str) -> str:
    """Émet un access token ``client_credentials`` (son ``sub`` vaut le client)."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
            "scope": "openid",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _active(client: TestClient, token: str, *, secret: str = _CAROL_SECRET) -> bool:
    """Introspe le token avec le client ``carol`` et rend son état ``active``."""
    response = client.post(
        "/introspect",
        data={"token": token, "client_id": "carol", "client_secret": secret},
    )
    assert response.status_code == 200, response.text
    return bool(response.json()["active"])


def _push(client: TestClient, set_token: str) -> Response:
    """Pousse un SET au format ``application/secevent+jwt`` (RFC 8935 §2.2)."""
    return client.post(
        "/sse/events",
        content=set_token,
        headers={"Content-Type": "application/secevent+jwt"},
    )


def _e2e_set(tx_issuer: str, *, key: object | None = None, **overrides: object) -> str:
    """Signe un SET du transmitter local vers ``aud`` = issuer du OP."""
    payload: dict[str, object] = {
        "iss": tx_issuer,
        "aud": _ISSUER,
        "iat": int(time.time()),
        "jti": str(uuid.uuid4()),
        "sub_id": {"format": "iss_sub", "iss": _ISSUER, "sub": "carol"},
        "events": {EVENT_SESSIONS_REVOKED: {"event_timestamp": int(time.time())}},
    }
    payload.update(overrides)
    return _sign(payload, key=key)


def _transmitter() -> tuple[ThreadingHTTPServer, str]:
    """Démarre un transmitter local (metadata SSF + JWKS) et renvoie son issuer."""
    server, _, issuer = _serve_document(
        ssf_doc=lambda url: {"issuer": url, "jwks_uri": f"{url}/jwks.json"},
        jwks=_jwks(),
    )
    return server, issuer


class TestReceiverEndpoint:
    """Réception de bout en bout : transmitter statique local → révocation locale."""

    def test_set_reception_revokes_local_tokens(self) -> None:
        server, tx_issuer = _transmitter()
        set_token = _e2e_set(tx_issuer)
        try:
            with TestClient(create_app(_settings(tx_issuer))) as client:
                token = _client_token(client, "carol", _CAROL_SECRET)
                assert _active(client, token) is True

                first = _push(client, set_token)
                assert first.status_code == 200, first.text
                assert first.json() == {}
                assert _active(client, token) is False

                replay = _push(client, set_token)
                assert replay.status_code == 200, replay.text
                assert _active(client, token) is False
        finally:
            server.shutdown()

    def test_unknown_event_is_acknowledged_without_effect(self) -> None:
        server, tx_issuer = _transmitter()
        set_token = _e2e_set(
            tx_issuer,
            events={"https://schemas.openid.net/secevent/example/event-type/unknown": {}},
        )
        try:
            with TestClient(create_app(_settings(tx_issuer))) as client:
                token = _client_token(client, "carol", _CAROL_SECRET)
                response = _push(client, set_token)

                assert response.status_code == 200, response.text
                assert _active(client, token) is True
        finally:
            server.shutdown()

    def test_malformed_bodies_are_rejected(self) -> None:
        with TestClient(create_app(_settings(_TX_ISSUER))) as client:
            responses = [_push(client, body) for body in ('{"events": {}}', "", "a.b.c")]

        assert [response.status_code for response in responses] == [400, 400, 400]
        for response in responses:
            assert response.json()["error"] == "invalid_request"

    def test_set_from_undeclared_issuer_is_rejected(self) -> None:
        server, tx_issuer = _transmitter()
        set_token = _e2e_set(tx_issuer, iss="https://intruder.example")
        try:
            with TestClient(create_app(_settings(tx_issuer))) as client:
                token = _client_token(client, "carol", _CAROL_SECRET)
                response = _push(client, set_token)

                assert response.status_code == 400, response.text
                assert response.json()["error"] == "invalid_request"
                assert _active(client, token) is True
        finally:
            server.shutdown()

    def test_set_signed_by_another_key_is_rejected(self) -> None:
        server, tx_issuer = _transmitter()
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        set_token = _e2e_set(tx_issuer, key=other_key)
        try:
            with TestClient(create_app(_settings(tx_issuer))) as client:
                token = _client_token(client, "carol", _CAROL_SECRET)
                response = _push(client, set_token)

                assert response.status_code == 400, response.text
                assert _active(client, token) is True
        finally:
            server.shutdown()

    def test_endpoint_absent_without_declared_transmitter(self) -> None:
        with TestClient(create_app(_settings(None, receiver=False))) as client:
            response = _push(client, "a.b.c")

        assert response.status_code == 404

    def test_endpoint_absent_when_ssf_disabled(self) -> None:
        with TestClient(create_app(_settings(_TX_ISSUER, ssf_enabled=False))) as client:
            response = _push(client, "a.b.c")

        assert response.status_code == 404
