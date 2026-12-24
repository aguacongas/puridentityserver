"""Tests du transmitter Shared Signals (SSF 1.0, CAEP, RISC — issue #326).

Couvre le domaine (événements, SET), les dépôts des streams, le client
push RFC 8935, le cas d'utilisation (metadata, authentification, CRUD,
vérification, poll RFC 8936, émission) et les routes HTTP (matrice
400/401/403/404, défis ``WWW-Authenticate``, montage conditionnel), plus
les hooks d'émission de ``/revoke`` et du réemploi de code d'autorisation.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar, TypeVar
from urllib.parse import parse_qs, urlparse

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from puridentityserver.application.ssf import (
    SsfConfig,
    SsfCreateStreamRequest,
    SsfError,
    SsfPollRequest,
    SsfPrincipal,
    SsfTransmitterUseCase,
    SsfVerificationRequest,
)
from puridentityserver.domain.api_resource import ApiResource
from puridentityserver.domain.authorization import Scope
from puridentityserver.domain.jwks import JWTAlgorithm
from puridentityserver.domain.revocation import RevokedToken, token_hash
from puridentityserver.domain.ssf import (
    DELIVERY_POLL,
    DELIVERY_PUSH,
    EVENT_CREDENTIAL_CHANGE,
    EVENT_SESSION_REVOKED,
    EVENT_SESSIONS_REVOKED,
    EVENT_VERIFICATION,
    SCOPE_SSF_MANAGE,
    SCOPE_SSF_READ,
    SET_TYP,
    SsfDelivery,
    SsfEvent,
    SsfPendingSet,
    SsfStream,
    event_body,
    events_delivered,
    set_payload,
)
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.factory import (
    build_ssf_stream_repository,
)
from puridentityserver.infrastructure.persistence.memory.keys import (
    InMemoryKeyPairRepository,
)
from puridentityserver.infrastructure.persistence.memory.revoked_tokens import (
    InMemoryRevokedTokenRepository,
)
from puridentityserver.infrastructure.persistence.memory.ssf_streams import (
    InMemorySsfStreamRepository,
)
from puridentityserver.infrastructure.persistence.sql.ssf_streams import (
    SQLSsfStreamRepository,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.ssf_delivery import HTTPSetPushNotifier
from puridentityserver.infrastructure.tokens import PyJWTTokenManager
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_SSF_CLIENT = {
    "client_id": "ssf-app",
    "client_secret": "ssf-secret",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid admin ssf.read ssf.manage",
    "grant_types": ["authorization_code", "client_credentials"],
    "client_type": "confidential",
}

_SSF_CLIENT_B = {
    "client_id": "ssf-app-b",
    "client_secret": "ssf-secret-b",
    "redirect_uris": ["https://app-b.example/callback"],
    "scopes": "openid ssf.read ssf.manage",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}

_ADMIN_API = {"name": "management", "scopes": ["admin"]}

#: Magasin de clés partagé : une seule génération RSA 4096 pour les tests unitaires.
_KEYS = DefaultKeyManager(InMemoryKeyPairRepository())


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone."""
    return asyncio.run(awaitable)


def _settings(**overrides: object) -> Settings:
    """Paramètres du transmitter activé, seeds client/API communs."""
    base: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "jwks_algorithms": ("RS256",),
        "clients_seed": (_SSF_CLIENT, _SSF_CLIENT_B),
        "api_resources_seed": (_ADMIN_API,),
        "ssf_enabled": True,
    }
    base.update(overrides)
    return Settings(**base)


def _app(**overrides: object) -> TestClient:
    """Client de test d'une application SSF montée."""
    return TestClient(create_app(_settings(**overrides)))


def _auth(token: str) -> dict[str, str]:
    """En-tête ``Authorization: Bearer``."""
    return {"Authorization": f"Bearer {token}"}


def _token(client: TestClient, scope: str = "openid ssf.read ssf.manage") -> str:
    """Émet un access token ``client_credentials`` pour le client seedé."""
    return _token_for(client, "ssf-app", "ssf-secret", scope)


def _token_for(
    client: TestClient,
    client_id: str,
    client_secret: str,
    scope: str = "openid ssf.read ssf.manage",
) -> str:
    """Émet un access token ``client_credentials`` pour le client indiqué."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _user_access_token(client: TestClient, email: str, scope: str) -> str:
    """Émet un access token ``authorization_code`` (PKCE) pour un compte connecté."""
    login = client.post(
        "/login",
        data={"username": email, "password": "password", "next": "/"},
        follow_redirects=False,
    )
    assert login.status_code == 302, login.text
    verifier = "puridentity-code-verifier-0123456789abcdefghijklmnopqrstuv"
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    authorize = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": "ssf-app",
            "redirect_uri": "https://app.example/callback",
            "scope": scope,
            "state": "state-admin",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert authorize.status_code == 302, authorize.text
    code = parse_qs(urlparse(authorize.headers["location"]).query)["code"][0]
    exchange = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "ssf-app",
            "client_secret": "ssf-secret",
            "code": code,
            "redirect_uri": "https://app.example/callback",
            "code_verifier": verifier,
        },
    )
    assert exchange.status_code == 200, exchange.text
    return str(exchange.json()["access_token"])


def _create_stream(
    client: TestClient,
    token: str,
    events: tuple[str, ...],
    *,
    delivery: dict[str, object] | None = None,
) -> dict[str, Any]:
    """Crée un stream et renvoie sa configuration (201 attendu)."""
    body: dict[str, object] = {"events_requested": list(events)}
    if delivery is not None:
        body["delivery"] = delivery
    response = client.post("/sse", json=body, headers=_auth(token))
    assert response.status_code == 201, response.text
    return response.json()


def _poll(
    client: TestClient, token: str, stream_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Appelle le endpoint de poll et renvoie le corps (200 attendu)."""
    response = client.post(f"/sse/{stream_id}/events", json=body or {}, headers=_auth(token))
    assert response.status_code == 200, response.text
    return response.json()


def _decode_sets(client: TestClient, sets: dict[str, str]) -> list[dict[str, Any]]:
    """Vérifie chaque SET contre le ``jwks_uri`` de la metadata et le décode."""
    jwks = client.get("/.well-known/jwks.json").json()
    decoded: list[dict[str, Any]] = []
    for jti, set_token in sets.items():
        header = pyjwt.get_unverified_header(set_token)
        key = next(item for item in jwks["keys"] if item["kid"] == header["kid"])
        payload = pyjwt.decode(
            set_token,
            RSAAlgorithm.from_jwk(json.dumps(key)),
            algorithms=[JWTAlgorithm.RS256.value],
            issuer=_ISSUER,
            options={"verify_aud": False},
        )
        assert payload["jti"] == jti
        decoded.append(payload)
    return decoded


def _s256_challenge(verifier: str) -> str:
    """Code challenge PKCE ``S256``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _stream(
    stream_id: str,
    *,
    pending: list[SsfPendingSet] | None = None,
    status: str = "enabled",
    events: tuple[str, ...] = (EVENT_SESSION_REVOKED,),
) -> SsfStream:
    """Construit un stream de test en mode poll."""
    return SsfStream(
        stream_id=stream_id,
        issuer=_ISSUER,
        audience="ssf-app",
        delivery=SsfDelivery(
            method=DELIVERY_POLL, endpoint_url=f"{_ISSUER}/sse/{stream_id}/events"
        ),
        events_requested=events,
        events_delivered=events_delivered(events),
        status=status,
        pending_sets=list(pending or []),
    )


def _mint(
    tm: PyJWTTokenManager,
    scopes: frozenset[Scope],
    *,
    subject: str = "alice",
    audience: str = "ssf-app",
    client_id: str = "ssf-app",
) -> str:
    """Signe un access token RS256 de test avec le magasin de clés partagé.

    Le claim privé ``client_id`` est posé comme à l'émission réelle (RFC 9068 §2.2) :
    la liste d'audiences attendues par défaut valide ``aud`` contre l'issuer,
    le ``client_id`` du jeton et les ApiResources enregistrées.
    """
    now = int(time.time())
    return run(
        tm.create_access_token(
            algorithm=JWTAlgorithm.RS256,
            issuer=_ISSUER,
            subject=subject,
            audience=audience,
            expires_at=now + 3600,
            issued_at=now,
            scopes=scopes,
            additional_claims={"client_id": client_id} if client_id else None,
        )
    )


class _CapturePush:
    """Notifier push factice : enregistre les appels, répond selon ``ok``."""

    def __init__(self, ok: bool = True, accepts: bool = True) -> None:
        self.ok = ok
        self.accepts = accepts
        self.calls: list[tuple[str, str, str]] = []

    def accepts_url(self, url: str) -> bool:
        """Filtre de destination configuré (issue #347 ; défaut : tout accepté)."""
        return self.accepts

    async def push(self, *, url: str, set_token: str, authorization_header: str) -> bool:
        """Capture l'appel puis retourne le résultat configuré."""
        self.calls.append((url, set_token, authorization_header))
        return self.ok


def _usecase(
    push: _CapturePush | None = None,
    rotate: Callable[[], Awaitable[object]] | None = None,
) -> tuple[SsfTransmitterUseCase, InMemorySsfStreamRepository, PyJWTTokenManager]:
    """Assemble le usecase sur dépôts mémoire avec les clés partagées."""
    streams = InMemorySsfStreamRepository()
    token_manager = PyJWTTokenManager(_KEYS)
    usecase = SsfTransmitterUseCase(
        SsfConfig(issuer=_ISSUER),
        streams,
        token_manager,
        InMemoryRevokedTokenRepository(),
        _KEYS,
        push_notifier=push,
        rotate_signing_keys=rotate,
    )
    return usecase, streams, token_manager


# ---------------------------------------------------------------------------
# Domaine
# ---------------------------------------------------------------------------


class TestSsfDomain:
    """Entités pures : calcul des événements livrés et corps des SET."""

    def test_events_delivered_intersects_supported(self) -> None:
        requested = (EVENT_SESSION_REVOKED, "https://example.com/unknown", EVENT_VERIFICATION)

        delivered = events_delivered(requested)

        assert delivered == frozenset({EVENT_SESSION_REVOKED, EVENT_VERIFICATION})

    def test_session_revoked_body_carries_admin_reason(self) -> None:
        body = event_body(
            SsfEvent(
                event_type=EVENT_SESSION_REVOKED,
                subject="alice",
                payload={},
                reason_admin="Révocation manuelle",
            )
        )

        assert body["initiating_entity"] == "admin"
        assert body["reason_admin"] == {"en": "Révocation manuelle"}
        assert body["event_timestamp"] == 0

    def test_session_revoked_omits_reason_when_absent(self) -> None:
        body = event_body(SsfEvent(event_type=EVENT_SESSION_REVOKED, subject="alice", payload={}))

        assert "reason_admin" not in body

    def test_credential_change_body_closed_fields(self) -> None:
        body = event_body(
            SsfEvent(
                event_type=EVENT_CREDENTIAL_CHANGE,
                subject="alice",
                payload={"annex": 1},
                reason_admin="Rotation",
            )
        )

        assert body["credential_type"] == "x509"
        assert body["change_type"] in {"create", "revoke", "update", "delete"}
        assert body["annex"] == 1

    def test_risc_body_only_timestamp(self) -> None:
        body = event_body(SsfEvent(event_type=EVENT_SESSIONS_REVOKED, subject="alice", payload={}))

        assert body == {"event_timestamp": 0}

    def test_set_payload_forbids_sub_and_exp(self) -> None:
        payload = set_payload(
            issuer=_ISSUER,
            audience="ssf-app",
            subject_id={"format": "iss_sub", "iss": _ISSUER, "sub": "alice"},
            event_type=EVENT_SESSION_REVOKED,
            event_body={"event_timestamp": 12},
            issued_at=100,
            jti="jti-1",
        )

        assert "sub" not in payload
        assert "exp" not in payload
        assert payload["iss"] == _ISSUER
        assert payload["aud"] == "ssf-app"
        assert payload["iat"] == 100
        assert payload["jti"] == "jti-1"
        assert payload["txn"]
        assert list(payload["events"]) == [EVENT_SESSION_REVOKED]
        assert payload["events"][EVENT_SESSION_REVOKED]["event_timestamp"] == 12


# ---------------------------------------------------------------------------
# Dépôts
# ---------------------------------------------------------------------------


class TestSsfStreamRepositories:
    """Cycle de vie des streams en mémoire et en SQL."""

    def test_memory_round_trip_and_defensive_copy(self) -> None:
        repo = InMemorySsfStreamRepository()
        pending = [
            SsfPendingSet(jti="j1", token="t1", event_type=EVENT_SESSION_REVOKED, issued_at=1)
        ]
        run(repo.save(_stream("s1", pending=pending)))

        loaded = run(repo.get("s1"))

        assert loaded is not None
        assert loaded.pending_sets == pending
        loaded.pending_sets.clear()
        assert run(repo.get("s1")).pending_sets == pending
        assert [item.stream_id for item in run(repo.list_all())] == ["s1"]
        assert run(repo.delete("s1")) is True
        assert run(repo.delete("s1")) is False
        assert run(repo.get("s1")) is None

    def test_memory_unknown_stream_is_none(self) -> None:
        repo = InMemorySsfStreamRepository()

        assert run(repo.get("absent")) is None

    def test_sql_round_trip_with_pending_sets(self, tmp_path: Path) -> None:
        repo = SQLSsfStreamRepository(f"sqlite+aiosqlite:///{tmp_path / 'ssf.db'}", 5000)
        run(repo.initialise())
        pending = [SsfPendingSet(jti="j2", token="t2", event_type=EVENT_VERIFICATION, issued_at=2)]

        run(repo.save(_stream("s2", pending=pending, events=(EVENT_VERIFICATION,))))

        loaded = run(repo.get("s2"))
        assert loaded is not None
        assert loaded.pending_sets == pending
        assert loaded.events_requested == (EVENT_VERIFICATION,)
        assert [item.stream_id for item in run(repo.list_all())] == ["s2"]
        assert run(repo.delete("s2")) is True
        assert run(repo.delete("s2")) is False
        assert run(repo.get("s2")) is None
        run(repo.close())

    def test_factory_builds_memory(self) -> None:
        repo = build_ssf_stream_repository(Settings(storage_type="memory"))

        assert isinstance(repo, InMemorySsfStreamRepository)

    def test_factory_builds_sql(self) -> None:
        repo = build_ssf_stream_repository(
            Settings(storage_type="sql", storage_dsn="sqlite:///memory")
        )

        assert isinstance(repo, SQLSsfStreamRepository)

    def test_factory_rejects_unknown_store_type(self) -> None:
        settings = Settings.model_construct(storage_type="cassandra")

        with pytest.raises(ValueError, match="non supporté"):
            build_ssf_stream_repository(settings)


# ---------------------------------------------------------------------------
# Transport push (RFC 8935)
# ---------------------------------------------------------------------------


class _SetCaptureHandler(BaseHTTPRequestHandler):
    """Capteure le SET poussé et répond selon les indicateurs de classe."""

    received: ClassVar[list[tuple[str, str | None, str | None, str | None, bytes]]] = []
    status: ClassVar[int] = 204
    redirect: ClassVar[bool] = False

    def do_POST(self) -> None:
        """Lit le corps, l'enregistre puis répond (204, 500 ou 302)."""
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        type(self).received.append(
            (
                self.path,
                self.headers.get("Content-Type"),
                self.headers.get("Accept"),
                self.headers.get("Authorization"),
                body,
            )
        )
        if type(self).redirect:
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()
            return
        self.send_response(type(self).status)
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        """Silence les logs du serveur de test."""


def _serve() -> tuple[ThreadingHTTPServer, threading.Thread]:
    """Démarre le serveur de capture sur un port libre en boucle."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SetCaptureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _prepare_capture(
    monkeypatch: pytest.MonkeyPatch, *, status: int = 204, redirect: bool = False
) -> None:
    """Réinitialise le captureur de SET pour un scénario donné."""
    monkeypatch.setattr(_SetCaptureHandler, "received", [])
    monkeypatch.setattr(_SetCaptureHandler, "status", status)
    monkeypatch.setattr(_SetCaptureHandler, "redirect", redirect)


class TestSetPushNotifier:
    """Client HTTP push : en-têtes exacts, un seul essai, échecs tolérés."""

    def test_posts_set_with_exact_headers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            ok = run(
                HTTPSetPushNotifier(allow_local_targets=True).push(
                    url=f"http://127.0.0.1:{port}/receiver",
                    set_token="set.jwt.token",
                    authorization_header="Bearer push_token_1",
                )
            )
        finally:
            server.shutdown()

        assert ok is True
        path, content_type, accept, authorization, body = _SetCaptureHandler.received[0]
        assert path == "/receiver"
        assert content_type == "application/secevent+jwt"
        assert accept == "application/json"
        assert authorization == "Bearer push_token_1"
        assert body == b"set.jwt.token"

    def test_posts_without_authorization_when_absent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            ok = run(
                HTTPSetPushNotifier(allow_local_targets=True).push(
                    url=f"http://127.0.0.1:{port}/receiver",
                    set_token="set.jwt.token",
                    authorization_header="",
                )
            )
        finally:
            server.shutdown()

        assert ok is True
        assert _SetCaptureHandler.received[0][3] is None

    def test_returns_false_on_server_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch, status=500)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            ok = run(
                HTTPSetPushNotifier(allow_local_targets=True).push(
                    url=f"http://127.0.0.1:{port}/receiver",
                    set_token="set.jwt.token",
                    authorization_header="",
                )
            )
        finally:
            server.shutdown()

        assert ok is False

    def test_single_attempt_on_redirect(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch, redirect=True)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            ok = run(
                HTTPSetPushNotifier(allow_local_targets=True).push(
                    url=f"http://127.0.0.1:{port}/receiver",
                    set_token="set.jwt.token",
                    authorization_header="",
                )
            )
        finally:
            server.shutdown()

        assert ok is False
        assert len(_SetCaptureHandler.received) == 1

    def test_returns_false_on_connection_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch)
        server, _ = _serve()
        port = server.server_address[1]
        server.shutdown()

        ok = run(
            HTTPSetPushNotifier(allow_local_targets=True).push(
                url=f"http://127.0.0.1:{port}/receiver",
                set_token="set.jwt.token",
                authorization_header="",
            )
        )

        assert ok is False

    def test_refuses_local_destination_without_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Aucune requête n'est émise vers une destination loopback sans opt-in (issue #347)."""
        _prepare_capture(monkeypatch)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            ok = run(
                HTTPSetPushNotifier().push(
                    url=f"http://127.0.0.1:{port}/receiver",
                    set_token="set.jwt.token",
                    authorization_header="",
                )
            )
        finally:
            server.shutdown()

        assert ok is False
        assert _SetCaptureHandler.received == []

    @pytest.mark.parametrize(
        "endpoint",
        [
            "http://127.0.0.1:8000/set",
            "http://10.0.0.1/set",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]:8000/set",
            "http://[fe80::1]/set",
            "file:///etc/passwd",
            "ftp://receiver.example/set",
            "http://user:pass@receiver.example/set",
        ],
    )
    def test_accepts_url_refuses_reserved_destinations(self, endpoint: str) -> None:
        """Schéma http(s) sans identifiants et adresse publique exigés (issue #347)."""
        assert HTTPSetPushNotifier().accepts_url(endpoint) is False

    def test_accepts_url_opens_local_targets_with_flag(self) -> None:
        """L'opt-in n'ouvre que les destinations locales, jamais les schémas interdits."""
        notifier = HTTPSetPushNotifier(allow_local_targets=True)

        assert notifier.accepts_url("http://127.0.0.1:8000/set") is True
        assert notifier.accepts_url("file:///etc/passwd") is False


# ---------------------------------------------------------------------------
# Cas d'utilisation
# ---------------------------------------------------------------------------


class TestSsfAuthenticate:
    """Matrice RFC 6750 §3 de l'en-tête Authorization."""

    def test_missing_header_returns_401_without_error(self) -> None:
        usecase, _, _ = _usecase()

        result = run(usecase.authenticate("", SCOPE_SSF_READ))

        assert isinstance(result, SsfError)
        assert result.status_code == 401
        assert result.challenge == "Bearer"

    def test_query_string_token_is_ignored_and_refused(self) -> None:
        usecase, _, token_manager = _usecase()
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}))

        result = run(usecase.authenticate(f"?access_token={token}", SCOPE_SSF_READ))

        assert isinstance(result, SsfError)
        assert result.status_code == 401
        assert result.challenge == "Bearer"

    def test_garbage_token_returns_invalid_token(self) -> None:
        usecase, _, _ = _usecase()

        result = run(usecase.authenticate("Bearer jeton-absolu", SCOPE_SSF_READ))

        assert isinstance(result, SsfError)
        assert result.status_code == 401
        assert result.challenge == 'Bearer error="invalid_token"'

    def test_revoked_token_returns_invalid_token(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        revoked = InMemoryRevokedTokenRepository()
        usecase = SsfTransmitterUseCase(
            SsfConfig(issuer=_ISSUER),
            InMemorySsfStreamRepository(),
            token_manager,
            revoked,
            _KEYS,
        )
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}))
        run(
            revoked.save(
                RevokedToken(
                    token_hash=token_hash(token),
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                )
            )
        )

        result = run(usecase.authenticate(f"Bearer {token}", SCOPE_SSF_READ))

        assert isinstance(result, SsfError)
        assert result.status_code == 401

    def test_missing_scope_returns_403(self) -> None:
        usecase, _, token_manager = _usecase()
        token = _mint(token_manager, frozenset({Scope.OPENID}))

        result = run(usecase.authenticate(f"Bearer {token}", SCOPE_SSF_MANAGE))

        assert isinstance(result, SsfError)
        assert result.status_code == 403
        assert result.challenge == 'Bearer error="insufficient_scope"'

    def test_valid_token_returns_principal(self) -> None:
        usecase, _, token_manager = _usecase()
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}), subject="alice")

        result = run(usecase.authenticate(f"Bearer {token}", SCOPE_SSF_READ))

        assert isinstance(result, SsfPrincipal)
        assert result.subject == "alice"


class TestSsfStreamsUseCase:
    """Cycle de vie des streams, vérification et poll côté usecase."""

    def test_metadata_shape(self) -> None:
        usecase, _, _ = _usecase()

        metadata = usecase.metadata()

        assert metadata["issuer"] == _ISSUER
        assert metadata["spec_version"] == "1_0"
        assert metadata["jwks_uri"] == f"{_ISSUER}/.well-known/jwks.json"
        assert metadata["configuration_endpoint"] == f"{_ISSUER}/sse"
        assert metadata["status_endpoint"] == f"{_ISSUER}/sse/status"
        assert metadata["verification_endpoint"] == f"{_ISSUER}/sse/verification"
        assert metadata["delivery_methods_supported"] == [DELIVERY_PUSH, DELIVERY_POLL]
        assert metadata["authorization_schemes"] == [{"spec_urn": "urn:ietf:rfc:6749"}]
        events = metadata["events_supported"]
        assert events
        assert not any("device-compliance-change" in str(item) for item in events)

    def test_create_defaults_to_poll_with_unique_endpoint(self) -> None:
        usecase, _, _ = _usecase()

        first = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        second = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert not isinstance(first, SsfError)
        assert not isinstance(second, SsfError)
        assert first["stream_id"] != second["stream_id"]
        delivery = first["delivery"]
        assert delivery["method"] == DELIVERY_POLL
        assert delivery["endpoint_url"] == f"{_ISSUER}/sse/{first['stream_id']}/events"

    def test_create_push_requires_endpoint_url(self) -> None:
        usecase, _, _ = _usecase()

        result = run(
            usecase.create_stream(
                SsfCreateStreamRequest(delivery_method=DELIVERY_PUSH),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert isinstance(result, SsfError)
        assert result.status_code == 400

    def test_create_push_refuses_destination_rejected_by_notifier(self) -> None:
        """La destination refusée par le notifier vaut 400 à la création (issue #347)."""
        usecase, streams, _ = _usecase(_CapturePush(accepts=False))

        result = run(
            usecase.create_stream(
                SsfCreateStreamRequest(
                    delivery_method=DELIVERY_PUSH,
                    delivery_endpoint_url="http://127.0.0.1:8000/set",
                ),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert isinstance(result, SsfError)
        assert result.status_code == 400
        assert run(streams.list_all()) == []

    def test_create_rejects_unknown_delivery_method(self) -> None:
        usecase, _, _ = _usecase()

        result = run(
            usecase.create_stream(
                SsfCreateStreamRequest(delivery_method="urn:example:carrier-pigeon"),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert isinstance(result, SsfError)
        assert result.status_code == 400

    def test_create_echoes_push_delivery(self) -> None:
        usecase, _, _ = _usecase()

        result = run(
            usecase.create_stream(
                SsfCreateStreamRequest(
                    delivery_method=DELIVERY_PUSH,
                    delivery_endpoint_url="https://receiver.example/set",
                    delivery_authorization_header="Bearer push_secret",
                ),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert not isinstance(result, SsfError)
        assert result["delivery"] == {
            "method": DELIVERY_PUSH,
            "endpoint_url": "https://receiver.example/set",
            "authorization_header": "Bearer push_secret",
        }

    def test_read_list_status_delete(self) -> None:
        usecase, _, _ = _usecase()
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_SESSION_REVOKED,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = created["stream_id"]

        read = run(usecase.read_stream(stream_id, SsfPrincipal(subject="ssf-app")))
        assert not isinstance(read, SsfError)
        assert read["stream_id"] == stream_id
        assert read["events_delivered"] == [EVENT_SESSION_REVOKED]
        assert read["aud"] == "ssf-app"

        listing = run(usecase.list_streams(SsfPrincipal(subject="ssf-app")))
        assert [item["stream_id"] for item in listing] == [stream_id]
        status = run(usecase.stream_status(stream_id, SsfPrincipal(subject="ssf-app")))
        assert status == {"stream_id": stream_id, "status": "enabled"}
        owner = SsfPrincipal(subject="ssf-app")
        assert run(usecase.delete_stream(stream_id, owner)) is None
        assert run(usecase.delete_stream(stream_id, owner)) is not None

    def test_list_empty_without_stream(self) -> None:
        usecase, _, _ = _usecase()

        assert run(usecase.list_streams(SsfPrincipal(subject="ssf-app"))) == []

    def test_unknown_stream_returns_404(self) -> None:
        usecase, _, _ = _usecase()
        principal = SsfPrincipal(subject="ssf-app")

        assert run(usecase.read_stream("absent", principal)).status_code == 404
        assert run(usecase.stream_status("absent", principal)).status_code == 404
        assert run(usecase.delete_stream("absent", principal)).status_code == 404

    def test_foreign_stream_is_isolated_between_clients(self) -> None:
        """Un stream n'est visible et manipulable que par son présentateur (issue #346)."""
        usecase, streams, _ = _usecase()
        owner = SsfPrincipal(subject="ssf-app")
        intruder = SsfPrincipal(subject="ssf-app-b")
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                owner,
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = created["stream_id"]

        assert run(usecase.list_streams(intruder)) == []
        assert run(usecase.read_stream(stream_id, intruder)).status_code == 404
        assert run(usecase.stream_status(stream_id, intruder)).status_code == 404
        assert run(usecase.delete_stream(stream_id, intruder)).status_code == 404
        verify = run(usecase.verify(SsfVerificationRequest(stream_id=stream_id), intruder))
        assert verify is not None
        assert verify.status_code == 404
        polled = run(usecase.poll(stream_id, SsfPollRequest(), intruder))
        assert isinstance(polled, SsfError)
        assert polled.status_code == 404

        stored = run(streams.get(stream_id))
        assert stored is not None
        assert stored.status == "enabled"
        owner_read = run(usecase.read_stream(stream_id, owner))
        assert not isinstance(owner_read, SsfError)

    def test_verify_enqueues_verification_set(self) -> None:
        usecase, streams, _ = _usecase()
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = created["stream_id"]

        error = run(
            usecase.verify(
                SsfVerificationRequest(stream_id=stream_id, state="abc"),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert error is None
        stored = run(streams.get(stream_id))
        assert stored is not None
        assert [item.event_type for item in stored.pending_sets] == [EVENT_VERIFICATION]

    def test_verify_unknown_stream_returns_404(self) -> None:
        usecase, _, _ = _usecase()

        error = run(
            usecase.verify(
                SsfVerificationRequest(stream_id="absent"),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert error is not None
        assert error.status_code == 404


class TestSsfPoll:
    """Endpoint de poll RFC 8936 : drain, acquittement, poll long."""

    def _stream_with_sets(self, usecase: SsfTransmitterUseCase, count: int) -> str:
        """Crée un stream de vérification et y empile ``count`` SET."""
        principal = SsfPrincipal(subject="ssf-app")
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                principal,
            )
        )
        assert not isinstance(created, SsfError)
        for index in range(count):
            run(
                usecase.verify(
                    SsfVerificationRequest(stream_id=created["stream_id"], state=f"state-{index}"),
                    principal,
                )
            )
        return str(created["stream_id"])

    def test_drain_reports_more_available(self) -> None:
        usecase, _, _ = _usecase()
        stream_id = self._stream_with_sets(usecase, 2)
        principal = SsfPrincipal(subject="ssf-app")

        first = run(usecase.poll(stream_id, SsfPollRequest(max_events=1), principal))

        assert len(first["sets"]) == 1
        assert first["moreAvailable"] is True
        second = run(usecase.poll(stream_id, SsfPollRequest(max_events=10), principal))
        assert len(second["sets"]) == 1
        assert second["moreAvailable"] is False
        third = run(usecase.poll(stream_id, SsfPollRequest(), principal))
        assert third == {"sets": {}, "moreAvailable": False}

    def test_ack_discards_acknowledged_set(self) -> None:
        usecase, streams, _ = _usecase()
        stream_id = self._stream_with_sets(usecase, 2)
        stored = run(streams.get(stream_id))
        assert stored is not None
        jtis = [item.jti for item in stored.pending_sets]

        result = run(
            usecase.poll(
                stream_id,
                SsfPollRequest(ack=(jtis[0],)),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert list(result["sets"]) == [jtis[1]]

    def test_zero_max_events_returns_pending_flag_only(self) -> None:
        usecase, _, _ = _usecase()
        stream_id = self._stream_with_sets(usecase, 1)

        result = run(
            usecase.poll(
                stream_id,
                SsfPollRequest(max_events=0),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert result == {"sets": {}, "moreAvailable": True}

    def test_unknown_stream_returns_404(self) -> None:
        usecase, _, _ = _usecase()

        result = run(
            usecase.poll(
                "absent",
                SsfPollRequest(),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert isinstance(result, SsfError)
        assert result.status_code == 404

    def test_long_poll_times_out_empty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("puridentityserver.application.ssf._LONG_POLL_SECONDS", 0.05)
        monkeypatch.setattr("puridentityserver.application.ssf._POLL_CHECK_SECONDS", 0.01)
        usecase, _, _ = _usecase()
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_VERIFICATION,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)

        result = run(
            usecase.poll(
                str(created["stream_id"]),
                SsfPollRequest(return_immediately=False),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert result == {"sets": {}, "moreAvailable": False}


class TestSsfEmission:
    """Émission vers les streams éligibles et livraison push."""

    def _create(self, usecase: SsfTransmitterUseCase, events: tuple[str, ...]) -> str:
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=events),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        return str(created["stream_id"])

    def test_emit_filters_disabled_and_unsubscribed_streams(self) -> None:
        usecase, streams, _ = _usecase()
        subscribed = self._create(usecase, (EVENT_SESSION_REVOKED,))
        other = self._create(usecase, (EVENT_CREDENTIAL_CHANGE,))

        run(
            usecase.emit(
                SsfEvent(
                    event_type=EVENT_SESSION_REVOKED,
                    subject="alice",
                    payload={},
                    reason_admin="Révocation",
                )
            )
        )

        assert len(run(streams.get(subscribed)).pending_sets) == 1
        assert run(streams.get(other)).pending_sets == []
        paused = run(streams.get(subscribed))
        paused.status = "paused"
        run(streams.save(paused))
        run(
            usecase.emit(
                SsfEvent(
                    event_type=EVENT_SESSION_REVOKED,
                    subject="alice",
                    payload={},
                    reason_admin="Révocation",
                )
            )
        )
        assert len(run(streams.get(subscribed)).pending_sets) == 1

    def test_push_failure_keeps_set_queued(self) -> None:
        push = _CapturePush(ok=False)
        usecase, streams, _ = _usecase(push=push)
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(
                    events_requested=(EVENT_VERIFICATION,),
                    delivery_method=DELIVERY_PUSH,
                    delivery_endpoint_url="https://receiver.example/set",
                    delivery_authorization_header="Bearer push_secret",
                ),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = str(created["stream_id"])

        run(
            usecase.verify(
                SsfVerificationRequest(stream_id=stream_id, state="s"),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert len(run(streams.get(stream_id)).pending_sets) == 1
        assert len(push.calls) == 1
        assert push.calls[0][2] == "Bearer push_secret"

    def test_push_success_empties_queue(self) -> None:
        push = _CapturePush(ok=True)
        usecase, streams, _ = _usecase(push=push)
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(
                    events_requested=(EVENT_VERIFICATION,),
                    delivery_method=DELIVERY_PUSH,
                    delivery_endpoint_url="https://receiver.example/set",
                    delivery_authorization_header="Bearer push_secret",
                ),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = str(created["stream_id"])

        run(
            usecase.verify(
                SsfVerificationRequest(stream_id=stream_id, state="s"),
                SsfPrincipal(subject="ssf-app"),
            )
        )

        assert run(streams.get(stream_id)).pending_sets == []
        assert push.calls[0][0] == "https://receiver.example/set"
        assert push.calls[0][2] == "Bearer push_secret"

    def test_trigger_requires_subject(self) -> None:
        usecase, _, _ = _usecase()

        result = run(usecase.trigger_credential_change("", "Rotation"))

        assert isinstance(result, SsfError)
        assert result.status_code == 400

    def test_trigger_without_rotation_returns_500(self) -> None:
        usecase, _, _ = _usecase()

        result = run(usecase.trigger_credential_change("alice", "Rotation"))

        assert isinstance(result, SsfError)
        assert result.status_code == 500

    def test_trigger_rotates_then_enqueues(self) -> None:
        calls: list[int] = []

        async def _rotate() -> None:
            calls.append(1)
            await asyncio.sleep(0)

        usecase, streams, _ = _usecase(rotate=_rotate)
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_CREDENTIAL_CHANGE,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = str(created["stream_id"])

        error = run(usecase.trigger_credential_change("user-42", "Rotation forcée"))

        assert error is None
        assert calls == [1]
        stored = run(streams.get(stream_id))
        assert [item.event_type for item in stored.pending_sets] == [EVENT_CREDENTIAL_CHANGE]

    def test_trigger_session_revoked_requires_subject(self) -> None:
        usecase, _, _ = _usecase()

        result = run(usecase.trigger_session_revoked("", "Révocation"))

        assert isinstance(result, SsfError)
        assert result.status_code == 400

    def test_trigger_session_revoked_emits_with_default_reason(self) -> None:
        usecase, streams, _ = _usecase()
        created = run(
            usecase.create_stream(
                SsfCreateStreamRequest(events_requested=(EVENT_SESSION_REVOKED,)),
                SsfPrincipal(subject="ssf-app"),
            )
        )
        assert not isinstance(created, SsfError)
        stream_id = str(created["stream_id"])

        error = run(usecase.trigger_session_revoked("alice", ""))

        assert error is None
        stored = run(streams.get(stream_id))
        assert [item.event_type for item in stored.pending_sets] == [EVENT_SESSION_REVOKED]


# ---------------------------------------------------------------------------
# Routes HTTP
# ---------------------------------------------------------------------------


class TestSsfRoutes:
    """Montage conditionnel et matrice des réponses HTTP du transmitter."""

    def test_flag_off_exposes_no_ssf_routes(self) -> None:
        with TestClient(create_app(_settings(ssf_enabled=False))) as client:
            assert client.get("/.well-known/ssf-configuration").status_code == 404
            assert client.post("/sse", json={}).status_code == 404
            discovery = client.get("/.well-known/openid-configuration").json()

        assert "ssf.read" not in discovery["scopes_supported"]
        assert "ssf.manage" not in discovery["scopes_supported"]

    def test_flag_on_exposes_metadata_and_discovery(self) -> None:
        with _app() as client:
            response = client.get("/.well-known/ssf-configuration")
            discovery = client.get("/.well-known/openid-configuration").json()

        assert response.status_code == 200
        body = response.json()
        assert body["issuer"] == _ISSUER
        assert body["spec_version"] == "1_0"
        assert body["configuration_endpoint"] == f"{_ISSUER}/sse"
        assert body["delivery_methods_supported"] == [DELIVERY_PUSH, DELIVERY_POLL]
        assert not any("device-compliance-change" in str(item) for item in body["events_supported"])
        assert "ssf.read" in discovery["scopes_supported"]
        assert "ssf.manage" in discovery["scopes_supported"]

    def test_create_stream_rejects_malformed_json_before_auth(self) -> None:
        with _app() as client:
            response = client.post(
                "/sse",
                content="{",
                headers={"Content-Type": "application/json"},
            )

        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"
        assert "WWW-Authenticate" not in response.headers

    def test_missing_credentials_returns_401_without_error(self) -> None:
        with _app() as client:
            response = client.post("/sse", json={"events_requested": []})

        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"

    def test_garbage_token_returns_401_invalid_token(self) -> None:
        with _app() as client:
            response = client.post(
                "/sse",
                json={"events_requested": []},
                headers=_auth("jeton-absolu"),
            )

        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'

    def test_insufficient_scope_returns_403(self) -> None:
        with _app() as client:
            token = _token(client, "openid")
            response = client.post(
                "/sse",
                json={"events_requested": []},
                headers=_auth(token),
            )

        assert response.status_code == 403
        assert response.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope"'

    def test_stream_lifecycle(self) -> None:
        with _app() as client:
            token = _token(client)
            created = _create_stream(client, token, (EVENT_VERIFICATION,))
            stream_id = created["stream_id"]
            assert created["delivery"]["method"] == DELIVERY_POLL
            assert created["delivery"]["endpoint_url"].endswith(f"/sse/{stream_id}/events")
            assert created["iss"] == _ISSUER
            assert created["aud"]
            assert created["events_delivered"] == [EVENT_VERIFICATION]

            read = client.get("/sse", params={"stream_id": stream_id}, headers=_auth(token))
            assert read.status_code == 200
            assert read.json()["stream_id"] == stream_id

            listing = client.get("/sse", headers=_auth(token))
            assert listing.status_code == 200
            assert [item["stream_id"] for item in listing.json()] == [stream_id]

            status = client.get(
                "/sse/status", params={"stream_id": stream_id}, headers=_auth(token)
            )
            assert status.status_code == 200
            assert status.json() == {"stream_id": stream_id, "status": "enabled"}

            missing = client.get("/sse", params={"stream_id": "absent"}, headers=_auth(token))
            assert missing.status_code == 404

            deleted = client.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token))
            assert deleted.status_code == 204
            again = client.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token))
            assert again.status_code == 404

    def test_error_paths_status_delete_verify_poll(self) -> None:
        """Authentification, corps malformé et 404 sur les routes restantes."""
        with _app() as client:
            token = _token(client)
            created = _create_stream(client, token, (EVENT_VERIFICATION,))
            stream_id = created["stream_id"]

            assert client.get("/sse/status", params={"stream_id": stream_id}).status_code == 401
            assert client.delete("/sse", params={"stream_id": stream_id}).status_code == 401
            assert (
                client.post("/sse/verification", json={"stream_id": stream_id}).status_code == 401
            )
            assert client.post(f"/sse/{stream_id}/events", json={}).status_code == 401

            bad = client.post(
                "/sse/verification",
                content="{",
                headers={**_auth(token), "Content-Type": "application/json"},
            )
            assert bad.status_code == 400
            assert "WWW-Authenticate" not in bad.headers

            unknown = client.get(
                "/sse/status", params={"stream_id": "absent"}, headers=_auth(token)
            )
            assert unknown.status_code == 404

            refused = client.post(
                "/sse",
                json={"delivery": {"method": "urn:methode-inconnue"}},
                headers=_auth(token),
            )
            assert refused.status_code == 400
            assert refused.json()["error"] == "invalid_request"

    def test_verification_set_is_signed_and_verifiable(self) -> None:
        with _app() as client:
            token = _token(client)
            created = _create_stream(client, token, (EVENT_VERIFICATION,))
            stream_id = created["stream_id"]

            response = client.post(
                "/sse/verification",
                json={"stream_id": stream_id, "state": "state-123"},
                headers=_auth(token),
            )

            assert response.status_code == 204
            assert response.content == b""
            polled = _poll(client, token, stream_id)
            assert polled["moreAvailable"] is False
            (payload,) = _decode_sets(client, polled["sets"])

        set_token = next(iter(polled["sets"].values()))
        header = pyjwt.get_unverified_header(set_token)
        assert header["typ"] == SET_TYP
        assert header["kid"]
        assert list(payload["events"]) == [EVENT_VERIFICATION]
        assert payload["events"][EVENT_VERIFICATION]["state"] == "state-123"
        assert payload["sub_id"] == {"format": "opaque", "id": stream_id}
        assert "sub" not in payload
        assert "exp" not in payload

    def test_verification_unknown_stream_returns_404(self) -> None:
        with _app() as client:
            token = _token(client)
            response = client.post(
                "/sse/verification",
                json={"stream_id": "absent", "state": "s"},
                headers=_auth(token),
            )

        assert response.status_code == 404

    def test_poll_unknown_stream_and_malformed_body(self) -> None:
        with _app() as client:
            token = _token(client)
            unknown = client.post("/sse/absent/events", json={}, headers=_auth(token))
            broken = client.post("/sse/absent/events", content="{", headers=_auth(token))

        assert unknown.status_code == 404
        assert broken.status_code == 400

    def test_foreign_client_cannot_see_or_touch_another_stream(self) -> None:
        """Cloisonnement des streams entre clients sur les routes (issue #346)."""
        with _app() as client:
            token_a = _token(client)
            created = _create_stream(client, token_a, (EVENT_VERIFICATION,))
            stream_id = created["stream_id"]
            token_b = _token_for(client, "ssf-app-b", "ssf-secret-b")

            listing = client.get("/sse", headers=_auth(token_b))
            assert listing.status_code == 200
            assert listing.json() == []

            read = client.get("/sse", params={"stream_id": stream_id}, headers=_auth(token_b))
            status = client.get(
                "/sse/status", params={"stream_id": stream_id}, headers=_auth(token_b)
            )
            deleted = client.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token_b))
            verified = client.post(
                "/sse/verification",
                json={"stream_id": stream_id, "state": "s"},
                headers=_auth(token_b),
            )
            polled = client.post(f"/sse/{stream_id}/events", json={}, headers=_auth(token_b))
            for response in (read, status, deleted, verified, polled):
                assert response.status_code == 404, response.text

            stored = client.get("/sse", params={"stream_id": stream_id}, headers=_auth(token_a))
            assert stored.status_code == 200

    @pytest.mark.parametrize(
        "endpoint",
        [
            "http://127.0.0.1:8000/set",
            "http://[::1]:8000/set",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
        ],
    )
    def test_create_push_refuses_unsafe_endpoint(self, endpoint: str) -> None:
        """Refus 400 d'une destination non publique ou non http(s) (issue #347)."""
        with _app(host="0.0.0.0") as client:
            token = _token(client)
            response = client.post(
                "/sse",
                json={
                    "events_requested": [EVENT_VERIFICATION],
                    "delivery": {"method": DELIVERY_PUSH, "endpoint_url": endpoint},
                },
                headers=_auth(token),
            )
            listing = client.get("/sse", headers=_auth(token))

        assert response.status_code == 400, response.text
        assert listing.json() == []

    def test_push_delivery_reaches_receiver(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _prepare_capture(monkeypatch)
        server, _ = _serve()
        try:
            port = server.server_address[1]
            with _app() as client:
                token = _token(client)
                created = _create_stream(
                    client,
                    token,
                    (EVENT_VERIFICATION,),
                    delivery={
                        "method": DELIVERY_PUSH,
                        "endpoint_url": f"http://127.0.0.1:{port}/receiver",
                        "authorization_header": "Bearer push_secret",
                    },
                )
                response = client.post(
                    "/sse/verification",
                    json={"stream_id": created["stream_id"], "state": "s"},
                    headers=_auth(token),
                )
                assert response.status_code == 204
                polled = _poll(client, token, created["stream_id"])
        finally:
            server.shutdown()

        # SET poussé avec succès : la file de poll est vide.
        assert polled["sets"] == {}
        path, _, _, authorization, body = _SetCaptureHandler.received[0]
        assert path == "/receiver"
        assert authorization == "Bearer push_secret"
        assert pyjwt.get_unverified_header(body.decode("ascii"))["typ"] == SET_TYP

    def test_admin_endpoint_requires_admin_claim(self) -> None:
        with _app() as client:
            token = _token(client)
            without_scope = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
                headers=_auth(token),
            )
            without_token = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
            )

        assert without_scope.status_code == 401
        assert without_scope.headers["WWW-Authenticate"] == "Bearer"
        assert without_token.status_code == 401

    def test_admin_endpoint_refuses_user_without_admin_role(self) -> None:
        """Un jeton émis à un utilisateur sans rôle ``admin`` reçoit un 403 (issue #345)."""
        settings = _settings(
            require_login=True,
            identity_seed_users={"bob": {"email": "bob@example.com", "password": "password"}},
            users_seed={"bob": {"roles": ["member"]}},
        )
        with TestClient(create_app(settings)) as client:
            token = _user_access_token(client, "bob@example.com", "openid admin")
            response = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
                headers=_auth(token),
            )

        assert response.status_code == 403
        assert response.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope"'

    def test_admin_endpoint_emits_credential_change(self) -> None:
        with _app() as client:
            token = _token(client)
            admin_token = _token(client, "openid admin")
            created = _create_stream(client, token, (EVENT_CREDENTIAL_CHANGE,))

            response = client.post(
                "/admin/ssf/events",
                json={
                    "event": "credential-change",
                    "sub": "user-42",
                    "reason": "Rotation planifiée",
                },
                headers=_auth(admin_token),
            )

            assert response.status_code == 200
            assert response.json() == {"emitted": "credential-change"}
            polled = _poll(client, token, created["stream_id"])
            (payload,) = _decode_sets(client, polled["sets"])
            body = payload["events"][EVENT_CREDENTIAL_CHANGE]
            assert body["credential_type"] == "x509"
            assert body["change_type"] == "create"
            assert body["reason_admin"]["en"] == "Rotation planifiée"
            assert payload["sub_id"]["sub"] == "user-42"
            # L'appelant conserve ses jetons après la rotation réelle des clés.
            after = client.get(
                "/sse", params={"stream_id": created["stream_id"]}, headers=_auth(token)
            )
            assert after.status_code == 200

    def test_admin_endpoint_emits_session_revoked(self) -> None:
        with _app() as client:
            token = _token(client)
            admin_token = _token(client, "openid admin")
            created = _create_stream(client, token, (EVENT_SESSION_REVOKED,))

            response = client.post(
                "/admin/ssf/events",
                json={
                    "event": "session-revoked",
                    "sub": "user-42",
                    "reason": "Révocation administrative",
                },
                headers=_auth(admin_token),
            )

            assert response.status_code == 200
            assert response.json() == {"emitted": "session-revoked"}
            polled = _poll(client, token, created["stream_id"])
            (payload,) = _decode_sets(client, polled["sets"])
            body = payload["events"][EVENT_SESSION_REVOKED]
            assert body["initiating_entity"] == "admin"
            assert body["reason_admin"]["en"] == "Révocation administrative"
            assert payload["sub_id"]["sub"] == "user-42"

    def test_admin_endpoint_validates_input(self) -> None:
        with _app() as client:
            admin_token = _token(client, "openid admin")
            unknown_event = client.post(
                "/admin/ssf/events",
                json={"event": "device-compliance-change", "sub": "u"},
                headers=_auth(admin_token),
            )
            missing_sub = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "reason": "r"},
                headers=_auth(admin_token),
            )
            missing_sub_session = client.post(
                "/admin/ssf/events",
                json={"event": "session-revoked", "reason": "r"},
                headers=_auth(admin_token),
            )
            broken_body = client.post(
                "/admin/ssf/events",
                content="{",
                headers={**_auth(admin_token), "Content-Type": "application/json"},
            )

        assert unknown_event.status_code == 400
        assert missing_sub.status_code == 400
        assert missing_sub_session.status_code == 400
        assert broken_body.status_code == 400

    def test_admin_route_absent_when_admin_protection_disabled(self) -> None:
        with _app(admin_required_claim_values=()) as client:
            response = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
            )
            metadata = client.get("/.well-known/ssf-configuration")

        assert response.status_code == 404
        assert metadata.status_code == 200

    def test_admin_route_lives_on_administration_server(self) -> None:
        """La route de déclenchement suit le serveur admin (issue #386).

        ``role=admin`` la sert protégée (401 sans jeton) ; ``role=protocol``
        ne la connaît plus (404) tandis que les routes publiques SSF restent
        montées côté protocole.
        """
        with _app(role="admin") as client:
            admin_route = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
            )

        with _app(role="protocol") as client:
            protocol_route = client.post(
                "/admin/ssf/events",
                json={"event": "credential-change", "sub": "u"},
            )
            metadata = client.get("/.well-known/ssf-configuration")

        assert admin_route.status_code == 401
        assert admin_route.headers["WWW-Authenticate"] == "Bearer"
        assert protocol_route.status_code == 404
        assert metadata.status_code == 200


# ---------------------------------------------------------------------------
# Hooks d'émission
# ---------------------------------------------------------------------------


class TestSsfEmissionHooks:
    """Les révocations de l'OP deviennent des SET vers les streams éligibles."""

    def test_revoke_emits_session_and_sessions_revoked(self) -> None:
        with _app() as client:
            token = _token(client)
            victim = _token(client, "openid")
            created = _create_stream(client, token, (EVENT_SESSION_REVOKED, EVENT_SESSIONS_REVOKED))
            stream_id = created["stream_id"]

            response = client.post(
                "/revoke",
                data={
                    "token": victim,
                    "client_id": "ssf-app",
                    "client_secret": "ssf-secret",
                },
            )

            assert response.status_code == 200
            refused = client.get("/sse", params={"stream_id": stream_id}, headers=_auth(victim))
            assert refused.status_code == 401
            polled = _poll(client, token, stream_id)
            payloads = _decode_sets(client, polled["sets"])

        event_types = sorted(next(iter(item["events"])) for item in payloads)
        assert event_types == sorted([EVENT_SESSION_REVOKED, EVENT_SESSIONS_REVOKED])
        revoked_set = next(item for item in payloads if EVENT_SESSION_REVOKED in item["events"])
        assert revoked_set["events"][EVENT_SESSION_REVOKED]["reason_admin"]["en"]
        assert revoked_set["sub_id"] == {"format": "iss_sub", "iss": _ISSUER, "sub": "ssf-app"}

    def test_revoke_unknown_token_emits_nothing(self) -> None:
        with _app() as client:
            token = _token(client)
            created = _create_stream(client, token, (EVENT_SESSION_REVOKED,))

            response = client.post(
                "/revoke",
                data={
                    "token": "jeton-inconnu",
                    "client_id": "ssf-app",
                    "client_secret": "ssf-secret",
                },
            )
            polled = _poll(client, token, created["stream_id"])

        assert response.status_code == 200
        assert polled == {"sets": {}, "moreAvailable": False}

    def test_code_replay_emits_session_revoked(self) -> None:
        # Le hook émet sur ``auth_code.subject`` : le login est requis pour
        # qu'un sujet (et donc un ``sub_id``) existe sur le code.
        settings = _settings(
            require_login=True,
            identity_seed_users={"alice": {"email": "alice@example.com", "password": "password"}},
        )
        with TestClient(create_app(settings)) as client:
            token = _token(client)
            created = _create_stream(client, token, (EVENT_SESSION_REVOKED,))
            login = client.post(
                "/login",
                data={
                    "username": "alice@example.com",
                    "password": "password",
                    "next": "/",
                },
                follow_redirects=False,
            )
            assert login.status_code == 302
            auth = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": "ssf-app",
                    "redirect_uri": "https://app.example/callback",
                    "scope": "openid",
                    "code_challenge": _s256_challenge("verifier-verifier"),
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            code = parse_qs(urlparse(auth.headers["location"]).query)["code"][0]
            exchange = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://app.example/callback",
                "client_id": "ssf-app",
                "client_secret": "ssf-secret",
                "code_verifier": "verifier-verifier",
            }
            first = client.post("/token", data=exchange)
            replay = client.post("/token", data=exchange)

            assert first.status_code == 200
            assert replay.status_code == 400
            polled = _poll(client, token, created["stream_id"])
            (payload,) = _decode_sets(client, polled["sets"])

        body = payload["events"][EVENT_SESSION_REVOKED]
        assert body["reason_admin"]["en"]
        assert body["initiating_entity"] == "admin"
        assert payload["sub_id"]["format"] == "iss_sub"
        assert payload["sub_id"]["sub"]


def test_ssf_push_allow_local_targets_env_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """`PURIDENTITYSERVER_SSF_PUSH_ALLOW_LOCAL_TARGETS` ouvre les cibles locales."""
    assert Settings(_env_file=None).ssf_push_allow_local_targets is False

    monkeypatch.setenv("PURIDENTITYSERVER_SSF_PUSH_ALLOW_LOCAL_TARGETS", "true")
    assert Settings(_env_file=None).ssf_push_allow_local_targets is True


class _StubApiResourceReader:
    """Lecteur d'ApiResources factice pour les tests de validation d'audience."""

    def __init__(self, resources: list[ApiResource]) -> None:
        self._resources = resources

    async def find_by_name(self, name: str) -> ApiResource | None:
        """Retourne la resource portant ``name``, ou ``None``."""
        for resource in self._resources:
            if resource.name == name:
                return resource
        return None

    async def find_all(self) -> list[ApiResource]:
        """Retourne toutes les resources enregistrées."""
        return list(self._resources)


class TestSsfAudience:
    """Couvre la validation de l'audience (RFC 9068 §4) du transmitter SSF."""

    def _usecase(
        self,
        token_manager: PyJWTTokenManager,
        *,
        expected_audiences: tuple[str, ...] = (),
        api_resources: _StubApiResourceReader | None = None,
    ) -> SsfTransmitterUseCase:
        return SsfTransmitterUseCase(
            SsfConfig(
                issuer=_ISSUER,
                expected_audiences=expected_audiences,
                api_resources=api_resources,
            ),
            InMemorySsfStreamRepository(),
            token_manager,
            InMemoryRevokedTokenRepository(),
            _KEYS,
        )

    def _result(
        self,
        usecase: SsfTransmitterUseCase,
        token: str,
    ) -> SsfPrincipal | SsfError:
        return run(usecase.authenticate(f"Bearer {token}", SCOPE_SSF_READ))

    def test_client_id_audience_is_accepted(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}))

        result = self._result(self._usecase(token_manager), token)

        assert isinstance(result, SsfPrincipal)
        assert result.subject == "alice"

    def test_issuer_audience_is_accepted(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(
            token_manager,
            frozenset({Scope(SCOPE_SSF_READ)}),
            audience=_ISSUER,
        )

        result = self._result(self._usecase(token_manager), token)

        assert isinstance(result, SsfPrincipal)

    def test_foreign_audience_is_refused(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}), audience="other-app")

        result = self._result(self._usecase(token_manager), token)

        assert isinstance(result, SsfError)
        assert result.status_code == 401
        assert result.error == "invalid_token"

    def test_token_without_client_id_claim_is_refused(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}), client_id="")

        result = self._result(self._usecase(token_manager), token)

        assert isinstance(result, SsfError)
        assert result.status_code == 401

    def test_api_resource_audience_is_accepted(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(
            token_manager,
            frozenset({Scope(SCOPE_SSF_READ)}),
            audience="sample-api",
        )
        usecase = self._usecase(
            token_manager,
            api_resources=_StubApiResourceReader([ApiResource(name="sample-api")]),
        )

        result = self._result(usecase, token)

        assert isinstance(result, SsfPrincipal)

    def test_api_resource_indicator_audience_is_accepted(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(
            token_manager,
            frozenset({Scope(SCOPE_SSF_READ)}),
            audience="https://api.example/protected",
        )
        usecase = self._usecase(
            token_manager,
            api_resources=_StubApiResourceReader(
                [ApiResource(name="sample-api", indicator="https://api.example/protected")]
            ),
        )

        result = self._result(usecase, token)

        assert isinstance(result, SsfPrincipal)

    def test_api_resource_without_reader_is_refused(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(
            token_manager,
            frozenset({Scope(SCOPE_SSF_READ)}),
            audience="sample-api",
        )

        result = self._result(self._usecase(token_manager), token)

        assert isinstance(result, SsfError)
        assert result.status_code == 401

    def test_explicit_expected_audiences_override_default(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(
            token_manager,
            frozenset({Scope(SCOPE_SSF_READ)}),
            audience="explicit-app",
        )
        usecase = self._usecase(token_manager, expected_audiences=("explicit-app",))

        result = self._result(usecase, token)

        assert isinstance(result, SsfPrincipal)

    def test_explicit_list_refuses_client_id_audience(self) -> None:
        token_manager = PyJWTTokenManager(_KEYS)
        token = _mint(token_manager, frozenset({Scope(SCOPE_SSF_READ)}))
        usecase = self._usecase(token_manager, expected_audiences=("explicit-app",))

        result = self._result(usecase, token)

        assert isinstance(result, SsfError)
        assert result.status_code == 401
