"""Test manuel du receiver Shared Signals (SSF / RISC, issue #327).

Smoke test du sample ``ssf-receiver-client``.

Lance le transmitter statif du sample (metadata SSF + JWKS sur le port
8011, module ``transmitter.py``) puis un serveur PurIdentityServer dédié
(port 8128, configuration générée par ``smoke_common.py`` : client
``sample-ssf-receiver-client`` déclarant son ``sse_transmitter``, flag
``ssf_enabled``) et joue le scénario de réception de SET poussés :

1. le transmitter local publie sa metadata (``/.well-known/ssf-configuration``)
   et son JWKS (le receiver ira y vérifier les signatures) ;
2. connexion d'Alice (``POST /login``) puis émission d'un code
   d'autorisation (``/authorize``) ;
3. échange du code contre un ``access_token`` (client confidentiel) ;
4. ``/userinfo`` rend le ``sub`` local d'Alice (UUID du pont identité) ;
5. ``/introspect`` du jeton -> ``active: true`` ;
6. ``POST /sse/events`` avec un corps JSON (pas un JWT) -> **400** ;
7. SET d'événement ``verification`` (connu mais non traitable localement)
   -> **200 ack silencieux**, le jeton reste actif ;
8. SET d'un issuer non déclaré **et** SET signé par une autre clé ->
   **400** (aucun 500), le jeton reste actif ;
9. SET RISC ``sessions-revoked`` pour Alice -> **200 {}** ;
   ``/introspect`` bascule en ``active: false`` et ``/userinfo`` répond
   401 (révocation locale du sujet, issue #327) ;
10. rejeu du même SET -> **200 ack** sans re-traitement (anti-replay).

Exécution (transmitter et serveur sont lancés par le test lui-même)::

    uv run python samples/ssf-receiver-client/smoke_test.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
from cryptography.hazmat.primitives.asymmetric import rsa

_PARENTS = list(Path(__file__).resolve().parents)
if str(_PARENTS[1]) not in sys.path:
    sys.path.insert(0, str(_PARENTS[1]))
if str(_PARENTS[0]) not in sys.path:
    sys.path.insert(0, str(_PARENTS[0]))

import transmitter  # ruff: ignore[module-import-not-at-top-of-file]
from smoke_common import run_server, watchdog  # ruff: ignore[module-import-not-at-top-of-file]

SERVER_PORT = 8128
SERVER_URL = f"http://127.0.0.1:{SERVER_PORT}"
REDIRECT_URI = f"{SERVER_URL}/callback"

CLIENT_ID = "sample-ssf-receiver-client"
CLIENT_SECRET = "sample-ssf-receiver-secret"
SCOPES = "openid profile"

_CLIENTS = (
    {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "client_type": "confidential",
        "scopes": SCOPES,
        "redirect_uris": [REDIRECT_URI],
        "sse_transmitter": {"issuer": transmitter.TX_ISSUER},
    },
)
_USERS = {"alice": {"email": "alice@example.com", "password": "password"}}
_USERS_SEED = {"alice": {"name": "Alice Martin"}}

_HTTP_TIMEOUT = 15
_DEADLINE = 120
_STEPS = 10


def _auth(token: str) -> dict[str, str]:
    """En-tête ``Authorization`` Bearer."""
    return {"Authorization": f"Bearer {token}"}


def _check_transmitter() -> None:
    """[1/10] Vérifie que le transmitter local publie metadata et JWKS."""
    metadata = httpx.get(f"{transmitter.TX_ISSUER}/.well-known/ssf-configuration", timeout=10)
    if metadata.status_code != 200:
        raise AssertionError(f"metadata transmitter HTTP {metadata.status_code}")
    body = metadata.json()
    if body.get("issuer") != transmitter.TX_ISSUER:
        raise AssertionError(f"issuer transmitter inattendu : {body.get('issuer')!r}")
    jwks = httpx.get(f"{transmitter.TX_ISSUER}/jwks.json", timeout=10)
    keys = jwks.json().get("keys", [])
    if not keys or keys[0].get("kid") != transmitter.KID:
        raise AssertionError(f"JWKS transmitter invalide : {keys!r}")
    print(f"  [1/{_STEPS}] transmitter statif en ligne (issuer={transmitter.TX_ISSUER})")


def _authorization_code(http: httpx.Client) -> str:
    """[2/10] Connecte Alice puis échange son consentement contre un code."""
    response = http.post(
        "/login",
        data={
            "username": "alice@example.com",
            "password": "password",
            "next": f"{SERVER_URL}/authorize",
        },
        follow_redirects=False,
    )
    if response.status_code != 302:
        raise AssertionError(f"/login HTTP {response.status_code} : {response.text}")
    response = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPES,
            "state": "st-receiver",
        },
        follow_redirects=False,
    )
    if response.status_code != 302:
        raise AssertionError(f"/authorize HTTP {response.status_code} : {response.text}")
    code = parse_qs(urlparse(response.headers["location"]).query).get("code", [""])[0]
    if not code:
        raise AssertionError(f"code d'autorisation absent : {response.headers.get('location')!r}")
    return code


def _access_token(http: httpx.Client, code: str) -> str:
    """[3/10] Échange le code contre un access_token (client confidentiel)."""
    response = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
    )
    if response.status_code != 200:
        raise AssertionError(f"/token HTTP {response.status_code} : {response.text}")
    return str(response.json()["access_token"])


def _subject(http: httpx.Client, token: str) -> str:
    """[4/10] Relève le ``sub`` local d'Alice via ``/userinfo``."""
    response = http.get("/userinfo", headers=_auth(token))
    if response.status_code != 200:
        raise AssertionError(f"/userinfo HTTP {response.status_code} : {response.text}")
    subject = response.json().get("sub")
    if not isinstance(subject, str) or not subject:
        raise AssertionError(f"sub absent de /userinfo : {response.text}")
    return subject


def _introspect(http: httpx.Client, token: str) -> bool:
    """Introspe le jeton et rend son état ``active``."""
    response = http.post(
        "/introspect",
        data={"token": token, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
    )
    if response.status_code != 200:
        raise AssertionError(f"/introspect HTTP {response.status_code} : {response.text}")
    return bool(response.json().get("active"))


def _push(set_token: str) -> tuple[int, str]:
    """Pousse un SET signé vers ``POST /sse/events`` du serveur de test."""
    return transmitter.push(SERVER_URL, set_token)


def _ack(set_token: str, expected: int, label: str) -> None:
    """Pousse un SET et vérifie le statut attendu (``expected``)."""
    status, body = _push(set_token)
    if status != expected:
        raise AssertionError(f"{label} : HTTP {status} au lieu de {expected} ({body})")


def _scenario(http: httpx.Client) -> None:
    """Joue le scénario complet de réception des SET poussés."""
    _check_transmitter()

    code = _authorization_code(http)
    print(f"  [2/{_STEPS}] login Alice + code d'autorisation émis ({code[:8]}...)")

    token = _access_token(http, code)
    print(f"  [3/{_STEPS}] échange du code -> access_token OK ({token[:24]}...)")

    subject = _subject(http, token)
    print(f"  [4/{_STEPS}] /userinfo -> sub local = {subject[:12]}...")

    if not _introspect(http, token):
        raise AssertionError("le jeton doit être actif avant réception d'un SET")
    print(f"  [5/{_STEPS}] /introspect -> active: true")

    status, body = transmitter.push(SERVER_URL, '{"events": {"type": "json"}}')
    if status != 400:
        raise AssertionError(f"corps JSON : HTTP {status} au lieu de 400 ({body})")
    if json.loads(body).get("error") != "invalid_request":
        raise AssertionError(f"corps JSON : erreur inattendue ({body})")
    print(f"  [6/{_STEPS}] POST /sse/events corps JSON (non JWT) -> 400 invalid_request")

    verification = transmitter.build_set(subject, SERVER_URL, event=transmitter.VERIFICATION)
    _ack(verification, 200, "SET verification")
    if not _introspect(http, token):
        raise AssertionError("un événement non recevable ne doit rien révoquer")
    print(f"  [7/{_STEPS}] SET verification (non recevable) -> 200 ack, jeton actif")

    foreign = transmitter.build_set(subject, SERVER_URL, iss="https://intruder.example")
    _ack(foreign, 400, "SET issuer non déclaré")
    wrong_key = transmitter.build_set(subject, SERVER_URL, key=_other_key())
    _ack(wrong_key, 400, "SET signé par une autre clé")
    if not _introspect(http, token):
        raise AssertionError("un SET refusé ne doit rien révoquer")
    print(f"  [8/{_STEPS}] SET issuer inconnu + signature erronée -> 400, jeton actif")

    revoking = transmitter.build_set(subject, SERVER_URL)
    _ack(revoking, 200, "SET sessions-revoked")
    if _introspect(http, token):
        raise AssertionError("/introspect doit passer à active: false après le SET")
    userinfo = http.get("/userinfo", headers=_auth(token))
    if userinfo.status_code != 401:
        raise AssertionError(f"/userinfo après révocation : HTTP {userinfo.status_code} ≠ 401")
    print(f"  [9/{_STEPS}] SET sessions-revoked -> 200 ; introspect active: false ; userinfo 401")

    _ack(revoking, 200, "rejeu du même SET")
    print(f"  [10/{_STEPS}] rejeu du même SET -> 200 ack (anti-replay)")


def _other_key() -> rsa.RSAPrivateKey:
    """Clé RSA distincte (négatif de signature)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _run_scenario() -> None:
    """Joue le scénario de bout en bout."""
    with httpx.Client(base_url=SERVER_URL, timeout=_HTTP_TIMEOUT) as http:
        _scenario(http)


def main() -> int:
    """Exécute le smoke test et renvoie le code de retour."""
    print(f"smoke SSF receiver (ports {transmitter.TX_PORT} transmitter / {SERVER_PORT} OP)...")
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            users=_USERS,
            users_seed=_USERS_SEED,
            extra_settings={"ssf_enabled": True},
        ),
    ):
        transmitter_server = transmitter.start_background()
        try:
            _run_scenario()
        finally:
            transmitter_server.shutdown()
    print("smoke SSF receiver OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
