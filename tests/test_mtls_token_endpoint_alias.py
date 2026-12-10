"""Tests de l'alias mTLS du token endpoint (RFC 8705 §5, issue #318).

L'OP publie ``mtls_endpoint_aliases.token_endpoint`` sous le chemin dédié
``/mtls/token``, servi par le même handler que ``/token`` : la suite de
certification joue alors ses modules « …-at-non-alias-token-endpoint » au
lieu de les sauter. Les URLs ``aud`` des ``client_assertion`` et ``htu``
des preuves DPoP admettent l'alias autant que la valeur canonique.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.domain.dpop import DPOP_PROOF_TYPE
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_TOKEN_ENDPOINT = f"{_ISSUER}/token"
_ALIAS_ENDPOINT = f"{_ISSUER}/mtls/token"
_REDIRECT_URI = "https://app.example/callback"
_CLIENT_ID = "alias-app"
_CLIENT_SECRET = "alias-super-secret"
_JWT_CLIENT_ID = "alias-jwt-app"
_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_KID = "alias-kid-1"
_JTI = itertools.count(1)

_CLIENT_JSON = {
    "client_id": _CLIENT_ID,
    "client_secret": _CLIENT_SECRET,
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code", "client_credentials"],
    "client_type": "confidential",
}


def _rsa_material() -> tuple[RSAPrivateKey, tuple[dict[str, object], ...]]:
    """Clé privée RSA de test et JWKS embarqué ``n``/``e`` pour le seed."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()

    def b64(value: int) -> str:
        length = (value.bit_length() + 7) // 8
        raw = value.to_bytes(length, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    jwk: dict[str, object] = {
        "kty": "RSA",
        "use": "sig",
        "kid": _KID,
        "alg": "RS256",
        "n": b64(numbers.n),
        "e": b64(numbers.e),
    }
    return private, (jwk,)


_PRIVATE_KEY, _JWKS = _rsa_material()
_JWT_CLIENT_JSON = {
    "client_id": _JWT_CLIENT_ID,
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code", "client_credentials"],
    "client_type": "confidential",
    "token_endpoint_auth_method": "private_key_jwt",
    "jwks": list(_JWKS),
}


def _app() -> FastAPI:
    """Application mémoire avec un client secret et un client ``private_key_jwt``."""
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            clients_seed=(_CLIENT_JSON, _JWT_CLIENT_JSON),
        )
    )


def _assertion(audience: str) -> str:
    """Assertion ``private_key_jwt`` fraîche (``iss = sub = client_id``)."""
    now = datetime.now(timezone.utc)
    payload = {
        "iss": _JWT_CLIENT_ID,
        "sub": _JWT_CLIENT_ID,
        "aud": audience,
        "exp": int(now.timestamp()) + 600,
        "iat": int(now.timestamp()),
    }
    return str(pyjwt.encode(payload, _PRIVATE_KEY, algorithm="RS256", headers={"kid": _KID}))


def _ec_jwk(key: ec.EllipticCurvePrivateKey) -> dict[str, str]:
    """JWK public EC (P-256) transporté par l'en-tête ``jwk`` d'une preuve."""
    numbers = key.public_key().public_numbers()

    def b64url(value: int) -> str:
        raw = value.to_bytes(32, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return {"kty": "EC", "crv": "P-256", "x": b64url(numbers.x), "y": b64url(numbers.y)}


def _proof(key: ec.EllipticCurvePrivateKey, htu: str) -> str:
    """Preuve DPoP ES256 signée pour ``htu`` (RFC 9449 §4.3)."""
    return str(
        pyjwt.encode(
            {
                "jti": f"alias-jti-{next(_JTI)}",
                "htm": "POST",
                "htu": htu,
                "iat": int(time.time()),
            },
            key,
            algorithm="ES256",
            headers={"typ": DPOP_PROOF_TYPE, "jwk": _ec_jwk(key)},
        )
    )


def _s256_challenge(verifier: str) -> str:
    """Empreinte S256 d'un code verifier PKCE (RFC 7636 §4.2)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _redirect_query(location: str) -> dict[str, list[str]]:
    """Paramètres de l'URL de redirection d'autorisation."""
    return parse_qs(urlparse(location).query)


def test_discovery_publishes_distinct_mtls_token_endpoint_alias() -> None:
    """Le document publie un alias distinct de ``token_endpoint`` (RFC 8705 §5)."""
    with TestClient(_app()) as client:
        metadata = client.get("/.well-known/openid-configuration").json()

    assert metadata["mtls_endpoint_aliases"]["token_endpoint"] == _ALIAS_ENDPOINT
    assert metadata["mtls_endpoint_aliases"]["token_endpoint"] != metadata["token_endpoint"]


def test_alias_route_completes_client_credentials_exchange() -> None:
    """``POST /mtls/token`` sert le même handler que ``POST /token``."""
    with TestClient(_app()) as client:
        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _CLIENT_ID,
                "client_secret": _CLIENT_SECRET,
                "scope": "openid",
            },
        )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]


def test_alias_route_completes_authorization_code_exchange() -> None:
    """L'échange de code complet passe par l'alias, certificat ou non."""
    with TestClient(_app()) as client:
        auth = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": _CLIENT_ID,
                "redirect_uri": _REDIRECT_URI,
                "scope": "openid",
                "code_challenge": _s256_challenge("alias-verifier"),
            },
            follow_redirects=False,
        )
        code = _redirect_query(str(auth.headers["location"]))["code"][0]

        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": _REDIRECT_URI,
                "client_id": _CLIENT_ID,
                "client_secret": _CLIENT_SECRET,
                "code_verifier": "alias-verifier",
            },
        )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]


def test_client_assertion_with_alias_audience_is_accepted() -> None:
    """La ``client_assertion`` signée avec l'URL alias est admise (issue #318)."""
    with TestClient(_app()) as client:
        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _JWT_CLIENT_ID,
                "scope": "openid",
                "client_assertion": _assertion(_ALIAS_ENDPOINT),
                "client_assertion_type": _ASSERTION_TYPE,
            },
        )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]


def test_client_assertion_with_canonical_audience_is_still_accepted() -> None:
    """La valeur canonique reste admise : l'alias étend les audiences, il ne les remplace pas."""
    with TestClient(_app()) as client:
        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _JWT_CLIENT_ID,
                "scope": "openid",
                "client_assertion": _assertion(_TOKEN_ENDPOINT),
                "client_assertion_type": _ASSERTION_TYPE,
            },
        )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]


def test_dpop_proof_validated_against_the_alias_route() -> None:
    """Le ``htu`` attendu de ``/mtls/token`` est l'alias publié (RFC 9449 §4.3)."""
    key = ec.generate_private_key(ec.SECP256R1())
    with TestClient(_app()) as client:
        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _CLIENT_ID,
                "client_secret": _CLIENT_SECRET,
                "scope": "openid",
            },
            headers={"DPoP": _proof(key, _ALIAS_ENDPOINT)},
        )

    assert response.status_code == 200, response.text
    assert response.json()["access_token"]


def test_dpop_proof_for_alias_is_rejected_at_canonical_route() -> None:
    """Une preuve scellée sur l'alias ne vaut pas pour ``/token``."""
    key = ec.generate_private_key(ec.SECP256R1())
    with TestClient(_app()) as client:
        response = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _CLIENT_ID,
                "client_secret": _CLIENT_SECRET,
                "scope": "openid",
            },
            headers={"DPoP": _proof(key, _ALIAS_ENDPOINT)},
        )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_dpop_proof"


def test_dpop_proof_for_canonical_is_rejected_at_alias_route() -> None:
    """Une preuve scellée sur ``/token`` ne vaut pas pour l'alias."""
    key = ec.generate_private_key(ec.SECP256R1())
    with TestClient(_app()) as client:
        response = client.post(
            "/mtls/token",
            data={
                "grant_type": "client_credentials",
                "client_id": _CLIENT_ID,
                "client_secret": _CLIENT_SECRET,
                "scope": "openid",
            },
            headers={"DPoP": _proof(key, _TOKEN_ENDPOINT)},
        )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_dpop_proof"
