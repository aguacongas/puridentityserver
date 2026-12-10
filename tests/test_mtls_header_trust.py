"""Confiance aux en-têtes de certificat client mTLS (CWE-290, issue #320).

Les en-têtes de proxy (``X-SSL-Client-Cert``…) ne sont crus qu'en présence
du secret partagé proxy ↔ OP (``X-Proxy-Secret``, configuré via
``Settings.client_certificate_proxy_secret``) : sans secret configuré,
avec un secret faux ou absent de la requête, les en-têtes sont ignorés
(fail-closed) — un appel direct à l'origin, qui contourne le proxy de
terminaison, ne peut pas se faire passer pour un client ``tls_client_auth``.

Le contexte TLS terminé par le serveur lui-même (``ssl_object`` d'uvicorn)
reste toujours accepté : c'est l'OP qui l'a vu, aucun secret n'est requis.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from ssl import SSLSocket

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from puridentityserver.domain.authorization import der_certificate_hash
from puridentityserver.infrastructure.client_tls import (
    PROXY_SECRET_HEADER,
    ClientCertificateHeaderNames,
    extract_client_certificate,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_REDIRECT_URI = "https://app.example/callback"
#: Secret partagé proxy ↔ OP des apps de test (issue #320).
_PROXY_SECRET = "test-proxy-secret"


def _certificate(common_name: str) -> tuple[bytes, bytes]:
    """Certificat auto-signé de test : couple ``(DER, PEM)``."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=48))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(Encoding.DER), certificate.public_bytes(Encoding.PEM)


_DER, _PEM = _certificate("spoofed-client.example")
_PEM_TEXT = _PEM.decode("ascii")
_CERT_HASH = der_certificate_hash(_DER)


class _FakeSSLSocket(SSLSocket):
    """``ssl.SSLSocket`` factice exposant le certificat « présenté » en TLS direct.

    Simule le ``request.scope["ssl_object"]`` qu'uvicorn fournit derrière une
    terminaison TLS directe, sans ouvrir de socket réelle.
    """

    def __init__(self, der: bytes) -> None:
        self._der = der

    def getpeercert(self, binary_form: bool = False) -> dict[str, object] | bytes:
        """Certificat présent : DER si demandé, sinon dict vide (forme minimale)."""
        return self._der if binary_form else {}


def _request(headers: dict[str, str] | None = None, *, ssl_object: object | None = None) -> Request:
    """Requête ASGI minimale portant les en-têtes et/ou le contexte TLS fournis."""
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": [
            (name.lower().encode("latin-1"), value.encode("latin-1"))
            for name, value in (headers or {}).items()
        ],
        "client": ("127.0.0.1", 4242),
        "server": ("127.0.0.1", 443),
    }
    if ssl_object is not None:
        scope["ssl_object"] = ssl_object
    return Request(scope)


def _proxy_headers(secret: str | None = _PROXY_SECRET) -> dict[str, str]:
    """En-têtes d'un proxy de test : PEM du certificat + secret éventuel."""
    headers = {"X-SSL-Client-Cert": _PEM_TEXT}
    if secret is not None:
        headers[PROXY_SECRET_HEADER] = secret
    return headers


class TestProxySecretGate:
    """Gate fail-closed de ``extract_client_certificate`` (unitaire)."""

    @staticmethod
    def _names(proxy_secret: str = _PROXY_SECRET) -> ClientCertificateHeaderNames:
        return ClientCertificateHeaderNames(proxy_secret=proxy_secret)

    def test_headers_accepted_with_matching_secret(self) -> None:
        extracted = extract_client_certificate(_request(_proxy_headers()), self._names())

        assert extracted.der == _DER

    def test_headers_ignored_without_configured_secret(self) -> None:
        """Sans secret configuré, aucun en-tête n'est cru (fail-closed)."""
        extracted = extract_client_certificate(
            _request(_proxy_headers(secret="n-importe-quoi")),
            ClientCertificateHeaderNames(),
        )

        assert extracted.der is None
        assert extracted.subject_dn == ""

    def test_headers_ignored_when_secret_absent_from_request(self) -> None:
        extracted = extract_client_certificate(_request(_proxy_headers(secret=None)), self._names())

        assert extracted.der is None
        assert extracted.subject_dn == ""

    def test_headers_ignored_when_secret_mismatched(self) -> None:
        extracted = extract_client_certificate(
            _request(_proxy_headers(secret="faux-secret")), self._names()
        )

        assert extracted.der is None
        assert extracted.subject_dn == ""

    def test_dn_header_also_gated_by_secret(self) -> None:
        """Le repli sujet DN (``tls_client_auth`` par sujet) est aussi protégé."""
        dn_header = "X-SSL-Client-S-DN"
        trusted = extract_client_certificate(
            _request({dn_header: "CN=alice,O=example", PROXY_SECRET_HEADER: _PROXY_SECRET}),
            self._names(),
        )
        untrusted = extract_client_certificate(
            _request({dn_header: "CN=alice,O=example"}),
            self._names(),
        )

        assert trusted.subject_dn == "CN=alice,O=example"
        assert untrusted.subject_dn == ""

    def test_direct_tls_context_accepted_without_secret(self) -> None:
        """Le contexte TLS du serveur est toujours cru, sans secret."""
        extracted = extract_client_certificate(
            _request(ssl_object=_FakeSSLSocket(_DER)), ClientCertificateHeaderNames()
        )

        assert extracted.der == _DER

    def test_direct_tls_context_takes_precedence_over_headers(self) -> None:
        """Le certificat vu par l'OP prime sur celui déclaré par les en-têtes."""
        extracted = extract_client_certificate(
            _request(_proxy_headers(), ssl_object=_FakeSSLSocket(_DER)),
            self._names(),
        )

        assert extracted.der == _DER


_TLS_CLIENT = {
    "client_id": "tls-app",
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
    "token_endpoint_auth_method": "tls_client_auth",
    "tls_client_certificate_hash": _CERT_HASH,
    "tls_client_certificate_bound_access_tokens": True,
}


def _app(proxy_secret: str = _PROXY_SECRET) -> FastAPI:
    """Application mémoire avec un client ``tls_client_auth`` lié au certificat de test."""
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            client_certificate_proxy_secret=proxy_secret,
            clients_seed=(_TLS_CLIENT,),
            protected_resource_enabled=True,
        )
    )


def _token(client: TestClient, headers: dict[str, str]) -> httpx.Response:
    """POST ``/token`` ``client_credentials`` ``tls_client_auth`` avec les en-têtes fournis."""
    return client.post(
        "/token",
        data={"grant_type": "client_credentials", "client_id": "tls-app", "scope": "openid"},
        headers=headers,
    )


def _claims(token: str) -> dict[str, object]:
    """Décode le payload non signé de l'access token."""
    data = jwt.decode(  # NOSONAR(S5659) - lecture seule du payload émis par le serveur
        token,
        options={"verify_signature": False},
    )
    return dict(data)


class TestTokenEndpointTrustGate:
    """Authentification ``tls_client_auth`` au token endpoint sous la gate (issue #320)."""

    def test_accepted_with_matching_secret(self) -> None:
        with TestClient(_app()) as client:
            response = _token(client, _proxy_headers())

        assert response.status_code == 200, response.text
        cnf = _claims(str(response.json()["access_token"]))["cnf"]
        assert isinstance(cnf, dict)
        assert cnf["x5t#S256"] == _CERT_HASH

    def test_rejected_with_mismatched_secret(self) -> None:
        with TestClient(_app()) as client:
            response = _token(client, _proxy_headers(secret="faux-secret"))

        assert response.status_code in {400, 401}
        assert response.json()["error"] == "invalid_client"

    def test_rejected_without_secret_header(self) -> None:
        with TestClient(_app()) as client:
            response = _token(client, _proxy_headers(secret=None))

        assert response.status_code in {400, 401}
        assert response.json()["error"] == "invalid_client"

    def test_rejected_without_certificate_even_with_secret(self) -> None:
        with TestClient(_app()) as client:
            response = _token(client, {PROXY_SECRET_HEADER: _PROXY_SECRET})

        assert response.status_code in {400, 401}
        assert response.json()["error"] == "invalid_client"

    def test_rejected_when_no_secret_configured(self) -> None:
        """L'absence de secret côté OP ignore tout en-tête, même « plausible »."""
        with TestClient(_app(proxy_secret="")) as client:
            response = _token(client, _proxy_headers(secret="devine-moi"))

        assert response.status_code in {400, 401}
        assert response.json()["error"] == "invalid_client"


class TestResourceServerTrustGate:
    """Opposition du lien certificat sur ``/protected-resource`` sous la gate."""

    @staticmethod
    def _bound_token(client: TestClient) -> str:
        response = _token(client, _proxy_headers())
        assert response.status_code == 200, response.text
        return str(response.json()["access_token"])

    def test_bound_token_accepted_with_matching_secret(self) -> None:
        with TestClient(_app()) as client:
            token = self._bound_token(client)
            response = client.get(
                "/protected-resource",
                headers={"Authorization": f"Bearer {token}", **_proxy_headers()},
            )

        assert response.status_code == 200, response.text

    def test_bound_token_rejected_with_mismatched_secret(self) -> None:
        with TestClient(_app()) as client:
            token = self._bound_token(client)
            response = client.get(
                "/protected-resource",
                headers={"Authorization": f"Bearer {token}", **_proxy_headers(secret="faux")},
            )

        assert response.status_code == 401
        assert response.json()["error"] == "invalid_token"
