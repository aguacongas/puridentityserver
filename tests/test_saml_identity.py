"""Tests des providers SAML 2.0 — branche #393 du login externe.

Couvre :

- le CRUD admin du provider `saml` (validation du triplet explicite ou de
  `metadata_url`, certificat X.509 parsé/normalisé, aucun secret exigé) et
  le round-trip SQL des nouveaux champs ;
- le flux pur (`ExternalSamlFlow`) : AuthnRequest HTTP-Redirect relisible,
  réponse signée vérifiée (XMLDSig via signxml), claims mappées, rejets
  (signature altérée/absente, assertion expirée, mauvaise audience) ;
- l'intégration HTTP sur l'app complète avec un vrai mini-IdP SAML en
  thread uvicorn : bouton immédiat (hot reload), provisioning par email
  asserté, provider par `metadata_url`, rejeu de `RelayState`, provider
  désactivé, tamper de la réponse rejeté.
"""

from __future__ import annotations

import asyncio
import base64
import re
import secrets
import socket
import threading
import time
import zlib
from collections.abc import Awaitable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TypeVar
from urllib.parse import unquote_plus, urlsplit

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.testclient import TestClient
from lxml import etree
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    XMLSigner,
)

from puridentityserver.application.external_login import ExternalLoginError
from puridentityserver.application.identity_provider import (
    IdentityProviderError,
    IdentityProviderRequest,
    IdentityProviderUseCase,
)
from puridentityserver.application.saml_login import (
    NS_SAML,
    NS_SAMLP,
    ExternalSamlFlow,
    SamlIdpMetadata,
)
from puridentityserver.domain.jwks import JWTAlgorithm, KeyUse
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.memory.identity_providers import (
    InMemoryExternalIdentityRepository,
    InMemoryIdentityProviderRepository,
)
from puridentityserver.infrastructure.persistence.memory.keys import InMemoryKeyPairRepository
from puridentityserver.infrastructure.persistence.sql.identity_providers import (
    SQLIdentityProviderRepository,
)
from puridentityserver.infrastructure.secrets import AsymmetricSecretCipher
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"
_PROVIDER_NAME = "saml-mini"

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-demo-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}
_MANAGEMENT_RESOURCE = {
    "name": "management",
    "display_name": "API de gestion",
    "scopes": ["admin"],
}


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


def _seal_cipher() -> AsymmetricSecretCipher:
    """Chiffreur de scellement sur store mémoire avec une clé générée."""
    manager = DefaultKeyManager(InMemoryKeyPairRepository(), use=KeyUse.SECRET)
    run(manager.generate_key_pair(2048, JWTAlgorithm.RS256))
    return AsymmetricSecretCipher(manager)


def _make_key_cert() -> tuple[bytes, str]:
    """Couple clé/certificat auto-signé du mini-IdP SAML de test."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mini-saml-idp")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return key_pem, cert_pem


def _saml_time(moment: datetime) -> str:
    """Instant SAML UTC au format `%Y-%m-%dT%H:%M:%SZ`."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_response(
    *,
    key_pem: bytes,
    cert_pem: str,
    entity_id: str,
    request_id: str,
    acs_url: str,
    audience: str,
    claims: dict[str, object],
    sign_assertion: bool = True,
    sign_response: bool = False,
    expired: bool = False,
    tamper: bool = False,
) -> bytes:
    """Réponse SAML du mini-IdP : assertion (signée enveloppée) dans un Response."""
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(hours=2 if expired else 0, minutes=1)
    not_on_or_after = now - timedelta(minutes=1) if expired else now + timedelta(minutes=5)
    email = str(claims.get("email", ""))
    display_name = str(claims.get("name", ""))
    assertion_xml = (
        f'<saml:Assertion xmlns:saml="{NS_SAML}" ID="_{secrets.token_hex(8)}" Version="2.0" '
        f'IssueInstant="{_saml_time(now)}">'
        f"<saml:Issuer>{entity_id}</saml:Issuer>"
        f"<saml:Subject><saml:NameID>{claims.get('sub', '')}</saml:NameID>"
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{acs_url}" '
        f'NotOnOrAfter="{_saml_time(not_on_or_after)}"/></saml:SubjectConfirmation></saml:Subject>'
        f'<saml:Conditions NotBefore="{_saml_time(not_before)}" '
        f'NotOnOrAfter="{_saml_time(not_on_or_after)}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience>"
        "</saml:AudienceRestriction></saml:Conditions>"
        "<saml:AttributeStatement>"
        f'<saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue>'
        "</saml:Attribute>"
        f'<saml:Attribute Name="name"><saml:AttributeValue>{display_name}</saml:AttributeValue>'
        "</saml:Attribute>"
        "</saml:AttributeStatement></saml:Assertion>"
    )
    assertion_el = etree.fromstring(assertion_xml.encode())
    if sign_assertion:
        assertion_el = _sign_element(assertion_el, key_pem, cert_pem)
    assertion_str = etree.tostring(assertion_el, encoding="unicode")
    response_xml = (
        f'<samlp:Response xmlns:samlp="{NS_SAMLP}" xmlns:saml="{NS_SAML}" '
        f'ID="_{secrets.token_hex(8)}" Version="2.0" IssueInstant="{_saml_time(now)}" '
        f'InResponseTo="{request_id}"><saml:Issuer>{entity_id}</saml:Issuer>'
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
        f"</samlp:Status>{assertion_str}</samlp:Response>"
    )
    if tamper:
        response_xml = response_xml.replace(email, "tampered@external.example")
    if sign_response:
        response_el = _sign_element(etree.fromstring(response_xml.encode()), key_pem, cert_pem)
        return etree.tostring(response_el)
    return response_xml.encode()


def _sign_element(element: etree._Element, key_pem: bytes, cert_pem: str) -> etree._Element:
    """Signature enveloppée exclusive-c14n RSA-SHA256 du mini-IdP de test."""
    signer = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
        c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
    )
    return signer.sign(element, key=key_pem, cert=cert_pem)


def _inflate_saml_request(encoded: str) -> etree._Element:
    """Décode un SAMLRequest HTTP-Redirect (base64 + DEFLATE brut)."""
    raw = zlib.decompress(base64.b64decode(encoded), wbits=-zlib.MAX_WBITS)
    return etree.fromstring(raw)


# ─────────────────────────────────────────────────────────────────────────────
# CRUD admin : validation SAML du usecase
# ─────────────────────────────────────────────────────────────────────────────


def _saml_request(**overrides: object) -> IdentityProviderRequest:
    """Demande SAML explicite valide par défaut (surchargeable par test)."""
    _key, cert_pem = _make_key_cert()
    base: dict[str, object] = {
        "name": _PROVIDER_NAME,
        "provider_type": "saml",
        "saml_entity_id": "https://idp.example/saml",
        "saml_sso_url": "https://idp.example/sso",
        "saml_certificate_pem": cert_pem,
        "client_id": "",
        "client_secret": "",
    }
    base.update(overrides)
    return IdentityProviderRequest(**base)  # type: ignore[arg-type]


@pytest.fixture
def provider_usecase() -> IdentityProviderUseCase:
    return IdentityProviderUseCase(
        InMemoryIdentityProviderRepository(),
        InMemoryExternalIdentityRepository(),
        cipher=_seal_cipher(),
    )


def test_saml_provider_crud_and_validation(provider_usecase: IdentityProviderUseCase) -> None:
    """SAML (#393) : triplet explicite ou metadata_url, certificat validé, sans secret."""
    created = run(provider_usecase.create(_saml_request()))
    assert not isinstance(created, IdentityProviderError)
    assert created.provider_type == "saml"
    assert created.saml_entity_id == "https://idp.example/saml"
    assert created.client_secret_configured is False
    assert created.scopes == ["profile", "email"]
    run(provider_usecase.delete(_PROVIDER_NAME))
    metadata_only = run(
        provider_usecase.create(
            _saml_request(
                saml_entity_id="",
                saml_sso_url="",
                saml_certificate_pem="",
                metadata_url="https://idp.example/metadata.xml",
            )
        )
    )
    assert not isinstance(metadata_only, IdentityProviderError)
    assert metadata_only.metadata_url == "https://idp.example/metadata.xml"
    run(provider_usecase.delete(_PROVIDER_NAME))
    invalid = [
        _saml_request(saml_certificate_pem=""),
        _saml_request(saml_entity_id=""),
        _saml_request(saml_sso_url=""),
        _saml_request(saml_sso_url="http://idp.example/sso"),
        _saml_request(saml_certificate_pem="ceci-n-est-pas-un-certificat"),
        _saml_request(metadata_url="http://idp.example/metadata.xml"),
    ]
    for request in invalid:
        result = run(provider_usecase.create(request))
        assert isinstance(result, IdentityProviderError), request
        assert result.status_code == 400, request


def test_sql_saml_provider_roundtrip(tmp_path: Path) -> None:
    """Les champs SAML survivent au round-trip SQL (migration comprise)."""

    async def scenario() -> None:
        _key, cert_pem = _make_key_cert()
        repo = SQLIdentityProviderRepository(f"sqlite+aiosqlite:///{tmp_path / 'saml.db'}")
        await repo.initialise()
        try:
            from puridentityserver.domain.identity_provider import IdentityProvider

            await repo.save(
                IdentityProvider(
                    name="saml-mini",
                    provider_type="saml",
                    saml_entity_id="https://idp.example/saml",
                    saml_sso_url="https://idp.example/sso",
                    saml_certificate_pem=cert_pem,
                )
            )
            found = await repo.find_by_name("saml-mini")
            assert found is not None
            assert found.provider_type == "saml"
            assert found.saml_sso_url == "https://idp.example/sso"
            assert found.saml_certificate_pem.startswith("-----BEGIN CERTIFICATE-----")
            await repo.delete("saml-mini")
        finally:
            await repo.close()

    run(scenario())


# ─────────────────────────────────────────────────────────────────────────────
# Flux pur : AuthnRequest + vérification de réponse
# ─────────────────────────────────────────────────────────────────────────────


def test_saml_authn_request_and_verified_response() -> None:
    """AuthnRequest relisible et réponse signée mappée en claims (#393)."""
    key_pem, cert_pem = _make_key_cert()
    entity_id = "https://idp.example/saml"
    metadata = SamlIdpMetadata(
        entity_id=entity_id, sso_url="https://idp.example/sso", certificate_pem=cert_pem
    )
    flow = ExternalSamlFlow()
    acs_url = "https://id.example/auth/external/saml-mini/acs"
    url = flow.build_redirect_url(
        metadata,
        sp_entity_id="https://id.example",
        acs_url=acs_url,
        request_id="_req-1",
        relay_state="state-1",
    )
    params = dict(pair.split("=", 1) for pair in urlsplit(url).query.split("&"))
    request_el = _inflate_saml_request(unquote_plus(params["SAMLRequest"]))
    assert request_el.get("ID") == "_req-1"
    assert request_el.get("AssertionConsumerServiceURL") == acs_url
    issuer_el = request_el.find(f"{{{NS_SAML}}}Issuer")
    assert issuer_el is not None
    assert issuer_el.text == "https://id.example"

    claims = {"sub": "saml-sub-1", "email": "olga@external.example", "name": "Olga SAML"}
    response = _build_response(
        key_pem=key_pem,
        cert_pem=cert_pem,
        entity_id=entity_id,
        request_id="_req-1",
        acs_url=acs_url,
        audience="https://id.example",
        claims=claims,
    )
    extracted = flow.verify_response(
        metadata,
        base64.b64encode(response).decode(),
        audience="https://id.example",
        acs_url=acs_url,
        in_response_to="_req-1",
    )
    assert extracted.sub == "saml-sub-1"
    assert extracted.email == "olga@external.example"
    assert extracted.email_verified is True
    assert extracted.name == "Olga SAML"


def test_saml_verify_rejects_tamper_expiry_audience_and_unsigned() -> None:
    """Rejets du flux SAML : altération, expiration, audience, non-signé, replay lié."""
    key_pem, cert_pem = _make_key_cert()
    entity_id = "https://idp.example/saml"
    metadata = SamlIdpMetadata(
        entity_id=entity_id, sso_url="https://idp.example/sso", certificate_pem=cert_pem
    )
    flow = ExternalSamlFlow()
    acs_url = "https://id.example/auth/external/saml-mini/acs"
    claims = {"sub": "saml-sub-1", "email": "olga@external.example", "name": "Olga"}

    def build(**overrides: object) -> str:
        kwargs: dict[str, object] = {
            "key_pem": key_pem,
            "cert_pem": cert_pem,
            "entity_id": entity_id,
            "request_id": "_req-1",
            "acs_url": acs_url,
            "audience": "https://id.example",
            "claims": claims,
        }
        kwargs.update(overrides)
        return base64.b64encode(_build_response(**kwargs)).decode()  # type: ignore[arg-type]

    tampered = build(tamper=True)
    expired = build(expired=True)
    wrong_audience = build(audience="https://wrong.example")
    unsigned = build(sign_assertion=False)
    valid = build()

    with pytest.raises(ExternalLoginError):
        flow.verify_response(
            metadata,
            tampered,
            audience="https://id.example",
            acs_url=acs_url,
            in_response_to="_req-1",
        )
    with pytest.raises(ExternalLoginError):
        flow.verify_response(
            metadata,
            expired,
            audience="https://id.example",
            acs_url=acs_url,
            in_response_to="_req-1",
        )
    with pytest.raises(ExternalLoginError):
        flow.verify_response(
            metadata,
            wrong_audience,
            audience="https://id.example",
            acs_url=acs_url,
            in_response_to="_req-1",
        )
    with pytest.raises(ExternalLoginError):
        flow.verify_response(
            metadata,
            unsigned,
            audience="https://id.example",
            acs_url=acs_url,
            in_response_to="_req-1",
        )
    with pytest.raises(ExternalLoginError):
        flow.verify_response(
            metadata,
            valid,
            audience="https://id.example",
            acs_url=acs_url,
            in_response_to="_autre-requete",
        )
    # Signée au niveau Response seul : acceptée (signature présente vérifiée).
    extracted = flow.verify_response(
        metadata,
        build(sign_assertion=False, sign_response=True),
        audience="https://id.example",
        acs_url=acs_url,
        in_response_to="_req-1",
    )
    assert extracted.sub == "saml-sub-1"


# ─────────────────────────────────────────────────────────────────────────────
# Intégration HTTP : mini-IdP SAML uvicorn réel + app complète
# ─────────────────────────────────────────────────────────────────────────────


def _build_mini_saml_idp(issuer: str) -> FastAPI:
    """Mini-IdP SAML : métadonnées, SSO (formulaire POST auto) sur réponse signée."""
    app = FastAPI()
    key_pem, cert_pem = _make_key_cert()
    app.state.key_pem = key_pem
    app.state.cert_pem = cert_pem
    app.state.entity_id = issuer
    app.state.claims: dict[str, object] = {
        "sub": "saml-sub-1",
        "email": "olga@external.example",
        "name": "Olga SAML",
    }
    app.state.tamper = False
    app.state.expired = False

    @app.get("/saml/metadata")
    async def metadata() -> Response:
        certificate = x509.load_pem_x509_certificate(cert_pem.encode())
        der_b64 = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()
        xml = (
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'entityID="{issuer}">'
            '<md:IDPSSODescriptor protocolSupportEnumeration="'
            'urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:KeyDescriptor use="signing">'
            '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>'
            f"<ds:X509Certificate>{der_b64}</ds:X509Certificate>"
            "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
            '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            f'Location="{issuer}/sso"/>'
            '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
            f'Location="{issuer}/sso"/>'
            "</md:IDPSSODescriptor></md:EntityDescriptor>"
        )
        return Response(content=xml, media_type="application/samlmetadata+xml")

    @app.get("/sso")
    async def sso(request: Request) -> HTMLResponse:
        params = request.query_params
        authn = _inflate_saml_request(params["SAMLRequest"])
        issuer_el = authn.find(f"{{{NS_SAML}}}Issuer")
        response = _build_response(
            key_pem=key_pem,
            cert_pem=cert_pem,
            entity_id=issuer,
            request_id=authn.get("ID") or "",
            acs_url=authn.get("AssertionConsumerServiceURL") or "",
            audience=(issuer_el.text or "") if issuer_el is not None else "",
            claims=app.state.claims,
            tamper=app.state.tamper,
            expired=app.state.expired,
        )
        encoded = base64.b64encode(response).decode()
        relay_state = params.get("RelayState", "")
        acs_url = authn.get("AssertionConsumerServiceURL") or ""
        form = (
            f'<form method="post" action="{acs_url}">'
            f'<input type="hidden" name="SAMLResponse" value="{encoded}">'
            f'<input type="hidden" name="RelayState" value="{relay_state}">'
            "</form>"
        )
        return HTMLResponse(form)

    return app


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def mini_saml_idp() -> Iterator[tuple[FastAPI, str]]:
    port = _free_port()
    issuer = f"http://127.0.0.1:{port}"
    app = _build_mini_saml_idp(issuer)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        yield app, issuer
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def _settings() -> Settings:
    return Settings(  # type: ignore[arg-type]
        issuer=_ISSUER,
        base_url=_ISSUER,
        cookie_secure=False,
        mfa_enabled=True,
        clients_seed=(_ADMIN_CLIENT,),
        api_resources_seed=(_MANAGEMENT_RESOURCE,),
        identity_seed_users={"alice": {"email": "alice@example.com", "password": "password"}},
    )


@pytest.fixture(scope="module")
def op_client() -> Iterator[TestClient]:
    with TestClient(create_app(_settings())) as client:
        yield client


@pytest.fixture(autouse=True)
def _reset_claims(mini_saml_idp: tuple[FastAPI, str]) -> None:
    app, _issuer = mini_saml_idp
    app.state.claims = {
        "sub": "saml-sub-1",
        "email": "olga@external.example",
        "name": "Olga SAML",
    }
    app.state.tamper = False
    app.state.expired = False


def _token(client: TestClient) -> str:
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "admin-app",
            "client_secret": "admin-demo-secret",
            "scope": "admin",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _anonymous_status(client: TestClient, path: str) -> int:
    """Statut de ``path`` pour un client vierge (preuve d'absence de session)."""
    return TestClient(client.app).get(path, follow_redirects=False).status_code


def _create_saml_provider(
    client: TestClient, token: str, issuer: str, cert_pem: str, name: str = _PROVIDER_NAME
) -> httpx.Response:
    """Crée le provider SAML explicite de test (sans client_id ni secret)."""
    return client.post(
        "/identity-providers",
        json={
            "name": name,
            "type": "saml",
            "saml_entity_id": issuer,
            "saml_sso_url": f"{issuer}/sso",
            "saml_certificate_pem": cert_pem,
            "button_label": "SAML Mini",
        },
        headers=_auth(token),
    )


def _saml_form(client: TestClient, name: str = _PROVIDER_NAME) -> tuple[str, dict[str, str]]:
    """Départ OP -> SSO du mini-IdP : retourne (chemin ACS, champs du formulaire)."""
    start = client.get(
        f"/auth/external/{name}/login", params={"next": "/mfa"}, follow_redirects=False
    )
    assert start.status_code == 302, start.text
    with httpx.Client(timeout=10) as real:
        page = real.get(start.headers["location"], follow_redirects=False)
    assert page.status_code == 200, page.text
    action = re.search(r'action="([^"]+)"', page.text)
    response_value = re.search(r'name="SAMLResponse" value="([^"]+)"', page.text)
    relay_state = re.search(r'name="RelayState" value="([^"]+)"', page.text)
    assert action is not None
    assert response_value is not None
    assert relay_state is not None
    path = urlsplit(action.group(1)).path
    return path, {"SAMLResponse": response_value.group(1), "RelayState": relay_state.group(1)}


def _post_acs(client: TestClient, name: str = _PROVIDER_NAME) -> httpx.Response:
    """Rejoue le flux SAML complet jusqu'au POST ACS."""
    path, fields = _saml_form(client, name)
    return client.post(path, data=fields, follow_redirects=False)


def test_saml_login_http_flow(op_client: TestClient, mini_saml_idp: tuple[FastAPI, str]) -> None:
    """Intégration SAML (#393) : bouton, provisioning, métadonnées, rejeu, rejets."""
    mini_app, issuer = mini_saml_idp
    token = _token(op_client)
    op_client.delete(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token))
    op_client.delete("/identity-providers/saml-meta", headers=_auth(token))
    try:
        created = _create_saml_provider(op_client, token, issuer, mini_app.state.cert_pem)
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["type"] == "saml"
        assert body["saml_entity_id"] == issuer
        assert body["client_secret_configured"] is False
        login_page = op_client.get("/login")
        assert f"/auth/external/{_PROVIDER_NAME}/login" in login_page.text
        assert "SAML Mini" in login_page.text

        # Flux complet : compte provisionné depuis l'assertion signée + session.
        op_client.cookies.jar.clear()
        callback = _post_acs(op_client)
        assert callback.status_code == 302, callback.text
        assert callback.headers["location"] == "/mfa"
        assert op_client.get("/mfa").status_code == 200

        # Rejeu du même ACS (RelayState consommé) -> refusé, aucune session neuve.
        mini_app.state.claims = {
            "sub": "saml-sub-replay",
            "email": "replay@external.example",
            "name": "Replay",
        }
        op_client.cookies.jar.clear()
        path, fields = _saml_form(op_client)
        first = op_client.post(path, data=fields, follow_redirects=False)
        assert first.headers["location"] == "/mfa"
        replay = op_client.post(path, data=fields, follow_redirects=False)
        assert replay.headers["location"].startswith("/login?error=")
        assert _anonymous_status(op_client, "/mfa") == 302

        # Provider par metadata_url : même flux, description relue du document.
        created_meta = op_client.post(
            "/identity-providers",
            json={
                "name": "saml-meta",
                "type": "saml",
                "metadata_url": f"{issuer}/saml/metadata",
                "button_label": "SAML Meta",
            },
            headers=_auth(token),
        )
        assert created_meta.status_code == 201, created_meta.text
        mini_app.state.claims = {
            "sub": "saml-sub-meta",
            "email": "meta@external.example",
            "name": "Meta",
        }
        op_client.cookies.jar.clear()
        callback_meta = _post_acs(op_client, name="saml-meta")
        assert callback_meta.headers["location"] == "/mfa", callback_meta.text
        assert op_client.get("/mfa").status_code == 200

        # Réponse altérée après signature -> refusée (XMLDSig), aucune session.
        mini_app.state.claims = {
            "sub": "saml-sub-tamper",
            "email": "tamper@external.example",
            "name": "Tamper",
        }
        mini_app.state.tamper = True
        op_client.cookies.jar.clear()
        refused_tamper = _post_acs(op_client)
        assert refused_tamper.headers["location"].startswith("/login?error=")
        assert _anonymous_status(op_client, "/mfa") == 302
        mini_app.state.tamper = False

        # Assertion expirée -> refusée.
        mini_app.state.expired = True
        op_client.cookies.jar.clear()
        refused_expired = _post_acs(op_client)
        assert refused_expired.headers["location"].startswith("/login?error=")
        assert _anonymous_status(op_client, "/mfa") == 302
        mini_app.state.expired = False

        # Provider désactivé : bouton retiré et départ refusé, sans redémarrage.
        disabled = op_client.put(
            f"/identity-providers/{_PROVIDER_NAME}",
            json={
                "name": _PROVIDER_NAME,
                "type": "saml",
                "saml_entity_id": issuer,
                "saml_sso_url": f"{issuer}/sso",
                "saml_certificate_pem": mini_app.state.cert_pem,
                "enabled": False,
            },
            headers=_auth(token),
        )
        assert disabled.status_code == 200, disabled.text
        assert f"/auth/external/{_PROVIDER_NAME}/login" not in op_client.get("/login").text
        refused_start = op_client.get(
            f"/auth/external/{_PROVIDER_NAME}/login",
            params={"next": "/mfa"},
            follow_redirects=False,
        )
        assert refused_start.headers["location"].startswith("/login?error=")
    finally:
        op_client.delete(f"/identity-providers/{_PROVIDER_NAME}", headers=_auth(token))
        op_client.delete("/identity-providers/saml-meta", headers=_auth(token))
        mini_app.state.tamper = False
        mini_app.state.expired = False
