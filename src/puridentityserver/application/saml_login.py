"""Flux SAML 2.0 de connexion externe (issue #393) : métadonnées, requête, réponse.

Côté SP : génération de l'`AuthnRequest` (binding HTTP-Redirect), puis
validation de la réponse de l'IdP reçue à l'ACS — signature XMLDSig vérifiée
par la bibliothèque spécialisée ``signxml`` (jamais écrite à la main, règle
crypto du dépôt), `Issuer`/`InResponseTo`/`Audience`/`Recipient` stricts et
durée de vie de l'assertion. La description de l'IdP vient soit du triplet
explicite configuré, soit du document de métadonnées relu à chaque flux
(`metadata_url`) : un renouvellement de certificat côté IdP ne casse pas le
login. La résolution du compte local et la session restent celles de #391
(`identity/external_login.py`).
"""

from __future__ import annotations

import base64
import binascii
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import cast
from urllib.parse import urlencode, urlsplit

import httpx
from lxml import etree
from signxml.verifier import XMLVerifier

from puridentityserver.application.external_login import (
    REASON_DISCOVERY_FAILED,
    REASON_INVALID_IDENTITY,
    ExternalClaims,
    ExternalLoginError,
)
from puridentityserver.application.identity_provider import _normalize_certificate_pem
from puridentityserver.domain.identity_provider import IdentityProvider

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"

BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
_BEARER_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
_NAMEID_PERSISTENT = "urn:oasis:names:tc:SAML:1.1:nameid-format:persistent"
_HTTP_TIMEOUT = httpx.Timeout(10.0)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_EMAIL_ATTRIBUTE_NAMES = (
    "email",
    "mail",
    "Email",
    "emailAddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
)
_NAME_ATTRIBUTE_NAMES = (
    "name",
    "displayName",
    "DisplayName",
    "cn",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "urn:oid:2.5.4.3",
)
_VERIFIED_ATTRIBUTE_NAMES = ("email_verified", "emailVerified", "EmailVerified")


@dataclass(frozen=True, slots=True)
class SamlIdpMetadata:
    """Description résolue d'un IdP SAML (explicite ou lue des métadonnées)."""

    entity_id: str
    sso_url: str
    certificate_pem: str


class ExternalSamlFlow:
    """Protocole SAML 2.0 côté SP (métadonnées, AuthnRequest, réponse signée)."""

    def __init__(self, http_client_factory: Callable[[], httpx.AsyncClient] | None = None) -> None:
        """Injection du fabrique de clients HTTP (défaut : httpx réseau réel)."""
        self._http_client_factory = http_client_factory or (
            lambda: httpx.AsyncClient(timeout=_HTTP_TIMEOUT)
        )

    async def resolve_metadata(self, provider: IdentityProvider) -> SamlIdpMetadata:
        """Résout la description de l'IdP : métadonnées distantes ou triplet explicite."""
        if provider.metadata_url:
            document = await self._fetch_metadata(provider.metadata_url)
            metadata = _metadata_from_document(document)
            if provider.saml_entity_id and provider.saml_entity_id != metadata.entity_id:
                raise ExternalLoginError(REASON_DISCOVERY_FAILED)
            return metadata
        certificate = _normalize_certificate_pem(provider.saml_certificate_pem)
        if (
            not provider.saml_entity_id
            or not _endpoint_ok(provider.saml_sso_url)
            or certificate is None
        ):
            raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        return SamlIdpMetadata(
            entity_id=provider.saml_entity_id,
            sso_url=provider.saml_sso_url,
            certificate_pem=certificate,
        )

    def build_redirect_url(
        self,
        metadata: SamlIdpMetadata,
        *,
        sp_entity_id: str,
        acs_url: str,
        request_id: str,
        relay_state: str,
    ) -> str:
        """URL HTTP-Redirect portant l'`AuthnRequest` DEFLATE+base64, signée ou non."""
        request_xml = _authn_request_xml(metadata, sp_entity_id, acs_url, request_id)
        compressor = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
        encoded = base64.b64encode(compressor.compress(request_xml) + compressor.flush())
        separator = "&" if urlsplit(metadata.sso_url).query else "?"
        query = urlencode({"SAMLRequest": encoded.decode("ascii"), "RelayState": relay_state})
        return f"{metadata.sso_url}{separator}{query}"

    def verify_response(
        self,
        metadata: SamlIdpMetadata,
        saml_response_b64: str,
        *,
        audience: str,
        acs_url: str,
        in_response_to: str,
    ) -> ExternalClaims:
        """Valide la réponse SAML complète et en extrait les claims d'identité.

        Ordre strict : parsing XML durci, contrôles de structure (`Status`,
        `InResponseTo`, `Issuer`), vérification XMLDSig (`signxml`) de toute
        signature présente (assertion et/ou réponse — au moins une exigée),
        puis conditions de durée de vie, `Audience`, confirmation bearer
        (`Recipient`, `InResponseTo`) avant tout usage des attributs.
        """
        root = _parse_xml(_decode_saml_response(saml_response_b64))
        _check_response_root(root, metadata, in_response_to)
        assertion = _find_assertion(root)
        _verify_signatures(root, assertion, metadata.certificate_pem)
        now = datetime.now(timezone.utc)
        _check_conditions(assertion, audience, now)
        _check_subject_confirmation(assertion, acs_url, in_response_to, now)
        return _extract_claims(assertion, metadata.entity_id)

    async def _fetch_metadata(self, url: str) -> bytes:
        """GET du document de métadonnées : tout écart devient un échec typé."""
        if not _endpoint_ok(url):
            raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        async with self._http_client_factory() as client:
            try:
                response = await client.get(
                    url, headers={"Accept": "application/samlmetadata+xml, application/xml"}
                )
            except httpx.HTTPError as error:
                raise ExternalLoginError(REASON_DISCOVERY_FAILED) from error
        if response.status_code != 200:
            raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        return response.content


def _authn_request_xml(
    metadata: SamlIdpMetadata, sp_entity_id: str, acs_url: str, request_id: str
) -> bytes:
    """XML de l'`AuthnRequest` (POST binding déclaré, envoyé en Redirect)."""
    nsmap = {"samlp": NS_SAMLP, "saml": NS_SAML}
    root = etree.Element(
        f"{{{NS_SAMLP}}}AuthnRequest",
        nsmap=nsmap,
        ID=request_id,
        Version="2.0",
        IssueInstant=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        Destination=metadata.sso_url,
        AssertionConsumerServiceURL=acs_url,
        ProtocolBinding=BINDING_POST,
    )
    issuer = etree.SubElement(root, f"{{{NS_SAML}}}Issuer")
    issuer.text = sp_entity_id
    etree.SubElement(
        root,
        f"{{{NS_SAML}}}NameIDPolicy",
        Format=_NAMEID_PERSISTENT,
        AllowCreate="true",
    )
    return cast(bytes, etree.tostring(root, encoding="UTF-8", xml_declaration=True))


def _decode_saml_response(value: str) -> bytes:
    """Base64 du `SAMLResponse` POST : tout écart devient un refus typé."""
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except (binascii.Error, ValueError) as error:
        raise ExternalLoginError(REASON_INVALID_IDENTITY) from error


def _parse_xml(data: bytes) -> etree._Element:
    """Parsing XML durci (entités/DTD/réseau désactivés, DOCTYPE rejeté)."""
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False
    )
    try:
        tree = etree.fromstring(data, parser=parser)
    except etree.XMLSyntaxError as error:
        raise ExternalLoginError(REASON_INVALID_IDENTITY) from error
    if tree.getroottree().docinfo.doctype:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    return tree


def _metadata_from_document(data: bytes) -> SamlIdpMetadata:
    """Extrait entityID, service SSO (Redirect) et certificat de signature."""
    try:
        root = _parse_xml(data)
    except ExternalLoginError as error:
        raise ExternalLoginError(REASON_DISCOVERY_FAILED) from error
    entity_id = (root.get("entityID") or "").strip()
    descriptor = root.find(f".//{{{NS_MD}}}IDPSSODescriptor")
    if not entity_id or descriptor is None:
        raise ExternalLoginError(REASON_DISCOVERY_FAILED)
    sso_url = _metadata_sso_url(descriptor)
    certificate = _metadata_certificate(descriptor)
    return SamlIdpMetadata(entity_id=entity_id, sso_url=sso_url, certificate_pem=certificate)


def _metadata_sso_url(descriptor: etree._Element) -> str:
    """Location du SingleSignOnService en binding Redirect (l'AuthnRequest y part)."""
    for service in descriptor.findall(f"{{{NS_MD}}}SingleSignOnService"):
        if service.get("Binding") == BINDING_REDIRECT:
            location = (service.get("Location") or "").strip()
            if _endpoint_ok(location):
                return location
    raise ExternalLoginError(REASON_DISCOVERY_FAILED)


def _metadata_certificate(descriptor: etree._Element) -> str:
    """Certificat de signature (KeyDescriptor `signing` sinon premier), en PEM."""
    descriptors = descriptor.findall(f"{{{NS_MD}}}KeyDescriptor")
    ordered = sorted(descriptors, key=lambda el: el.get("use") != "signing")
    for key_descriptor in ordered:
        certificate = key_descriptor.find(
            f"{{{NS_DS}}}KeyInfo/{{{NS_DS}}}X509Data/{{{NS_DS}}}X509Certificate"
        )
        normalized = (
            _normalize_certificate_pem("".join((certificate.text or "").split()))
            if certificate is not None
            else None
        )
        if normalized is not None:
            return normalized
    raise ExternalLoginError(REASON_DISCOVERY_FAILED)


def _check_response_root(
    root: etree._Element, metadata: SamlIdpMetadata, in_response_to: str
) -> None:
    """`Response` : statut Success, `InResponseTo` de la requête, `Issuer` conforme."""
    if root.tag != f"{{{NS_SAMLP}}}Response":
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    status = root.find(f"{{{NS_SAMLP}}}Status/{{{NS_SAMLP}}}StatusCode")
    if status is None or not (status.get("Value") or "").endswith(":Success"):
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    if not in_response_to or root.get("InResponseTo") != in_response_to:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    issuer = root.find(f"{{{NS_SAML}}}Issuer")
    if issuer is not None and (issuer.text or "").strip() != metadata.entity_id:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)


def _find_assertion(root: etree._Element) -> etree._Element:
    """Première assertion, enfant direct de la réponse (forme SAML 2.0)."""
    assertion = root.find(f"{{{NS_SAML}}}Assertion")
    if assertion is None:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    return assertion


def _verify_signatures(root: etree._Element, assertion: etree._Element, cert_pem: str) -> None:
    """XMLDSig de toute signature présente (assertion et/ou réponse), via signxml.

    Au moins une signature est exigée ; la vérification porte sur les
    éléments encore dans l'arbre parsé (contexte de canonicalisation
    préservé), contre le seul certificat configuré/récupéré des métadonnées.
    """
    candidates: list[etree._Element] = []
    if assertion.find(f"{{{NS_DS}}}Signature") is not None:
        candidates.append(assertion)
    if root.find(f"{{{NS_DS}}}Signature") is not None:
        candidates.append(root)
    if not candidates:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    verifier = XMLVerifier()
    for candidate in candidates:
        _verify_one_signature(verifier, candidate, cert_pem)


def _verify_one_signature(verifier: XMLVerifier, candidate: etree._Element, cert_pem: str) -> None:
    """Vérifie une signature XMLDSig contre le certificat IdP (échec typé)."""
    try:
        verifier.verify(candidate, x509_cert=cert_pem)
    except Exception as error:
        raise ExternalLoginError(REASON_INVALID_IDENTITY) from error


def _parse_saml_time(value: str | None) -> datetime | None:
    """Instant SAML (`...Z` ou offset) en datetime UTC, ``None`` si illisible."""
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (
        parsed.replace(tzinfo=timezone.utc)
        if parsed.tzinfo is None
        else parsed.astimezone(timezone.utc)
    )


def _check_conditions(assertion: etree._Element, audience: str, now: datetime) -> None:
    """Durée de vie de l'assertion et `Audience` restreinte au SP attendu."""
    conditions = assertion.find(f"{{{NS_SAML}}}Conditions")
    if conditions is None:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    not_on_or_after = _parse_saml_time(conditions.get("NotOnOrAfter"))
    not_before = _parse_saml_time(conditions.get("NotBefore"))
    if not_on_or_after is None or now >= not_on_or_after:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    if not_before is not None and now < not_before:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    restriction = conditions.find(f"{{{NS_SAML}}}AudienceRestriction")
    audiences = (
        [(el.text or "").strip() for el in restriction.findall(f"{{{NS_SAML}}}Audience")]
        if restriction is not None
        else []
    )
    if audience not in audiences:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)


def _check_subject_confirmation(
    assertion: etree._Element, acs_url: str, in_response_to: str, now: datetime
) -> None:
    """Confirmation bearer : `InResponseTo`, `Recipient` (ACS) et échéance stricts."""
    confirmation = assertion.find(f"{{{NS_SAML}}}Subject/{{{NS_SAML}}}SubjectConfirmation")
    if confirmation is None:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    method = confirmation.get("Method") or ""
    if method and method != _BEARER_METHOD:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    data = confirmation.find(f"{{{NS_SAML}}}SubjectConfirmationData")
    if data is None or data.get("InResponseTo") != in_response_to:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    if (data.get("Recipient") or "").strip() != acs_url:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    expires = _parse_saml_time(data.get("NotOnOrAfter"))
    if expires is None or now >= expires:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)


def _extract_claims(assertion: etree._Element, entity_id: str) -> ExternalClaims:
    """`NameID` -> sub, attributs email/nom ; vérification = assertion signée.

    L'assertion est signée par l'IdP de confiance : la présence d'un email
    dans l'assertion **vérifiée** est la confirmation équivalente exigée
    par l'issue #393 (un attribut explicite `email_verified`, s'il existe,
    prime sur cette équivalence).
    """
    name_id = assertion.find(f"{{{NS_SAML}}}Subject/{{{NS_SAML}}}NameID")
    sub = (name_id.text or "").strip() if name_id is not None else ""
    if not sub:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    issuer = assertion.find(f"{{{NS_SAML}}}Issuer")
    if issuer is None or (issuer.text or "").strip() != entity_id:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    attributes = _collect_attributes(assertion)
    email = _lookup_attribute(attributes, _EMAIL_ATTRIBUTE_NAMES)
    explicit = _lookup_attribute(attributes, _VERIFIED_ATTRIBUTE_NAMES)
    verified = _as_bool(explicit) if explicit else bool(email)
    return ExternalClaims(
        sub=sub,
        email=email,
        email_verified=verified,
        name=_lookup_attribute(attributes, _NAME_ATTRIBUTE_NAMES),
    )


def _collect_attributes(assertion: etree._Element) -> dict[str, str]:
    """Attributs de l'assertion indexés par `Name` et `FriendlyName` (premiers gagnent)."""
    collected: dict[str, str] = {}
    statement = assertion.find(f"{{{NS_SAML}}}AttributeStatement")
    if statement is None:
        return collected
    for attribute in statement.findall(f"{{{NS_SAML}}}Attribute"):
        value_el = attribute.find(f"{{{NS_SAML}}}AttributeValue")
        value = (value_el.text or "").strip() if value_el is not None else ""
        if not value:
            continue
        for key in (attribute.get("Name"), attribute.get("FriendlyName")):
            if key and key not in collected:
                collected[key] = value
    return collected


def _lookup_attribute(attributes: dict[str, str], names: tuple[str, ...]) -> str:
    """Première valeur d'attribut présente parmi les noms connus, sinon vide."""
    for name in names:
        if attributes.get(name):
            return attributes[name]
    return ""


def _as_bool(value: str) -> bool:
    """Booléen textuel SAML (`true`/`1`, insensible à la casse)."""
    return value.strip().lower() in ("true", "1")


def _endpoint_ok(url: str) -> bool:
    """Endpoint https exigé hors boucle locale (même règle que le CRUD, #391)."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.netloc:
        return True
    return parts.scheme == "http" and (parts.hostname or "").lower() in _LOOPBACK_HOSTS
