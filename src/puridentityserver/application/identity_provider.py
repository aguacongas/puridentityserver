"""Cas d'utilisation : gestion des providers d'identité externes (issue #391).

CRUD administrable à chaud des configurations de providers : le secret
client n'est accepté qu'en clair à l'écriture, chiffré immédiatement via
le ``SecretCipher`` existant (sceau RSA du store) et n'est jamais relu
en clair par cette API — les réponses exposent seulement
``client_secret_configured``.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from puridentityserver.domain.identity_provider import (
    OAUTH2_PROVIDER_TYPE,
    OIDC_PROVIDER_TYPE,
    SAML_PROVIDER_TYPE,
    IdentityProvider,
)
from puridentityserver.interfaces.domain.secrets import SecretCipher
from puridentityserver.interfaces.repositories.identity_provider_repository import (
    ExternalIdentityRepository,
    IdentityProviderRepository,
)

_MAX_NAME_LENGTH = 128
_MAX_CLIENT_ID_LENGTH = 256
_MAX_SECRET_LENGTH = 512
_MAX_LABEL_LENGTH = 100
_MAX_ICON_LENGTH = 50_000

#: Types supportés : OIDC (#391), OAuth2 userinfo (#392) et SAML 2.0 (#393).
_SUPPORTED_TYPES = frozenset({OIDC_PROVIDER_TYPE, OAUTH2_PROVIDER_TYPE, SAML_PROVIDER_TYPE})
_MAX_CERT_LENGTH = 16_384

_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
_SCOPE_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
_CLAIM_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True, slots=True)
class IdentityProviderRequest:
    """Description d'un provider reçue de l'API de gestion.

    ``client_secret`` en clair n'est accepté qu'à l'écriture ; sur une
    mise à jour, une valeur vide conserve le secret déjà scellé.
    """

    name: str
    provider_type: str = OIDC_PROVIDER_TYPE
    issuer: str = ""
    discovery_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    requested_claims: tuple[str, ...] = ()
    enabled: bool = True
    button_label: str = ""
    button_icon: str = ""
    #: Endpoints explicites d'un provider `oauth2` (issue #392).
    authorization_endpoint: str = ""
    token_endpoint: str = ""
    userinfo_endpoint: str = ""
    #: Description explicite de l'IdP SAML (issue #393).
    saml_entity_id: str = ""
    saml_sso_url: str = ""
    saml_certificate_pem: str = ""
    metadata_url: str = ""


@dataclass(frozen=True, slots=True)
class IdentityProviderData:
    """Réponse de gestion : un provider normalisé, sans jamais son secret."""

    name: str
    provider_type: str
    issuer: str
    discovery_url: str
    client_id: str
    client_secret_configured: bool
    scopes: list[str]
    requested_claims: list[str]
    enabled: bool
    button_label: str
    button_icon: str
    authorization_endpoint: str = ""
    token_endpoint: str = ""
    userinfo_endpoint: str = ""
    saml_entity_id: str = ""
    saml_sso_url: str = ""
    saml_certificate_pem: str = ""
    metadata_url: str = ""


@dataclass(frozen=True, slots=True)
class IdentityProviderError:
    """Rejet d'une demande de gestion (message + statut HTTP)."""

    error: str
    error_description: str = ""
    status_code: int = 400


class IdentityProviderUseCase:
    """Crée, liste, lit, remplace et supprime les providers d'identité externes."""

    def __init__(
        self,
        providers: IdentityProviderRepository,
        external_identities: ExternalIdentityRepository,
        *,
        cipher: SecretCipher,
    ) -> None:
        """Injection des repositories et du chiffrement des secrets."""
        self._providers = providers
        self._external_identities = external_identities
        self._cipher = cipher

    async def list(self) -> list[IdentityProviderData]:
        """Retourne les providers enregistrés, triés par nom."""
        providers = await self._providers.find_all()
        return [_to_data(provider) for provider in sorted(providers, key=lambda p: p.name)]

    async def create(
        self, request: IdentityProviderRequest
    ) -> IdentityProviderData | IdentityProviderError:
        """Crée un provider (409 si le nom est pris, secret exigé en clair)."""
        parsed = _parse_request(request, require_secret=True)
        if isinstance(parsed, IdentityProviderError):
            return parsed
        if await self._providers.find_by_name(parsed.provider.name) is not None:
            return _error(f"Un provider nommé « {parsed.provider.name} » existe déjà", 409)
        sealed = await self._cipher.encrypt(parsed.secret) if parsed.secret else ""
        created = _with_ciphertext(parsed.provider, sealed)
        await self._providers.save(created)
        return _to_data(created)

    async def read(self, name: str) -> IdentityProviderData | IdentityProviderError:
        """Lit le provider identifié par ``name``, ou une 404."""
        provider = await self._providers.find_by_name(name.strip())
        if provider is None:
            return _error(f"Provider inconnu : {name}", 404)
        return _to_data(provider)

    async def update(
        self, name: str, request: IdentityProviderRequest
    ) -> IdentityProviderData | IdentityProviderError:
        """Remplace la configuration (le nom reste stable, secret vide = conservé)."""
        current = await self._providers.find_by_name(name.strip())
        if current is None:
            return _error(f"Provider inconnu : {name}", 404)
        parsed = _parse_request(request, require_secret=False, stable_name=current.name)
        if isinstance(parsed, IdentityProviderError):
            return parsed
        sealed = (
            await self._cipher.encrypt(parsed.secret)
            if parsed.secret
            else current.client_secret_ciphertext
        )
        updated = _with_ciphertext(parsed.provider, sealed)
        await self._providers.save(updated)
        return _to_data(updated)

    async def delete(self, name: str) -> IdentityProviderError | None:
        """Supprime le provider et ses liens d'identités (404 si inconnu)."""
        provider = await self._providers.find_by_name(name.strip())
        if provider is None:
            return _error(f"Provider inconnu : {name}", 404)
        await self._external_identities.delete_by_provider(provider.name)
        await self._providers.delete(provider.name)
        return None


def _error(description: str, status_code: int = 400) -> IdentityProviderError:
    """Erreur de gestion de provider (format OAuth des autres routes admin)."""
    return IdentityProviderError("invalid_identity_provider", description, status_code)


def _with_ciphertext(provider: IdentityProvider, ciphertext: str) -> IdentityProvider:
    """Copie le provider avec son secret scellé."""
    return IdentityProvider(
        name=provider.name,
        provider_type=provider.provider_type,
        issuer=provider.issuer,
        discovery_url=provider.discovery_url,
        client_id=provider.client_id,
        client_secret_ciphertext=ciphertext,
        scopes=provider.scopes,
        requested_claims=provider.requested_claims,
        enabled=provider.enabled,
        button_label=provider.button_label,
        button_icon=provider.button_icon,
        authorization_endpoint=provider.authorization_endpoint,
        token_endpoint=provider.token_endpoint,
        userinfo_endpoint=provider.userinfo_endpoint,
        saml_entity_id=provider.saml_entity_id,
        saml_sso_url=provider.saml_sso_url,
        saml_certificate_pem=provider.saml_certificate_pem,
        metadata_url=provider.metadata_url,
    )


def _to_data(provider: IdentityProvider) -> IdentityProviderData:
    """Sérialise un provider domaine en réponse de gestion (jamais le secret)."""
    return IdentityProviderData(
        name=provider.name,
        provider_type=provider.provider_type,
        issuer=provider.issuer,
        discovery_url=provider.discovery_url,
        client_id=provider.client_id,
        client_secret_configured=bool(provider.client_secret_ciphertext),
        scopes=list(provider.scopes),
        requested_claims=list(provider.requested_claims),
        enabled=provider.enabled,
        button_label=provider.button_label,
        button_icon=provider.button_icon,
        authorization_endpoint=provider.authorization_endpoint,
        token_endpoint=provider.token_endpoint,
        userinfo_endpoint=provider.userinfo_endpoint,
        saml_entity_id=provider.saml_entity_id,
        saml_sso_url=provider.saml_sso_url,
        saml_certificate_pem=provider.saml_certificate_pem,
        metadata_url=provider.metadata_url,
    )


@dataclass(frozen=True, slots=True)
class _ParsedProvider:
    """Provider validé (secret encore en clair, avant scellement)."""

    provider: IdentityProvider
    secret: str


def _parse_request(
    request: IdentityProviderRequest,
    *,
    require_secret: bool,
    stable_name: str | None = None,
) -> _ParsedProvider | IdentityProviderError:
    """Valide la demande et construit l'entité domaine (secret en clair séparé)."""
    name = (stable_name or request.name).strip()
    error = _validate_name(name)
    if error is not None:
        return error
    endpoints = _parse_endpoints(request)
    if isinstance(endpoints, IdentityProviderError):
        return endpoints
    (
        provider_type,
        issuer,
        discovery_url,
        client_id,
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
    ) = endpoints
    secret = request.client_secret
    if require_secret and provider_type != SAML_PROVIDER_TYPE and not secret:
        return _error("client_secret requis à la création")
    if len(secret) > _MAX_SECRET_LENGTH:
        return _error(f"client_secret trop long ({_MAX_SECRET_LENGTH} caractères max)")
    scopes_claims = _parse_scopes_claims(request, provider_type)
    if isinstance(scopes_claims, IdentityProviderError):
        return scopes_claims
    scopes, claims = scopes_claims
    saml_fields = _parse_saml_fields(request, provider_type)
    if isinstance(saml_fields, IdentityProviderError):
        return saml_fields
    saml_entity_id, saml_sso_url, saml_certificate_pem, metadata_url = saml_fields
    label = request.button_label.strip()
    if len(label) > _MAX_LABEL_LENGTH:
        return _error(f"button_label trop long ({_MAX_LABEL_LENGTH} caractères max)")
    icon = request.button_icon.strip()
    if error := _validate_icon(icon):
        return error
    provider = IdentityProvider(
        name=name,
        provider_type=provider_type,
        issuer=issuer,
        discovery_url=discovery_url,
        client_id=client_id,
        client_secret_ciphertext="",
        scopes=scopes,
        requested_claims=claims,
        enabled=request.enabled,
        button_label=label,
        button_icon=icon,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        userinfo_endpoint=userinfo_endpoint,
        saml_entity_id=saml_entity_id,
        saml_sso_url=saml_sso_url,
        saml_certificate_pem=saml_certificate_pem,
        metadata_url=metadata_url,
    )
    return _ParsedProvider(provider=provider, secret=secret)


def _parse_endpoint_fields(
    request: IdentityProviderRequest, provider_type: str
) -> tuple[str, str, str] | IdentityProviderError:
    """Endpoints explicites : requis en OAuth2, validés si présents en OIDC."""
    endpoints = (
        request.authorization_endpoint.strip(),
        request.token_endpoint.strip(),
        request.userinfo_endpoint.strip(),
    )
    names = ("authorization_endpoint", "token_endpoint", "userinfo_endpoint")
    required = provider_type == OAUTH2_PROVIDER_TYPE
    for field_name, value in zip(names, endpoints, strict=True):
        if (required or value) and (error := _validate_url(value, field_name)):
            return error
    return endpoints


def _parse_endpoints(
    request: IdentityProviderRequest,
) -> tuple[str, str, str, str, str, str, str] | IdentityProviderError:
    """Valide type, issuer/discovery, endpoints et client_id.

    Retourne ``(type, issuer, discovery, client_id, authorization, token,
    userinfo)``. OIDC : issuer requis (discovery dérivée par défaut).
    OAuth2 (#392) : issuer facultatif, mais les trois endpoints explicites
    sont requis — la confiance reposant uniquement sur le transport, ils
    suivent la même règle HTTPS strict hors boucle locale.
    """
    provider_type = request.provider_type.strip().lower()
    if provider_type not in _SUPPORTED_TYPES:
        return _error(f"Type de provider non supporté : {request.provider_type!r}")
    issuer = request.issuer.strip()
    if (provider_type == OIDC_PROVIDER_TYPE or issuer) and (
        error := _validate_url(issuer, "issuer")
    ):
        return error
    discovery_url = request.discovery_url.strip()
    if discovery_url and (error := _validate_url(discovery_url, "discovery_url")):
        return error
    endpoints = _parse_endpoint_fields(request, provider_type)
    if isinstance(endpoints, IdentityProviderError):
        return endpoints
    client_id = request.client_id.strip()
    if provider_type != SAML_PROVIDER_TYPE and (
        not client_id or len(client_id) > _MAX_CLIENT_ID_LENGTH
    ):
        return _error("client_id requis (256 caractères max)")
    return provider_type, issuer, discovery_url, client_id, *endpoints


def _parse_saml_fields(
    request: IdentityProviderRequest, provider_type: str
) -> tuple[str, str, str, str] | IdentityProviderError:
    """Champs SAML : métadonnées distantes ou triplet explicite, validés.

    SAML (#393) : ``metadata_url`` seule suffit (entityID/SSO/certificat
    relus à chaque flux) ; sinon `saml_entity_id`, `saml_sso_url` (HTTPS
    hors boucle locale) et un certificat X.509 parsable sont requis.
    Hors SAML, les champs sont conservés tels quels (et ignorés).
    """
    entity_id = request.saml_entity_id.strip()
    sso_url = request.saml_sso_url.strip()
    certificate = request.saml_certificate_pem.strip()
    metadata_url = request.metadata_url.strip()
    if provider_type != SAML_PROVIDER_TYPE:
        return entity_id, sso_url, certificate, metadata_url
    if metadata_url and (error := _validate_url(metadata_url, "metadata_url")):
        return error
    if sso_url and (error := _validate_url(sso_url, "saml_sso_url")):
        return error
    normalized = ""
    if certificate:
        parsed = _normalize_certificate_pem(certificate)
        if parsed is None:
            return _error("saml_certificate_pem invalide (X.509 PEM ou base64 DER attendu)")
        normalized = parsed
    if not metadata_url and (error := _require_saml_triplet(entity_id, sso_url, certificate)):
        return error
    return entity_id, sso_url, normalized, metadata_url


def _require_saml_triplet(
    entity_id: str, sso_url: str, certificate: str
) -> IdentityProviderError | None:
    """Triplet explicite requis sans `metadata_url` (entityID, SSO, certificat)."""
    if not entity_id or len(entity_id) > 512:
        return _error("saml_entity_id requis sans metadata_url (512 caractères max)")
    if not sso_url:
        return _error("saml_sso_url requis sans metadata_url")
    if not certificate:
        return _error("saml_certificate_pem requis sans metadata_url")
    return None


def _normalize_certificate_pem(value: str) -> str | None:
    """Certificat X.509 (PEM ou base64 DER) normalisé en PEM, ``None`` si invalide."""
    if len(value) > _MAX_CERT_LENGTH:
        return None
    try:
        certificate = (
            x509.load_pem_x509_certificate(value.encode("ascii"))
            if "BEGIN CERTIFICATE" in value
            else x509.load_der_x509_certificate(base64.b64decode(value, validate=True))
        )
    except ValueError:
        return None
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _parse_scopes_claims(
    request: IdentityProviderRequest, provider_type: str
) -> tuple[tuple[str, ...], tuple[str, ...]] | IdentityProviderError:
    """Valide scopes et claims demandées selon le protocole.

    OIDC : ``openid`` requis. OAuth2 (#392)/SAML (#393) : ``openid`` est
    retiré (sans signification hors `id_token`) et les claims demandées
    OIDC ne sont pas envoyées au provider.
    """
    scopes = _dedupe(request.scopes, _SCOPE_PATTERN)
    if scopes is None:
        return _error("Scope(s) invalide(s) : caractères alphanumériques, ., _, :, - uniquement")
    if provider_type == OIDC_PROVIDER_TYPE and "openid" not in scopes:
        return _error("Le scope openid est requis pour un provider OIDC")
    claims = _dedupe(request.requested_claims, _CLAIM_PATTERN)
    if claims is None:
        return _error("Claim(s) demandée(s) invalide(s)")
    if provider_type != OIDC_PROVIDER_TYPE:
        scopes = tuple(scope for scope in scopes if scope != "openid")
        claims = ()
    return scopes, claims


def _validate_name(name: str) -> IdentityProviderError | None:
    """Valide le nom stable du provider (slug d'URL, 128 caractères max)."""
    if not name:
        return _error("Le nom du provider est requis")
    if len(name) > _MAX_NAME_LENGTH:
        return _error(f"Le nom du provider est limité à {_MAX_NAME_LENGTH} caractères")
    if _NAME_PATTERN.fullmatch(name) is None:
        return _error(
            "Le nom du provider ne peut contenir que des caractères "
            "alphanumériques, des points, tirets et underscores"
        )
    return None


def _validate_url(value: str, field_name: str) -> IdentityProviderError | None:
    """Valide une URL absolue : https exigé hors boucle locale (démo/tests)."""
    parts = urlsplit(value)
    if not value or parts.scheme not in ("http", "https") or not parts.netloc:
        return _error(f"{field_name} doit être une URL absolue http(s)")
    if parts.fragment or parts.username or parts.password:
        return _error(f"{field_name} invalide : fragment et identifiants interdits")
    if parts.scheme == "http" and (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return _error(f"{field_name} : https exigé hors boucle locale (localhost/127.0.0.1)")
    return None


def _validate_icon(icon: str) -> IdentityProviderError | None:
    """Valide le SVG inline du bouton (mêmes garde-fous que le logo de marque)."""
    if not icon:
        return None
    if len(icon) > _MAX_ICON_LENGTH:
        return _error(f"button_icon trop volumineux ({_MAX_ICON_LENGTH} caractères max)")
    lowered = icon.lower()
    if not lowered.startswith("<svg") or "<script" in lowered:
        return _error("button_icon doit être un SVG inline sans script")
    return None


def _dedupe(values: tuple[str, ...], pattern: re.Pattern[str]) -> tuple[str, ...] | None:
    """Dédoublonne des jetons en conservant l'ordre ; ``None`` si invalide."""
    result: list[str] = []
    for raw in values:
        token = raw.strip()
        if not token:
            continue
        if pattern.fullmatch(token) is None:
            return None
        if token not in result:
            result.append(token)
    return tuple(result)
