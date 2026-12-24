"""Flux de connexion externe OIDC (#391) et OAuth2 userinfo (#392).

Ce module ne connaît ni les requêtes HTTP entrantes ni les comptes locaux :
il produit une URL d'autorisation, échange le code au token endpoint du
provider, vérifie la signature JWKS et les claims de l'`id_token` (`iss`,
`aud`, `exp`, `nonce`) et fusionne l'`userinfo` éventuel (OIDC) — ou lit
les claims du seul `userinfo` configuré, sans `id_token`, pour un provider
`oauth2`. La résolution du compte local (provisioning/linking) et la
session vivent dans `identity/external_login.py`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import cast
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt import PyJWKSet

from puridentityserver.domain.identity_provider import OAUTH2_PROVIDER_TYPE, IdentityProvider

_ALLOWED_ALGORITHMS = ("RS256", "ES256", "PS256")
_JSON_MEDIA_TYPE = "application/json"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_HTTP_TIMEOUT = httpx.Timeout(10.0)

REASON_DISCOVERY_FAILED = "discovery_failed"
REASON_EXCHANGE_FAILED = "exchange_failed"
REASON_INVALID_IDENTITY = "invalid_identity"
REASON_USERINFO_FAILED = "userinfo_failed"
REASON_MISSING_SUB = "missing_sub"
REASON_USERINFO_SUB_MISMATCH = "userinfo_sub_mismatch"


class ExternalLoginError(Exception):
    """Échec typé du flux externe (le routeur mappe la raison vers un message).

    Attributes:
        reason: code stable de la cause (`REASON_*`).
    """

    def __init__(self, reason: str) -> None:
        """Enregistre la raison de l'échec."""
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Discovery:
    """Endpoints découverts du provider (document de configuration OIDC)."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str = ""


@dataclass(frozen=True, slots=True)
class ExternalClaims:
    """Claims d'identité extraits et validés du provider."""

    sub: str
    email: str = ""
    email_verified: bool = False
    name: str = ""


def pkce_challenge(verifier: str) -> str:
    """Défi PKCE S256 d'un vérifieur."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class ExternalOidcFlow:
    """Protocole OIDC vers un IdP tiers (découverte, code, id_token, userinfo)."""

    def __init__(self, http_client_factory: Callable[[], httpx.AsyncClient] | None = None) -> None:
        """Injection du fabrique de clients HTTP (défaut : httpx réseau réel)."""
        self._http_client_factory = http_client_factory or (
            lambda: httpx.AsyncClient(timeout=_HTTP_TIMEOUT)
        )

    async def discover(self, provider: IdentityProvider) -> Discovery:
        """Résout les endpoints du provider selon son type.

        OIDC : lit le document de découverte et valide ses endpoints.
        OAuth2 (#392) : aucun document — les endpoints configurés sur le
        provider sont validés (HTTPS strict hors boucle locale, comme au
        CRUD) et retournés tels quels, sans JWKS.
        """
        if provider.provider_type == OAUTH2_PROVIDER_TYPE:
            return self._configured_discovery(provider)
        url = provider.discovery_url or (
            provider.issuer.rstrip("/") + "/.well-known/openid-configuration"
        )
        document = await self._get_json(url, REASON_DISCOVERY_FAILED)
        issuer = _require_str(document, "issuer", REASON_DISCOVERY_FAILED)
        if issuer.rstrip("/") != provider.issuer.rstrip("/"):
            raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        endpoints = {
            name: _require_str(document, name, REASON_DISCOVERY_FAILED)
            for name in ("authorization_endpoint", "token_endpoint", "jwks_uri")
        }
        userinfo = document.get("userinfo_endpoint")
        userinfo_url = userinfo if isinstance(userinfo, str) else ""
        for endpoint_url in (*endpoints.values(), userinfo_url):
            if endpoint_url and not _endpoint_ok(endpoint_url):
                raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        return Discovery(
            issuer=issuer,
            authorization_endpoint=endpoints["authorization_endpoint"],
            token_endpoint=endpoints["token_endpoint"],
            jwks_uri=endpoints["jwks_uri"],
            userinfo_endpoint=userinfo_url,
        )

    @staticmethod
    def _configured_discovery(provider: IdentityProvider) -> Discovery:
        """Endpoints OAuth2 configurés : tous requis et HTTPS hors boucle locale."""
        endpoints = (
            provider.authorization_endpoint,
            provider.token_endpoint,
            provider.userinfo_endpoint,
        )
        if not all(endpoints) or not all(_endpoint_ok(url) for url in endpoints):
            raise ExternalLoginError(REASON_DISCOVERY_FAILED)
        return Discovery(
            issuer=provider.issuer,
            authorization_endpoint=provider.authorization_endpoint,
            token_endpoint=provider.token_endpoint,
            jwks_uri="",
            userinfo_endpoint=provider.userinfo_endpoint,
        )

    def authorization_url(
        self,
        provider: IdentityProvider,
        discovery: Discovery,
        *,
        redirect_uri: str,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        """Construit l'URL d'autorisation (code + PKCE + state ; `nonce` OIDC).

        OAuth2 (#392) : ni `nonce` (pas d'`id_token` à lier) ni paramètre
        `claims` OIDC — le `state` lié à la transaction serveur reste la
        protection anti-CSRF des deux protocoles.
        """
        params = {
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if provider.scopes:
            params["scope"] = " ".join(provider.scopes)
        if provider.provider_type != OAUTH2_PROVIDER_TYPE:
            params["nonce"] = nonce
        if provider.provider_type != OAUTH2_PROVIDER_TYPE and provider.requested_claims:
            essential = {claim: {"essential": True} for claim in provider.requested_claims}
            params["claims"] = json.dumps(
                {"userinfo": essential, "id_token": essential}, separators=(",", ":")
            )
        return f"{discovery.authorization_endpoint}?{urlencode(params)}"

    async def exchange_code(
        self,
        provider: IdentityProvider,
        discovery: Discovery,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
        client_secret: str,
    ) -> dict[str, object]:
        """Échange le `code` au token endpoint (authentification Basic du client)."""
        async with self._http_client_factory() as client:
            try:
                response = await client.post(
                    discovery.token_endpoint,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": redirect_uri,
                        "code_verifier": code_verifier,
                    },
                    auth=(provider.client_id, client_secret),
                    headers={"Accept": _JSON_MEDIA_TYPE},
                )
            except httpx.HTTPError as error:
                raise ExternalLoginError(REASON_EXCHANGE_FAILED) from error
        if response.status_code != 200:
            raise ExternalLoginError(REASON_EXCHANGE_FAILED)
        try:
            payload = response.json()
        except ValueError as error:
            raise ExternalLoginError(REASON_EXCHANGE_FAILED) from error
        if not isinstance(payload, dict) or not isinstance(payload.get("access_token"), str):
            raise ExternalLoginError(REASON_EXCHANGE_FAILED)
        return payload

    async def fetch_jwks(self, discovery: Discovery) -> dict[str, object]:
        """Charge le jeu de clés publiques du provider."""
        return await self._get_json(discovery.jwks_uri, REASON_INVALID_IDENTITY)

    async def fetch_userinfo(self, discovery: Discovery, access_token: str) -> dict[str, object]:
        """Appelle l'`userinfo` avec le jeton d'accès au nom du provider."""
        if not discovery.userinfo_endpoint:
            raise ExternalLoginError(REASON_USERINFO_FAILED)
        async with self._http_client_factory() as client:
            try:
                response = await client.get(
                    discovery.userinfo_endpoint,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": _JSON_MEDIA_TYPE,
                    },
                )
            except httpx.HTTPError as error:
                raise ExternalLoginError(REASON_USERINFO_FAILED) from error
        if response.status_code != 200:
            raise ExternalLoginError(REASON_USERINFO_FAILED)
        try:
            payload = response.json()
        except ValueError as error:
            raise ExternalLoginError(REASON_USERINFO_FAILED) from error
        if not isinstance(payload, dict):
            raise ExternalLoginError(REASON_USERINFO_FAILED)
        return payload

    def verify_id_token(
        self,
        id_token: str,
        jwks: dict[str, object],
        *,
        issuer: str,
        client_id: str,
        nonce: str,
    ) -> dict[str, object]:
        """Vérifie signature/JWKS et claims (`iss`, `aud`, `exp`, `sub`, `nonce`)."""
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as error:
            raise ExternalLoginError(REASON_INVALID_IDENTITY) from error
        algorithm = str(header.get("alg", ""))
        if algorithm not in _ALLOWED_ALGORITHMS:
            raise ExternalLoginError(REASON_INVALID_IDENTITY)
        key = _select_key(jwks, str(header.get("kid", "")))
        try:
            claims = jwt.decode(
                id_token,
                key,
                algorithms=[algorithm],
                audience=client_id,
                issuer=issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
                leeway=10,
            )
        except jwt.PyJWTError as error:
            raise ExternalLoginError(REASON_INVALID_IDENTITY) from error
        if str(claims.get("nonce", "")) != nonce:
            raise ExternalLoginError(REASON_INVALID_IDENTITY)
        return dict(claims)

    def extract_claims(
        self, id_claims: dict[str, object], userinfo: dict[str, object] | None
    ) -> ExternalClaims:
        """Fusionne `id_token` et `userinfo` en claims d'identité validées.

        `sub` vient de l'`id_token` (obligatoire) ; l'`userinfo`, s'il est
        présent, doit porter le même `sub`. Email et vérification sont lus
        dans l'`id_token` d'abord, puis dans l'`userinfo`.
        """
        if userinfo is not None:
            id_sub = id_claims.get("sub")
            userinfo_sub = userinfo.get("sub")
            if id_sub and userinfo_sub and str(userinfo_sub) != str(id_sub):
                raise ExternalLoginError(REASON_USERINFO_SUB_MISMATCH)
        sub = str(id_claims.get("sub") or (userinfo or {}).get("sub") or "")
        if not sub:
            raise ExternalLoginError(REASON_MISSING_SUB)
        email = str(id_claims.get("email") or (userinfo or {}).get("email") or "").strip()
        verified_raw = id_claims.get("email_verified", (userinfo or {}).get("email_verified"))
        verified = verified_raw is True or (
            isinstance(verified_raw, str) and verified_raw.lower() == "true"
        )
        name = str(id_claims.get("name") or (userinfo or {}).get("name") or "")
        return ExternalClaims(sub=sub, email=email, email_verified=verified, name=name)

    def extract_oauth2_claims(self, userinfo: dict[str, object]) -> ExternalClaims:
        """Claims d'identité d'un provider OAuth2, depuis son `userinfo` seul.

        Aucun `id_token` signé n'est disponible : la confiance repose sur
        le transport HTTPS vers le `userinfo_endpoint` configuré et
        authentifié par le jeton d'accès du provider (différence de
        garantie documentée avec OIDC, issue #392). Le `sub` reste
        obligatoire — un provider sans identifiant stable est rejeté ;
        l'exigence d'email vérifié pour lier/provisionner est appliquée
        par la résolution de compte, inchangée (#391).
        """
        return self.extract_claims({}, userinfo)

    async def _get_json(self, url: str, reason: str) -> dict[str, object]:
        """GET JSON utilitaire : tout écart devient un échec typé `reason`."""
        async with self._http_client_factory() as client:
            try:
                response = await client.get(url, headers={"Accept": _JSON_MEDIA_TYPE})
            except httpx.HTTPError as error:
                raise ExternalLoginError(reason) from error
        if response.status_code != 200:
            raise ExternalLoginError(reason)
        try:
            payload = response.json()
        except ValueError as error:
            raise ExternalLoginError(reason) from error
        if not isinstance(payload, dict):
            raise ExternalLoginError(reason)
        return payload


def _require_str(document: dict[str, object], field_name: str, reason: str) -> str:
    """Champ chaîne non vide d'un document JSON, sinon échec typé."""
    value = document.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise ExternalLoginError(reason)
    return value


def _endpoint_ok(url: str) -> bool:
    """Endpoint https exigé hors boucle locale (même règle que le CRUD, #391)."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.netloc:
        return True
    return parts.scheme == "http" and (parts.hostname or "").lower() in _LOOPBACK_HOSTS


def _select_key(jwks: dict[str, object], kid: str) -> RSAPublicKey | EllipticCurvePublicKey:
    """Sélectionne la clé de vérification par `kid` (jeu à une clé toléré sans kid)."""
    try:
        key_set = PyJWKSet.from_dict(jwks)
    except Exception as error:
        raise ExternalLoginError(REASON_INVALID_IDENTITY) from error
    keys = list(key_set.keys)
    if kid:
        for candidate in keys:
            candidate_id = getattr(candidate, "key_id", None) or getattr(candidate, "kid", "")
            if candidate_id == kid:
                return cast("RSAPublicKey | EllipticCurvePublicKey", candidate.key)
    elif len(keys) == 1:
        return cast("RSAPublicKey | EllipticCurvePublicKey", keys[0].key)
    raise ExternalLoginError(REASON_INVALID_IDENTITY)
