"""Vérification de JWT Bearer : locale (clés du serveur) ou distante (JWKS).

Deux implémentations du port ``BearerTokenVerifier`` :

- ``LocalBearerVerifier`` valide un jeton signé par l'issuer courant à
  l'aide des clés de signature locales (aucun appel réseau) puis oppose la
  denylist de révocation (RFC 7009) et la révocation par sujet (issue #348) :
  un access token révoqué n'ouvre plus les routes protégées par
  ``BearerClaimAuthorizer`` (CRUD d'administration, registration, admin SSF) ;
- ``JwksBearerVerifier`` valide un jeton émis par un issuer tiers en
  récupérant le JWKS publié par cet issuer (discovery puis ``PyJWKClient``,
  qui met les clés en cache et gère la rotation) — hors de portée du denylist
  local (jetons d'un issuer non révocable ici).

``build_bearer_verifier`` choisit l'implémentation selon la configuration :
validation locale quand l'issuer de gestion est celui du serveur, distante
sinon (déploiement administration séparé).
"""

from __future__ import annotations

import asyncio
import json
from urllib.parse import urljoin
from urllib.request import urlopen

import jwt as pyjwt
from jwt import PyJWKClient

from puridentityserver.domain.revocation import token_hash
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.interfaces.domain.bearer import BearerTokenVerifier
from puridentityserver.interfaces.domain.tokens import TokenManager
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)

_HTTP_TIMEOUT = 10


class LocalBearerVerifier:
    """Valide un jeton signé par l'issuer courant (clés locales, sans réseau).

    Après la validation cryptographique (signature, ``iss``, ``exp``,
    ``typ``), le jeton est opposé au denylist de révocation puis la
    révocation par sujet (issue #348) : un access token révoqué par
    ``POST /revoke`` ou appartenant à un sujet révoqué est refusé
    (``verify`` renvoie ``None`` → 401), au même titre que sur
    ``/userinfo``, ``/introspect`` et ``/protected-resource``.

    ``audience`` (vide = non contrôlée) : quand présent, le claim ``aud``
    du jeton doit contenir cette valeur — miroir de la vérification
    distante (``JwksBearerVerifier``), que ``management_jwt_audience``
    cible (RFC 9068 §4, issue #342).
    """

    def __init__(
        self,
        token_manager: TokenManager,
        issuer: str,
        revoked_tokens: RevokedTokenRepository,
        audience: str = "",
    ) -> None:
        """Injection du gestionnaire de jetons, de l'issuer, du denylist et de l'audience."""
        self._token_manager = token_manager
        self._issuer = issuer
        self._revoked_tokens = revoked_tokens
        self._audience = audience

    async def verify(self, token: str) -> dict[str, object] | None:
        """Valide le jeton puis le refuse s'il est révoqué (jeton ou sujet).

        L'ordre est ``exp`` → audience → denylist du jeton → denylist du
        sujet, comme sur ``/userinfo`` : un jeton déjà expiré n'atteint
        jamais le denylist, et une entrée purgée (postérieure à son
        ``exp``) ne peut libérer un jeton encore valide. Quand
        ``audience`` est configurée, le claim ``aud`` doit en contenir la
        valeur (RFC 9068 §4) — sinon le jeton est refusé.
        """
        claims = await self._token_manager.validate_access_token(token=token, issuer=self._issuer)
        if claims is None:
            return None
        if self._audience and not _contains_audience(claims.get("aud"), self._audience):
            return None
        if await self._revoked_tokens.is_revoked(token_hash(token)):
            return None
        subject = claims.get("sub")
        if (
            isinstance(subject, str)
            and subject
            and await self._revoked_tokens.is_subject_revoked(subject)
        ):
            return None
        return claims


def _contains_audience(aud: object, audience: str) -> bool:
    """Vrai si le claim ``aud`` contient la valeur attendue (chaîne ou liste)."""
    if isinstance(aud, str):
        return aud == audience
    if isinstance(aud, (list, tuple)):
        return any(str(item) == audience for item in aud)
    return False


class JwksBearerVerifier:
    """Valide un jeton d'un issuer tiers via le JWKS publié par cet issuer."""

    def __init__(self, *, issuer: str, jwks_url: str = "", audience: str = "") -> None:
        """Mémorise l'issuer de confiance, l'URL JWKS (facultative) et l'audience."""
        self._issuer = issuer
        self._jwks_url = jwks_url
        self._audience = audience
        self._client: PyJWKClient | None = None
        self._client_lock = asyncio.Lock()

    async def verify(self, token: str) -> dict[str, object] | None:
        """Valide le jeton distant (signature JWKS, ``iss``, ``exp``, ``aud``)."""
        try:
            client = await self._client_instance()
            signing_key = await asyncio.to_thread(client.get_signing_key_from_jwt, token)
            claims = pyjwt.decode(
                token,
                signing_key,
                issuer=self._issuer,
                audience=self._audience or None,
                options={"verify_aud": bool(self._audience)},
            )
        except (pyjwt.PyJWTError, OSError, ValueError):
            return None
        return claims

    async def _client_instance(self) -> PyJWKClient:
        """Construit (une seule fois) le client JWKS, en découvrant l'URL au besoin."""
        async with self._client_lock:
            if self._client is None:
                url = self._jwks_url or await self._discover_jwks_url()
                self._client = PyJWKClient(url, timeout=_HTTP_TIMEOUT)
            return self._client

    async def _discover_jwks_url(self) -> str:
        """Lit ``jwks_uri`` dans le document de discovery de l'issuer."""
        metadata_url = urljoin(self._issuer.rstrip("/") + "/", ".well-known/openid-configuration")
        metadata = await asyncio.to_thread(_fetch_json, metadata_url)
        jwks_uri = metadata.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise ValueError(f"jwks_uri absent du discovery de {self._issuer}")
        return jwks_uri


def _fetch_json(url: str) -> dict[str, object]:
    """Récupère un document JSON (bloquant, exécuté hors de la boucle asyncio)."""
    with urlopen(url, timeout=_HTTP_TIMEOUT) as response:  # ruff: ignore[suspicious-url-open-usage] (URL de configuration)
        payload = json.loads(response.read().decode("utf-8"))
    return payload if isinstance(payload, dict) else {}


def build_bearer_verifier(
    settings: Settings,
    token_manager: TokenManager,
    revoked_tokens: RevokedTokenRepository,
) -> BearerTokenVerifier:
    """Choisit la vérification locale (même issuer) ou distante (issuer tiers).

    ``revoked_tokens`` (denylist, issue #348) n'est utilisé que par la
    vérification locale : le mode JWKS distant ne concerne que des jetons
    d'un issuer tiers, non révocables depuis ce déploiement. L'audience
    ``management_jwt_audience`` (RFC 9068 §4, issue #342) s'applique aux
    deux chemins.
    """
    issuer = settings.management_issuer
    if settings.management_jwt_jwks_url or issuer != settings.issuer:
        return JwksBearerVerifier(
            issuer=issuer,
            jwks_url=settings.management_jwt_jwks_url,
            audience=settings.management_jwt_audience,
        )
    return LocalBearerVerifier(
        token_manager,
        issuer,
        revoked_tokens,
        audience=settings.management_jwt_audience,
    )
