"""Infrastructure du receiver Shared Signals (issue #327).

Deux services injectés dans ``SsfReceiverUseCase`` :

- :class:`JwksSetVerifier` vérifie la signature d'un SET reçu à la
  ``jwks_uri`` publiée par la metadata du transmitter (motif
  ``PyJWKClient`` de ``client_assertions``) et contrôle ``iss``, ``aud``
  et les claims requis de RFC 8417 ;
- :class:`HttpSsfMetadataFetcher` récupère la metadata SSF du
  transmitter (``/.well-known/ssf-configuration``, repli sur la
  discovery OIDC) avec un cache par URL — seule la résolution initiale
  dépend du réseau.

Les opérations réseau s'exécutent hors de la boucle d'événements
(``asyncio.to_thread``) et tout échec est rendu ``None`` : l'appelant
répond 400, jamais 500.
"""

from __future__ import annotations

import asyncio
import json
import urllib.request

import jwt as pyjwt

from puridentityserver.application.ssf_receiver import (
    SsfTransmitterMetadata,
)
from puridentityserver.infrastructure.client_assertions import resolve_signing_key

#: Algorithmes de signature admis pour un SET reçu (RS/PS/ES, famille RSA et P-256).
_ALLOWED_ALGORITHMS = frozenset({"RS256", "PS256", "ES256"})
#: Délai d'obtention de la metadata ou du JWKS distant (secondes).
_HTTP_TIMEOUT_SECONDS = 10
#: Chemin well-known de la metadata transmitter (SSF 1.0 §7.2.1).
_SSF_METADATA_PATH = "/.well-known/ssf-configuration"
_OIDC_METADATA_PATH = "/.well-known/openid-configuration"


class JwksSetVerifier:
    """Vérifie la signature d'un SET à la ``jwks_uri`` du transmitter."""

    async def verify(
        self, token: str, *, issuer: str, audience: str, jwks_uri: str
    ) -> dict[str, object] | None:
        """Décode le SET ; ``None`` si signature, ``iss``, ``aud`` ou claims invalides.

        ``iat``, ``jti``, ``events`` et ``sub_id`` sont exigés (RFC 8417
        §2.2) : leur absence refuse le SET avant tout traitement.
        """
        algorithm = _header_algorithm(token)
        if algorithm is None:
            return None
        try:
            # La clé est déjà résolue par le fetcher JWKS (type ``object``).
            key = await asyncio.to_thread(resolve_signing_key, token, (), jwks_uri)
        except (pyjwt.PyJWTError, KeyError, OSError, ValueError):
            return None
        if key is None:
            return None
        try:
            claims: object = pyjwt.decode(
                token,
                key,  # type: ignore[arg-type]
                algorithms=[algorithm],
                audience=audience,
                issuer=issuer,
                options={"require": ["iss", "aud", "iat", "jti", "events", "sub_id"]},
            )
        except pyjwt.PyJWTError:
            return None
        return claims if isinstance(claims, dict) else None


class HttpSsfMetadataFetcher:
    """Résout et met en cache la metadata SSF d'un transmitter (cache par URL)."""

    def __init__(self) -> None:
        """Initialise le cache de metadata (vide au démarrage)."""
        self._cache: dict[str, SsfTransmitterMetadata] = {}

    async def fetch(self, metadata_url: str) -> SsfTransmitterMetadata | None:
        """Résout la metadata à ``metadata_url`` ; ``None`` si inaccessible.

        Un échec n'est **pas** mis en cache (prochaine livraison = nouvelle
        tentative) ; une metadata valide l'est pour la vie du processus.
        """
        cached = self._cache.get(metadata_url)
        if cached is not None:
            return cached
        metadata = await asyncio.to_thread(_fetch_metadata, metadata_url)
        if metadata is not None:
            self._cache[metadata_url] = metadata
        return metadata


def _header_algorithm(token: str) -> str | None:
    """Algorithme ``alg`` d'un SET, ou ``None`` si absent ou non admis."""
    try:
        header = pyjwt.get_unverified_header(token)  # NOSONAR(S5659)
    except pyjwt.PyJWTError:
        return None
    algorithm = str(header.get("alg", ""))
    return algorithm if algorithm in _ALLOWED_ALGORITHMS else None


def _fetch_metadata(metadata_url: str) -> SsfTransmitterMetadata | None:
    """Récupère la metadata transmitter hors de la boucle d'événements.

    Essaie le document SSF puis, à défaut, la discovery OIDC du même
    hôte (l'``issuer`` et le ``jwks_uri`` y sont publiés sous les mêmes
    clés). Toute illisibilité ou incohérence rend ``None``.
    """
    document = _fetch_json(metadata_url)
    if document is None:
        document = _fetch_json(_oidc_metadata_url(metadata_url))
    if document is None:
        return None
    issuer = document.get("issuer")
    jwks_uri = document.get("jwks_uri")
    if not isinstance(issuer, str) or not issuer:
        return None
    if not isinstance(jwks_uri, str) or not jwks_uri:
        return None
    return SsfTransmitterMetadata(issuer=issuer, jwks_uri=jwks_uri)


def _oidc_metadata_url(metadata_url: str) -> str:
    """URL de la discovery OIDC du même hôte que la metadata SSF."""
    base = metadata_url.removesuffix(_SSF_METADATA_PATH).rstrip("/")
    return f"{base}{_OIDC_METADATA_PATH}"


def _fetch_json(url: str) -> dict[str, object] | None:
    """GET JSON ; ``None`` si inaccessible, non JSON ou non-objet."""
    request = urllib.request.Request(  # ruff: ignore[suspicious-url-open-usage] NOSONAR(S310)
        url, headers={"Accept": "application/json"}, method="GET"
    )
    opener = urllib.request.build_opener()
    try:
        with opener.open(request, timeout=_HTTP_TIMEOUT_SECONDS) as response:
            document: object = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None
