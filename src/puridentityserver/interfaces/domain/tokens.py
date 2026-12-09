"""Ports d'émission, de validation et de chiffrement des jetons OIDC.

Couvre l'id_token (signature JWS et chiffrement JWE) et l'access_token ;
les implémentations concrètes vivent dans l'infrastructure (PyJWT /
``cryptography``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from puridentityserver.domain.authorization import Client, Scope
from puridentityserver.domain.jwks import JWTAlgorithm


@dataclass(frozen=True, slots=True)
class IdTokenConditionalClaims:
    """Claims additionnels conditionnels d'un ``id_token`` (OIDC Core 1.0 §3.1.3.6).

    Regroupés en value object afin de garder le port ``create_id_token``
    sous le seuil de paramètres (S107). Chaque claim n'est émis que s'il
    est renseigné (``nonce``, ``sid``, ``at_hash``, ``c_hash``,
    ``s_hash``) ou non nul (``auth_time``), conformément à la sémantique
    du port.
    """

    nonce: str = ""
    session_id: str = ""
    at_hash: str = ""
    c_hash: str = ""
    s_hash: str = ""
    auth_time: int = 0


class JWEUnavailableError(Exception):
    """Matériel de chiffrement d'``id_token`` indisponible.

    Levée quand un id_token demandé chiffré (``id_token_encrypted_response_alg``
    configuré) ne peut pas l'être : chiffreur absent de la composition,
    secret partagé non récupérable, ou clé publique RSA manquante dans le
    ``jwks`` du client. Les cas d'utilisation la traduisent en erreur
    ``invalid_client`` (OIDC Core 1.0 §3.1.3.6).
    """


class TokenManager(Protocol):
    """Interface de création et de validation des jetons signés par le serveur.

    L'infrastructure fournit l'implémentation concrète (PyJWT) illustrant
    le câblage par défaut : le port isole les usecases de la
    bibliothèque de signature.
    """

    async def create_id_token(
        self,
        *,
        algorithm: JWTAlgorithm,
        issuer: str,
        subject: str,
        audience: str,
        expires_at: int,
        issued_at: int,
        conditional_claims: IdTokenConditionalClaims | None = None,
        shared_secret: str = "",
        additional_claims: Mapping[str, object] | None = None,
    ) -> str:
        """Crée un id_token signé JWS (JWT) pour le client ``audience``.

        ``conditional_claims`` regroupe les claims optionnels
        conditionnels (OIDC Core 1.0 §3.1.3.6) : ``nonce`` (absent d'un
        id_token de refresh, §12.2), ``session_id`` (``sid``, OIDC Session
        Management 1.0 §2), ``at_hash`` (implicit/hybrid), ``c_hash``
        (hybrid) et ``s_hash`` (``state``, FAPI1-ADV-5.2.2.1-5) — chacun
        n'est ajouté que s'il est renseigné — et ``auth_time`` (§2),
        ajouté seulement s'il est non nul. Par défaut, aucun de ces
        claims n'est émis.
        ``shared_secret`` fournit le secret partagé du client pour la
        signature symétrique HS* (OIDC Core 1.0 §3.1.3.7).
        ``additional_claims`` complète le payload (claim ``acr`` si la
        valeur ``acr_values`` demandée est non vide, claims des scopes en
        ``response_type=id_token``, member ``id_token`` du paramètre
        ``claims``) ; les claims standards ci-dessus priment en cas de
        collision de nom.
        """
        ...

    async def create_access_token(
        self,
        *,
        algorithm: JWTAlgorithm,
        issuer: str,
        subject: str,
        audience: str | list[str],
        expires_at: int,
        issued_at: int,
        scopes: frozenset[Scope],
        additional_claims: Mapping[str, object] | None = None,
    ) -> str:
        """Crée un access_token signé JWS (JWT) pour ``audience``.

        L'audience est le ``client_id`` émetteur, ou le(s) nom(s) des
        ``ApiResource`` dont des scopes ont été accordés au jeton (RFC
        7519 §4.1.3 : ``aud`` peut être une chaîne ou une liste). Le
        claim ``jti`` (RFC 9068 §2.1) rend chaque jeton unique, y
        compris deux émissions dans la même seconde. ``additional_claims``
        complète le payload (ex. les noms de claims du member ``userinfo``
        du paramètre ``claims``, lus par ``/userinfo``) ; les claims
        standards priment en cas de collision.
        """
        ...

    async def create_logout_token(
        self,
        *,
        issuer: str,
        subject: str,
        audience: str,
        sid: str,
        expires_at: int,
        issued_at: int,
        jwt_id: str,
    ) -> str:
        """Crée un ``logout_token`` (OIDC Back-Channel Logout 1.0 §2.2).

        Signé côté serveur (famille ``sig``), destiné à un client
        ``backchannel_logout_uri`` unique (``aud`` = ``client_id``).
        ``sub`` identifie l'utilisateur déconnecté, ``sid`` sa session
        (OIDC Session Management) ; ``jti`` rend le jeton unique. Le claim
        ``events`` (``http://schemas.openid.net/event/backchannel-logout``)
        marque un jeton de déconnexion — jamais un id_token.
        """
        ...

    async def create_userinfo_jwt(
        self,
        *,
        issuer: str,
        audience: str,
        algorithm: JWTAlgorithm,
        claims: Mapping[str, object],
    ) -> str:
        """Crée la réponse UserInfo signée en JWT (OIDC Core 1.0 §5.3.2).

        Les claims standards ``iss`` (émetteur), ``aud`` (``client_id``
        destinataire, §5.3.2) et ``iat`` encadrent les claims fournis
        (``sub`` + claims filtrés) : une collision de nom les préserve,
        ``iss``/``aud`` devant refléter l'émetteur et le destinataire.
        L'en-tête JWS porte le ``kid`` de la clé active publiée au JWKS,
        pour que le client vérifie la signature contre ``jwks_uri``.
        """
        ...

    async def validate_access_token(
        self,
        *,
        token: str,
        issuer: str,
    ) -> dict[str, object] | None:
        """Décode et valide un access_token (signature JWKS, iss, exp, typ).

        Retourne les claims du jeton s'il est valide, ``None`` sinon
        (signature invalide, émetteur inattendu, expiration…). L'en-tête
        ``typ`` doit valoir ``at+jwt`` (RFC 9068 §4) : un ``id_token`` ou
        tout autre JWT du même émetteur est refusé.
        """
        ...

    async def validate_id_token(
        self,
        *,
        token: str,
        issuer: str,
        allow_expired: bool = False,
    ) -> dict[str, object] | None:
        """Décode et valide un id_token (signature JWKS, iss, exp).

        Sert notamment à évaluer l'``id_token_hint`` du RP-Initiated Logout
        (OIDC Core 1.0 §5) : le claim ``aud`` n'est pas vérifié ici, sa
        résolution vers un client est laissée au cas d'utilisation appelant.
        ``allow_expired`` accepte un id_token échu — un hint de vieillissement
        normal (OIDC Core 1.0 §3.1.3.7, OIDC CIBA 1.0 §14).
        """
        ...


class IdTokenEncrypter(Protocol):
    """Interface de chiffrement d'un ``id_token`` (JWE compact, RFC 7516).

    L'infrastructure fournit l'implémentation concrète (``cryptography``),
    documentée par le wrapper RFC 7516 — conformément à la contrainte du
    dépôt (la crypto ne passe jamais par une implémentation maison). Le
    port isole les usecases de la bibliothèque de chiffrement.
    """

    async def encrypt_id_token(
        self,
        *,
        id_token: str,
        client: Client,
        shared_secret: str = "",
    ) -> str:
        """Chiffre l'``id_token`` JWS en JWE compact pour le client.

        ``shared_secret`` porte le secret partagé du client pour les
        familles symétriques (A*KW / ``dir``) ; les algorithmes RSA-OAEP
        utilisent la clé publique RSA du ``jwks`` du client. L'``id_token``
        chiffré imbriqué porte ``cty: JWT`` (OIDC Core 1.0 §3.1.3.6).
        """
        ...
