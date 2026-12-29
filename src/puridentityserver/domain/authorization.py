"""Entités du périmètre d'autorisation (RFC 6749 — OAuth 2.0, RFC 7636 — PKCE).

Le domaine ne contient ici que des entités pures, sans dépendance vers
FastAPI, SQLAlchemy ou PyJWT. Les ports associés vivent dans
``interfaces/`` et les implémentations dans l'infrastructure.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import ClassVar
from urllib.parse import urlsplit
from uuid import uuid4

from puridentityserver.domain.claim_mapping import ClaimMapping
from puridentityserver.domain.password_policy import PasswordPolicyPatch
from puridentityserver.domain.ssf import SseTransmitter


class Scope(str):
    """Scope OAuth 2.0 / OIDC : valeurs standard (RFC 6749 §3.3, §5.4) et libres.

    Sous-classe de ``str`` : toute chaîne (x. ``api.read``) est une valeur
    acceptée, ce qui permet de représenter les scopes d'API déclarés par
    les ``ApiResource``. Les constantes standard gardent leur sémantique
    (``openid`` requis, ``offline_access`` → refresh token…) ; ``value``
    rétro-compatibilise l'accès à la chaîne d'un scope, y compris pour une
    valeur libre.
    """

    OPENID: ClassVar[Scope]
    PROFILE: ClassVar[Scope]
    EMAIL: ClassVar[Scope]
    ADDRESS: ClassVar[Scope]
    PHONE: ClassVar[Scope]
    OFFLINE_ACCESS: ClassVar[Scope]
    OPENID20: ClassVar[Scope]
    OID4VCI: ClassVar[Scope]

    @property
    def value(self) -> str:
        """Renvoie la valeur de la chaîne du scope."""
        return str(self)

    @classmethod
    def from_space_separated(cls, value: str | None) -> frozenset[Scope]:
        """Décode une chaîne de scopes séparés par des espaces (RFC 6749 §3.3).

        Aucun token n'est rejeté ici : les scopes standard comme les scopes
        d'API libres sont acceptés (la validation d'enregistrement est
        portée par le ``ScopeRegistry`` pull côté usecases).
        """
        if not value:
            return frozenset()
        return frozenset(Scope(token) for token in value.split() if token)


# Constantes standard (affectées après la définition de classe : le nom
# ``Scope`` n'est lié qu'une fois le corps de classe exécuté, une référence
# dans le corps lèverait ``NameError``).
Scope.OPENID = Scope("openid")
Scope.PROFILE = Scope("profile")
#: Scope de la spec « OpenID 2.0 to OpenID Connect Migration 1.0 » (§2) :
#: demande l'identifiant OpenID 2.0 de l'utilisateur (claim ``openid2_id``).
Scope.OPENID20 = Scope("openid2")
Scope.OID4VCI = Scope("openid4vci")
Scope.EMAIL = Scope("email")
Scope.ADDRESS = Scope("address")
Scope.PHONE = Scope("phone")
Scope.OFFLINE_ACCESS = Scope("offline_access")

#: Niveaux EAP ACR Values 1.0 atteignables par l'OP (issue #373) : le
#: niveau de preuve porté par la session de navigation et revendiqué dans
#: le claim ``acr`` des ``id_token``. ``loa1`` est le niveau par défaut
#: d'une session authentifiée par mot de passe seul ; ``loa2`` n'est
#: atteint qu'après vérification MFA (step-up) — jamais supérieur à la
#: preuve réellement obtenue.
URN_LOA1 = "urn:openid:eap:loa1"
URN_LOA2 = "urn:openid:eap:loa2"


class ResponseMode(StrEnum):
    """Mode de réponse de l'endpoint d'autorisation (OIDC Core 1.0 §3.1.2.1).

    ``form_post`` (Form Post Response Mode 1.0 §2) soumet les paramètres
    dans un ``POST`` auto-soumis vers la ``redirect_uri`` ; ``jwt``
    (JARM Final 1.0 §3) enveloppe la réponse — succès comme erreur
    redirigeable — dans un JWT signé porté par le paramètre ``response`` de
    la query string ; ``query`` et ``fragment`` restent les modes OAuth 2.0
    historiques.
    """

    QUERY = "query"
    FRAGMENT = "fragment"
    FORM_POST = "form_post"
    JWT = "jwt"


class ClientType(StrEnum):
    """Type de client OAuth 2.0 (RFC 6749 §2.1)."""

    CONFIDENTIAL = "confidential"
    PUBLIC = "public"


class SubjectType(StrEnum):
    """Type de subject identifier émis pour un client (OIDC Core 1.0 §8.1).

    ``public`` : ``sub`` = identifiant utilisateur local, corrélable entre
    tous les clients. ``pairwise`` : ``sub`` dérivée par secteur (hôte du
    ``sector_identifier_uri`` ou des ``redirect_uris``), non corrélable
    entre clients de secteurs différents. ``ephemeral`` : ``sub`` opaque
    jamais réutilisée entre deux authentifications, constante pendant la
    session d'authentification (OpenID Connect Ephemeral Subject
    Identifier 1.0, Final, §4).
    """

    PUBLIC = "public"
    PAIRWISE = "pairwise"
    EPHEMERAL = "ephemeral"


class TokenEndpointAuthMethod(StrEnum):
    """Méthode d'authentification du client au token endpoint.

    Les valeurs suivent les RFC 6749 §2.3, 7523 §2.2 et 8705 : ``none``
    (client public, aucune authentification), ``basic``/``post`` (secret
    client via en-tête HTTP Basic ou champ de formulaire),
    ``client_secret_jwt`` (assertion JWT signée HMAC avec le secret
    partagé), ``private_key_jwt`` (assertion signée avec une clé privée
    dont la publique est enregistrée via ``jwks`` / ``jwks_uri``),
    ``tls_client_auth`` / ``self_signed_tls_client_auth`` (certificat
    client mTLS, RFC 8705) et ``attest_jwt_client_auth`` (attestation
    client en en-têtes HTTP, draft-ietf-oauth-attestation-based-client-auth
    §6 — publiée au discovery uniquement si un attester de confiance est
    configuré).
    """

    NONE = "none"
    CLIENT_SECRET_BASIC = "client_secret_basic"  # ruff: ignore[hardcoded-password-string]  (nom de méthode, pas un secret)
    CLIENT_SECRET_POST = "client_secret_post"  # ruff: ignore[hardcoded-password-string]  (nom de méthode, pas un secret)
    CLIENT_SECRET_JWT = "client_secret_jwt"  # ruff: ignore[hardcoded-password-string]  (nom de méthode, pas un secret)
    PRIVATE_KEY_JWT = "private_key_jwt"
    TLS_CLIENT_AUTH = "tls_client_auth"
    SELF_SIGNED_TLS_CLIENT_AUTH = "self_signed_tls_client_auth"
    ATTEST_JWT_CLIENT_AUTH = "attest_jwt_client_auth"


@dataclass(frozen=True, slots=True)
class ClientCertificate:
    """Certificat client présenté en authentification TLS mutuelle (RFC 8705).

    ``der`` contient la forme DER du certificat (``None`` si aucun certificat
    n'a pu être extrait, ex. navire HTTP sans proxy de terminaison).
    ``subject_dn`` est le sujet au format one-line RFC 4514 et
    ``is_self_signed`` indique une signature auto-référée (RFC 8705 §2.3.2).
    """

    der: bytes | None = None
    subject_dn: str = ""
    is_self_signed: bool = False


def der_certificate_hash(der: bytes) -> str:
    """Empreinte base64url(SHA-256(DER)) d'un certificat client (RFC 8705 §2.1.2)."""
    digest = hashlib.sha256(der).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True)
class Client:
    """Client OAuth 2.0 / OIDC enregistré auprès du fournisseur.

    ``client_secret_hash`` et ``registration_access_token_hash`` conservent
    des empreintes SHA-256 (jamais les valeurs en clair). Les
    ``redirect_uris``, ``post_logout_redirect_uris`` et ``scopes`` sont
    limités à ce que le serveur accepte pour ce client. L'empreinte du
    registration access token (RFC 7592) permet au client de gérer sa
    configuration enregistrée (lecture, mise à jour, suppression).
    ``par_required`` (RFC 9126 §6.1) force ce client à pousser ses
    demandes via ``/par`` : l'endpoint d'autorisation rejette alors toute
    demande directe sans ``request_uri``. ``fapi_enabled`` (FAPI 1.0
    Advanced Final) active le profil FAPI pour ce client : le request
    object devient obligatoire et signé ``PS256``/``ES256``, seuls les
    claims du request object sont retenus (FAPI1-ADV-5.2.3-8), le flow
    hybride ``code id_token`` est exigé (FAPI1-ADV-5.2.2-2) et, via PAR,
    PKCE en ``S256`` devient obligatoire (FAPI1-ADV-5.2.2-18). Sans ce
    drapeau, le client garde le comportement standard de l'OP (JAR
    ``alg=none`` admis). ``fapi2_enabled`` (FAPI 2.0 Security Profile)
    active le profil FAPI2 pour ce client : seul le flow ``code`` est
    admis (FAPI2-SP-5.3.2.2-2), le request object n'est pas exigé
    (variante ``unsigned``), ``nonce`` devient optionnel (OIDC Core 1.0
    §3.1.2.1), ``/par`` exige PKCE ``S256``, l'endpoint d'autorisation
    rejette toute demande directe sans ``request_uri`` (FAPI2-SP-5.3.2.2-4,
    équivalent ``par_required`` sans le répéter au seed) et la réponse
    d'autorisation porte ``iss`` (RFC 9207). Les deux drapeaux sont
    exclusifs. ``require_consent`` (OAuth 2.0
    Consent, OIDC Core 1.0 §3.1.2.2) exige la confirmation de
    l'utilisateur connecté — mémorisée dans le store ``consents`` — avant
    d'émettre le moindre code ou jeton. ``require_mfa`` (authentification
    forte, issue #373) impose le second facteur à ce client : toute
    session encore au niveau mot de passe (``loa1``) est conduite à
    l'étape ``/mfa`` avant émission, ``prompt=login`` / ``max_age``
    exigent la vérification MFA en plus du mot de passe, et une
    ``prompt=none`` non satisfaite renvoie
    ``unmet_authentication_requirements`` (RFC 9470 §2). Sans effet tant
    que ``Settings.mfa_enabled`` est éteint (interrupteur maître).
    ``pkce_required`` (RFC 7636 §4.4,
    issue #349) exige que ce client fournit un ``code_challenge`` à
    ``/authorize`` pour tout code flow : la demande sans challenge est
    refusée ``invalid_request`` et l'échange du code au token endpoint
    est refusé ``invalid_grant``. Défaut strict ``true`` ; le seed d'un
    client peut le poser à ``false`` pour déroger au réglage global
    ``pkce_required_for_public_clients``. ``default_acr_values`` (OIDC
    Registration 1.0 §2.1, issue #374) porte les valeurs ACR par défaut
    du client, dans l'ordre de préférence : une demande d'autorisation
    **sans** ``acr_values`` les prend pour niveau demandé (et donc pour
    cible step-up), une demande explicite prime toujours. Les valeurs
    hors ``acr_values_supported`` publiés suivent le traitement commun :
    aucun ``acr`` inventé (non-régression). ``federated`` (OpenID Federation
    1.1 §12.1) marque un client dérivé d'une fédération par
    ``derive_client`` : jamais persisté, il est résolu à la demande et son
    request object est soumis aux exigences du profil fédéré — ``exp`` et
    ``jti`` obligatoires avec anti-replay, ``sub`` interdit (§12.1.1.1).

    ``web_origins`` déclare explicitement des origines internet autorisées
    à appeler les endpoints du serveur depuis le navigateur (CORS) au-delà
    de celles déduites des ``redirect_uris`` (OAuth 2.0 for Browser-Based
    Apps — la métadonnée ``web_origins`` du registration est prise en
    charge au RFC 7591).

    ``token_endpoint_auth_method`` sélectionne la méthode d'authentification
    au token endpoint : à défaut (``None``), ``effective_auth_method``
    dérive ``none`` pour un client public et ``client_secret_basic`` pour un
    client confidentiel. ``require_dpop`` (RFC 9449 §5.2) impose à ce
    client de présenter une preuve ``DPoP`` à chaque appel du token
    endpoint : toute requête sans en-tête ``DPoP`` est alors rejetée
    ``invalid_request``, et les jetons émis sont liés à la clé de la
    preuve (``cnf.jkt``, ``token_type=DPoP``). Le serveur accepte et lie
    une preuve quel que soit ce drapeau — ``require_dpop`` ne fait que le
    rendre obligatoire. ``client_secret_ciphertext`` conserve le secret
    **chiffré** (RSA-OAEP, clé de scellement ``KeyUse.SECRET`` auto-rotée) des
    clients ``client_secret_jwt`` / grant jwt-bearer ; ``jwks_uri`` /
    ``jwks`` portent les clés publiques des
    clients ``private_key_jwt`` ; ``tls_client_auth_subject_dn`` et
    ``tls_client_certificate_hash`` lient le client à son certificat mTLS.
    ``tls_client_certificate_bound_access_tokens`` (RFC 8705 §3.1) rend ce
    lien **obligatoire quelle que soit la méthode d'authentification** :
    tout appel client (token endpoint, ``/bc-authorize``) doit présenter un
    certificat client, les access tokens émis portent ``cnf.x5t#S256`` et
    les refresh tokens sont liés au certificat d'émission — usage type
    ``private_key_jwt`` + holder-of-key (Open Banking, FAPI1-ADV-5.2.2-6).
    ``id_token_signed_response_alg`` (OIDC Core 1.0 §3.1.3.7) impose un
    algorithme de signature d'``id_token`` par client : une valeur vide
    retombe sur l'algorithme de signature principal du serveur, une valeur
    symétrique HS* signe avec le secret partagé du client (conservé
    chiffré, cf. ``client_secret_ciphertext``).
    ``id_token_encrypted_response_alg`` / ``..._enc`` (OIDC Core 1.0
    §3.1.3.6) imposent un chiffrement JWE de l'``id_token`` : vide = le
    jeton JWS est émis tel quel ; sinon le JWS imbriqué est chiffré avec
    ``client_secret_ciphertext`` (familles symétriques) ou la clé publique
    RSA du ``jwks`` (RSA-OAEP).
    ``authorization_signed_response_alg`` (OIDC Registration 1.0 §2.1,
    JARM Final 1.0 §4) est l'algorithme JWS de l'enveloppe JARM signant
    les réponses de ce client quand ``response_mode=jwt`` est demandé :
    vide (défaut) ou valeur non publiée par l'OP = la demande est refusée
    ``unsupported_response_mode``.
    ``userinfo_signed_response_alg`` (OIDC Core 1.0 §5.3.1, OIDC
    Registration 1.0 §2.1) impose une réponse ``/userinfo`` signée en
    ``application/jwt`` : vide (défaut) ou valeur non publiée par l'OP =
    la réponse reste un JSON non signé, ``RS256`` la signe avec la clé OP
    publiée au JWKS.
     ``frontchannel_logout_uri`` / ``backchannel_logout_uri`` (OIDC
     Front-Channel Logout 1.0 §2 / Back-Channel Logout 1.0 §2) : URI de
     terminaison de session du client appelées par ``/end_session`` après la
     déconnexion — iframe (front-channel, ``iss``/``sid`` en query) ou
     ``POST logout_token`` direct serveur→client (back-channel).
     ``..._session_required`` impose l'envoi du ``sid`` (Session Management
     properly focus) ; sans ``sid`` vérifiable, la notification est omise.
      ``backchannel_token_delivery_mode`` (OIDC CIBA 1.0 §4) porte le mode
      d'obtention du résultat CIBA enregistré pour ce client (``poll`` ou
      ``ping`` ; ``push`` n'est pas supporté) — vide = le client n'est pas
      habilité à CIBA. ``backchannel_client_notification_endpoint`` est l'URI
      notifiée en mode ``ping`` (§9).
      ``backchannel_authentication_request_signing_alg`` (§16.1.1) est
      l'algorithme avec lequel le client signe ses ``request`` au backchannel
      endpoint : renseigné, la signature devient **obligatoire** pour lui et
      l'en-tête doit porter exactement cet algorithme (FAPI-CIBA ¶6) — vide =
      les demandes non signées restent acceptées.
      ``binding_message_max_length`` (§16.1.1) plafonne le ``binding_message``
      de ce client : ``None`` = plafond serveur par défaut
      (``ciba_binding_message_max_length``). Au-delà, la demande est rejetée
      avec ``invalid_binding_message`` (§13).

     ``subject_type`` (OIDC Core 1.0 §8.1) et ``sector_identifier_uri``
     choisissent le type de ``sub`` émis à l'issue des flows pour ce
     client : ``pairwise`` dérive par secteur (hôte du
     ``sector_identifier_uri`` ou des ``redirect_uris``), ``ephemeral``
     par session d'authentification (ESID 1.0 §4), ``public`` (défaut)
     expose le sujet réel. Le ``sector_identifier_uri`` est validé **à
     l'enregistrement** (https, document JSON liste contenant les
     ``redirect_uris``, Core §8.1) — jamais au runtime, le secteur de
     dérivation n'étant plus qu'un hôte.

     ``sse_transmitter`` (issue #327, §5) déclare le transmitter de
     confiance dont ce client consomme les SET poussés : issuer (ou URL
     de metadata SSF) et événements souscrits. Un client sans
     ``sse_transmitter`` n'active aucun traitement d'événement reçu.
     ``external_providers`` (issue #391, filtrage par client) restreint les
     providers d'identité externes proposés à ce client sur la page de
     connexion : ``None`` (défaut) = tous les providers actifs, tuple vide
     = aucun, liste = seuls ces noms. ``local_login_enabled`` (défaut
     ``True``) autorise ou non le formulaire de login local pour ce client :
     désactivé avec un seul provider externe autorisé, l'OP redirige
     directement vers ce provider sans afficher la page de connexion.
    """

    client_id: str
    redirect_uris: frozenset[str] = frozenset()
    post_logout_redirect_uris: frozenset[str] = frozenset()
    web_origins: frozenset[str] = frozenset()
    scopes: frozenset[Scope] = frozenset((Scope.OPENID,))
    #: Grants enregistrés (RFC 6749 §3.1.2, RFC 7591 §2, issue #344) : le
    #: token endpoint refuse tout ``grant_type`` absent de cette liste en
    #: ``unauthorized_client``. Défaut RFC 7591 (``authorization_code``
    #: seul) ; ``frozenset()`` interdit tout grant. Les seeds de
    #: configuration déclarent leurs grants explicitement.
    grant_types: frozenset[str] = frozenset({"authorization_code"})
    client_type: ClientType = ClientType.PUBLIC
    client_secret_hash: str = ""
    registration_access_token_hash: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    is_active: bool = True
    session_lifetime_seconds: int | None = None
    access_token_lifetime_seconds: int | None = None
    authorization_code_lifetime_seconds: int | None = None
    refresh_token_lifetime_seconds: int | None = None
    device_code_lifetime_seconds: int | None = None
    device_code_interval_seconds: int | None = None
    par_required: bool = False
    fapi_enabled: bool = False
    fapi2_enabled: bool = False
    federated: bool = False
    require_consent: bool = False
    #: MFA imposé à ce client (issue #373) : cf. docstring. Sans effet
    #: tant que ``Settings.mfa_enabled`` est éteint.
    require_mfa: bool = False
    #: Valeurs ACR par défaut du client (OIDC Registration 1.0 §2.1,
    #: issue #374), dans l'ordre de préférence — appliquées par
    #: ``/authorize`` (et ``/bc-authorize``) quand la demande n'en porte
    #: aucune. Tuple **ordonné** : l'ordre des candidats compte.
    default_acr_values: tuple[str, ...] = ()
    #: PKCE exigé pour ce client (RFC 7636 §4.4, issue #349) : le seed
    #: peut le poser à ``false`` pour déroger au réglage global
    #: ``pkce_required_for_public_clients``.
    pkce_required: bool = True
    require_dpop: bool = False
    token_endpoint_auth_method: TokenEndpointAuthMethod | None = None
    client_secret_ciphertext: str = ""
    jwks_uri: str = ""
    jwks: tuple[dict[str, object], ...] = ()
    tls_client_auth_subject_dn: str = ""
    tls_client_certificate_hash: str = ""
    tls_client_certificate_bound_access_tokens: bool = False
    id_token_signed_response_alg: str = ""
    id_token_encrypted_response_alg: str = ""
    id_token_encrypted_response_enc: str = ""
    #: ``authorization_signed_response_alg`` (OIDC Registration 1.0 §2.1,
    #: JARM Final 1.0 §4) : algorithme JWS signant l'enveloppe JARM de ce
    #: client ; ``""`` (défaut) signifie ``response_mode=jwt`` refusé en
    #: ``unsupported_response_mode``.
    authorization_signed_response_alg: str = ""
    #: ``userinfo_signed_response_alg`` (OIDC Core 1.0 §5.3.1, OIDC
    #: Registration 1.0 §2.1) : algorithme JWS signant la réponse
    #: ``/userinfo`` de ce client en ``application/jwt`` ; ``""`` (défaut)
    #: ou valeur non publiée par l'OP = réponse JSON non signée.
    userinfo_signed_response_alg: str = ""
    frontchannel_logout_uri: str = ""
    frontchannel_logout_session_required: bool = False
    backchannel_logout_uri: str = ""
    backchannel_logout_session_required: bool = False
    backchannel_token_delivery_mode: str = ""
    backchannel_client_notification_endpoint: str = ""
    backchannel_authentication_request_signing_alg: str = ""
    backchannel_user_code_parameter: bool = False
    binding_message_max_length: int | None = None
    #: Surcharge partielle de la politique de mots de passe (clés absentes =
    #: valeurs de ``[settings.password_policy]``) appliquée aux flows
    #: d'inscription (``prompt=create``) de ce client.
    password_policy: PasswordPolicyPatch = field(default_factory=PasswordPolicyPatch)
    #: Type de subject identifier émis pour ce client (OIDC Core 1.0 §8.1,
    #: ESID 1.0 §5) : ``public`` (défaut), ``pairwise`` ou ``ephemeral`` —
    #: dérivation de la ``sub`` détaillée dans ``domain/subjects.py``.
    subject_type: SubjectType = SubjectType.PUBLIC
    #: URI du document secteur (OIDC Core 1.0 §8.1) : son composant hôte
    #: définit le secteur de dérivation ``pairwise`` ; ``""`` = secteur
    #: déduit de l'hôte unique des ``redirect_uris``.
    sector_identifier_uri: str = ""
    #: Transmitter de confiance dont ce client consomme les SET
    #: (issue #327, §5) : issuer (ou URL de metadata SSF) + événements
    #: souscrits. ``""`` = client ne consommant aucun événement.
    sse_transmitter: SseTransmitter = field(default_factory=SseTransmitter)
    #: Providers externes autorisés pour ce client (issue #391) : ``None`` =
    #: tous les providers actifs, ``()`` = aucun, sinon seuls ces noms.
    external_providers: tuple[str, ...] | None = None
    #: Login local (mot de passe) autorisé pour ce client (issue #391).
    local_login_enabled: bool = True
    #: Règles ordonnées de mapping du profil vers la délivrance (issue #425) ;
    #: liste vide = comportement historique (aucune projection).
    claim_mappings: tuple[ClaimMapping, ...] = ()

    @property
    def effective_auth_method(self) -> TokenEndpointAuthMethod:
        """Méthode d'authentification effective (défauts dérivés du type pubic/confidentiel)."""
        if self.token_endpoint_auth_method is not None:
            return self.token_endpoint_auth_method
        if self.client_type is ClientType.PUBLIC:
            return TokenEndpointAuthMethod.NONE
        return TokenEndpointAuthMethod.CLIENT_SECRET_BASIC

    def cors_allowed_origins(self) -> frozenset[str]:
        """Origines autorisées en CORS pour ce client (déduites + déclarées).

        Chaque ``redirect_uri`` contribue son origine (schéma+autorité,
        ports par défaut normalisés) ; ``web_origins`` les complète
        explicitement (ex. un alias ``localhost`` du même SPA).
        """
        origins = {origin_of_uri(uri) for uri in self.redirect_uris}
        origins |= {origin_of_uri(uri) for uri in self.web_origins}
        return frozenset(origin for origin in origins if origin is not None)

    def allows_external_provider(self, provider_name: str) -> bool:
        """Indique si le provider externe ``provider_name`` est autorisé pour ce client.

        ``external_providers is None`` (défaut) autorise tous les providers
        actifs ; un tuple — même vide — restreint aux noms qui y figurent.
        """
        return self.external_providers is None or provider_name in self.external_providers

    def subject_sector(self) -> str:
        """Secteur de dérivation ``pairwise`` de ce client (OIDC Core 1.0 §8.1).

        Le secteur est le composant hôte de ``sector_identifier_uri``
        quand l'URI est déclarée ; sinon l'hôte commun des
        ``redirect_uris`` — unicité vérifiée à l'enregistrement, le
        multi-hôte exigeant un ``sector_identifier_uri``. ``""`` si aucun
        secteur n'est déterminable (client sans redirection) : l'appelant
        retombe alors sur la ``sub`` réelle.
        """
        if self.sector_identifier_uri:
            return urlsplit(self.sector_identifier_uri).hostname or ""
        hosts = {host for host in (urlsplit(uri).hostname for uri in self.redirect_uris) if host}
        if len(hosts) == 1:
            return hosts.pop()
        return ""


def origin_of_uri(uri: str) -> str | None:
    """Normalise une URL en origine (schéma+autorité, OAuth BCP §8).

    ``"https://app.example:443/callback"`` → ``"https://app.example"``
    (ports par défaut élidés, comparables à l'en-tête ``Origin`` émis par
    les navigateurs) ; retourne ``None`` si l'URL n'est pas http(s).
    """
    parsed = urlsplit(uri)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    default_port = 80 if parsed.scheme == "http" else 443
    if parsed.hostname is not None and parsed.port is not None and parsed.port != default_port:
        netloc = f"{parsed.hostname}:{parsed.port}"
    else:
        netloc = parsed.hostname or ""
    return f"{parsed.scheme}://{netloc}"


def resolve_lifetime_seconds(configured: int | None, default: int) -> int:
    """Durée de vie effective : celle du client si renseignée, sinon le défaut serveur."""
    return configured if configured is not None and configured > 0 else default


@dataclass(frozen=True, slots=True)
class AuthorizationCode:
    """Code d'autorisation à usage unique (RFC 6749 §1.3.1, §4.1.2).

    Porte l'identifiant du client émetteur, l'URI de redirection attendue
    au moment de l'échange, les scopes accordés et le challenge PKCE
    (sélectionné par le client à l'étape ``/authorize``).

    ``subject`` est l'identifiant de l'utilisateur authentifié (UUID UUID
    issu de FastAPI Users, stocké en chaîne pour la flexibilité).
    ``session_id`` (OIDC Session Management §2) porte le ``sid`` de la
    session navigateur au moment de l'émission : il relie le code au
    ``sid`` qui sera reproduit dans l'``id_token`` à l'échange.
    ``subject_material`` porte la matière de dérivation de la ``sub``
    ``pairwise``/``ephemeral`` (ESID 1.0 §4) : le ``sid`` de session
    quand il existe, sinon la valeur du code — constante pendant tout le
    flow, reprise par l'access token (claims ``client_id`` /
    ``subject_material``) et par le refresh token émis à l'échange.
    ``acr`` conserve la première valeur ``acr_values`` demandée à
    ``/authorize`` pour la reproduire dans l'id_token du token endpoint
    (OIDC Core 1.0 §3.1.2.1) ; ``claims`` conserve le paramètre ``claims``
    brut (OIDC Core 1.0 §5.5) pour honorer ses members ``userinfo`` /
    ``id_token`` lors de l'échange du code. ``openid2_realm`` conserve le
    ``openid.realm`` demandé par le RP (spec « OpenID 2.0 to OpenID Connect
    Migration 1.0 » §2) : il sert à retrouver l'identifiant OpenID 2.0
    associé au compte au moment de l'échange.

    ``dpop_jkt`` (RFC 9449 §10) porte l'empreinte RFC 7638 de la clé
    déclarée par le paramètre ``dpop_jkt`` de la demande d'autorisation :
    l'échange du code exige alors une preuve DPoP signée par cette clé
    exacte, sinon le token endpoint rejette ``invalid_grant``.

    ``access_token_hash`` / ``refresh_token_hash`` (empreintes SHA-256,
    jamais le jeton en clair) et ``access_token_expires_at`` référencent
    les jetons émis lors du premier échange : une réutilisation du code
    permet alors de les révoquer (RFC 6749 §4.1.2).

    ``resource_uris`` (RFC 8707 §3) porte les resource indicators liés au
    code à l'émission (``resource`` sur ``/authorize`` ou ``/par``) :
    l'échange au token endpoint doit s'y limiter (sous-ensemble) et l'``aud``
    de l'access token en découle.
    """

    code: str = field(default_factory=lambda: f"{uuid4().hex[:16]}")
    client_id: str = ""
    redirect_uri: str = ""
    subject: str = ""
    session_id: str = ""
    subject_material: str = ""
    scopes: frozenset[Scope] = frozenset()
    code_challenge: str = ""
    code_challenge_method: str = "S256"
    nonce: str = ""
    auth_time: int = 0
    acr: str = ""
    claims: str = ""
    openid2_realm: str = ""
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    is_consumed: bool = False
    access_token_hash: str = ""
    access_token_expires_at: datetime | None = None
    refresh_token_hash: str = ""
    dpop_jkt: str = ""
    resource_uris: tuple[str, ...] = ()
    pre_authorized: bool = False
    tx_code_hash: str = ""
    authorization_details: str = ""


@dataclass(frozen=True, slots=True)
class RefreshToken:
    """Refresh token opaque (RFC 6749 §1.5, §6) — jamais stocké en clair.

    Seule l'empreinte SHA-256 du jeton est persistée (``token_hash``) :
    la valeur en clair n'existe que dans la réponse ``/token``. Le jeton
    est lié au client, au ``subject`` et aux scopes accordés ; il est
    rotatif — chaque usage consomme l'ancien jeton et en émet un nouveau.
    ``dpop_jkt`` (RFC 9449 §5) lie un refresh token de client public à la
    clé DPoP de son émission : chaque renouvellement doit alors présenter
    une preuve signée par cette même clé, sinon le token endpoint rejette
    ``invalid_grant``. Vide pour un client confidentiel (le refresh token
    de ces clients reste un jeton porteur, RFC 9449 §5).

    ``resource_uris`` (RFC 8707 §4) porte les resource indicators de
    l'accord initial : un renouvellement demandant ``resource`` doit s'y
    limiter (sous-ensemble).

    ``tls_cert_hash`` (RFC 8705 §3.3) lie le jeton au certificat client
    présenté à son émission pour un client
    ``tls_client_certificate_bound_access_tokens`` : tout renouvellement
    doit présenter le même certificat (empreinte
    base64url(SHA-256(DER))), sinon ``invalid_grant``. Vide = jeton
    porteur (aucun certificat exigé au renouvellement).

    ``subject_material`` reprend la matière de dérivation de la ``sub``
    ``pairwise``/``ephemeral`` (ESID 1.0 §4) de l'émission d'origine :
    les renouvellements et le ``/userinfo`` reproduisent exactement la
    même ``sub`` que l'``id_token`` initial.

    ``instance_key`` (OAuth2-ATCA §10.3) porte l'empreinte RFC 7638 de la
    ``cnf.jwk`` de l'attestation client présentée à l'émission : tout
    renouvellement doit authentifier le client avec la même instance,
    sinon le token endpoint refuse. Vide = jeton non lié à une instance
    client (authentification par secret ou assertion).
    """

    token_hash: str
    client_id: str = ""
    subject: str = ""
    subject_material: str = ""
    scopes: frozenset[Scope] = frozenset()
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    is_consumed: bool = False
    dpop_jkt: str = ""
    resource_uris: tuple[str, ...] = ()
    tls_cert_hash: str = ""
    instance_key: str = ""


class DeviceAuthorizationStatus(StrEnum):
    """États d'une session du Device Authorization Grant (RFC 8628 §3).

    ``PENDING`` : le client a obtenu ses codes, l'utilisateur n'a pas
    encore validé l'appareil sur la page de vérification.
    ``APPROVED`` : l'utilisateur a autorisé l'appareil ; le poll du client
    peut alors obtenir les jetons.
    ``DENIED`` : l'utilisateur a refusé ; le poll retourne ``access_denied``.
    """

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


_USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def normalize_user_code(code: str) -> str:
    """Compacte un user code saisi (minuscules, tirets, espaces tolérés).

    ``"wdjb-mjht "`` et ``"WDJBMJHT"`` correspondent au même identifiant :
    seuls les 32 caractères non ambigus de l'alphabet sont conservés.
    """
    return re.sub(r"[^0-9A-Z]", "", code.upper())


def format_user_code(code: str) -> str:
    """Rend un user code lisible par l'humain (RFC 8628 §3.2 : ``WDJB-MJHT``)."""
    compact = normalize_user_code(code)
    return f"{compact[:4]}-{compact[4:]}"


@dataclass(frozen=True, slots=True)
class DeviceAuthorization:
    """Session du Device Authorization Grant (RFC 8628).

    Créée par ``/device_authorization``, elle lie le ``device_code`` opque
    (stocké en empreinte ``SHA-256``) au ``user_code`` court que l'utilisateur
    saisit sur la page de vérification. ``status`` passe de ``PENDING`` à
    ``APPROVED`` (sujet fixé) ou ``DENIED`` selon la décision de l'utilisateur ;
    le poll du client sur ``/token`` la consomme une fois les jetons émis.
    ``interval`` et ``last_polled_at`` alimentent l'anti-bourrage (``slow_down``).
    """

    device_code_hash: str
    user_code: str
    client_id: str
    scopes: frozenset[Scope] = frozenset()
    subject: str = ""
    status: DeviceAuthorizationStatus = DeviceAuthorizationStatus.PENDING
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    interval: int = 5
    last_polled_at: datetime | None = None


class BackchannelAuthenticationStatus(StrEnum):
    """États d'une demande d'authentification backchannel (OIDC CIBA 1.0 §7-§10).

    ``PENDING`` : demande acceptée par ``/bc-authorize``, l'utilisateur n'a
    pas encore été authentifié/approuvé sur son appareil d'authentification.
    ``APPROVED`` : l'utilisateur a autorisé la demande ; le client obtient
    les jetons via ``/token`` (grant CIBA).
    ``DENIED`` : l'utilisateur a refusé ; le poll retourne ``access_denied``.
    """

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


#: Type de grant CIBA (OIDC CIBA 1.0 §4 — extension grant OAuth 2.0 §4.5).
CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba"
PRE_AUTHORIZED_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

#: Grants supportés par le token endpoint (issue #344) : liste canonique que
#: les seeds de configuration peuvent déclarer en ``grant_types`` ; le token
#: endpoint n'émet de jetons que pour un grant déclaré sur le client
#: (RFC 6749 §3.1.2). ``implicit`` y figure pour la registration (RFC 7591)
#: bien qu'il n'utilise jamais ``/token``.
SUPPORTED_GRANT_TYPES = frozenset(
    {
        "authorization_code",
        "refresh_token",
        "implicit",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        CIBA_GRANT_TYPE,
        PRE_AUTHORIZED_CODE_GRANT_TYPE,
    }
)


@dataclass(frozen=True, slots=True)
class BackchannelAuthenticationRequest:
    """Demande d'authentification backchannel (OIDC CIBA 1.0 §7).

    Créée par ``/bc-authorize``, elle lie l'``auth_req_id`` opaque (stocké en
    empreinte SHA-256, ``auth_req_id_hash``) au hint résolu (``subject``, fixé
    à l'acceptation de la demande) et au client demandeur. ``status`` passe de
    ``PENDING`` à ``APPROVED`` ou ``DENIED`` selon la décision de l'utilisateur ;
    le client recueille ensuite le résultat via le mode ``poll`` ou ``ping``
    sur ``/token`` (grant ``urn:openid:params:grant-type:ciba``). ``interval``
    et ``last_polled_at`` alimentent l'anti-bourrage (``slow_down``).

    ``delivery_mode`` provient de l'enregistrement du client
    (``backchannel_token_delivery_mode``) ; en mode ``ping``,
    ``client_notification_token`` et ``client_notification_endpoint``
    permettent à l'OP de notifier le client qu'un résultat est disponible
    (§10.2). ``binding_message`` (message d'inter-verrouillage affichable)
    et ``acr`` (premier ``acr_values`` demandé, §7.1) sont conservés pour
    l'approbation et l'``id_token`` émis lors de l'échange du token.

    ``resource_uris`` (RFC 8707 §3) porte les resource indicators liés à
    la demande (``resource`` sur ``/bc-authorize``) : l'échange du grant
    CIBA doit s'y limiter (sous-ensemble) et l'``aud`` de l'access token
    en découle.
    """

    auth_req_id_hash: str
    client_id: str
    scopes: frozenset[Scope] = frozenset()
    subject: str = ""
    status: BackchannelAuthenticationStatus = BackchannelAuthenticationStatus.PENDING
    delivery_mode: str = "poll"
    client_notification_token: str = ""
    client_notification_endpoint: str = ""
    binding_message: str = ""
    acr: str = ""
    user_code: str = ""
    interval: int = 5
    last_polled_at: datetime | None = None
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    resource_uris: tuple[str, ...] = ()


#: Préfixe URN des ``request_uri`` émis par ``POST /par`` (RFC 9126 §6.2) :
#: une référence opaque que seul le serveur sait résoudre, à distinguer d'un
#: ``request_uri`` RFC 9101 qui pointe vers un document JWT hébergé ailleurs.
PUSHED_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"


@dataclass(frozen=True, slots=True)
class PushedAuthorization:
    """Requête d'autorisation poussée au serveur (RFC 9126).

    Créée par ``POST /par``, elle lie le ``request_uri`` opque (supposé
    invérifiable, ``urn:ietf:params:oauth:request_uri:<value>``) aux paramètres
    de la demande d'autorisation (``params``, chaînes sérialisées). Le
    ``request_uri`` est à usage unique et lié au client qui l'a poussé ;
    ``is_consumed`` et ``expires_at`` le rendent impossible à réutiliser ou à
    rejouer après expiration.
    """

    request_uri: str
    client_id: str = ""
    params: dict[str, str] = field(default_factory=dict)
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    is_consumed: bool = False


@dataclass(frozen=True, slots=True)
class Consent:
    """Consentement accordé par un utilisateur à un client (OIDC Core §3.1.2.2).

    Mémorise l'ensemble des scopes déjà autorisés (``scopes``) par le
    ``subject`` pour le ``client_id`` : tant que la nouvelle demande est
    couverte par ce consentement, ``/authorize`` n'exige pas de nouvelle
    confirmation. ``covers`` teste cette inclusion ; une demande plus large
    (nouveau scope) nécessite un nouveau consentement, puis les scopes sont
    fusionnés (l'accord ne retire jamais un scope déjà donné).
    """

    subject: str
    client_id: str
    scopes: frozenset[Scope] = frozenset()
    granted_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    authorization_details: frozenset[str] = frozenset()

    def covers(
        self,
        requested_scopes: frozenset[Scope],
        requested_details: frozenset[str] = frozenset(),
    ) -> bool:
        """Vrai si les scopes et détails demandés sont déjà dans le consentement."""
        return requested_scopes <= self.scopes and requested_details <= self.authorization_details
