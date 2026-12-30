"""Configuration de l'infrastructure (variable d'environnement, .env, config.toml)."""

import os
import re
from functools import cached_property
from hashlib import sha256
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import field_validator
from pydantic_settings import (
    BaseSettings,
    NoDecode,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

from puridentityserver.domain.api_resource import ApiResource, is_resource_uri
from puridentityserver.domain.authorization import (
    SUPPORTED_GRANT_TYPES,
    Client,
    ClientType,
    Scope,
    SubjectType,
    TokenEndpointAuthMethod,
    origin_of_uri,
)
from puridentityserver.domain.identity_resource import (
    DEFAULT_IDENTITY_RESOURCES,
    IdentityResource,
)
from puridentityserver.domain.jwe import (
    ALL_ENCRYPTION_ALGORITHMS,
    ALL_ENCRYPTION_METHODS,
    JWEEncryptionMethod,
    JWEKeyManagementAlgorithm,
)
from puridentityserver.domain.jwks import ALL_SIGNING_ALGORITHMS, JWTAlgorithm
from puridentityserver.domain.password_policy import PasswordPolicy, PasswordPolicyPatch
from puridentityserver.domain.ssf import parse_sse_transmitter
from puridentityserver.i18n import DEFAULT_LOCALE, SUPPORTED_LOCALES
from puridentityserver.infrastructure.persistence.sql.base import DEFAULT_LOCK_WAIT_TIMEOUT_MS

_STORAGE_TYPES = ("memory", "sql")

# Rôles de déploiement : `full` (tout), `protocol` (OIDC/OAuth seul),
# `admin` (gestion des resources seul, sans endpoints de protocole).
_ROLES = ("full", "protocol", "admin")

# Modes d'autorisation de la création de client (RFC 7591 §4.1).
_REGISTRATION_INITIAL_ACCESS_TOKEN_MODES = ("static", "jwt", "disabled")

_SETTINGS_FILE_ENV = "PURIDENTITYSERVER_SETTINGS_FILE"

# Référence à un secret d'environnement dans une configuration : la valeur
# n'est jamais committée, elle est lue dans l'environnement du serveur.
_SECRET_PLACEHOLDER = re.compile(r"^\$\{(\w+)\}$")


def _hash_client_secret(secret: str) -> str:
    """Calcule l'empreinte SHA-256 du secret client (jamais stocké en clair)."""
    return sha256(secret.encode("utf-8")).hexdigest()


def _optional_int(raw: dict[str, object], key: str) -> int | None:
    """Lit un entier facultatif de la configuration d'un client (ou ``None``)."""
    value = raw.get(key)
    return int(str(value)) if value is not None else None


def _optional_bool(raw: dict[str, object], key: str, default: bool) -> bool:
    """Lit un booléen facultatif de la configuration d'un client seed.

    La clé absente vaut ``default`` ; une valeur non booléenne lève
    ``ValueError`` au démarrage (détection précoce d'une faute de
    frappe), à l'image de :func:`_parse_grant_types`.
    """
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{key} doit être un booléen")
    return value


def _fapi_profile_flags(raw: dict[str, object]) -> tuple[bool, bool]:
    """Résout les drapeaux de profil FAPI1 / FAPI2, mutuellement exclusifs."""
    fapi = bool(raw.get("fapi_enabled"))
    fapi2 = bool(raw.get("fapi2_enabled"))
    if fapi and fapi2:
        raise ValueError("fapi_enabled et fapi2_enabled sont exclusifs")
    return fapi, fapi2


def _parse_password_policy_patch(raw: object) -> PasswordPolicyPatch:
    """Valide la surcharge partielle de politique d'un client seed (table TOML/JSON).

    Une clé inconnue ou un type erroné est rejeté au démarrage
    (``PasswordPolicyPatch.from_mapping``) plutôt qu'interprété à tort.
    """
    if raw is None:
        return PasswordPolicyPatch()
    if not isinstance(raw, dict):
        raise ValueError("password_policy doit être une table (dictionnaire de clés partielles)")
    return PasswordPolicyPatch.from_mapping(raw)


def _resolve_secret(value: str) -> str:
    """Résout un secret référencé par l'environnement (``${NOM_VARIABLE}``).

    Un client seed peut ainsi déclarer
    ``client_secret = "${CERTIFICATION_ADMIN_CLIENT_SECRET}"`` : la valeur
    n'est alors **jamais committée**, elle provient de l'environnement du
    serveur (tableau de bord de l'hébergeur, secret CI). Un placeholder non
    résolu donne un secret vide : le client est inutilisable (aucun jeton
    d'administration), jamais deviné.
    """
    match = _SECRET_PLACEHOLDER.match(value)
    if match is None:
        return value
    return os.environ.get(match.group(1), "")


def _parse_client(raw: dict[str, object], pkce_required_default: bool = True) -> Client:
    """Convertit un dictionnaire de configuration en Client domaine.

    ``pkce_required_default`` (issue #349) porte le réglage global
    ``pkce_required_for_public_clients`` : il ne sert que de valeur
    replie pour la clé ``pkce_required`` absente du seed.
    """
    client_id = str(raw["client_id"])
    secret = _resolve_secret(str(raw.get("client_secret", "")))
    redirect_raw = raw.get("redirect_uris", ())
    if isinstance(redirect_raw, (list, tuple)):
        redirect_uris = frozenset(str(uri) for uri in redirect_raw)
    else:
        redirect_uris = frozenset()
    logout_redirect_raw = raw.get("post_logout_redirect_uris", ())
    if isinstance(logout_redirect_raw, (list, tuple)):
        post_logout_redirect_uris = frozenset(str(uri) for uri in logout_redirect_raw)
    else:
        post_logout_redirect_uris = frozenset()
    web_origins_raw = raw.get("web_origins", ())
    if isinstance(web_origins_raw, (list, tuple)):
        web_origins = frozenset(
            origin for origin in map(origin_of_uri, map(str, web_origins_raw)) if origin is not None
        )
    else:
        web_origins = frozenset()
    scopes = frozenset(Scope(token) for token in str(raw.get("scopes", "openid")).split() if token)
    grant_types = _parse_grant_types(raw)
    client_type = _parse_client_type(raw.get("client_type", "public"))
    subject_type = _parse_subject_type(raw.get("subject_type", "public"))
    sector_identifier_uri = str(raw.get("sector_identifier_uri", ""))
    auth_method = _parse_auth_method(raw)
    fapi_enabled, fapi2_enabled = _fapi_profile_flags(raw)
    jwks_raw = raw.get("jwks")
    jwks = tuple(dict(key) for key in jwks_raw) if isinstance(jwks_raw, (list, tuple)) else ()
    return Client(
        client_id=client_id,
        redirect_uris=redirect_uris,
        post_logout_redirect_uris=post_logout_redirect_uris,
        web_origins=web_origins,
        scopes=scopes,
        grant_types=grant_types,
        client_type=client_type,
        client_secret_hash=_hash_client_secret(secret),
        client_secret_ciphertext=str(raw.get("client_secret_encrypted", "")),
        token_endpoint_auth_method=auth_method,
        jwks_uri=str(raw.get("jwks_uri", "")),
        jwks=jwks,
        tls_client_auth_subject_dn=str(raw.get("tls_client_auth_subject_dn", "")),
        tls_client_certificate_hash=str(raw.get("tls_client_certificate_hash", "")),
        tls_client_certificate_bound_access_tokens=bool(
            raw.get("tls_client_certificate_bound_access_tokens")
        ),
        id_token_signed_response_alg=str(raw.get("id_token_signed_response_alg", "")),
        userinfo_signed_response_alg=str(raw.get("userinfo_signed_response_alg", "")),
        authorization_signed_response_alg=str(raw.get("authorization_signed_response_alg", "")),
        id_token_encrypted_response_alg=str(raw.get("id_token_encrypted_response_alg", "")),
        id_token_encrypted_response_enc=str(raw.get("id_token_encrypted_response_enc", "")),
        frontchannel_logout_uri=str(raw.get("frontchannel_logout_uri", "")),
        frontchannel_logout_session_required=bool(raw.get("frontchannel_logout_session_required")),
        backchannel_logout_uri=str(raw.get("backchannel_logout_uri", "")),
        backchannel_logout_session_required=bool(raw.get("backchannel_logout_session_required")),
        session_lifetime_seconds=_optional_int(raw, "session_lifetime_seconds"),
        access_token_lifetime_seconds=_optional_int(raw, "access_token_lifetime_seconds"),
        authorization_code_lifetime_seconds=_optional_int(
            raw, "authorization_code_lifetime_seconds"
        ),
        refresh_token_lifetime_seconds=_optional_int(raw, "refresh_token_lifetime_seconds"),
        device_code_lifetime_seconds=_optional_int(raw, "device_code_lifetime_seconds"),
        device_code_interval_seconds=_optional_int(raw, "device_code_interval_seconds"),
        backchannel_token_delivery_mode=str(raw.get("backchannel_token_delivery_mode", "")),
        backchannel_client_notification_endpoint=str(
            raw.get("backchannel_client_notification_endpoint", "")
        ),
        backchannel_authentication_request_signing_alg=str(
            raw.get("backchannel_authentication_request_signing_alg", "")
        ),
        backchannel_user_code_parameter=bool(raw.get("backchannel_user_code_parameter")),
        binding_message_max_length=_optional_int(raw, "binding_message_max_length"),
        password_policy=_parse_password_policy_patch(raw.get("password_policy")),
        sse_transmitter=parse_sse_transmitter(raw.get("sse_transmitter")),
        par_required=bool(raw.get("par_required")),
        pkce_required=_optional_bool(raw, "pkce_required", pkce_required_default),
        fapi_enabled=fapi_enabled,
        fapi2_enabled=fapi2_enabled,
        require_consent=bool(raw.get("require_consent")),
        require_mfa=bool(raw.get("require_mfa")),
        default_acr_values=_parse_default_acr_values(raw.get("default_acr_values")),
        require_dpop=bool(raw.get("require_dpop")),
        subject_type=subject_type,
        sector_identifier_uri=sector_identifier_uri,
        external_providers=_parse_external_providers(raw),
        local_login_enabled=_optional_bool(raw, "local_login_enabled", True),
    )


def _parse_external_providers(raw: dict[str, object]) -> tuple[str, ...] | None:
    """Lit ``external_providers`` d'un client seed (issue #391).

    Clé absente ou ``null`` -> ``None`` (tous les providers actifs) ; liste
    de chaînes -> restriction aux noms déclarés (vide = aucun provider).
    Forme invalide -> ``ValueError`` au démarrage (fail-fast).
    """
    value = raw.get("external_providers")
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        raise ValueError("external_providers doit être une liste de chaînes ou null")
    return tuple(str(item) for item in value)


def _parse_default_acr_values(value: object) -> tuple[str, ...]:
    """Lit ``default_acr_values`` d'un client seed (issue #374).

    Formes admises, dans l'ordre de préférence déclaré : une liste TOML
    de chaînes (``["urn:openid:eap:loa2"]``) ou une chaîne séparée par
    des espaces (``"urn:…loa1 urn:…loa2"``, motif ``scopes``). Clé
    absente ou forme inconnue → tuple vide (aucune exigence par défaut).
    """
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value if str(item).strip())
    if isinstance(value, str):
        return tuple(token for token in value.split() if token)
    return ()


def _parse_grant_types(raw: dict[str, object]) -> frozenset[str]:
    """Résout les ``grant_types`` déclarés d'un client seed (issue #344).

    Clé absente → défaut RFC 7591 (``authorization_code`` seul) ; valeur
    inconnue ou malformée → ``ValueError`` au démarrage (détection
    précoce d'une faute de frappe). La liste vide est admise : elle
    interdit tout grant au token endpoint.
    """
    value = raw.get("grant_types")
    if value is None:
        return frozenset({"authorization_code"})
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        raise ValueError("grant_types doit être une liste de chaînes")
    unknown = set(value) - SUPPORTED_GRANT_TYPES
    if unknown:
        raise ValueError(f"grant_types non supporté : {', '.join(sorted(unknown))}")
    return frozenset(value)


def _parse_auth_method(raw: dict[str, object]) -> TokenEndpointAuthMethod | None:
    """Résout la méthode d'authentification déclarée par un client seedé."""
    value = raw.get("token_endpoint_auth_method")
    if value is None:
        return None
    method = str(value)
    if method not in TokenEndpointAuthMethod._value2member_map_:
        raise ValueError(f"Méthode d'authentification non supportée : {method}")
    return TokenEndpointAuthMethod(method)


def _parse_client_type(raw: object) -> ClientType:
    """Résout le type de client déclaré dans la configuration."""
    value = str(raw)
    if value not in ClientType.__members__ and value not in ("confidential", "public"):
        raise ValueError(f"Type de client non supporté : {value}")
    return ClientType(value)


def _parse_subject_type(raw: object) -> SubjectType:
    """Résout le type de subject identifier déclaré dans la configuration."""
    value = str(raw)
    if value not in SubjectType._value2member_map_:
        raise ValueError(
            f"Type de subject identifier non supporté : {value} "
            "(public, pairwise ou ephemeral attendu)"
        )
    return SubjectType(value)


def _validate_client_subject(client: Client) -> None:
    """Valide le subject type d'un client seedé au boot (fail-fast).

    - ``sector_identifier_uri`` : https absolu sans fragment (Core §8.1).
    - ``pairwise`` sans secteur déclaré : ``redirect_uris`` d'hôte unique.
    - ``pairwise``/``ephemeral`` : ``subject_pairwise_seed`` renseigné —
      la dérivation serait inopérante sans clé serveur.
    """
    if client.sector_identifier_uri:
        parts = urlsplit(client.sector_identifier_uri)
        if parts.scheme != "https" or not parts.netloc or parts.fragment:
            raise ValueError(
                f"sector_identifier_uri invalide pour le client {client.client_id} "
                "(https absolu sans fragment attendu)"
            )
    if client.subject_type is SubjectType.PAIRWISE and not client.sector_identifier_uri:
        hosts = {host for host in (urlsplit(uri).hostname for uri in client.redirect_uris) if host}
        if len(hosts) != 1:
            raise ValueError(
                f"Le client pairwise {client.client_id} exige un "
                "sector_identifier_uri ou des redirect_uris d'hôte unique"
            )


def _parse_identity_resource(raw: dict[str, object]) -> IdentityResource:
    """Convertit un dictionnaire de configuration en IdentityResource domaine."""
    claims_raw = raw.get("user_claims", ())
    if isinstance(claims_raw, (list, tuple)):
        user_claims = frozenset(str(claim) for claim in claims_raw)
    else:
        user_claims = frozenset()
    return IdentityResource(
        name=str(raw["name"]),
        display_name=str(raw.get("display_name", "")),
        user_claims=user_claims,
        show_in_discovery_document=bool(raw.get("show_in_discovery_document", True)),
    )


def _parse_api_resource(raw: dict[str, object]) -> ApiResource:
    """Convertit un dictionnaire de configuration en ApiResource domaine.

    Les scopes et les algorithmes de signature autorisés sont normalisés
    (triés, dédupliqués) ; un algorithme inconnu de ``JWTAlgorithm`` est
    rejeté (ValueError) pour garantir un jeton validable.
    """
    scopes_raw = raw.get("scopes", ())
    scopes = (
        frozenset(str(scope) for scope in scopes_raw)
        if isinstance(scopes_raw, (list, tuple))
        else frozenset()
    )
    algos_raw = raw.get("allowed_access_token_signing_algos", ())
    algos = tuple(str(algo) for algo in algos_raw) if isinstance(algos_raw, (list, tuple)) else ()
    unknown = [
        name
        for name in algos
        if name not in JWTAlgorithm.__members__ and name not in JWTAlgorithm._value2member_map_
    ]
    if unknown:
        raise ValueError(f"Algorithme(s) de signature non supportés : {', '.join(unknown)}")
    indicator = str(raw.get("indicator", "")).strip()
    if indicator and not is_resource_uri(indicator):
        raise ValueError(
            f"Indicator RFC 8707 invalide (URI absolue sans fragment attendue) : {indicator}"
        )
    return ApiResource(
        name=str(raw["name"]),
        display_name=str(raw.get("display_name", "")),
        scopes=scopes,
        allowed_access_token_signing_algos=tuple(sorted(set(algos))),
        indicator=indicator,
    )


class Settings(BaseSettings):
    """Réglages du serveur, surchargeables via l'environnement (préfixe `PURIDENTITYSERVER_`)."""

    model_config = SettingsConfigDict(
        env_prefix="PURIDENTITYSERVER_", env_file=".env", extra="ignore"
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Surcharge la hiérarchie de sources avec le fichier `config.toml` du dépôt.

        La table `[settings]` du fichier fournit les valeurs par défaut du projet
        ; l'environnement (`PURIDENTITYSERVER_*`) reste prioritaire. Le chemin est
        surchargeable via `PURIDENTITYSERVER_SETTINGS_FILE`.
        """
        toml_path = Path(os.environ.get(_SETTINGS_FILE_ENV, "config.toml"))
        toml_settings = TomlConfigSettingsSource(
            settings_cls,
            toml_file=toml_path,
            toml_table_header=("settings",),
        )
        return (init_settings, env_settings, toml_settings, dotenv_settings, file_secret_settings)

    issuer: str = "http://127.0.0.1:8000"
    base_url: str = ""
    host: str = "127.0.0.1"
    port: int = 8000

    # Stockage de l'état persistant du serveur (clés de signature, clients,
    # codes d'autorisation, utilisateurs) : "memory" (monoprocess) ou "sql".
    storage_type: str = "memory"
    storage_dsn: str = "sqlite:///puridentityserver.db"
    # Attente maximale sur un verrou avant échec (ms) : `PRAGMA busy_timeout`
    # sur SQLite, `lock_timeout` sur PostgreSQL, `innodb_lock_wait_timeout`
    # (secondes) sur MySQL. Évite `database is locked` (500) et les attentes
    # infinies sous concurrence.
    storage_lock_wait_timeout_ms: int = DEFAULT_LOCK_WAIT_TIMEOUT_MS

    # Comptes de connexion (FastAPI Users) : "memory" (défaut — dict éphémère,
    # aucun driver SQL : le serveur démarre sans l'extra `sql`) ou "sql"
    # (SQLite en mémoire via aiosqlite, extra `sql` requis). Distinct de
    # `storage_type`, qui porte les stores OIDC/admin (clients, codes, JWKS…).
    identity_storage_type: str = "memory"

    # JWKS (RFC 7517)
    jwks_key_size: int = 4096
    jwks_algorithms: Annotated[tuple[str, ...], NoDecode] = tuple(
        algorithm.value for algorithm in ALL_SIGNING_ALGORITHMS
    )
    jwks_rotation_days: int = 90
    jwks_grace_period_days: int = 7
    # Rotation **proactive** des clés de signature : au-delà de cet âge (en
    # secondes), la clé de signature est remplacée à la prochaine publication
    # du JWKS (0 = désactivée, la rotation journalière reste inchangée).
    jwks_rotation_seconds: float = 0.0
    # Algorithmes concernés par la rotation proactive (vide = tous).
    jwks_rotation_algorithms: Annotated[tuple[str, ...], NoDecode] = ()
    # Clés retirées encore publiées au JWKS (OIDC Core 1.0 §10.1 : le JWK Set
    # SHOULD conserver les clés de signature récemment retirées).
    jwks_retained_keys: int = 1

    # Chiffrement JWE des id_token (OIDC Core 1.0 §3.1.3.6) : algorithmes
    # de gestion de clé (``alg``) et méthodes de chiffrement du contenu
    # (``enc``) annoncés au discovery
    # (``id_token_encryption_alg_values_supported`` /
    # ``id_token_encryption_enc_values_supported``). Un client peut en
    # choisir un par ``id_token_encrypted_response_alg`` /
    # ``id_token_encrypted_response_enc`` (cf. ``_parse_client``).
    jwks_encryption_algorithms: Annotated[tuple[str, ...], NoDecode] = tuple(
        algorithm.value for algorithm in ALL_ENCRYPTION_ALGORITHMS
    )
    jwks_encryption_methods: Annotated[tuple[str, ...], NoDecode] = tuple(
        method.value for method in ALL_ENCRYPTION_METHODS
    )

    # Chiffrement des request objects en entrée (OIDC Core 1.0 §10.1,
    # issue #204) : algorithmes ``alg``/``enc`` admis sur /authorize et
    # /par, publiés au discovery (``request_object_encryption_alg_values_
    # supported`` / ``request_object_encryption_enc_values_supported``) et
    # dans l'entity statement fédéré. Le matériel — clé RSA `enc` de
    # l'OP — est généré et publié automatiquement. Deux listes vides
    # ferment la porte : tout request object chiffré est refusé.
    # Surchargeables via `PURIDENTITYSERVER_REQUEST_OBJECT_ENCRYPTION_ALGORITHMS`
    # / `..._METHODS` (listes séparées par des virgules).
    request_object_encryption_algorithms: Annotated[tuple[str, ...], NoDecode] = (
        JWEKeyManagementAlgorithm.RSA_OAEP.value,
        JWEKeyManagementAlgorithm.RSA_OAEP_256.value,
    )
    request_object_encryption_methods: Annotated[tuple[str, ...], NoDecode] = (
        JWEEncryptionMethod.A128CBC_HS256.value,
        JWEEncryptionMethod.A256CBC_HS512.value,
        JWEEncryptionMethod.A128GCM.value,
        JWEEncryptionMethod.A256GCM.value,
    )

    # OAuth 2.0 / OIDC (RFC 6749, RFC 7636) — durées de vie par défaut du
    # serveur. Un client peut les surcharger via `access_token_lifetime_seconds`
    # et/ou `authorization_code_lifetime_seconds` dans `clients_seed`.
    # L'`id_token` et l'`access_token` partagent la même durée de vie.
    authorization_code_ttl_seconds: int = 600
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 2592000

    # PKCE exigé pour les clients publics (RFC 7636 §4.4, issue #349) :
    # `/authorize` refuse un code flow sans `code_challenge` en
    # `invalid_request` et `/token` refuse l'échange d'un tel code en
    # `invalid_grant`. Un seed de `clients_seed` déroge par client avec
    # la clé `pkce_required = false`. Les seeds suivent ce réglage à
    # chaque démarrage ; les clients créés dynamiquement (RFC 7591) ou
    # via l'API admin gardent la valeur posée à leur création.
    pkce_required_for_public_clients: bool = True

    # Device Authorization Grant (RFC 8628) — durée de vie du device code
    # (fenêtre pendant laquelle l'utilisateur peut autoriser l'appareil) et
    # intervalle minimal conseillé entre deux polls du client sur /token.
    device_code_ttl_seconds: int = 900
    device_code_interval_seconds: int = 5

    # Client-Initiated Backchannel Authentication (OIDC CIBA 1.0).
    # `ciba_enabled` expose POST /bc-authorize et le grant
    # urn:openid:params:grant-type:ciba (désactivé par défaut). La durée de
    # vie de l'auth_req_id (`requested_expiry` inclus est borné) et
    # l'intervalle minimal de poll avant slow_down se règlent ici.
    # `ciba_min_ttl_seconds` est le plancher appliqué à `requested_expiry` :
    # l'OP peut choisir de ne pas honorer une expiration trop courte (§7.1),
    # ce qui évite qu'un auth_req_id n'expire entre deux polls à cause de
    # la latence réseau (cas de la suite de certification sur Render).
    # `ciba_approval_enabled` expose POST /ciba/approve : endpoint
    # d'approbation automatisé (harness de certification, §9), lui aussi
    # désactivé par défaut — sans lui, la route répond 404.
    ciba_enabled: bool = False
    ciba_approval_enabled: bool = False
    # `openid20_migration_enabled` active le support de la spec « OpenID 2.0 to
    # OpenID Connect Migration 1.0 » : le scope `openid2` est alors accepte et
    # le claim `openid2_id` peut porter l'identifiant OpenID 2.0 d'un compte.
    # Desactive par defaut : sans lui, le scope est refuse comme inconnu et
    # aucun claim `openid2_id` n'est emis.
    openid20_migration_enabled: bool = False
    # `federation_enabled` active le support d'OpenID Federation 1.1 :
    # l'OP publie alors son entity statement (/.well-known/openid-federation)
    # et peut resoudre la chaine de confiance d'un RP federe. Desactive par
    # defaut : sans lui, aucune route de federation n'est montee.
    federation_enabled: bool = False
    # `mfa_enabled` active l'authentification forte (MFA, issue #286) :
    # les routes `/mfa` (enrollment TOTP RFC 6238 + codes de secours,
    # vérification) sont montées et le store MFA est ouvert. Désactivé par
    # défaut : sans lui, aucune route MFA n'est montée et aucune table
    # n'est créée — comportement inchangé. L'exigence du second facteur au
    # login et la publication de `loa2` arrivent avec l'étape step-up
    # (issue #373).
    mfa_enabled: bool = False
    # Facteurs d'authentification forte autorisés (enrollment + vérification).
    # `totp` = TOTP RFC 6238 ; liste vide ou facteur inconnu : la page /mfa
    # refuse l'enrollment (aucun mécanisme disponible), sans erreur serveur.
    mfa_factors: Annotated[tuple[str, ...], NoDecode] = ("totp",)

    # ACR valeurs atteignables par l'OP (OIDC Discovery 1.0 §2). Default :
    # niveau password + le premier niveau EAP atteignable (EAP ACR Values
    # 1.0, mecanisme password = loa1). Les niveaux superieurs (`loa2`,
    # `loa3`) ne sont publies que si un mecanisme d'authentification
    # correspondant est configure : les inclure sans capacite reelle
    # produirait un `acr` trompeur (issue #177, EAP ACR Values 1.0).
    # Extension via config.toml / env : PURIDENTITYSERVER_ACR_VALUES_SUPPORTED=...
    acr_values_supported: Annotated[tuple[str, ...], NoDecode] = (
        "puridentityserver:pwd",
        "urn:openid:eap:loa1",
    )

    # Feature flags OpenID for Verifiable Credentials (issue #172) :
    # desactives par defaut. `oid4vci_enabled` monte l'endpoint
    # `/.well-known/openid-credential-issuer` et `/credential` ;
    # `oid4vp_enabled` monte les endpoints de presentation (request/response).
    oid4vci_enabled: bool = False
    oid4vp_enabled: bool = False
    # `ssf_enabled` monte les routes du transmitter Shared Signals
    # (SSF 1.0) : metadata `/.well-known/ssf-configuration`, cycle de
    # vie des streams `/sse`, vérification, livraison push/poll et
    # endpoint admin `/admin/ssf/events` (issue #173, sous-issue #326).
    # Desactive par defaut : sans lui, aucune route SSF n'est montee.
    ssf_enabled: bool = False
    # `ssf_push_allow_local_targets` ouvre explicitement les destinations
    # loopback/privées de la livraison push SSF (issue #347, anti-SSRF) :
    # sans lui, tout `endpoint_url` résolvant vers une adresse non
    # publique est refusé à la création du stream, sauf si l'OP écoute
    # lui-même en loopback (dev et tests, cf. `loopback_bind`) —
    # mécanique commune aux fetchers `request_uri`, status list et
    # fédération.
    ssf_push_allow_local_targets: bool = False
    # `mdoc_pki_path` : fichier JSON persistant de l'IACA mdoc (issue #304,
    # plans oid4vci-mdoc de la certification) ; vide = IACA ephemere
    # regeneree a chaque demarrage, l'ancre injectee dans le plan de la
    # suite ne correspond alors plus a l'IACA emise.
    mdoc_pki_path: str = ""
    # `credential_pki_path` : fichier JSON persistant de la PKI d'emission
    # SD-JWT (racine + leaf RSA, issue #304) : le credential porte alors
    # l'en-tete `x5c` (HAIP section 4.5.1) signe par la leaf, l'ancre
    # etant commise dans le plan de certification ; vide = pas de `x5c`
    # (signature par la cle active de l'OP, comportement de developpement).
    credential_pki_path: str = ""
    # `oid4vci_encryption_enabled` publie les blocs
    # `credential_request_encryption` / `credential_response_encryption`
    # dans les metadonnees de l'emetteur et active le chiffrement ECDH-ES
    # des credential requests/reponses (OID4VCI 1.0 section 8.2, issue
    # #304) : la cle EC P-256 est provisionnee a la premiere usage dans le
    # store de clef partage (load balancing). Desactive par defaut : sans
    # lui, aucune capability d'encryption n'est annoncee ni acceptee.
    oid4vci_encryption_enabled: bool = False
    # **Seed facultatif** : `oid4vci_encryption_key_pem` fournit la cle
    # privee EC P-256 (PEM) a enregistrer au demarrage si la famille
    # `KeyUse.CREDENTIAL` du store `key_pair` est encore vide — utile aux
    # serveurs en memoire (determinisme d'un redemarrage a l'autre, le kid
    # derivant de la cle publique). Aucune cle a configurer sinon : la
    # famille est provisionnee puis tourne suivant `jwks_rotation_days`
    # (issue #310).
    oid4vci_encryption_key_pem: str = ""
    # `oid4vp_pki_path` : fichier JSON persistant de la PKI du verifier
    # OpenID4VP (CA racine + leaf de signature, issue #224) ; vide = PKI
    # ephemere regeneree a chaque demarrage, le `client_id` x509_hash change
    # alors a chaque redemarrage (incompatible avec le harness de
    # certification, qui injecte l'ancre de confiance dans son plan).
    oid4vp_pki_path: str = ""
    # `oid4vp_credential_jwks` : JWKS public de confiance (liste de JWKs)
    # pour verifier la signature des credentials SD-JWT presentes ; vide =
    # signature de l'emetteur non controlee (mode witness : le module
    # InvalidCredentialSignature du plan de certification passe alors en
    # REVIEW au lieu de PASSED).
    oid4vp_credential_jwks: Annotated[tuple[dict[str, object], ...], NoDecode] = ()
    # `oid4vp_credential_trust_anchor_pem` : PEM de l'ancre de confiance
    # (certificat X.509 racine) servant a resoudre la chaine ``x5c`` du
    # credential presente (HAIP section 6.1.1) — repli apres le JWKS, et
    # chemin unique quand `oid4vp_credential_jwks` est vide ; l'ancre sert
    # aussi a publier `trusted_authorities` (aki) dans la DCQL query de
    # defaut (HAIP section 5 / OID4VP section 6.1.1.1). Vide = resolution
    # X.509 non active (comportement Witness inchange).
    oid4vp_credential_trust_anchor_pem: str = ""
    # `oid4vp_status_list_allow_local_targets` : ouvre le fetch de la status
    # list (draft-ietf-oauth-status-list) aux destinations loopback ou privees.
    # Le harness de certification heberge la status list sur
    # localhost.emobix.co.uk (issue #224) ; false partout ailleurs : un
    # verifier ne doit pas aller chercher un statut sur son propre reseau.
    oid4vp_status_list_allow_local_targets: bool = False
    # `client_attestation_issuer` / `client_attestation_jwks` : identifiant
    # de l'attester de confiance et clés publiques servant a verifier les
    # en-têtes d'attestation client (`attest_jwt_client_auth`,
    # draft-ietf-oauth-attestation-based-client-auth §5.1) ; les deux
    # renseignes activent la methode : elle est acceptee sur /token et /par
    # et publiee au discovery avec les deux listes d'algorithmes exigees
    # par §10.1. Sans configuration, la methode n'est ni acceptee ni publiee.
    client_attestation_issuer: str = ""
    client_attestation_jwks: Annotated[tuple[dict[str, object], ...], NoDecode] = ()
    # `federation_entity_identifier` est l'Entity Identifier de l'OP (une URL
    # https sans query ni fragment, spec 1.2) ; vide = l'issuer de l'OP.
    federation_entity_identifier: str = ""
    # `federation_trust_anchors` : les ancres de confiance acceptees pour la
    # resolution de chaine ; vide = resolution vers n'importe quelle ancre
    # (developpement uniquement).
    federation_trust_anchors: Annotated[tuple[str, ...], NoDecode] = ()
    # `federation_statement_ttl_seconds` : duree de vie de l'entity statement.
    federation_statement_ttl_seconds: int = 3600
    # `federation_signing_alg` : algorithme de signature des entity statements
    # (ES256 par defaut ; la suite accepte RSA >= 2048 et EC >= 256).
    federation_signing_alg: str = "ES256"
    # `federation_allow_local_targets` ouvre explicitement les destinations
    # loopback/privées au fetch des entity statements (garde anti-SSRF, même
    # mécanisme que `request_uri_allow_local_targets`) : requis par le harness
    # de certification local, où la suite héberge son ancre de confiance sur
    # `localhost.emobix.co.uk` (alias → 127.0.0.1). Ne jamais activer sur un
    # déploiement exposé (issue #170).
    federation_allow_local_targets: bool = False
    ciba_ttl_seconds: int = 600
    ciba_min_ttl_seconds: int = 60
    ciba_interval_seconds: int = 5
    # `ciba_binding_message_max_length` plafonne le ``binding_message``
    # (CIBA §16.1.1 : message destiné à l'affichage sur l'appareil
    # d'authentification, recommandé court). Au-delà, le serveur rejette
    # la demande avec ``invalid_binding_message`` (§13) — ce qui permet
    # aussi à la suite de certification de rejeter un message trop long
    # sans vérification humaine. Surchargeable par client via le champ
    # `binding_message_max_length` de `clients_seed`.
    ciba_binding_message_max_length: int = 32
    clients_seed: Annotated[tuple[dict[str, object], ...], NoDecode] = ()

    # UserInfo (OIDC Core §5.4) — seed du user store (`sub` -> claims)
    users_seed: Annotated[dict[str, dict[str, object]], NoDecode] = {}

    # IdentityResources (OIDC Core §5.4) — scopes identité et claims exposés.
    # Les resources par défaut de `DEFAULT_IDENTITY_RESOURCES` (openid,
    # profile, email, address, phone, offline_access) sont seedées quoi
    # qu'il arrive ; `identity_resources_seed` ajoute des resources
    # supplémentaires (un nom égal à un défaut surcharge celui-ci). Elles
    # alimentent `scopes_supported` / `claims_supported` du discovery et le
    # filtrage des claims de `/userinfo` par scope accordé.
    identity_resources_seed: Annotated[tuple[dict[str, object], ...], NoDecode] = ()

    # ApiResources (OAuth 2.0 — ressources protégées) — registre des
    # audiences API et de leurs scopes. Aucun scope non enregistré (ni
    # IdentityResource, ni scope d'ApiResource) n'est accepté aux endpoints
    # d'émission ; l'`aud` d'un access token porte le nom des resources
    # dont des scopes ont été accordés.
    # `api_resources_seed` ajoute des ressources au démarrage : name,
    # display_name, scopes (liste) et, facultativement,
    # allowed_access_token_signing_algos (restriction des algorithmes de
    # signature acceptables pour cette resource) et indicator (URI absolue
    # sans fragment reconnue comme `resource` au sens de RFC 8707 - un
    # paramètre `resource` qui ne matche aucun indicator est rejeté
    # `invalid_target`).
    api_resources_seed: Annotated[tuple[dict[str, object], ...], NoDecode] = ()

    # Dynamic Client Registration (RFC 7591 + 7592) — endpoint /register.
    # `registration_enabled` expose POST /register + GET/PUT/DELETE
    # /register/{client_id}. Si `requires_initial_access_token` est vrai, la
    # création exige un initial access token (Bearer) figurant dans
    # `registration_initial_access_tokens` (liste, sép. virgules) ; le
    # hash SHA-256 est comparé, jamais la valeur en clair.
    registration_enabled: bool = False
    registration_requires_initial_access_token: bool = True
    registration_initial_access_tokens: Annotated[tuple[str, ...], NoDecode] = ()
    # Issue #176 : autorise les grants étendus (client_credentials,
    # device_code, jwt-bearer) et les profils FAPI en DCR quand actif
    # (défaut strict : false).
    dcr_allow_full_grants: bool = False

    # Secrets des méthodes HMAC (``client_secret_jwt`` et grant
    # ``jwt-bearer`` signés secret partagé) : chiffrement **au repos** avec
    # la clé de scellement de la famille ``KeyUse.SECRET`` — une clé RSA
    # générée automatiquement au démarrage, persisée dans le store
    # ``key_pair`` (comme les clés de signature/cookies) et qui tourne suivant
    # ``jwks_rotation_days``. Aucune clé à configurer ; les anciennes clés
    # ne sont **jamais purgées** (un secret est chiffré à vie) : retrait
    # manuel une fois le drain terminé.
    #
    # **Seed facultatif** : `client_secret_seal_key_pem` fournit la clé
    # privée RSA (PEM) à enregistrer au démarrage si aucune clé de
    # scellement n'existe encore — utile aux serveurs en mémoire
    # (déterminisme d'un redémarrage à l'autre).
    client_secret_seal_key_pem: str = ""

    # Séparation administration / protocole. `role` sélectionne les endpoints
    # montés : `full` (défaut) expose protocole + administration ; `protocol`
    # n'expose que les endpoints OIDC/OAuth ; `admin` n'expose que la gestion
    # des resources (CRUD `/identity-resources` et `/api-resources`). Deux
    # processus déployés séparément partagent le même état via `storage_type=sql`.
    role: str = "full"

    # Exposition de la documentation OpenAPI : Swagger UI (`/docs`), ReDoc
    # (`/redoc`) et le schéma JSON (`/openapi.json`). `docs_enabled = false`
    # retire les trois routes et empêche la génération du schéma (réponse 404) :
    # recommandé pour un serveur `admin` déployé séparément, qui ne doit pas
    # publier en clair le schéma de ses CRUD. Défaut inchangé : tout est exposé.
    docs_enabled: bool = True

    # Authentification OIDC de Swagger UI (bouton « Authorize » sur `/docs`) :
    # `swagger_ui_oauth2_enabled` déclare le schéma OAuth2 (authorization code +
    # PKCE) sur les routes protégées (CRUD d'administration), ce qui fait
    # apparaître le bouton Authorize ; `swagger_ui_oauth2_redirect_url` est
    # l'URL du redirect OAuth2 servi par Swagger UI et doit figurer dans les
    # `redirect_uris` du client utilisé ; `swagger_ui_init_oauth` configure la
    # fenêtre d'autorisation (objet passé tel quel à `ui.initOAuth(...)` :
    # `clientId`, `scopes`, `usePkceWithAuthorizationCodeGrant`, …).
    # Défaut de code inchangé : désactivé, Swagger UI reste sans bouton.
    swagger_ui_oauth2_enabled: bool = False
    swagger_ui_oauth2_redirect_url: str = "/docs/oauth2-redirect"
    swagger_ui_init_oauth: Annotated[dict[str, object], NoDecode] = {}

    # Authentification JWT des endpoints de gestion (CRUD resources) et, en
    # mode `jwt`, de la création de client. Le JWT est validé contre l'issuer
    # de gestion (signature JWKS, `iss`, `exp`) puis un claim configurable est
    # exigé. `management_jwt_issuer` vide signifie « cet issuer » ; une valeur
    # différente (déploiement séparé) fait valider le jeton à distance via le
    # JWKS découvert sur cet issuer. `management_jwt_audience` vide désactive
    # le contrôle d'audience ; sinon le claim `aud` du jeton doit en porter la
    # valeur — au chemin local comme au chemin JWKS (RFC 9068 §4).
    management_jwt_issuer: str = ""
    management_jwt_jwks_url: str = ""
    management_jwt_audience: str = ""

    # Claim exigé pour les CRUD d'administration. `scope` (chaîne espacée) est
    # interprété comme une appartenance ; les autres claims sont comparés par
    # égalité (valeur unique ou liste). Une liste vide désactive la protection
    # (dérogation explicite : à réserver aux tests/mono-utilisateur).
    admin_required_claim: str = "scope"
    admin_required_claim_values: Annotated[tuple[str, ...], NoDecode] = ("admin",)

    # Serveur MCP d'administration (issue #387) : adaptateur en langage
    # naturel sur l'API admin, sans capacité au-delà des routes — chaque
    # appel tool porte un jeton Bearer claim admin contre `mcp_api_url` :
    # soit `mcp_admin_token` (statique, jeton fourni par l'opérateur,
    # jamais en dur), soit un jeton obtenu et renouvelé par le MCP lui-même
    # (mode credentials, issue #434). Fail-fast au démarrage si la
    # configuration est incomplète. Transport `stdio` (défaut, agent local)
    # ou `streamable-http` : ce dernier exige en plus `mcp_http_token`
    # (bearer exigé sur l'endpoint /mcp lui-même) et se déploie en loopback
    # derrière un reverse proxy TLS.
    mcp_transport: str = "stdio"
    mcp_api_url: str = ""
    mcp_admin_token: str = ""
    mcp_http_host: str = "127.0.0.1"
    mcp_http_port: int = 8765
    mcp_http_token: str = ""
    # Renouvellement proactif du jeton admin (issue #434) : si `mcp_admin_client_id`
    # et `mcp_admin_client_secret` sont fournis, le MCP obtient lui-même son jeton
    # (grant `client_credentials`) et le renouvelle avant expiration ; `mcp_admin_token`
    # devient alors optionnel (jeton initial réutilisé s'il est encore frais).
    # Sans credentials, le jeton statique `mcp_admin_token` reste requis.
    mcp_admin_client_id: str = ""
    mcp_admin_client_secret: str = ""
    mcp_token_refresh_skew_seconds: int = 60
    # Mode utilisateur (issue #436) : le MCP obtient le jeton admin via le
    # grant authorization_code + PKCE — l'utilisateur se connecte dans son
    # navigateur avec un compte admin. `mcp_admin_user_client_id` est le
    # client public enregistré (authorization_code + offline_access),
    # `mcp_admin_user_redirect_uri` le callback loopback (ex.
    # http://127.0.0.1:8766/callback), `mcp_admin_user_token_file` le fichier
    # de persistance JSON du jeton (access + refresh). Aucun secret n'y est
    # stocké en clair — le fichier porte le jeton lui-même, jamais le secret.
    mcp_admin_user_client_id: str = ""
    mcp_admin_user_redirect_uri: str = ""
    mcp_admin_user_token_file: str = "~/.puridentitymcp/tokens.json"  # ruff: ignore[hardcoded-password-string] (chemin de fichier, pas un secret)
    mcp_admin_user_callback_timeout_seconds: int = 600

    # Mode d'autorisation de `POST /register` : `static` (défaut, initial
    # access tokens hachés de `registration_initial_access_tokens`), `jwt`
    # (Bearer JWT validé contre l'issuer de gestion + claim configurable
    # ci-dessous) ou `disabled` (aucune autorisation).
    registration_initial_access_token_mode: str = "static"  # ruff: ignore[hardcoded-password-string] (nom de mode, pas un secret)
    registration_required_claim: str = "scope"
    registration_required_claim_values: Annotated[tuple[str, ...], NoDecode] = ("register",)

    # Pushed Authorization Request (RFC 9126) — endpoint /par.
    # `par_enabled` expose POST /par. Le `request_uri` retourné est à usage
    # unique et expire au bout de `par_ttl_seconds` (5 ≤ durée ≤ 600, durée
    # recommandée 90) : plus courte que `authorization_code_ttl_seconds`, la
    # fenêtre limite le stockage des demandes poussées.
    par_enabled: bool = True
    par_ttl_seconds: int = 90
    # Imposition PAR **serveur** (RFC 9126 §6.1) : tous les clients doivent
    # pousser leurs demandes — publiée ``require_pushed_authorization_requests``
    # au discovery et opposée à /authorize (les clients FAPI2 l'imposent
    # déjà individuellement via ``fapi2_enabled``).
    par_required: bool = False

    # Request objects (RFC 9101) — fetch HTTP du paramètre ``request_uri``.
    # Garde anti-SSRF : les destinations loopback/privées sont refusées, sauf
    # si l'OP écoute lui-même en loopback (``loopback_bind(host)`` — dev et
    # tests). ``request_uri_allow_local_targets`` ouvre explicitement ces
    # destinations quand l'OP bind une adresse non-loopback : requis par le
    # harness de certification local, où la suite sert le document sur
    # ``localhost.emobix.co.uk`` (alias → 127.0.0.1). Ne jamais activer sur
    # un déploiement exposé (issue #152).
    request_uri_allow_local_targets: bool = False

    # Subject types pairwise / ephemeral (OIDC Core 1.0 §8.1, ESID 1.0 §4) :
    # seed de dérivation HMAC-SHA256 des ``sub`` non publiques. Requis (non
    # vide) dès qu'un client seedé ou enregistré dynamiquement déclare
    # ``subject_type = pairwise`` ou ``ephemeral`` : sans clé serveur, la
    # ``sub`` dérivée serait déductible de l'identité. À faire tourner à
    # chaque redémarrage (valeur stable) et à garder secrète — changer le
    # seed invalide toutes les ``sub`` dérivées émises (clients
    # ``public`` non concernés, leur ``sub`` reste le sujet réel).
    subject_pairwise_seed: str = ""

    # Resource server d'exemple - endpoint GET /protected-resource
    # (RFC 8707 + profil FAPI-R-6.2.1 de la suite de certification) :
    # valide l'en-tête Bearer (signature, expiration, révocation), renvoie
    # un JSON 200 et renvoie toujours l'en-tête `x-fapi-interaction-id`
    # (écho de la requête, ou UUID généré quand le client n'en envoie
    # pas). Désactivé par défaut ; les déploiements de certification le
    # rallument via `config.toml`.
    protected_resource_enabled: bool = False
    # Audiences attendues par ``GET /protected-resource`` (RFC 9068 §4).
    # Liste explicite : elle prime et remplace la liste par défaut documentée
    # (issuer, ``client_id`` du jeton, noms/indicators des ApiResources
    # enregistrées). Vide = défaut documenté.
    protected_resource_expected_audiences: Annotated[tuple[str, ...], NoDecode] = ()

    # API d'autorisation AuthZEN 1.0 - PDP (issue #174) : POST
    # /access/v1/evaluation (décision `permit`/`deny` sur sujet x action x
    # ressource) + métadonnées /.well-known/authzen-configuration. Le PEP
    # s'authentifie en `Basic` (RFC 7617, AuthZEN §11.2) avec un client
    # confidentiel seedé. Désactivé par défaut : sans activation, les deux
    # chemins répondent 404 (voir docs/authzen.md).
    authzen_enabled: bool = False
    # Règles de politique, ordonnées : la première applicable l'emporte et
    # l'absence de correspondance vaut refus. Une règle porte `decision`
    # (`permit`/`deny`), des critères d'entité optionnels (`subject_type`,
    # `subject_id`, `action`, `resource_type`, `resource_id`), des tables
    # de propriétés (`subject_properties`, `action_properties`,
    # `resource_properties`, comparées à l'identique) et un `context`
    # rendu dans la réponse. Une règle invalide refuse le démarrage.
    authzen_rules: Annotated[tuple[dict[str, object], ...], NoDecode] = ()

    # Reverse proxy : reconstruction de l'URL publique requêtée à partir
    # des en-têtes `X-Forwarded-Proto`/`X-Forwarded-Host`/
    # `X-Forwarded-Port` (claim `htu` des preuves DPoP, RFC 9449 §4.3).
    # Sans ce réglage, un OP terminant le TLS derrière un proxy compare
    # `htu` à l'URL interne du backend (ex. `http://backend:8000/…`) et
    # rejette toute preuve générée pour l'URL publique.
    # `X-Forwarded-*` est forgeable : activé uniquement derrière un proxy
    # de confiance (Render, nginx du harness de certification) — jamais
    # sur une exposition directe.
    trust_proxy_headers: bool = False

    # Cookie de session de l'identité : drapeau `Secure` (RFC 6265 §5.3) —
    # défaut `true` : le cookie ne quitte jamais une connexion non TLS.
    # Passé à `false` uniquement pour un service délibérément servi en
    # HTTP clair (dev local, harness de tests sans TLS), jamais derrière
    # un reverse proxy qui termine le TLS (le cookie traverse alors
    # l'origine publique en HTTPS).
    cookie_secure: bool = True

    # Certificat client mTLS (RFC 8705) transmis par le proxy de
    # terminaison TLS : noms d'en-têtes configurables pour s'adapter à
    # n'importe quelle plateforme (Cloudflare Transform Rules RFC 9440
    # `cf.tls_client_auth.*`, nginx `$ssl_client_cert`/`$ssl_client_s_dn`,
    # Envoy `X-Forwarded-Client-Cert`, HAProxy…). `client_certificate_header`
    # porte le PEM du certificat (éventuellement URL-encodé),
    # `client_certificate_dn_header` le sujet RFC 4514 (repli quand le PEM
    # n'est pas transmis). Le contexte TLS direct (ssl_object) prime quand
    # il est présent ; ces en-têtes ne sont lus qu'en son absence.
    client_certificate_header: str = "X-SSL-Client-Cert"
    client_certificate_dn_header: str = "X-SSL-Client-S-DN"

    # Secret partagé proxy <-> OP (CWE-290, issue #320) : les en-têtes de
    # certificat ci-dessus ne sont crus que si la requête porte aussi
    # l'en-tête `X-Proxy-Secret` contenant cette valeur (comparaison à temps
    # constant) — un appel direct à l'origin, qui contourne le proxy de
    # terminaison TLS, ne peut donc pas se faire passer pour un client
    # `tls_client_auth`. Fail-closed : sans secret configuré, les en-têtes
    # sont **ignorés** et seules les connexions TLS terminées par le serveur
    # lui-même (ssl_object) sont acceptées. Ne jamais écrire de valeur en
    # clair dans un fichier committé : passer par l'environnement
    # (`PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET`, prioritaire sur
    # le TOML) — le proxy doit envoyer la même valeur (nginx
    # `proxy_set_header X-Proxy-Secret …`).
    client_certificate_proxy_secret: str = ""

    # Authentification à l'endpoint /authorize.
    # `require_login = false` (défaut de démo) : l'utilisateur non connecté est
    # autorisé avec un `subject` vide (spike de développement). `true` : la
    # demande d'autorisation non authentifiée renvoie vers la page `/login`
    # (sauf `prompt=none` : erreur `login_required`) ; après connexion, le
    # `subject` et le `sub` des id_token sont ceux du compte — comportement
    # exigé par la certification OIDC (instance `certification/config.render.toml`).
    require_login: bool = False

    # Identité (FastAPI Users, spike) — durée par défaut du cookie de session.
    # Le cookie est signé RS256 avec une clé rotative dédiée (KeyUse.SESSION,
    # jamais publiée) : ni secret statique, ni collision avec les clés de
    # signature des tokens OIDC. La durée effective peut être surchargée par
    # client via ``session_lifetime_seconds`` dans ``clients_seed``.
    identity_jwt_lifetime_seconds: int = 3600
    identity_seed_users: Annotated[dict[str, dict[str, str]], NoDecode] = {}

    # Politique de mots de passe des comptes de connexion de l'OP (page
    # /signup de prompt=create, réinitialisation) — valeurs par défaut du
    # serveur. Un client peut écraser des clés **individuelles** via la
    # table partielle `password_policy` de `clients_seed`
    # (TOML : `password_policy = { min_length = 16 }`) ; une clé inconnue
    # ou un type erroné est rejeté au démarrage ; la variable
    # PURIDENTITYSERVER_PASSWORD_POLICY accepte le même objet en JSON.
    password_policy: Annotated[PasswordPolicy, NoDecode] = PasswordPolicy()

    # Marque blanche des pages HTML (landing, login, consentement, device,
    # logout, session management, OID4VP, erreurs). Valeurs par défaut
    # (PurIdentityServer) : aucun réglage obligatoire ; une valeur invalide
    # lève une erreur claire au démarrage (voir puridentityserver.templating).
    branding_service_name: str = "PurIdentityServer"
    branding_page_title: str = ""
    branding_primary_color: str = "#1d4ed8"
    branding_custom_css: str = ""
    branding_logo_svg: str = ""
    branding_footer: str = ""

    # Internationalisation des pages HTML publiques (issue #381) : langue
    # par défaut rendue quand aucun cookie/en-tête ne fournit une langue
    # supportée. Les langues supportées sont fr, en, es (catalogues
    # .po/.mo versionnés). Une valeur non supportée lève une erreur claire
    # au démarrage (jamais une 500 à l'exécution).
    default_locale: str = DEFAULT_LOCALE

    # Politique robots.txt servie sur /robots.txt. Défaut : deny-by-default
    # (Disallow: /) — un site d'authentification n'a pas besoin d'être indexé.
    # robots_allow / robots_disallow : chemins absolus séparés par des virgules
    # (ex. PURIDENTITYSERVER_ROBOTS_ALLOW="/public,/blog").
    robots_user_agent: str = "*"
    robots_allow: Annotated[tuple[str, ...], NoDecode] = ()
    robots_disallow: Annotated[tuple[str, ...], NoDecode] = ("/",)
    robots_include_sitemap: bool = True

    @field_validator("default_locale")
    @classmethod
    def _validate_default_locale(cls, value: str) -> str:
        """Valide ``default_locale`` contre les langues supportées (fail-fast)."""
        code = str(value).strip().lower()
        if code not in SUPPORTED_LOCALES:
            raise ValueError(
                f"default_locale {code!r} non supporté (attendu : {', '.join(SUPPORTED_LOCALES)})"
            )
        return code

    @field_validator("jwks_algorithms", mode="before")
    @classmethod
    def _split_algorithms(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_JWKS_ALGORITHMS="RS256,ES256"` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("jwks_rotation_algorithms", mode="before")
    @classmethod
    def _split_rotation_algorithms(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_JWKS_ROTATION_ALGORITHMS="RS256"` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("registration_initial_access_tokens", mode="before")
    @classmethod
    def _split_initial_access_tokens(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_REGISTRATION_INITIAL_ACCESS_TOKENS` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("protected_resource_expected_audiences", mode="before")
    @classmethod
    def _split_protected_resource_expected_audiences(cls, value: object) -> object:
        """Transforme ``PURIDENTITYSERVER_PROTECTED_RESOURCE_EXPECTED_AUDIENCES="a,b"`` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("robots_allow", "robots_disallow", mode="before")
    @classmethod
    def _split_robots_paths(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_ROBOTS_ALLOW="/public,/blog"` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("admin_required_claim_values", mode="before")
    @classmethod
    def _split_admin_required_claim_values(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_ADMIN_REQUIRED_CLAIM_VALUES="admin,x"` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("registration_required_claim_values", mode="before")
    @classmethod
    def _split_registration_required_claim_values(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_REGISTRATION_REQUIRED_CLAIM_VALUES` en tuple."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("clients_seed", mode="before")
    @classmethod
    def _parse_clients_seed(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_CLIENTS='[...]'` (JSON) en tuple de dicts."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, list):
                raise ValueError("PURIDENTITYSERVER_CLIENTS doit être une liste JSON")
            return tuple(parsed)
        return value

    @field_validator("oid4vp_credential_jwks", mode="before")
    @classmethod
    def _parse_oid4vp_credential_jwks(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_OID4VP_CREDENTIAL_JWKS` (JWKS JSON).

        La valeur d'environnement porte l'objet JWKS complet
        (`{"keys": [...]}`) ; seules ses clés en sont extraites. En TOML,
        la forme native `[[oid4vp_credential_jwks]]` (tableau de tables,
        une par JWK) est acceptée sans transformation.
        """
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("keys"), list):
                raise ValueError(
                    "PURIDENTITYSERVER_OID4VP_CREDENTIAL_JWKS doit être un objet JWKS "
                    '({"keys": [...]})'
                )
            return tuple(parsed["keys"])
        return value

    @field_validator("client_attestation_jwks", mode="before")
    @classmethod
    def _parse_client_attestation_jwks(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_CLIENT_ATTESTATION_JWKS` (JWKS JSON).

        La valeur d'environnement porte l'objet JWKS complet
        (`{"keys": [...]}`) ; seules ses clés en sont extraites. En TOML,
        la forme native `[[client_attestation_jwks]]` (tableau de tables,
        une par JWK) est acceptée sans transformation.
        """
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("keys"), list):
                raise ValueError(
                    "PURIDENTITYSERVER_CLIENT_ATTESTATION_JWKS doit être un objet JWKS "
                    '({"keys": [...]})'
                )
            return tuple(parsed["keys"])
        return value

    @field_validator("identity_resources_seed", mode="before")
    @classmethod
    def _parse_identity_resources_seed(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_IDENTITY_RESOURCES_SEED='[...]'` (JSON)."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, list):
                raise ValueError(
                    "PURIDENTITYSERVER_IDENTITY_RESOURCES_SEED doit être une liste JSON"
                )
            return tuple(parsed)
        return value

    @field_validator("api_resources_seed", mode="before")
    @classmethod
    def _parse_api_resources_seed(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_API_RESOURCES_SEED='[...]'` (JSON)."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, list):
                raise ValueError("PURIDENTITYSERVER_API_RESOURCES_SEED doit être une liste JSON")
            return tuple(parsed)
        return value

    @field_validator("users_seed", mode="before")
    @classmethod
    def _parse_users_seed(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_USERS_SEED='{...}'` (JSON) en dict."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("PURIDENTITYSERVER_USERS_SEED doit être un objet JSON")
            return parsed
        return value

    @field_validator("identity_seed_users", mode="before")
    @classmethod
    def _parse_identity_seed_users(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_IDENTITY_SEED_USERS='{...}'` (JSON) en dict."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("PURIDENTITYSERVER_IDENTITY_SEED_USERS doit être un objet JSON")
            return parsed
        return value

    @field_validator("password_policy", mode="before")
    @classmethod
    def _parse_password_policy(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_PASSWORD_POLICY='{"min_length":16}'` (JSON)."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("PURIDENTITYSERVER_PASSWORD_POLICY doit être un objet JSON")
            return PasswordPolicy.from_mapping(parsed)
        if isinstance(value, dict):
            return PasswordPolicy.from_mapping(value)
        return value

    @field_validator("swagger_ui_init_oauth", mode="before")
    @classmethod
    def _parse_swagger_ui_init_oauth(cls, value: object) -> object:
        """Transforme `PURIDENTITYSERVER_SWAGGER_UI_INIT_OAUTH='{...}'` (JSON) en dict."""
        if isinstance(value, str):
            import json

            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("PURIDENTITYSERVER_SWAGGER_UI_INIT_OAUTH doit être un objet JSON")
            return parsed
        return value

    @field_validator("storage_type")
    @classmethod
    def _validate_storage_type(cls, value: str) -> str:
        """Garantit que le type de stockage est supporté."""
        if value not in _STORAGE_TYPES:
            raise ValueError(f"Type de stockage non supporté : {value}")
        return value

    @field_validator("role")
    @classmethod
    def _validate_role(cls, value: str) -> str:
        """Garantit que le rôle de déploiement est supporté."""
        if value not in _ROLES:
            raise ValueError(f"Rôle non supporté : {value} (attendu : {', '.join(_ROLES)})")
        return value

    @field_validator("registration_initial_access_token_mode")
    @classmethod
    def _validate_registration_access_token_mode(cls, value: str) -> str:
        """Garantit que le mode d'autorisation de la registration est supporté."""
        if value not in _REGISTRATION_INITIAL_ACCESS_TOKEN_MODES:
            raise ValueError(
                f"Mode d'initial access token non supporté : {value} "
                f"(attendu : {', '.join(_REGISTRATION_INITIAL_ACCESS_TOKEN_MODES)})"
            )
        return value

    @field_validator("par_ttl_seconds")
    @classmethod
    def _validate_par_ttl(cls, value: int) -> int:
        """Garantit une durée de vie du request_uri dans la fenêtre 5-600 s (RFC 9126 §2)."""
        if not 5 <= value <= 600:
            raise ValueError("par_ttl_seconds doit être compris entre 5 et 600 secondes")
        return value

    @field_validator("jwks_algorithms")
    @classmethod
    def _validate_algorithms(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Garantit que chaque algorithme configuré est supporté."""
        unknown = [
            name
            for name in value
            if name not in JWTAlgorithm.__members__ and name not in JWTAlgorithm._value2member_map_
        ]
        if unknown:
            raise ValueError(f"Algorithmes de signature non supportés : {', '.join(unknown)}")
        return value

    @field_validator("jwks_encryption_algorithms")
    @classmethod
    def _validate_encryption_algorithms(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Garantit que chaque algorithme de gestion de clé configuré est supporté."""
        unknown = [
            name
            for name in value
            if name not in JWEKeyManagementAlgorithm.__members__
            and name not in JWEKeyManagementAlgorithm._value2member_map_
        ]
        if unknown:
            raise ValueError(f"Algorithmes de chiffrement non supportés : {', '.join(unknown)}")
        return value

    @field_validator("jwks_encryption_methods")
    @classmethod
    def _validate_encryption_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Garantit que chaque méthode de chiffrement configurée est supportée."""
        unknown = [
            name
            for name in value
            if name not in JWEEncryptionMethod.__members__
            and name not in JWEEncryptionMethod._value2member_map_
        ]
        if unknown:
            raise ValueError(f"Méthodes de chiffrement non supportées : {', '.join(unknown)}")
        return value

    @field_validator("request_object_encryption_algorithms")
    @classmethod
    def _validate_request_object_encryption_algorithms(
        cls, value: tuple[str, ...]
    ) -> tuple[str, ...]:
        """Garantit que chaque algorithme de request object configuré est supporté."""
        return cls._validate_encryption_algorithms(value)

    @field_validator("request_object_encryption_methods")
    @classmethod
    def _validate_request_object_encryption_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Garantit que chaque méthode de request object configurée est supportée."""
        return cls._validate_encryption_methods(value)

    @cached_property
    def jwks_signing_algorithms(self) -> tuple[JWTAlgorithm, ...]:
        """Algorithmes de signature résolus en membres JWTAlgorithm."""
        return tuple(JWTAlgorithm(name) for name in self.jwks_algorithms)

    @cached_property
    def jwks_rotation_signing_algorithms(self) -> tuple[JWTAlgorithm, ...]:
        """Algorithmes concernés par la rotation proactive des clés de signature."""
        return tuple(JWTAlgorithm(name) for name in self.jwks_rotation_algorithms)

    @cached_property
    def seed_clients(self) -> tuple[Client, ...]:
        """Clients initiaux déclarés dans la configuration (seed au démarrage).

        Fail-fast sur un client dont le ``subject_type`` non public est
        inopérant : ``sector_identifier_uri`` invalide, ``pairwise`` sans
        secteur déductible, ou seed de dérivation ``subject_pairwise_seed``
        absent — la configuration doit être corrigée avant tout service.
        """
        clients = tuple(
            _parse_client(raw, self.pkce_required_for_public_clients) for raw in self.clients_seed
        )
        for client in clients:
            _validate_client_subject(client)
            if client.subject_type is not SubjectType.PUBLIC and not self.subject_pairwise_seed:
                raise ValueError(
                    f"Le client {client.client_id} déclare subject_type="
                    f"{client.subject_type.value} : subject_pairwise_seed "
                    "doit être renseigné"
                )
        return clients

    @cached_property
    def seed_identity_resources(self) -> tuple[IdentityResource, ...]:
        """Resources de démarrage : défauts toujours seedés, config en sus.

        Les resources standard d'`DEFAULT_IDENTITY_RESOURCES` sont toujours
        présentes ; chaque entrée d'`identity_resources_seed` ajoute une
        resource (un nom déjà porté par un défaut le surcharge, en
        conservant sa position).
        """
        by_name = {resource.name: resource for resource in DEFAULT_IDENTITY_RESOURCES}
        for raw in self.identity_resources_seed:
            resource = _parse_identity_resource(raw)
            by_name[resource.name] = resource
        return tuple(by_name.values())

    @cached_property
    def seed_api_resources(self) -> tuple[ApiResource, ...]:
        """Resources protégées de démarrage, déclarées dans la configuration."""
        return tuple(_parse_api_resource(raw) for raw in self.api_resources_seed)

    @cached_property
    def registration_initial_access_token_hashes(self) -> frozenset[str]:
        """Empreintes SHA-256 des initial access tokens seedés (jamais en clair)."""
        return frozenset(
            _hash_client_secret(token) for token in self.registration_initial_access_tokens
        )

    @cached_property
    def management_issuer(self) -> str:
        """Issuer de confiance des jetons de gestion (défaut : l'issuer du serveur)."""
        return self.management_jwt_issuer or self.issuer

    @cached_property
    def admin_protected(self) -> bool:
        """Vrai si les CRUD d'administration exigent un JWT à claim configurable."""
        return bool(self.admin_required_claim_values)
