"""Schémas OpenAPI des endpoints CRUD du serveur d'administration.

Ces schémas documentent les entités exposées par les routes CRUD
(identity-resources, api-resources, clients, users, languages,
identity-providers, openid20-identifiers, signing-keys) dans
``/openapi.json`` et Swagger UI.

Les routes renvoient une ``Response`` brute : ces schémas ne régulent pas le
corps à l'exécution (la validation reste faite par le domaine, qui répond
HTTP 400) — ils documentent le contrat tel qu'il a été constaté. Le secret
d'un provider d'identité n'est jamais renvoyé (seul
``client_secret_configured`` transite) ; celui d'un client n'est émis qu'à
sa création et lors d'une rotation (RFC 7591 §3.2.1 / RFC 7592 §3), jamais
relu ensuite.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class OAuthError(BaseModel):
    """Erreur au format JSON OAuth (RFC 6749 §5.2) des routes d'administration."""

    error: str = Field(description="Code d'erreur (ex. invalid_request, unknown_user)")
    error_description: str = Field(description="Description lisible de l'erreur")


class IdentityResource(BaseModel):
    """Entité ``IdentityResource`` (réponse et corps de création/remplacement)."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(description="Nom de l'IdentityResource ([A-Za-z0-9._-]+)")
    display_name: str = Field(description="Nom affiché de l'IdentityResource")
    user_claims: list[str] = Field(description="Claims exposés par l'IdentityResource")
    show_in_discovery_document: bool = Field(
        description="Afficher l'IdentityResource dans le document de découverte"
    )


class ApiResource(BaseModel):
    """Entité ``ApiResource`` (réponse et corps de création/remplacement)."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(description="Nom de l'ApiResource ([A-Za-z0-9._-]+)")
    display_name: str = Field(description="Nom affiché de l'ApiResource")
    scopes: list[str] = Field(description="Scopes d'API déclarés")
    allowed_access_token_signing_algos: list[str] = Field(
        description="Algorithmes de signature admis pour les access tokens (vide = tous)"
    )
    indicator: str = Field(description="URI d'indication (indicator) de la ressource")


class LanguageCoverage(BaseModel):
    """Couverture d'un catalogue par rapport au catalogue de référence."""

    reference: int = Field(description="Nombre de clés de référence")
    translated: int = Field(description="Nombre de clés traduites")
    missing: int = Field(description="Nombre de clés manquantes")


class Language(BaseModel):
    """Langue supportée (livrée ou administrée) avec sa couverture."""

    model_config = ConfigDict(extra="ignore")

    code: str = Field(description="Code de langue normalisé (ex. fr, en-US)")
    origin: str = Field(
        description="Origine du catalogue : bundled (livrée) ou custom (administrée)"
    )
    status: str = Field(description="Statut du catalogue (ex. active)")
    version: int = Field(description="Version du catalogue (incrémentée à chaque remplacement)")
    coverage: LanguageCoverage = Field(
        description="Couverture par rapport au catalogue de référence"
    )
    discarded_unknown: int = Field(description="Clés écartées comme inconnues ou illisibles")
    updated_at: str = Field(
        description="Horodatage ISO 8601 du dernier remplacement (vide si livrée)"
    )


class IdentityProvider(BaseModel):
    """Provider d'identité externe (réponse ; jamais son secret)."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(description="Nom du provider")
    type: str = Field(description="Type de provider (oidc, oauth2 ou saml)")
    issuer: str = Field(description="Issuer du provider (URL)")
    discovery_url: str = Field(description="URL du document de découverte")
    client_id: str = Field(description="Client ID enregistré")
    client_secret_configured: bool = Field(
        description="Un secret est scellé pour ce provider (jamais renvoyé)"
    )
    scopes: list[str] = Field(description="Scopes demandés")
    requested_claims: list[str] = Field(description="Claims demandés")
    enabled: bool = Field(description="Le provider est activé")
    button_label: str = Field(description="Libellé du bouton de connexion")
    button_icon: str = Field(description="Icône du bouton de connexion")
    authorization_endpoint: str = Field(description="Endpoint d'autorisation (oauth2)")
    token_endpoint: str = Field(description="Endpoint de token (oauth2)")
    userinfo_endpoint: str = Field(description="Endpoint userinfo (oauth2)")
    saml_entity_id: str = Field(description="Entity ID du provider SAML")
    saml_sso_url: str = Field(description="URL SSO du provider SAML")
    saml_certificate_pem: str = Field(description="Certificat PEM du provider SAML")
    metadata_url: str = Field(description="URL des métadonnées SAML")


class IdentityProviderRequest(BaseModel):
    """Corps de création/remplacement d'un provider (secret client en clair)."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(description="Nom du provider")
    type: str = Field(default="oidc", description="Type de provider (oidc, oauth2 ou saml)")
    issuer: str = Field(default="", description="Issuer du provider (URL)")
    discovery_url: str = Field(default="", description="URL du document de découverte")
    client_id: str = Field(default="", description="Client ID enregistré")
    client_secret: str = Field(
        default="",
        description="Secret client (scellé à l'écriture, jamais renvoyé — "
        "vide sur un remplacement = secret conservé)",
    )
    scopes: list[str] = Field(default=[], description="Scopes demandés")
    requested_claims: list[str] = Field(default=[], description="Claims demandés")
    enabled: bool = Field(default=True, description="Le provider est activé")
    button_label: str = Field(default="", description="Libellé du bouton de connexion")
    button_icon: str = Field(default="", description="Icône du bouton de connexion")
    authorization_endpoint: str = Field(default="", description="Endpoint d'autorisation (oauth2)")
    token_endpoint: str = Field(default="", description="Endpoint de token (oauth2)")
    userinfo_endpoint: str = Field(default="", description="Endpoint userinfo (oauth2)")
    saml_entity_id: str = Field(default="", description="Entity ID du provider SAML")
    saml_sso_url: str = Field(default="", description="URL SSO du provider SAML")
    saml_certificate_pem: str = Field(default="", description="Certificat PEM du provider SAML")
    metadata_url: str = Field(default="", description="URL des métadonnées SAML")


class ClaimMapping(BaseModel):
    """Règle de projection d'un claim de profil vers la délivrance (issue #425).

    ``source`` : chemin pointé dans le profil (ex. ``address.locality``) ;
    ``target`` : nom du claim délivré. ``value`` présent = constante injectée
    (``source`` ignoré) ; ``transform`` : ``lowercase``, ``uppercase`` ou ``trim``.
    """

    model_config = ConfigDict(extra="ignore")

    source: str = Field(default="", description="Chemin pointé du claim de profil")
    target: str = Field(description="Nom du claim délivré")
    transform: str = Field(default="", description="lowercase, uppercase ou trim (valeurs texte)")
    value: object = Field(default=None, description="Constante injectée (source ignorée)")


class ClientRegistration(BaseModel):
    """Enregistrement de client (RFC 7591 §3.2.1) ; champs optionnels omis si vides."""

    model_config = ConfigDict(extra="allow")

    client_id: str = Field(description="Identifiant du client")
    client_id_issued_at: int = Field(description="Horodatage de l'émission de l'identifiant (unix)")
    client_type: str = Field(description="Type de client : public ou confidentiel")
    token_endpoint_auth_method: str = Field(
        description="Méthode d'authentification du client au token endpoint"
    )
    grant_types: list[str] = Field(description="Grant types autorisés")
    response_types: list[str] = Field(description="Response types autorisés")
    scope: str = Field(description="Scope autorisé")
    redirect_uris: list[str] = Field(description="URI de redirection autorisées")
    client_secret_expires_at: int = Field(
        description="Expiration du secret client (unix ; 0 = jamais)"
    )
    subject_type: str = Field(description="Type de sujet : public ou pairwise")
    post_logout_redirect_uris: list[str] | None = Field(
        default=None, description="URI de déconnexion autorisées — omis si aucune"
    )
    web_origins: list[str] | None = Field(
        default=None, description="Origines web autorisées — omis si aucune"
    )
    jwks_uri: str | None = Field(default=None, description="URI du document JWKS du client")
    jwks: dict[str, object] | None = Field(
        default=None, description="Jeu de clés publiques du client (document JSON)"
    )
    tls_client_auth_subject_dn: str | None = Field(
        default=None, description="DN attendu du certificat client mTLS (RFC 8705)"
    )
    tls_client_certificate_hash: str | None = Field(
        default=None, description="Empreinte SHA-256 (base64url) du certificat client mTLS"
    )
    client_secret: str | None = Field(
        default=None,
        description="Secret client — émis uniquement à la création et lors d'une rotation",
    )
    registration_access_token: str | None = Field(
        default=None,
        description="Jeton d'accès à l'enregistrement — émis uniquement à la création",
    )
    registration_client_uri: str | None = Field(
        default=None, description="URI de relecture et modification de l'enregistrement"
    )
    require_pushed_authorization_requests: bool | None = Field(
        default=None,
        description="Demande d'autorisation poussée (PAR, RFC 9126) exigée — omis si faux",
    )
    require_consent: bool | None = Field(
        default=None, description="Écran de consentement exigé avant toute émission — omis si faux"
    )
    require_mfa: bool | None = Field(
        default=None, description="Second facteur exigé pour ce client — omis si faux"
    )
    default_acr_values: list[str] | None = Field(
        default=None, description="Valeurs ACR préférées par défaut — omis si aucune"
    )
    tls_client_certificate_bound_access_tokens: bool | None = Field(
        default=None,
        description="Access tokens liés au certificat mTLS (RFC 8705) — omis si faux",
    )
    id_token_signed_response_alg: str | None = Field(
        default=None, description="Algorithme de signature des ID tokens"
    )
    userinfo_signed_response_alg: str | None = Field(
        default=None, description="Algorithme de signature des réponses userinfo"
    )
    id_token_encrypted_response_alg: str | None = Field(
        default=None, description="Algorithme de chiffrement des ID tokens (clé)"
    )
    id_token_encrypted_response_enc: str | None = Field(
        default=None, description="Algorithme de chiffrement des ID tokens (contenu)"
    )
    frontchannel_logout_uri: str | None = Field(
        default=None, description="Endpoint de déconnexion front-channel (Session Management)"
    )
    frontchannel_logout_session_required: bool | None = Field(
        default=None,
        description="Session requise pour la déconnexion front-channel — omis si faux",
    )
    backchannel_logout_uri: str | None = Field(
        default=None, description="Endpoint de déconnexion back-channel (Session Management)"
    )
    backchannel_logout_session_required: bool | None = Field(
        default=None,
        description="Session requise pour la déconnexion back-channel — omis si faux",
    )
    backchannel_token_delivery_mode: str | None = Field(
        default=None, description="Mode de livraison des notifications CIBA (poll, ping ou push)"
    )
    backchannel_client_notification_endpoint: str | None = Field(
        default=None, description="Endpoint de notification CIBA du client (mode push)"
    )
    backchannel_authentication_request_signing_alg: str | None = Field(
        default=None, description="Algorithme de signature du request object CIBA"
    )
    sector_identifier_uri: str | None = Field(
        default=None, description="URI du document sector_identifier pour les sub pairwise"
    )
    sse_transmitter: dict[str, object] | None = Field(
        default=None,
        description="Transmitter de signaux de confiance SSF ({issuer, events}) — omis si aucun",
    )
    external_providers: list[str] | None = Field(
        default=None,
        description="Providers d'identité externes autorisés pour ce client "
        "(omis/null = tous les actifs, liste vide = aucun, sinon seuls ces noms)",
    )
    local_login_enabled: bool | None = Field(
        default=None,
        description="Login local par mot de passe pour ce client — "
        "échoé seulement quand il est désactivé (false)",
    )
    claim_mappings: list[ClaimMapping] | None = Field(
        default=None,
        description="Règles ordonnées de projection du profil vers la délivrance — omis si aucune",
    )


class ClientRegistrationRequest(BaseModel):
    """Corps de création/remplacement d'un client (métadonnées RFC 7591 §2)."""

    model_config = ConfigDict(extra="allow")

    client_id: str | None = Field(
        default=None,
        description="Identifiant choisi à la création (optionnel — généré sinon)",
    )
    client_type: str | None = Field(default=None, description="public ou confidentiel")
    token_endpoint_auth_method: str | None = Field(
        default=None,
        description="Méthode d'authentification au token endpoint (none, client_secret_basic, …)",
    )
    grant_types: list[str] | None = Field(default=None, description="Grant types autorisés")
    response_types: list[str] | None = Field(default=None, description="Response types autorisés")
    scope: str | None = Field(default=None, description="Scope autorisé")
    redirect_uris: list[str] | None = Field(
        default=None, description="URI de redirection autorisées"
    )
    subject_type: str | None = Field(default=None, description="Type de sujet : public ou pairwise")
    post_logout_redirect_uris: list[str] | None = Field(
        default=None, description="URI de déconnexion autorisées"
    )
    web_origins: list[str] | None = Field(default=None, description="Origines web autorisées")
    jwks_uri: str | None = Field(default=None, description="URI du document JWKS du client")
    jwks: dict[str, object] | None = Field(
        default=None, description="Jeu de clés publiques du client (document JSON)"
    )
    tls_client_auth_subject_dn: str | None = Field(
        default=None, description="DN attendu du certificat client mTLS (RFC 8705)"
    )
    tls_client_certificate: str | None = Field(
        default=None,
        description="Certificat client mTLS base64 (DER) — seule l'empreinte est conservée",
    )
    client_secret: str | None = Field(
        default=None,
        description="Secret souhaité lors d'un remplacement (rotation, 8 caractères minimum)",
    )
    require_pushed_authorization_requests: bool | None = Field(
        default=None, description="Demande d'autorisation poussée (PAR, RFC 9126) exigée"
    )
    require_consent: bool | None = Field(
        default=None, description="Écran de consentement exigé avant toute émission"
    )
    require_mfa: bool | None = Field(
        default=None, description="Second facteur exigé pour ce client"
    )
    default_acr_values: list[str] | None = Field(
        default=None, description="Valeurs ACR préférées par défaut (ordre de préférence)"
    )
    id_token_signed_response_alg: str | None = Field(
        default=None, description="Algorithme de signature des ID tokens"
    )
    userinfo_signed_response_alg: str | None = Field(
        default=None, description="Algorithme de signature des réponses userinfo"
    )
    id_token_encrypted_response_alg: str | None = Field(
        default=None, description="Algorithme de chiffrement des ID tokens (clé)"
    )
    id_token_encrypted_response_enc: str | None = Field(
        default=None, description="Algorithme de chiffrement des ID tokens (contenu)"
    )
    frontchannel_logout_uri: str | None = Field(
        default=None, description="Endpoint de déconnexion front-channel (Session Management)"
    )
    frontchannel_logout_session_required: bool | None = Field(
        default=None, description="Session requise pour la déconnexion front-channel"
    )
    backchannel_logout_uri: str | None = Field(
        default=None, description="Endpoint de déconnexion back-channel (Session Management)"
    )
    backchannel_logout_session_required: bool | None = Field(
        default=None, description="Session requise pour la déconnexion back-channel"
    )
    dpop_bound_access_tokens: bool | None = Field(
        default=None, description="Access tokens liés à la clé DPoP du client"
    )
    tls_client_certificate_bound_access_tokens: bool | None = Field(
        default=None, description="Access tokens liés au certificat mTLS (RFC 8705)"
    )
    backchannel_token_delivery_mode: str | None = Field(
        default=None, description="Mode de livraison des notifications CIBA (poll, ping ou push)"
    )
    backchannel_client_notification_endpoint: str | None = Field(
        default=None, description="Endpoint de notification CIBA du client (mode push)"
    )
    backchannel_authentication_request_signing_alg: str | None = Field(
        default=None, description="Algorithme de signature du request object CIBA"
    )
    backchannel_user_code_parameter: bool | None = Field(
        default=None, description="Paramètre user_code CIBA (doit valoir false)"
    )
    sector_identifier_uri: str | None = Field(
        default=None, description="URI du document sector_identifier pour les sub pairwise"
    )
    fapi_enabled: bool | None = Field(
        default=None,
        description="Contraintes FAPI 1 appliquées au client (exclusif avec fapi2_enabled)",
    )
    fapi2_enabled: bool | None = Field(
        default=None,
        description="Contraintes FAPI 2 appliquées au client (exclusif avec fapi_enabled)",
    )
    sse_transmitter: str | dict[str, object] | None = Field(
        default=None,
        description="Transmitter SSF de confiance : issuer (chaîne) ou {issuer, events}",
    )
    external_providers: list[str] | None = Field(
        default=None,
        description="Providers d'identité externes autorisés pour ce client "
        "(absent/null = tous les actifs, liste vide = aucun, sinon seuls ces noms)",
    )
    local_login_enabled: bool | None = Field(
        default=None,
        description="Login local par mot de passe pour ce client (défaut true)",
    )
    claim_mappings: list[ClaimMapping] | None = Field(
        default=None,
        description="Règles ordonnées de projection du profil vers la délivrance",
    )


class ClientPage(BaseModel):
    """Page de clients retournée par la liste paginée."""

    items: list[ClientRegistration] = Field(description="Clients de la page")
    total: int = Field(description="Nombre total de clients")
    offset: int = Field(description="Index du premier client de la page")
    limit: int = Field(description="Nombre de clients de la page")


class UserAccount(BaseModel):
    """Compte administré (jamais son mot de passe)."""

    model_config = ConfigDict(extra="ignore")

    subject: str = Field(description="Sujet (UUID) du compte")
    email: str = Field(description="Adresse e-mail du compte")
    is_active: bool = Field(description="Le compte est activé")
    is_verified: bool = Field(description="L'e-mail du compte est vérifié")
    roles: list[str] = Field(description="Rôles du compte")
    mfa_enabled: bool = Field(description="Le compte a un enrollment MFA activé")
    claims: dict[str, object] = Field(
        description="Claims du profil OIDC de l'utilisateur (nom → valeur, "
        "dont address le cas échéant ; vide si aucun profil)"
    )


class UserPage(BaseModel):
    """Page de comptes retournée par la liste paginée."""

    items: list[UserAccount] = Field(description="Comptes de la page")
    total: int = Field(description="Nombre total de comptes")
    offset: int = Field(description="Index du premier compte de la page")
    limit: int = Field(description="Nombre de comptes de la page")


class UserPatch(BaseModel):
    """Corps de mise à jour d'un compte (champs modifiables, inconnus rejetés)."""

    model_config = ConfigDict(extra="forbid")

    email: str | None = Field(default=None, description="Nouvelle adresse e-mail")
    is_active: bool | None = Field(default=None, description="Activation/désactivation du compte")
    password: str | None = Field(default=None, description="Nouveau mot de passe")
    roles: list[str] | None = Field(default=None, description="Nouveaux rôles")


class PasswordReset(BaseModel):
    """Corps de réinitialisation de mot de passe."""

    model_config = ConfigDict(extra="forbid")

    password: str = Field(description="Nouveau mot de passe")


class ConsentEntry(BaseModel):
    """Consentement listé pour un compte."""

    client_id: str = Field(description="Identifiant de l'application consentante")
    scopes: list[str] = Field(description="Scopes consentis")
    granted_at: str = Field(description="Horodatage ISO 8601 de l'accord")


class ConsentList(BaseModel):
    """Liste des consentements d'un compte (filtrés par client si demandé)."""

    items: list[ConsentEntry] = Field(description="Consentements du compte")


class OpenID20Identifier(BaseModel):
    """Association OpenID 2.0 (subject, identifier, realm, created_at)."""

    model_config = ConfigDict(extra="ignore")

    subject: str = Field(description="Sujet OpenID Connect (sub)")
    identifier: str = Field(description="Identifiant OpenID 2.0")
    realm: str = Field(description="openid.realm de l'OP OpenID 2.0 (vide si non imposé)")
    created_at: str = Field(description="Horodatage ISO 8601 de l'association")


class OpenID20IdentifierRequest(BaseModel):
    """Corps de liaison d'un identifiant OpenID 2.0 à un compte."""

    model_config = ConfigDict(extra="ignore")

    subject: str = Field(description="Sujet OpenID Connect (sub)")
    identifier: str = Field(description="Identifiant OpenID 2.0")
    realm: str = Field(
        default="", description="openid.realm de l'OP OpenID 2.0 (vide si non imposé)"
    )


class RotatedKey(BaseModel):
    """Clé de signature pivotée."""

    kid: str = Field(description="Identifiant de la clé (kid)")
    alg: str = Field(description="Algorithme de signature (ex. RS256)")


class SigningKeysRotateResponse(BaseModel):
    """Réponse de ``POST /signing-keys/rotate``."""

    rotated: list[RotatedKey] = Field(description="Clés de signature pivotées")


def json_request_body(schema: type[BaseModel]) -> dict[str, Any]:
    """Construit le fragment ``requestBody`` OpenAPI d'un corps JSON documenté.

    Le schéma est inliné (``model_json_schema``) plutôt que référencé : les
    routes administrées lisent le corps en ``Request`` brut (validation par le
    domaine, qui répond HTTP 400), donc FastAPI n'enregistre pas le modèle dans
    ``components/schemas`` et un ``$ref`` serait pendant.
    """
    return {
        "required": True,
        "content": {"application/json": {"schema": schema.model_json_schema()}},
    }
