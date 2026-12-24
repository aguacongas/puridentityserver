"""Entités des providers d'identité externes et des identités liées (issue #391).

Un ``IdentityProvider`` est une configuration administrable à chaud : le
secret client n'existe qu'en forme chiffrée (``client_secret_ciphertext``,
sceau RSA du store — jamais en clair). Une ``ExternalIdentity`` lie un
``(provider, sub)`` externe à un compte local ; une
``ExternalLoginTransaction`` porte l'état éphémère d'un flux de connexion
(`state` à usage unique, PKCE, `nonce`, URL de retour) entre le départ
et le callback.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Types de providers connus : OIDC (#391), OAuth2 userinfo (#392, sans
#: `id_token` — la confiance repose sur le transport HTTPS vers les
#: endpoints configurés du provider) et SAML 2.0 (#393, assertions
#: signées XMLDSig vérifiées contre le certificat de l'IdP).
OIDC_PROVIDER_TYPE = "oidc"
OAUTH2_PROVIDER_TYPE = "oauth2"
SAML_PROVIDER_TYPE = "saml"


@dataclass(frozen=True, slots=True)
class IdentityProvider:
    """Provider d'identité externe administrable (OIDC ou OAuth2 userinfo).

    Type OIDC (#391) : ``issuer`` est l'identifiant du provider (URL de
    discovery par défaut : ``{issuer}/.well-known/openid-configuration``) ;
    ``scopes`` inclut toujours ``openid`` ; ``requested_claims`` sont les
    claims essentiels demandés via le paramètre ``claims``.
    Type OAuth2 (#392) : pas de discovery ni d'`id_token` — les endpoints
    ``authorization_endpoint``/``token_endpoint``/``userinfo_endpoint``
    sont configurés explicitement (HTTPS exigé hors boucle locale) et
    l'identité vient uniquement des claims ``userinfo``.
    Type SAML (#393) : ni discovery OIDC ni secret client — l'IdP est
    décrit par ``saml_entity_id``/``saml_sso_url``/
    ``saml_certificate_pem`` explicites, ou par ``metadata_url``
    relue à chaque flux (renouvellement de certificat sans panne) ;
    l'identité (`NameID` + attributs) vient de l'assertion signée.
    ``button_label``/``button_icon`` (SVG inline validé) alimentent le
    bouton de la page de login ; un provider désactivé disparaît de la
    page et ses callbacks sont refusés.
    """

    name: str
    provider_type: str = OIDC_PROVIDER_TYPE
    issuer: str = ""
    discovery_url: str = ""
    client_id: str = ""
    client_secret_ciphertext: str = ""
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    requested_claims: tuple[str, ...] = ()
    enabled: bool = True
    button_label: str = ""
    button_icon: str = ""
    #: Endpoints explicites d'un provider `oauth2` (ignorés en OIDC, où ils
    #: viennent du document de découverte).
    authorization_endpoint: str = ""
    token_endpoint: str = ""
    userinfo_endpoint: str = ""
    #: Description SAML explicite de l'IdP (issue #393, ignoree hors SAML).
    saml_entity_id: str = ""
    saml_sso_url: str = ""
    saml_certificate_pem: str = ""
    #: URL des métadonnées IdP SAML relue à chaque flux (prioritaire si
    #: renseignee : entityID, SSO et certificat en viennent).
    metadata_url: str = ""


@dataclass(frozen=True, slots=True)
class ExternalIdentity:
    """Lien ``(provider, sub)`` externe vers un compte local (issue #391).

    ``user_id`` est l'identifiant UUID du compte local (texte, pour ne pas
    coupler ce domaine au modèle SQLAlchemy ``User``).
    """

    provider: str
    sub: str
    user_id: str
    created_at: str = ""


@dataclass(frozen=True, slots=True)
class ExternalLoginTransaction:
    """État éphémère d'un flux de connexion externe en cours.

    Consommée (supprimée) au premier callback présentant le même `state`
    lié au cookie du navigateur — rejeu impossible. ``expires_at`` est un
    timestamp Unix (secondes) ; le `code_verifier` PKCE ne quitte jamais
    le serveur.
    """

    state: str
    provider: str
    code_verifier: str
    nonce: str
    next_url: str = "/"
    expires_at: int = 0
