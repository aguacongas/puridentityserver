"""Tools MCP en miroir 1:1 des routes d'administration (issue #387).

Chaque tool traduit une commande en langage naturel vers l'appel HTTP
correspondant sur l'API d'administration — aucune logique métier ici :
validation, 409, 404 restent côté API, le résultat restitue le statut
HTTP et le corps tels quels pour que l'agent distingue « 401 jeton
invalide » de « 409 doublon ».
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Literal, TypeVar
from urllib.parse import quote

from pydantic import BaseModel

from puridentitymcp.client import AdminApiClient, ApiResponse
from puridentityserver.interfaces.schemas.admin_crud import (
    ApiResource,
    ClientRegistrationRequest,
    IdentityProviderRequest,
    IdentityResource,
    OpenID20IdentifierRequest,
    PasswordReset,
    UserPatch,
)

_ToolFn = TypeVar("_ToolFn", bound=Callable[..., Awaitable[ApiResponse]])

#: Noms des méthodes marquées ``@_tool``, dans l'ordre de définition.
_TOOL_NAMES: list[str] = []


def _tool(method: _ToolFn) -> _ToolFn:
    """Marque une méthode comme tool MCP (registre lu par ``build_server``).

    Args:
        method: Méthode asynchrone de ``AdminTools`` renvoyant une ``ApiResponse``.

    Returns:
        La méthode inchangée, enregistrée pour le montage.
    """
    _TOOL_NAMES.append(method.__name__)
    return method


def tool_names() -> tuple[str, ...]:
    """Noms des tools enregistrés, dans l'ordre de définition des méthodes.

    Returns:
        Les noms d'outils que ``build_server`` monte sur le serveur MCP.
    """
    return tuple(_TOOL_NAMES)


def _segment(value: str) -> str:
    """Échappe un segment de chemin URL (identifiant transmis par l'agent).

    Args:
        value: Identifiant brut (nom, code, client_id, sujet UUID).

    Returns:
        Le segment percent-encodé, sûr pour une concaténation de chemin.
    """
    return quote(value, safe="")


def _dump(model: BaseModel) -> dict[str, Any]:
    """Sérialise un schéma d'entrée pour le corps JSON (champs ``None`` omis).

    Args:
        model: Instance d'un schéma pydantic du module ``admin_crud``.

    Returns:
        Le dictionnaire du corps à transmettre.
    """
    return model.model_dump(exclude_none=True)


class AdminTools:
    """Les 37 tools miroir des routes d'administration, adossés au client HTTP."""

    def __init__(self, client: AdminApiClient) -> None:
        """Conserve le client HTTP partagé par tous les tools.

        Args:
            client: Client de l'API d'administration portant le jeton admin.
        """
        self._client = client

    async def _request(
        self,
        tool: str,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: object = None,
        data: dict[str, str] | None = None,
        files: dict[str, Any] | None = None,
    ) -> ApiResponse:
        """Appelle l'API via le client partagé (statut et corps restitués tels quels).

        Args:
            tool: Nom du tool appelant, tracé pour l'audit.
            method: Méthode HTTP.
            path: Chemin relatif à la base URL.
            params: Paramètres de query string.
            json_body: Corps JSON de la requête.
            data: Champs de formulaire multipart.
            files: Fichiers de formulaire multipart.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._client.request(
            method,
            path,
            tool=tool,
            params=params,
            json_body=json_body,
            data=data,
            files=files,
        )

    # ------------------------------------------------------------------
    # IdentityResources
    # ------------------------------------------------------------------

    @_tool
    async def list_identity_resources(self) -> ApiResponse:
        """Liste les IdentityResources de l'OP (claims exposés au userinfo)."""
        return await self._request("list_identity_resources", "GET", "identity-resources")

    @_tool
    async def create_identity_resource(self, resource: IdentityResource) -> ApiResponse:
        """Crée une IdentityResource (201 ; 400 corps invalide, 409 doublon).

        Args:
            resource: Entité à créer (nom, libellé, claims utilisateur, visibilité discovery).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "create_identity_resource", "POST", "identity-resources", json_body=_dump(resource)
        )

    @_tool
    async def get_identity_resource(self, name: str) -> ApiResponse:
        """Lit une IdentityResource par son nom (404 si absente).

        Args:
            name: Nom de l'IdentityResource.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "get_identity_resource", "GET", f"identity-resources/{_segment(name)}"
        )

    @_tool
    async def update_identity_resource(self, name: str, resource: IdentityResource) -> ApiResponse:
        """Remplace une IdentityResource entièrement (404 si absente, 400 si invalide).

        Args:
            name: Nom de l'IdentityResource à remplacer.
            resource: Nouvelle valeur complète de l'entité.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_identity_resource",
            "PUT",
            f"identity-resources/{_segment(name)}",
            json_body=_dump(resource),
        )

    @_tool
    async def delete_identity_resource(self, name: str) -> ApiResponse:
        """Supprime une IdentityResource (204 ; 404 si absente).

        Args:
            name: Nom de l'IdentityResource à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "delete_identity_resource", "DELETE", f"identity-resources/{_segment(name)}"
        )

    # ------------------------------------------------------------------
    # ApiResources
    # ------------------------------------------------------------------

    @_tool
    async def list_api_resources(self) -> ApiResponse:
        """Liste les ApiResources de l'OP (scopes d'API déclarés)."""
        return await self._request("list_api_resources", "GET", "api-resources")

    @_tool
    async def create_api_resource(self, resource: ApiResource) -> ApiResponse:
        """Crée une ApiResource (201 ; 400 corps invalide, 409 doublon).

        Args:
            resource: Entité à créer (nom, libellé, scopes, indicator).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "create_api_resource", "POST", "api-resources", json_body=_dump(resource)
        )

    @_tool
    async def get_api_resource(self, name: str) -> ApiResponse:
        """Lit une ApiResource par son nom (404 si absente).

        Args:
            name: Nom de l'ApiResource.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("get_api_resource", "GET", f"api-resources/{_segment(name)}")

    @_tool
    async def update_api_resource(self, name: str, resource: ApiResource) -> ApiResponse:
        """Remplace une ApiResource entièrement (404 si absente, 400 si invalide).

        Args:
            name: Nom de l'ApiResource à remplacer.
            resource: Nouvelle valeur complète de l'entité.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_api_resource",
            "PUT",
            f"api-resources/{_segment(name)}",
            json_body=_dump(resource),
        )

    @_tool
    async def delete_api_resource(self, name: str) -> ApiResponse:
        """Supprime une ApiResource (204 ; 404 si absente).

        Args:
            name: Nom de l'ApiResource à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "delete_api_resource", "DELETE", f"api-resources/{_segment(name)}"
        )

    # ------------------------------------------------------------------
    # Languages (seule route multipart de l'API)
    # ------------------------------------------------------------------

    @_tool
    async def list_languages(self) -> ApiResponse:
        """Liste les langues (bundled et administrées à chaud) avec leur couverture."""
        return await self._request("list_languages", "GET", "languages")

    @_tool
    async def create_language(self, code: str, content: str) -> ApiResponse:
        """Ajoute une langue à chaud depuis un catalogue .po (201 ; 400, 409).

        Args:
            code: Code de langue normalisé (ex. fr, en-US).
            content: Contenu complet du fichier .po (catalogue gettext).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "create_language",
            "POST",
            "languages",
            data={"code": code},
            files={"file": (f"{code}.po", content, "text/x-gettext-translation")},
        )

    @_tool
    async def get_language(self, code: str) -> ApiResponse:
        """Lit une langue administrée par son code (404 si absente).

        Args:
            code: Code de langue (ex. fr, en-US).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("get_language", "GET", f"languages/{_segment(code)}")

    @_tool
    async def update_language(self, code: str, content: str) -> ApiResponse:
        """Remplace le catalogue .po d'une langue (version incrémentée ; 400, 404, 409).

        Args:
            code: Code de langue à remplacer.
            content: Contenu complet du nouveau fichier .po.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_language",
            "PUT",
            f"languages/{_segment(code)}",
            files={"file": (f"{code}.po", content, "text/x-gettext-translation")},
        )

    @_tool
    async def delete_language(self, code: str) -> ApiResponse:
        """Supprime une langue administrée (204 ; 404 si absente, 409 si bundled).

        Args:
            code: Code de langue à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("delete_language", "DELETE", f"languages/{_segment(code)}")

    # ------------------------------------------------------------------
    # Clients OAuth/OIDC (RFC 7591)
    # ------------------------------------------------------------------

    @_tool
    async def list_clients(
        self, offset: int | None = None, limit: int | None = None
    ) -> ApiResponse:
        """Liste les clients enregistrés, paginés par client_id.

        Args:
            offset: Index du premier client (défaut 0).
            limit: Nombre de clients par page (défaut 50, maximum 100).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "list_clients",
            "GET",
            "clients",
            params={"offset": offset, "limit": limit},
        )

    @_tool
    async def create_client(self, metadata: ClientRegistrationRequest) -> ApiResponse:
        """Enregistre un client OAuth/OIDC (201 ; 400 métadonnées invalides, 409 doublon).

        Args:
            metadata: Métadonnées RFC 7591 (grant_types, redirect_uris, scope, type…).

        Returns:
            La réponse de l'API avec son statut HTTP — le ``client_secret`` n'est
            affiché qu'à cette étape (rotation ensuite).
        """
        return await self._request("create_client", "POST", "clients", json_body=_dump(metadata))

    @_tool
    async def get_client(self, client_id: str) -> ApiResponse:
        """Lit un client par son identifiant (404 si absent ; secret jamais renvoyé).

        Args:
            client_id: Identifiant du client.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("get_client", "GET", f"clients/{_segment(client_id)}")

    @_tool
    async def update_client(
        self, client_id: str, metadata: ClientRegistrationRequest
    ) -> ApiResponse:
        """Remplace les métadonnées d'un client (404 si absent, 400 si invalides).

        Args:
            client_id: Identifiant du client à remplacer.
            metadata: Nouvelles métadonnées complètes ; ``client_secret`` présent =
                rotation du secret (minimum 8 caractères).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_client",
            "PUT",
            f"clients/{_segment(client_id)}",
            json_body=_dump(metadata),
        )

    @_tool
    async def delete_client(self, client_id: str) -> ApiResponse:
        """Supprime un client (204 ; 404 si absent) et invalide ses jetons.

        Args:
            client_id: Identifiant du client à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("delete_client", "DELETE", f"clients/{_segment(client_id)}")

    # ------------------------------------------------------------------
    # Comptes utilisateurs, MFA et consentements
    # ------------------------------------------------------------------

    @_tool
    async def list_users(self, offset: int | None = None, limit: int | None = None) -> ApiResponse:
        """Liste les comptes administrés, paginés par e-mail puis sujet.

        Args:
            offset: Index du premier compte (défaut 0).
            limit: Nombre de comptes par page (défaut 50, maximum 100).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "list_users", "GET", "users", params={"offset": offset, "limit": limit}
        )

    @_tool
    async def get_user(self, subject: str) -> ApiResponse:
        """Lit un compte par son sujet UUID (404 si absent ; mot de passe jamais renvoyé).

        Args:
            subject: Sujet UUID du compte.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("get_user", "GET", f"users/{_segment(subject)}")

    @_tool
    async def update_user(self, subject: str, patch: UserPatch) -> ApiResponse:
        """Modifie un compte (champs partiels ; 404, 400 corps invalide, 409 doublon).

        Args:
            subject: Sujet UUID du compte.
            patch: Champs à modifier (e-mail, activation, mot de passe, rôles) ;
                seuls les champs fournis sont appliqués, inconnus rejetés.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_user", "PUT", f"users/{_segment(subject)}", json_body=_dump(patch)
        )

    @_tool
    async def delete_user(self, subject: str) -> ApiResponse:
        """Supprime un compte (204 ; 404 si absent) avec profil, consentements et MFA.

        Args:
            subject: Sujet UUID du compte à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("delete_user", "DELETE", f"users/{_segment(subject)}")

    @_tool
    async def reset_user_password(self, subject: str, password: str) -> ApiResponse:
        """Réinitialise le mot de passe d'un compte (204 ; 400 politique, 404).

        Args:
            subject: Sujet UUID du compte.
            password: Nouveau mot de passe, conforme à la politique du serveur.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "reset_user_password",
            "POST",
            f"users/{_segment(subject)}/password",
            json_body=_dump(PasswordReset(password=password)),
        )

    @_tool
    async def reset_user_mfa(self, subject: str) -> ApiResponse:
        """Réinitialise le MFA d'un compte (204 ; 400 si MFA désactivé, 404).

        Args:
            subject: Sujet UUID du compte.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request("reset_user_mfa", "POST", f"users/{_segment(subject)}/mfa/reset")

    @_tool
    async def list_user_consents(self, subject: str, client_id: str | None = None) -> ApiResponse:
        """Liste les consentements d'un compte (filtrables par client).

        Args:
            subject: Sujet UUID du compte.
            client_id: Ne garder que les consentements de ce client (tous si omis).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "list_user_consents",
            "GET",
            f"users/{_segment(subject)}/consents",
            params={"client_id": client_id},
        )

    @_tool
    async def delete_user_consents(self, subject: str, client_id: str | None = None) -> ApiResponse:
        """Révoque les consentements d'un compte (204 ; tous si ``client_id`` omis).

        Args:
            subject: Sujet UUID du compte.
            client_id: Ne révoquer que les consentements de ce client (tous si omis).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "delete_user_consents",
            "DELETE",
            f"users/{_segment(subject)}/consents",
            params={"client_id": client_id},
        )

    # ------------------------------------------------------------------
    # Providers d'identité externes
    # ------------------------------------------------------------------

    @_tool
    async def list_identity_providers(self) -> ApiResponse:
        """Liste les providers d'identité externes (oidc, oauth2, saml)."""
        return await self._request("list_identity_providers", "GET", "identity-providers")

    @_tool
    async def create_identity_provider(self, provider: IdentityProviderRequest) -> ApiResponse:
        """Ajoute un provider d'identité externe (201 ; 400, 409).

        Args:
            provider: Configuration du provider (type, issuer, client, scopes, SAML…).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "create_identity_provider",
            "POST",
            "identity-providers",
            json_body=_dump(provider),
        )

    @_tool
    async def get_identity_provider(self, name: str) -> ApiResponse:
        """Lit un provider par son nom (404 si absent ; secret jamais renvoyé).

        Args:
            name: Nom du provider.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "get_identity_provider", "GET", f"identity-providers/{_segment(name)}"
        )

    @_tool
    async def update_identity_provider(
        self, name: str, provider: IdentityProviderRequest
    ) -> ApiResponse:
        """Remplace un provider d'identité (404, 400 ; ``client_secret`` vide = conservé).

        Args:
            name: Nom du provider à remplacer.
            provider: Nouvelle configuration complète.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "update_identity_provider",
            "PUT",
            f"identity-providers/{_segment(name)}",
            json_body=_dump(provider),
        )

    @_tool
    async def delete_identity_provider(self, name: str) -> ApiResponse:
        """Supprime un provider et ses liens d'identités en cascade (204 ; 404).

        Args:
            name: Nom du provider à supprimer.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "delete_identity_provider", "DELETE", f"identity-providers/{_segment(name)}"
        )

    # ------------------------------------------------------------------
    # Migration OpenID 2.0 (montée seulement si la feature est active)
    # ------------------------------------------------------------------

    @_tool
    async def list_openid20_identifiers(self) -> ApiResponse:
        """Liste les identifiants OpenID 2.0 migrés (404 si migration désactivée)."""
        return await self._request("list_openid20_identifiers", "GET", "openid20-identifiers")

    @_tool
    async def create_openid20_identifier(
        self, identifier: OpenID20IdentifierRequest
    ) -> ApiResponse:
        """Lie un ancien identifiant OpenID 2.0 à un sujet (201 ; 400, 409).

        Args:
            identifier: Sujet, identifiant d'origine et realm éventuel.

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "create_openid20_identifier",
            "POST",
            "openid20-identifiers",
            json_body=_dump(identifier),
        )

    # ------------------------------------------------------------------
    # Clés de signature et événements SSF
    # ------------------------------------------------------------------

    @_tool
    async def rotate_signing_keys(self) -> ApiResponse:
        """Exécute une rotation à la demande des clés de signature de l'OP.

        Returns:
            La réponse de l'API avec la liste des clés ``(kid, alg)`` émises.
        """
        return await self._request("rotate_signing_keys", "POST", "signing-keys/rotate")

    @_tool
    async def trigger_ssf_event(
        self,
        event: Literal["session-revoked", "credential-change"],
        sub: str,
        reason: str,
    ) -> ApiResponse:
        """Déclenche un événement CAEP vers les streams Shared Signals (400 si inconnu).

        Args:
            event: Type d'événement : ``session-revoked`` (révocation de session)
                ou ``credential-change`` (exécute aussi une rotation réelle des clés).
            sub: Sujet cible de l'événement.
            reason: Raison administrateur portée par le SET (requis par la spec).

        Returns:
            La réponse de l'API avec son statut HTTP.
        """
        return await self._request(
            "trigger_ssf_event",
            "POST",
            "admin/ssf/events",
            json_body={"event": event, "sub": sub, "reason": reason},
        )
