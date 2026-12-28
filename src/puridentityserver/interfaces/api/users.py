"""Routes FastAPI d'administration des comptes utilisateurs (issue #385).

Expose ``GET /users`` (liste paginée) et, sur ``/users/{subject}``,
la lecture (``GET``), la mise à jour (``PUT``) et la suppression
(``DELETE``) ; puis ``POST /users/{subject}/password`` (réinitialisation
de mot de passe), ``POST /users/{subject}/mfa/reset`` (révocation de
l'enrollment MFA) et ``GET``/``DELETE /users/{subject}/consents``
(listing — filtrable par ``client_id`` — et révocation des
consentements). Monté sur le serveur
d'administration, chaque route exige le JWT portant le claim
administrateur configuré.
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Path, Query, Request
from fastapi.responses import Response

from puridentityserver.application.claim_authorizer import BearerClaimAuthorizer
from puridentityserver.application.pagination import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
from puridentityserver.application.user_admin import (
    ConsentEntry,
    UserAccount,
    UserAdminError,
    UserAdminUseCase,
)
from puridentityserver.interfaces.api.security import authorization_dependencies
from puridentityserver.interfaces.schemas.admin_crud import (
    ConsentList,
    OAuthError,
    PasswordReset,
    UserPage,
    UserPatch,
    json_request_body,
)
from puridentityserver.interfaces.schemas.admin_crud import (
    UserAccount as UserAccountSchema,
)

_JSON_MEDIA_TYPE = "application/json"

_SubjectPath = Annotated[str, Path(description="UUID du compte")]


def users_router(
    usecase: UserAdminUseCase,
    *,
    authorizer: BearerClaimAuthorizer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI de la gestion des comptes (issue #385).

    Si ``authorizer`` est fourni, chaque route exige un JWT portant le
    claim administrateur configuré (401 sinon). L'enregistrement est
    découpé en trois groupes de routes pour garder des fonctions simples.
    """
    router = APIRouter(tags=["users"], dependencies=authorization_dependencies(authorizer))
    _register_account_routes(router, usecase)
    _register_security_routes(router, usecase)
    _register_consent_routes(router, usecase)
    return router


def _register_account_routes(router: APIRouter, usecase: UserAdminUseCase) -> None:
    """Enregistre la liste, la lecture et la mise à jour des comptes."""

    @router.get(
        "/users",
        summary="Liste les comptes",
        response_model=None,
        responses={200: {"description": "Page de comptes", "model": UserPage}},
    )
    async def list_users(
        offset: Annotated[int, Query(ge=0, description="Index du premier compte retourné")] = 0,
        limit: Annotated[
            int,
            Query(ge=1, le=MAX_PAGE_SIZE, description="Nombre de comptes par page"),
        ] = DEFAULT_PAGE_SIZE,
    ) -> Response:
        """Retourne une page de comptes (tri par email puis ``subject``)."""
        page = await usecase.list(offset=offset, limit=limit)
        return _json_response(
            {
                "items": [_user_json(item) for item in page.items],
                "total": page.total,
                "offset": page.offset,
                "limit": page.limit,
            }
        )

    @router.get(
        "/users/{subject}",
        summary="Lit un compte",
        response_model=None,
        responses={
            200: {"description": "Compte lu", "model": UserAccountSchema},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def read_user(subject: _SubjectPath) -> Response:
        """Relit un compte : email, statuts, rôles et état MFA (jamais le mot de passe)."""
        result = await usecase.read(subject)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return _json_response(_user_json(result))

    @router.put(
        "/users/{subject}",
        summary="Met à jour un compte",
        response_model=None,
        responses={
            200: {"description": "Compte mis à jour", "model": UserAccountSchema},
            400: {"description": "Corps ou champ invalide", "model": OAuthError},
            404: {"description": "Inconnu", "model": OAuthError},
            409: {"description": "Email déjà utilisé", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(UserPatch)},
    )
    async def update_user(subject: _SubjectPath, request: Request) -> Response:
        """Met à jour ``email``, ``is_active``, ``password`` et/ou ``roles``."""
        payload = await _json_body(request)
        if isinstance(payload, UserAdminError):
            return _error_response(payload)
        result = await usecase.update(subject, payload)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return _json_response(_user_json(result))


def _register_security_routes(router: APIRouter, usecase: UserAdminUseCase) -> None:
    """Enregistre la suppression, le reset de mot de passe et le reset MFA."""

    @router.delete(
        "/users/{subject}",
        summary="Supprime un compte",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Supprimé"},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def delete_user(subject: _SubjectPath) -> Response:
        """Supprime le compte, son profil, ses consentements, jetons et MFA."""
        result = await usecase.delete(subject)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return Response(status_code=204)

    @router.post(
        "/users/{subject}/password",
        summary="Réinitialise le mot de passe",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Mot de passe appliqué"},
            400: {"description": "Mot de passe invalide", "model": OAuthError},
            404: {"description": "Inconnu", "model": OAuthError},
        },
        openapi_extra={"requestBody": json_request_body(PasswordReset)},
    )
    async def reset_password(subject: _SubjectPath, request: Request) -> Response:
        """Applique un mot de passe fourni par l'opérateur (politique + historique)."""
        payload = await _json_body(request)
        if isinstance(payload, UserAdminError):
            return _error_response(payload)
        result = await usecase.set_password(subject, payload)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return Response(status_code=204)

    @router.post(
        "/users/{subject}/mfa/reset",
        summary="Révoque l'enrollment MFA",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Enrollment révoqué"},
            400: {"description": "Fonction MFA désactivée", "model": OAuthError},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def reset_mfa(subject: _SubjectPath) -> Response:
        """Révoque le TOTP et les codes de secours du compte (perte de facteur)."""
        result = await usecase.reset_mfa(subject)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return Response(status_code=204)


def _register_consent_routes(router: APIRouter, usecase: UserAdminUseCase) -> None:
    """Enregistre le listing et la révocation des consentements."""

    @router.get(
        "/users/{subject}/consents",
        summary="Liste les consentements",
        response_model=None,
        responses={
            200: {"description": "Consentements du compte", "model": ConsentList},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def list_consents(
        subject: _SubjectPath,
        client_id: Annotated[
            str | None,
            Query(description="Filtre sur une application (vide si sans accord)"),
        ] = None,
    ) -> Response:
        """Liste les consentements accordés par le compte (client, scopes, date)."""
        result = await usecase.list_consents(subject, client_id)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return _json_response({"items": [_consent_json(item) for item in result]})

    @router.delete(
        "/users/{subject}/consents",
        summary="Révoque les consentements",
        status_code=204,
        response_model=None,
        responses={
            204: {"description": "Révoqué"},
            404: {"description": "Inconnu", "model": OAuthError},
        },
    )
    async def revoke_consents(
        subject: _SubjectPath,
        client_id: Annotated[
            str | None,
            Query(description="Révoque l'application seule (toutes si omis)"),
        ] = None,
    ) -> Response:
        """Révoque les consentements du compte (« oublier ce site » à distance)."""
        result = await usecase.revoke_consents(subject, client_id)
        if isinstance(result, UserAdminError):
            return _error_response(result)
        return Response(status_code=204)


async def _json_body(request: Request) -> dict[str, object] | UserAdminError:
    """Décode le corps JSON de la requête (objet) ou retourne une erreur 400."""
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return UserAdminError("invalid_request", "Corps JSON invalide", 400)
    if not isinstance(payload, dict):
        return UserAdminError("invalid_request", "Objet JSON attendu", 400)
    return payload


def _user_json(account: UserAccount) -> dict[str, object]:
    """Sérialise un compte administré et son profil (jamais de secret)."""
    return {
        "subject": account.subject,
        "email": account.email,
        "is_active": account.is_active,
        "is_verified": account.is_verified,
        "roles": list(account.roles),
        "mfa_enabled": account.mfa_enabled,
        "claims": dict(account.claims),
    }


def _consent_json(entry: ConsentEntry) -> dict[str, object]:
    """Sérialise un consentement listé."""
    return {
        "client_id": entry.client_id,
        "scopes": list(entry.scopes),
        "granted_at": entry.granted_at.isoformat(),
    }


def _json_response(payload: dict[str, object]) -> Response:
    """Répond ``payload`` en JSON compact."""
    return Response(
        content=json.dumps(payload, separators=(",", ":")),
        media_type=_JSON_MEDIA_TYPE,
    )


def _error_response(error: UserAdminError) -> Response:
    """Sérialise une erreur au format JSON OAuth (RFC 6749 §5.2)."""
    return Response(
        content=json.dumps(
            {"error": error.error, "error_description": error.error_description},
            separators=(",", ":"),
        ),
        media_type=_JSON_MEDIA_TYPE,
        status_code=error.status_code,
    )
