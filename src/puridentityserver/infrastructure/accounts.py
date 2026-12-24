"""Adaptateur du port ``AccountRepository`` sur fastapi-users (issue #385).

Traduit les opérations d'administration des comptes en appels
``UserManager`` (hachage, ``PasswordPolicy``, historique, unicité de
l'email) et projette le modèle ``User`` sur l'entité domaine ``Account``.
Les exceptions fastapi-users / pydantic sont rejetées sous forme des
erreurs métier du domaine ``account`` — le usecase décide ensuite du
code HTTP.
"""

from __future__ import annotations

import uuid

from fastapi_users import exceptions
from fastapi_users.schemas import BaseUserUpdate
from pydantic import ValidationError

from puridentityserver.domain.account import (
    Account,
    AccountNotFoundError,
    EmailAlreadyUsedError,
    InvalidAccountEmailError,
    InvalidAccountPasswordError,
)
from puridentityserver.identity.config import UserManager, list_identity_users, user_manager
from puridentityserver.identity.user import User


class IdentityAccountRepository:
    """Implémentation du port ``AccountRepository`` sur le backend identité.

    Le backend (``memory`` ou ``sql``) est celui configuré par
    ``Settings.identity_storage_type`` et initialisé par ``apply_schema``
    dans le lifespan du serveur concerné.
    """

    async def list(self) -> list[Account]:
        """Retourne tous les comptes de connexion, projetés sur ``Account``."""
        return [_to_account(user) for user in await list_identity_users()]

    async def find(self, subject: str) -> Account | None:
        """Retourne le compte ``subject`` (UUID), ou ``None`` si absent/invalide."""
        user = await self._get(subject)
        return _to_account(user) if user is not None else None

    async def update(
        self,
        account: Account,
        *,
        email: str | None = None,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> Account:
        """Applique les changements demandés au compte (voir le port).

        Ordre choisi : le mot de passe est **validé d'abord** (sans
        écriture) pour qu'une politique violée ne laisse aucun changement
        partiel, puis email/statut sont écrits, puis le mot de passe est
        effectivement appliqué (seconde validation sans effet, l'état n'a
        pas bougé entre les deux).
        """
        async with user_manager() as manager:
            user = await _get_user(manager, account.subject)
            if user is None:
                raise AccountNotFoundError(account.subject)
            if password is not None:
                await _check_password(manager, user, password)
            updated = await _apply_account_changes(manager, user, email, is_active)
            if password is not None:
                try:
                    updated = await manager.set_password(updated, password)
                except exceptions.InvalidPasswordException as exc:  # pragma: no cover
                    raise InvalidAccountPasswordError(str(exc)) from None
            return _to_account(updated)

    async def delete(self, account: Account) -> None:
        """Supprime le compte de connexion (fastapi-users ``delete``)."""
        async with user_manager() as manager:
            user = await _get_user(manager, account.subject)
            if user is None:
                raise AccountNotFoundError(account.subject)
            await manager.delete(user)

    async def _get(self, subject: str) -> User | None:
        """Charge le compte ``subject`` avec un manager éphémère (voir le port)."""
        async with user_manager() as manager:
            return await _get_user(manager, subject)


async def _check_password(manager: UserManager, user: User, password: str) -> None:
    """Valide le mot de passe sans écriture (politique + historique)."""
    try:
        await manager.validate_password(password, user)
    except exceptions.InvalidPasswordException as exc:
        raise InvalidAccountPasswordError(str(exc)) from None


async def _apply_account_changes(
    manager: UserManager, user: User, email: str | None, is_active: bool | None
) -> User:
    """Écrit email / ``is_active`` via fastapi-users (unicité email incluse)."""
    changes: dict[str, object] = {}
    if email is not None:
        changes["email"] = email
    if is_active is not None:
        changes["is_active"] = is_active
    if not changes:
        return user
    try:
        update = BaseUserUpdate.model_validate(changes)
    except ValidationError:
        raise InvalidAccountEmailError("Format d'email invalide") from None
    try:
        return await manager.update(update, user)
    except exceptions.UserAlreadyExists:
        raise EmailAlreadyUsedError(str(email)) from None


async def _get_user(manager: UserManager, subject: str) -> User | None:
    """Charge le compte par son ``subject`` UUID, ou ``None``."""
    try:
        user_id = uuid.UUID(subject)
    except ValueError:
        return None
    try:
        return await manager.get(user_id)
    except exceptions.UserNotExists:
        return None


def _to_account(user: User) -> Account:
    """Projette le modèle fastapi-users sur l'entité domaine ``Account``."""
    return Account(
        subject=str(user.id),
        email=user.email,
        is_active=bool(user.is_active),
        is_verified=bool(user.is_verified),
    )
