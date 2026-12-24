"""Adaptateur FastAPI Users en mémoire — comptes de connexion sans driver SQL.

Alternative au ``SQLAlchemyUserDatabase`` lorsque
``Settings.identity_storage_type = "memory"`` (défaut) : les comptes vivent
dans un dict éphémère du processus, aucun moteur ni connexion n'est créé et
le serveur démarre sans l'extra ``sql`` (``aiosqlite``).

La sémantique reproduit celle de l'adaptateur SQL de ``fastapi-users`` :

- ``get_by_email`` est insensible à la casse (équivalent de ``func.lower``) ;
- ``create`` reçoit un dict et assigne un ``id`` UUID (le ``default=uuid4``
  de la colonne SQLAlchemy ne s'applique qu'à l'insertion) ;
- les ``default`` de colonnes sont appliqués comme l'insertion SQL, y
  compris les callables enveloppés par SQLAlchemy en fonctions à contexte
  (``lambda ctx: fn()``) ;
- ``get_by_oauth_account`` lève ``NotImplementedError``, comme l'adaptateur
  SQL sans table OAuth (aucun fournisseur OAuth n'est configuré).
"""

from __future__ import annotations

import inspect
import uuid
from collections.abc import Callable
from typing import Any, cast

from fastapi_users.db import BaseUserDatabase

from puridentityserver.identity.user import User


def _apply_column_default(default: object) -> object:
    """Calcule la valeur par défaut d'une colonne comme l'insertion SQL.

    SQLAlchemy enveloppe les callables de ``default`` en fonctions à
    contexte (``lambda ctx: fn()``) — enveloppe ``__wrapped__`` que
    ``inspect.signature`` suit par défaut : la signature réelle décide de
    l'appel, un contexte ``None`` convenant puisqu'une valeur par défaut
    de domaine n'en dépend jamais. Un callable sans paramètre est appelé
    nu.
    """
    if not callable(default):
        return default
    if not inspect.signature(default, follow_wrapped=False).parameters:
        return cast("Callable[[], object]", default)()
    return cast("Callable[[object], object]", default)(None)


class InMemoryUserDatabase(BaseUserDatabase[User, uuid.UUID]):
    """Comptes utilisateurs d'un processus, stockés dans un dict par identifiant."""

    def __init__(self) -> None:
        """Initialise le conteneur vide (aucune connexion, aucun schéma)."""
        self._users: dict[uuid.UUID, User] = {}

    async def get(self, user_id: uuid.UUID) -> User | None:
        """Retourne le compte portant ``user_id``, ou ``None``."""
        return self._users.get(user_id)

    async def get_by_email(self, email: str) -> User | None:
        """Retourne le compte dont l'email correspond (insensible à la casse)."""
        target = email.lower()
        for user in self._users.values():
            if user.email.lower() == target:
                return user
        return None

    async def get_by_oauth_account(self, oauth: str, account_id: str) -> User | None:
        """Refuse la recherche par compte OAuth : aucune table OAuth n'existe."""
        raise NotImplementedError()

    def all(self) -> list[User]:
        """Retourne tous les comptes du dict (listage administratif, issue #385)."""
        return list(self._users.values())

    async def create(self, create_dict: dict[str, Any]) -> User:
        """Crée un compte : dict fourni, puis défauts de colonnes (insertion SQL).

        Sans cette étape, ``is_active``/``is_superuser``/``is_verified``
        resteraient ``None`` : ces valeurs sont posées par les ``default`` des
        colonnes au moment de l'insertion, jamais par ``fastapi-users``.
        """
        user = User()
        for key, value in create_dict.items():
            setattr(user, key, value)
        user.id = uuid.uuid4()
        for column in User.__table__.columns:
            default = column.default
            if default is None or getattr(user, column.key, None) is not None:
                continue
            setattr(user, column.key, _apply_column_default(default.arg))
        self._users[user.id] = user
        return user

    async def update(self, user: User, update_dict: dict[str, Any]) -> User:
        """Applique ``update_dict`` au compte (déjà indexé, même ``id``)."""
        for key, value in update_dict.items():
            setattr(user, key, value)
        return user

    async def delete(self, user: User) -> None:
        """Retire le compte du dict (aucun effet si déjà absent)."""
        self._users.pop(user.id, None)
