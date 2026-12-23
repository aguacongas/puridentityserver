"""Port d'accès aux comptes de connexion (fastapi-users, issue #385)."""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.account import Account


class AccountRepository(Protocol):
    """Contrat d'accès aux comptes de connexion de l'identité.

    Le port couvre les opérations d'administration nécessaires au CRUD
    ``/users`` : listage, recherche par ``subject`` (UUID du compte),
    mise à jour (email, statut actif, mot de passe) et suppression. Le
    hachage des mots de passe, la ``PasswordPolicy`` et l'historique sont
    appliqués par l'adaptateur (fastapi-users) ; le port ne voit que des
    mots de passe en clair à l'entrée et jamais en sortie.
    """

    async def list(self) -> list[Account]:
        """Retourne tous les comptes de connexion."""
        ...

    async def find(self, subject: str) -> Account | None:
        """Retourne le compte identifié par ``subject``, ou ``None``.

        Un ``subject`` qui n'est pas un UUID valide est traité comme un
        compte inconnu (aucune fuite de distinction côté API).
        """
        ...

    async def update(
        self,
        account: Account,
        *,
        email: str | None = None,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> Account:
        """Applique les changements fournis et retourne le compte mis à jour.

        Lève ``EmailAlreadyUsedError`` si l'email appartient déjà à un autre
        compte, ``InvalidAccountEmailError`` si le format est invalide,
        ``InvalidAccountPasswordError`` si la ``PasswordPolicy`` (ou
        l'historique) refuse le mot de passe, ``AccountNotFoundError`` si le
        compte a disparu entre la lecture et l'écriture.
        """
        ...

    async def delete(self, account: Account) -> None:
        """Supprime le compte de connexion."""
        ...
