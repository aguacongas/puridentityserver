"""Entité du périmètre comptes de connexion (issue #385).

Le compte de connexion est distinct du profil OIDC (``UserClaims``) :
il porte l'identifiant, l'email et les drapeaux de connexion fastapi-users,
tandis que le profil porte les claims publics (rôles, attributs). Le lien
entre les deux est le ``subject`` (``str(user.id)``, UUID).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Account:
    """Compte de connexion d'un utilisateur (identité de connexion).

    ``subject`` est l'UUID du compte sous forme de chaîne — la même
    valeur que le claim ``sub`` des jetons émis à l'utilisateur.
    """

    subject: str
    email: str
    is_active: bool
    is_verified: bool


class AccountError(Exception):
    """Erreur métier d'administration des comptes (issue #385)."""

    def __init__(self, description: str) -> None:
        """Enregistre la description lisible de l'erreur."""
        super().__init__(description)
        self.description = description


class AccountNotFoundError(AccountError):
    """Le compte concerné n'existe plus (course entre lecture et écriture)."""


class EmailAlreadyUsedError(AccountError):
    """L'email demandé appartient déjà à un autre compte."""


class InvalidAccountEmailError(AccountError):
    """Le format de l'email demandé est invalide."""


class InvalidAccountPasswordError(AccountError):
    """Le mot de passe demandé viole la ``PasswordPolicy`` ou l'historique."""
