"""Port de persistance des credentials MFA (authentification forte, issue #286)."""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.mfa import MfaCredential


class MfaRepository(Protocol):
    """Contrat de stockage de l'enrollment MFA, clé par identifiant utilisateur.

    Le port ne voit que des secrets **déjà chiffrés** : le chiffrement au
    repos est porté par l'appelant (``SecretCipher``), la persistance
    conserve des jetons opaques.
    """

    async def initialise(self) -> None:
        """Ouvre le stockage (création de la table SQL le cas échéant)."""
        ...

    async def close(self) -> None:
        """Ferme le stockage."""
        ...

    async def get(self, user_id: str) -> MfaCredential | None:
        """Retourne le credential de ``user_id``, ou ``None`` s'il est inconnu."""
        ...

    async def save(self, credential: MfaCredential) -> None:
        """Insère ou remplace le credential (clé ``user_id``)."""
        ...

    async def delete(self, user_id: str) -> None:
        """Révoque l'enrollment de ``user_id`` (idempotent si absent, issue #385)."""
        ...
