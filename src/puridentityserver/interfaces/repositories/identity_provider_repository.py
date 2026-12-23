"""Ports de persistance des providers externes et identités liées (issue #391).

Trois contrats complémentaires, même pattern que les autres repositories :

- ``IdentityProviderRepository`` : configurations administrables ;
- ``ExternalIdentityRepository`` : liens ``(provider, sub)`` -> compte local ;
- ``ExternalLoginTransactionRepository`` : états éphémères des flux en cours
  (consommés au callback — usage unique du `state`).
"""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.identity_provider import (
    ExternalIdentity,
    ExternalLoginTransaction,
    IdentityProvider,
)


class IdentityProviderRepository(Protocol):
    """Contrat de stockage des configurations de providers externes."""

    async def save(self, provider: IdentityProvider) -> None:
        """Enregistre le provider (insertion ou remplacement par ``name``)."""
        ...

    async def find_by_name(self, name: str) -> IdentityProvider | None:
        """Retourne le provider identifié par ``name``, ou ``None``."""
        ...

    async def find_all(self) -> list[IdentityProvider]:
        """Retourne tous les providers enregistrés."""
        ...

    async def delete(self, name: str) -> None:
        """Supprime le provider identifié par ``name`` (idempotent)."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (crée le schéma si nécessaire)."""
        ...

    async def close(self) -> None:
        """Libère les ressources du repository (connexions, moteur…)."""
        ...


class ExternalIdentityRepository(Protocol):
    """Contrat de stockage des liens ``(provider, sub)`` vers les comptes locaux."""

    async def save(self, identity: ExternalIdentity) -> None:
        """Enregistre le lien (insertion ou remplacement par ``(provider, sub)``)."""
        ...

    async def find_by_provider_sub(self, provider: str, sub: str) -> ExternalIdentity | None:
        """Retourne le lien ``(provider, sub)``, ou ``None``."""
        ...

    async def delete_by_provider(self, provider: str) -> None:
        """Supprime tous les liens d'un provider (suppression de configuration)."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (crée le schéma si nécessaire)."""
        ...

    async def close(self) -> None:
        """Libère les ressources du repository (connexions, moteur…)."""
        ...


class ExternalLoginTransactionRepository(Protocol):
    """Contrat de stockage des transactions de connexion externe en cours."""

    async def save(self, transaction: ExternalLoginTransaction) -> None:
        """Enregistre la transaction identifiée par son ``state``."""
        ...

    async def find_by_state(self, state: str) -> ExternalLoginTransaction | None:
        """Retourne la transaction de ``state``, ou ``None``."""
        ...

    async def delete(self, state: str) -> None:
        """Supprime la transaction (consommation à usage unique, idempotent)."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (crée le schéma si nécessaire)."""
        ...

    async def close(self) -> None:
        """Libère les ressources du repository (connexions, moteur…)."""
        ...
