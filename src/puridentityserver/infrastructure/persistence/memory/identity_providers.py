"""Repositories provider externe en mémoire — implémentation monoprocess.

Providers, identités liées et transactions éphémères vivent dans des
dictionnaires partageant un verrou async par repository (fidélité au
contrat async, comme les autres repositories mémoire). Aucune survie au
redémarrage : tests et développement local uniquement.
"""

from __future__ import annotations

import asyncio

from puridentityserver.domain.identity_provider import (
    ExternalIdentity,
    ExternalLoginTransaction,
    IdentityProvider,
)


class InMemoryIdentityProviderRepository:
    """Maintient les configurations de providers dans un dictionnaire."""

    def __init__(self) -> None:
        """Initialise le magasin vide et son verrou d'accès."""
        self._providers: dict[str, IdentityProvider] = {}
        self._lock = asyncio.Lock()

    async def save(self, provider: IdentityProvider) -> None:
        """Enregistre le provider (insertion ou remplacement par ``name``)."""
        async with self._lock:
            self._providers[provider.name] = provider

    async def find_by_name(self, name: str) -> IdentityProvider | None:
        """Retourne le provider identifié par ``name``, ou ``None``."""
        async with self._lock:
            return self._providers.get(name)

    async def find_all(self) -> list[IdentityProvider]:
        """Retourne tous les providers, dans l'ordre d'insertion."""
        async with self._lock:
            return list(self._providers.values())

    async def delete(self, name: str) -> None:
        """Supprime le provider identifié par ``name`` (idempotent)."""
        async with self._lock:
            self._providers.pop(name, None)

    async def initialise(self) -> None:
        """Rien à préparer : le magasin existe dès la construction."""

    async def close(self) -> None:
        """Rien à libérer."""


class InMemoryExternalIdentityRepository:
    """Maintient les liens ``(provider, sub)`` dans un dictionnaire."""

    def __init__(self) -> None:
        """Initialise le magasin vide et son verrou d'accès."""
        self._identities: dict[tuple[str, str], ExternalIdentity] = {}
        self._lock = asyncio.Lock()

    async def save(self, identity: ExternalIdentity) -> None:
        """Enregistre le lien (insertion ou remplacement par ``(provider, sub)``)."""
        async with self._lock:
            self._identities[identity.provider, identity.sub] = identity

    async def find_by_provider_sub(self, provider: str, sub: str) -> ExternalIdentity | None:
        """Retourne le lien ``(provider, sub)``, ou ``None``."""
        async with self._lock:
            return self._identities.get((provider, sub))

    async def delete_by_provider(self, provider: str) -> None:
        """Supprime tous les liens d'un provider."""
        async with self._lock:
            for key in [key for key in self._identities if key[0] == provider]:
                self._identities.pop(key, None)

    async def initialise(self) -> None:
        """Rien à préparer : le magasin existe dès la construction."""

    async def close(self) -> None:
        """Rien à libérer."""


class InMemoryExternalLoginTransactionRepository:
    """Maintient les transactions de flux en cours dans un dictionnaire."""

    def __init__(self) -> None:
        """Initialise le magasin vide et son verrou d'accès."""
        self._transactions: dict[str, ExternalLoginTransaction] = {}
        self._lock = asyncio.Lock()

    async def save(self, transaction: ExternalLoginTransaction) -> None:
        """Enregistre la transaction identifiée par son ``state``."""
        async with self._lock:
            self._transactions[transaction.state] = transaction

    async def find_by_state(self, state: str) -> ExternalLoginTransaction | None:
        """Retourne la transaction de ``state``, ou ``None``."""
        async with self._lock:
            return self._transactions.get(state)

    async def delete(self, state: str) -> None:
        """Supprime la transaction (consommation à usage unique, idempotent)."""
        async with self._lock:
            self._transactions.pop(state, None)

    async def initialise(self) -> None:
        """Rien à préparer : le magasin existe dès la construction."""

    async def close(self) -> None:
        """Rien à libérer."""
