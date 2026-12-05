"""Port de persistance des streams Shared Signals (SSF 1.0 §8.1)."""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.ssf import SsfStream


class SsfStreamRepository(Protocol):
    """Contrat de stockage des streams et de leur file de SET.

    Le port couvre le cycle de vie des streams (CRUD) et la file de SET
    en attente (RFC 8936 §2.4) : la file appartient au stream, la
    persistance la recharge telle quelle au redémarrage.
    """

    async def save(self, stream: SsfStream) -> None:
        """Enregistre un stream (insertion ou mise à jour par ``stream_id``)."""
        ...

    async def get(self, stream_id: str) -> SsfStream | None:
        """Retourne le stream ``stream_id``, ou ``None`` s'il est inconnu."""
        ...

    async def list_all(self) -> list[SsfStream]:
        """Retourne tous les streams enregistrés."""
        ...

    async def delete(self, stream_id: str) -> bool:
        """Supprime le stream ; retourne ``True`` s'il existait."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (table, index) avant premier usage."""
        ...

    async def close(self) -> None:
        """Libère les ressources de stockage."""
        ...
