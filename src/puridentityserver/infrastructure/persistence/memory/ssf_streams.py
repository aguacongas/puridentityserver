"""Repository des streams Shared Signals en mémoire — monoprocess.

Les streams et leur file de SET ne survivent pas à la vie du processus :
à utiliser pour les tests unitaires et le développement local uniquement.
"""

from __future__ import annotations

import asyncio

from puridentityserver.domain.ssf import SsfDelivery, SsfStream, events_delivered


class InMemorySsfStreamRepository:
    """Maintient les streams dans un dictionnaire, verrouillé comme un stockage partagé."""

    def __init__(self) -> None:
        """Initialise le magasin de streams vide et son verrou d'accès."""
        self._streams: dict[str, SsfStream] = {}
        self._lock = asyncio.Lock()

    async def initialise(self) -> None:
        """Aucune ressource à ouvrir en mémoire (contrat du port)."""
        return None

    async def close(self) -> None:
        """Aucune ressource à fermer en mémoire (contrat du port)."""
        return None

    async def save(self, stream: SsfStream) -> None:
        """Insère ou remplace le stream identifié par ``stream_id``."""
        async with self._lock:
            self._streams[stream.stream_id] = stream

    async def get(self, stream_id: str) -> SsfStream | None:
        """Charge un stream par son identifiant, ou ``None``."""
        async with self._lock:
            return _copy(self._streams[stream_id]) if stream_id in self._streams else None

    async def list_all(self) -> list[SsfStream]:
        """Charge tous les streams, triés par identifiant."""
        async with self._lock:
            return [_copy(self._streams[key]) for key in sorted(self._streams)]

    async def delete(self, stream_id: str) -> bool:
        """Supprime le stream ; ``False`` s'il était inconnu (404 attendu)."""
        async with self._lock:
            return self._streams.pop(stream_id, None) is not None


def _copy(stream: SsfStream) -> SsfStream:
    """Clone defensif du stream (la file de SET est mutable)."""
    return SsfStream(
        stream_id=stream.stream_id,
        issuer=stream.issuer,
        audience=stream.audience,
        delivery=SsfDelivery(
            method=stream.delivery.method,
            endpoint_url=stream.delivery.endpoint_url,
            authorization_header=stream.delivery.authorization_header,
        ),
        events_requested=stream.events_requested,
        events_delivered=stream.events_delivered or events_delivered(stream.events_requested),
        description=stream.description,
        status=stream.status,
        pending_sets=list(stream.pending_sets),
    )
