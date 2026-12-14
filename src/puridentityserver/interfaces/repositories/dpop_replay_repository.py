"""Port de persistance des preuves DPoP déjà présentées (RFC 9449 §11).

Le store anti-replay mémorise l'empreinte SHA-256 de chaque ``jti``
accepté pour refuser tout rejeu de preuve dans la fenêtre encore
validante de l'``iat``.
"""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.dpop import DPoPReplay


class DpopReplayRepository(Protocol):
    """Contrat de stockage des ``jti`` de preuves DPoP.

    Ne manipule que l'empreinte SHA-256 d'un ``jti`` (jamais le ``jti``
    en clair). Les entrées expirées doivent être purgées régulièrement
    (``purge_expired``) pour borner la taille du store.

    L'insertion est **atomique** (``save_if_absent``) : l'appelant apparaît
    comme le seul présentateur du ``jti`` même si deux requêtes
    concurrentes portent la même preuve (issue #350).
    """

    async def save_if_absent(self, replay: DPoPReplay) -> bool:
        """Insère le ``jti`` s'il est inconnu ; ``False`` s'il était déjà présent.

        L'opération est atomique : sur une course entre deux appels, un
        seul reçoit ``True`` — l'autre est traité comme un rejeu, sans
        exception et sans réponse ``500``.
        """
        ...

    async def is_used(self, jti_hash: str) -> bool:
        """Indique si l'empreinte ``jti_hash`` a déjà été présentée."""
        ...

    async def purge_expired(self) -> int:
        """Supprime les entrées dont l'expiration est dépassée ; retourne le compte."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (crée le schéma si nécessaire)."""
        ...

    async def close(self) -> None:
        """Libère les ressources du repository (connexions, moteur…)."""
        ...
