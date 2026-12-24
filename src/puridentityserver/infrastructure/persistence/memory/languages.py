"""Repository des langues administrées en mémoire — implémentation monoprocess.

Les catalogues ne survivent pas à la vie du processus : à utiliser pour
les tests unitaires et le développement local uniquement.
"""

from __future__ import annotations

import asyncio

from puridentityserver.domain.language import LanguageCatalog


class InMemoryLanguageRepository:
    """Maintient les catalogues administrés dans un dictionnaire en mémoire.

    Le magasin partage son état entre toutes les requêtes du processus ;
    un verrou asynchrone série les opérations lecture/écriture comme le
    ferait n'importe quel stockage partagé (fidélité au contrat async).
    """

    def __init__(self) -> None:
        """Initialise le magasin vide et son verrou d'accès."""
        self._catalogs: dict[str, LanguageCatalog] = {}
        self._lock = asyncio.Lock()

    async def save(self, catalog: LanguageCatalog) -> None:
        """Enregistre le catalogue (insertion ou remplacement par ``code``)."""
        async with self._lock:
            self._catalogs[catalog.code] = catalog

    async def find_by_code(self, code: str) -> LanguageCatalog | None:
        """Retourne le catalogue identifié par ``code``, ou ``None``."""
        async with self._lock:
            return self._catalogs.get(code)

    async def find_all(self) -> list[LanguageCatalog]:
        """Retourne tous les catalogues administrés."""
        async with self._lock:
            return list(self._catalogs.values())

    async def delete(self, code: str) -> None:
        """Supprime le catalogue identifié par ``code`` (idempotent)."""
        async with self._lock:
            self._catalogs.pop(code, None)

    async def initialise(self) -> None:
        """Rien à préparer : le magasin existe dès la construction."""

    async def close(self) -> None:
        """Rien à libérer."""
