"""Port de persistance des catalogues de langues administrées (issue #382)."""

from __future__ import annotations

from typing import Protocol

from puridentityserver.domain.language import LanguageCatalog


class LanguageRepository(Protocol):
    """Contrat de stockage des catalogues de langues ajoutées à chaud.

    Le port couvre le cycle de vie des catalogues administrés (création,
    lecture pour le rendu des pages côté protocole, remplacement,
    suppression) ainsi que son cycle de vie propre (initialisation du
    schéma, libération des ressources). Les implémentations concrètes
    (mémoire, SQL) sont fournies en infrastructure et choisies à la
    composition root selon la configuration du serveur.
    """

    async def save(self, catalog: LanguageCatalog) -> None:
        """Enregistre le catalogue (insertion ou remplacement par ``code``, atomique)."""
        ...

    async def find_by_code(self, code: str) -> LanguageCatalog | None:
        """Retourne le catalogue identifié par ``code``, ou ``None``."""
        ...

    async def find_all(self) -> list[LanguageCatalog]:
        """Retourne tous les catalogues administrés."""
        ...

    async def delete(self, code: str) -> None:
        """Supprime le catalogue identifié par ``code`` (idempotent)."""
        ...

    async def initialise(self) -> None:
        """Prépare le stockage (crée le schéma si nécessaire)."""
        ...

    async def close(self) -> None:
        """Libère les ressources du repository (connexions, moteur…)."""
        ...
