"""Cas d'utilisation : CRUD administrateur des clients OAuth/OIDC (issue #384).

Liste paginée, création, lecture, remplacement et suppression des clients
depuis le serveur d'administration, à l'exécution et sans redémarrage. La
validation des métadonnées, la génération et le hachage des secrets sont
délégués au cœur de la Dynamic Client Registration (``RegistrationUseCase``) :
un client créé par l'opérateur obéit aux mêmes contraintes qu'un client
auto-enregistré (RFC 7591/7592), sans double implémentation.
"""

from __future__ import annotations

from dataclasses import dataclass

from puridentityserver.application.registration import (
    ClientRegistration,
    RegistrationError,
    RegistrationUseCase,
)
from puridentityserver.interfaces.repositories.client_repository import ClientRepository

#: Taille de page par défaut de ``GET /clients``.
DEFAULT_PAGE_SIZE = 50
#: Taille de page maximale de ``GET /clients`` (bornée côté route en 422).
MAX_PAGE_SIZE = 100


@dataclass(frozen=True, slots=True)
class ClientPage:
    """Page de clients retournée par la liste paginée (issue #384)."""

    items: list[ClientRegistration]
    total: int
    offset: int
    limit: int


def unknown_client_error(client_id: str) -> RegistrationError:
    """Rejet « client inconnu » (404) au format RFC 7591 §3.2.2."""
    return RegistrationError("invalid_client", f"Client inconnu : {client_id}", 404)


class ClientUseCase:
    """Administre les clients du store partagé à l'exécution.

    Le store (SQL ou mémoire) est la source de vérité à l'exécution : un
    client créé ici est immédiatement utilisable par le protocole (déploiement
    ``full`` ou magasin partagé), sans redémarrage.
    """

    def __init__(self, registration: RegistrationUseCase, clients: ClientRepository) -> None:
        """Injection du cœur de registration (validation/secrets) et du store clients."""
        self._registration = registration
        self._clients = clients

    async def list(self, offset: int = 0, limit: int = DEFAULT_PAGE_SIZE) -> ClientPage:
        """Retourne une page de clients, triés par ``client_id`` stable.

        Le tri stable rend les bornes de page déterministes d'une requête
        à l'autre ; ``total`` est le nombre total de clients (hors page).
        """
        stored = await self._clients.find_all()
        ordered = sorted(stored, key=lambda client: client.client_id)
        page = ordered[offset : offset + limit]
        return ClientPage(
            items=[self._registration.describe(client) for client in page],
            total=len(ordered),
            offset=offset,
            limit=limit,
        )

    async def create(
        self, metadata: dict[str, object], *, client_id: str = ""
    ) -> ClientRegistration | RegistrationError:
        """Crée un client (identifiant choisi ou généré), secret émis une fois."""
        return await self._registration.create_client(metadata, client_id=client_id)

    async def read(self, client_id: str) -> ClientRegistration | RegistrationError:
        """Relit la configuration d'un client (404 si inconnu)."""
        client = await self._clients.find_by_id(client_id)
        if client is None:
            return unknown_client_error(client_id)
        return self._registration.describe(client)

    async def replace(
        self, client_id: str, metadata: dict[str, object]
    ) -> ClientRegistration | RegistrationError:
        """Remplace la configuration d'un client (404 si inconnu)."""
        client = await self._clients.find_by_id(client_id)
        if client is None:
            return unknown_client_error(client_id)
        return await self._registration.replace_client(client, metadata)

    async def delete(self, client_id: str) -> RegistrationError | None:
        """Supprime un client (404 si inconnu) et invalide ses jetons courants.

        La suppression retire le client du store : ses codes d'autorisation
        et refresh tokens ne sont plus résolubles et deviennent invalides
        à leur prochaine présentation.
        """
        client = await self._clients.find_by_id(client_id)
        if client is None:
            return unknown_client_error(client_id)
        await self._registration.delete_client(client)
        return None
