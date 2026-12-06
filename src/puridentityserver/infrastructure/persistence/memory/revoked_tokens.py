"""Repository de jetons révoqués en mémoire — implémentation monoprocess.

Le denylist ne survit pas à la vie du processus : à utiliser pour les
tests unitaires et le développement local uniquement.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from puridentityserver.domain.revocation import RevokedSubject, RevokedToken


class InMemoryRevokedTokenRepository:
    """Maintient les jetons révoqués (hash) et les sujets en mémoire.

    Un verrou asynchrone série les opérations comme le ferait un stockage
    partagé, en accord avec le contrat async du port.
    """

    def __init__(self) -> None:
        """Initialise le denylist vide et son verrou d'accès."""
        self._revoked: dict[str, RevokedToken] = {}
        self._revoked_subjects: dict[str, RevokedSubject] = {}
        self._lock = asyncio.Lock()

    async def save(self, revoked: RevokedToken) -> None:
        """Enregistre la révocation (mise à jour par ``token_hash``)."""
        async with self._lock:
            self._revoked[revoked.token_hash] = revoked

    async def is_revoked(self, token_hash: str) -> bool:
        """Indique si l'empreinte figure au denylist."""
        async with self._lock:
            return token_hash in self._revoked

    async def save_subject(self, revoked: RevokedSubject) -> None:
        """Révoque un sujet entier (mise à jour par ``subject``)."""
        async with self._lock:
            self._revoked_subjects[revoked.subject] = revoked

    async def is_subject_revoked(self, subject: str) -> bool:
        """Indique si le sujet figure au denylist des sujets (hors entrée expirée)."""
        now = datetime.now(timezone.utc)
        async with self._lock:
            revoked = self._revoked_subjects.get(subject)
            return revoked is not None and revoked.expires_at > now

    async def purge_expired(self) -> int:
        """Supprime les entrées expirées (jetons et sujets) ; retourne le total."""
        now = datetime.now(timezone.utc)
        async with self._lock:
            expired = [h for h, revoked in self._revoked.items() if revoked.expires_at <= now]
            for hash_value in expired:
                del self._revoked[hash_value]
            expired_subjects = [
                s for s, revoked in self._revoked_subjects.items() if revoked.expires_at <= now
            ]
            for subject in expired_subjects:
                del self._revoked_subjects[subject]
        return len(expired) + len(expired_subjects)

    async def initialise(self) -> None:
        """Rien à préparer : le magasin existe dès la construction."""

    async def close(self) -> None:
        """Rien à libérer."""
