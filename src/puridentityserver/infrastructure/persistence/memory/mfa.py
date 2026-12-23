"""Repository des credentials MFA en mémoire — monoprocess.

Les enrollments ne survivent pas à la vie du processus : à utiliser
pour les tests unitaires et le développement local uniquement (motif des
stores mémoire du dépôt).
"""

from __future__ import annotations

import asyncio

from puridentityserver.domain.mfa import MfaCredential


class InMemoryMfaRepository:
    """Maintient les credentials dans un dictionnaire, verrouillé comme un stockage partagé."""

    def __init__(self) -> None:
        """Initialise le magasin de credentials vide et son verrou d'accès."""
        self._credentials: dict[str, MfaCredential] = {}
        self._lock = asyncio.Lock()

    async def initialise(self) -> None:
        """Aucune ressource à ouvrir en mémoire (contrat du port)."""

    async def close(self) -> None:
        """Aucune ressource à fermer en mémoire (contrat du port)."""

    async def get(self, user_id: str) -> MfaCredential | None:
        """Retourne une copie du credential, ou ``None`` s'il est inconnu."""
        async with self._lock:
            stored = self._credentials.get(user_id)
            return _copy(stored) if stored is not None else None

    async def save(self, credential: MfaCredential) -> None:
        """Insère ou remplace le credential (copie défensive à l'entrée)."""
        async with self._lock:
            self._credentials[credential.user_id] = _copy(credential)

    async def delete(self, user_id: str) -> None:
        """Révoque l'enrollment de ``user_id`` (idempotent si absent)."""
        async with self._lock:
            self._credentials.pop(user_id, None)


def _copy(credential: MfaCredential) -> MfaCredential:
    """Copie indépendante du credential (le domaine est mutable)."""
    return MfaCredential(
        user_id=credential.user_id,
        totp_secret_ciphertext=credential.totp_secret_ciphertext,
        pending_secret_ciphertext=credential.pending_secret_ciphertext,
        backup_code_hashes=credential.backup_code_hashes,
        last_totp_step=credential.last_totp_step,
    )
