"""Modèle de credential MFA (authentification forte, issue #286).

Un ``MfaCredential`` porte l'état d'enrollment d'un utilisateur : le
secret TOTP (chiffré au repos, cf. ``SecretCipher``) et les empreintes
des codes de secours à usage unique. Le secret *en attente* d'une
première vérification vit dans ``pending_secret_ciphertext`` : il devient
le secret actif seulement quand l'utilisateur prouve en avoir la
maîtrise (premier code accepté), ce qui évite qu'un enrollment abandonné
laisse un facteur partiellement actif.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class MfaCredential:
    """Enrollment MFA d'un utilisateur (secret TOTP + codes de secours).

    Les deux secrets sont conservés **chiffrés** (jamais en clair au
    repos) ; ``backup_code_hashes`` contient les empreintes SHA-256 des
    codes de secours émis — leur comparaison se fait par empreinte, un
    code n'étant jamais stocké sous forme réversible.
    """

    user_id: str
    totp_secret_ciphertext: str = ""
    pending_secret_ciphertext: str = ""
    backup_code_hashes: tuple[str, ...] = ()
    last_totp_step: int = -1

    @property
    def activated(self) -> bool:
        """Indique si le facteur TOTP est actif (secret confirmé)."""
        return bool(self.totp_secret_ciphertext)
