"""Codes de secours MFA (RFC 6238 en secours, usage unique).

Chaque code est affiché **une seule fois** à l'utilisateur puis conservé
sous forme d'empreinte SHA-256 : le stockage n'est jamais réversible, la
consommation retire l'empreinte correspondante et un code rejoué est
rejeté. L'alphabet exclut les caractères ambigus (``0/O``, ``1/I/L``)
pour la saisie manuelle.
"""

from __future__ import annotations

import hashlib
import secrets

BACKUP_CODE_COUNT = 10
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_GROUPS = 4
_GROUP_SIZE = 4


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> tuple[str, ...]:
    """Retourne ``count`` codes de secours uniques au format ``XXXX-XXXX-XXXX-XXXX``."""
    codes: list[str] = []
    while len(codes) < count:
        body = "".join(secrets.choice(_ALPHABET) for _ in range(_GROUPS * _GROUP_SIZE))
        code = "-".join(body[i : i + _GROUP_SIZE] for i in range(0, len(body), _GROUP_SIZE))
        if code not in codes:
            codes.append(code)
    return tuple(codes)


def normalize_backup_code(code: str) -> str:
    """Retourne le code saisi sous forme canonique (majuscules, sans séparateur)."""
    return code.strip().upper().replace("-", "").replace(" ", "")


def hash_backup_code(code: str) -> str:
    """Retourne l'empreinte SHA-256 du code canonique (stockage au repos)."""
    return hashlib.sha256(normalize_backup_code(code).encode("utf-8")).hexdigest()


def match_backup_code(code: str, hashes: tuple[str, ...]) -> str | None:
    """Retourne l'empreinte correspondant à ``code``, ou ``None``.

    Un code vide ou inconnu retourne ``None`` : l'appelant ne consomme
    alors aucune empreinte.
    """
    normalized = normalize_backup_code(code)
    if not normalized:
        return None
    candidate = hash_backup_code(normalized)
    return candidate if candidate in hashes else None
