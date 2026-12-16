"""TOTP (RFC 6238) — secret, codes et URI otpauth d'enrollment.

Composition sur les primitives stdlib uniquement (``secrets``,
``base64``, ``hmac``, ``hashlib``) : aucune crypto recréée à la main,
aucune dépendance externe (règle du dépôt — HMAC et le débouchage
dynamique de la RFC 6238 sont des opérations standard fournies par la
bibliothèque standard, OpenSSL en dessous).

Paramètres par défaut de la RFC : période de 30 s, 6 chiffres,
algorithme SHA-1 (le SHA-256/512 de l'annexe B est supporté pour les
vectors de test et les déploiements qui l'exigent).
"""

from __future__ import annotations

import base64
import hmac
import secrets
import time
from urllib.parse import quote, urlencode

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_ALGORITHM = "sha1"
# RFC 4226 §4 : au moins 160 bits de matériel aléatoire par secret.
_SECRET_BYTES = 20
# Pas de tolérance par défaut : le code courant et le précédent suffisent
# à couvrir la latence de saisie sans élargir la fenêtre de force brute.
_VERIFY_WINDOW = 1


def generate_totp_secret() -> str:
    """Retourne un secret TOTP aléatoire encodé en base32 (sans padding)."""
    raw = secrets.token_bytes(_SECRET_BYTES)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def build_otpauth_uri(
    secret: str,
    *,
    account: str,
    issuer: str,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
    algorithm: str = TOTP_ALGORITHM,
) -> str:
    """Construit l'URI ``otpauth://totp/`` à scanner (Key URI Format).

    ``issuer`` identifie l'OP dans le libellé et le paramètre dédié ;
    ``account`` est l'identifiant utilisateur (email).
    """
    label = quote(f"{issuer}:{account}", safe=":")
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": algorithm.upper(),
            "digits": digits,
            "period": period,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def current_step(now: float | None = None, period: int = TOTP_PERIOD_SECONDS) -> int:
    """Retourne le pas temporel courant (``floor(temps / période)``)."""
    instant = time.time() if now is None else now
    return int(instant // period)


def compute_totp(
    secret: str,
    *,
    step: int,
    digits: int = TOTP_DIGITS,
    algorithm: str = TOTP_ALGORITHM,
) -> str:
    """Calcule le code TOTP du pas ``step`` (RFC 6238 §4).

    ``secret`` est la valeur base32 de la clé ; les codes sont rendus
    sur ``digits`` chiffres, zéros initiaux compris.
    """
    key = base64.b32decode(_pad_base32(secret))
    digest = hmac.new(key, step.to_bytes(8, "big"), algorithm).digest()
    offset = digest[-1] & 0x0F
    value = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    *,
    last_step: int,
    now: float | None = None,
    window: int = _VERIFY_WINDOW,
) -> int | None:
    """Vérifie un code saisi et retourne le pas correspondant, ou ``None``.

    Le code est accepté s'il correspond à un pas de la fenêtre
    ``[pas courant - window, pas courant + window]`` **strictement
    supérieur** à ``last_step`` : un code déjà consommé n'est jamais
    rejouable (anti-rejeu), et un code hors fenêtre (saisie tardive,
    horloge dérivée) est rejeté.
    """
    candidate_code = code.strip().replace(" ", "")
    if not candidate_code.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - window, step + window + 1):
        if candidate <= last_step:
            continue
        if hmac.compare_digest(compute_totp(secret, step=candidate), candidate_code):
            return candidate
    return None


def _pad_base32(secret: str) -> str:
    """Rejoue le padding base32 absent des secrets otpauth (RFC 4648 §6)."""
    return secret + "=" * (-len(secret) % 8)
