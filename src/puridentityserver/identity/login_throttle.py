"""Compteur de tentatives de connexion (anti force brute, issue #343).

Contremesure de débit sur ``POST /login`` : chaque échec d'authentification
accrmente le compteur de la clé (adresse du client + identifiant soumis) ;
au seuil configuré la clé est verrouillée et toute tentative ultérieure est
refusée sans tester les identifiants, pendant une durée limitée. Une
connexion réussie remet le compteur à zéro.

Stockage mémoire éphémère au motif des stores du dépôt (``dict`` +
``asyncio.Lock``) : les compteurs vivent le temps du processus, suffisant
pour ralentir une attaque en aveugle sans état persistant.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass


@dataclass
class _Entry:
    """État d'une clé : échecs cumulés, verrou courant et dernière activité."""

    failures: int = 0
    locked_until: float = 0.0
    last_failure: float = 0.0


class LoginThrottle:
    """Verrouillage temporaire après un seuil d'échecs consécutifs.

    ``max_attempts`` échecs rapprochés verrouillent la clé pendant
    ``lockout_seconds`` ; l'expiration du verrou remet le compteur à zéro
    pour repartir sur une base saine. Les entrées mortes (verrou expiré
    depuis plus d'une fenêtre) sont purgées à chaque opération.
    """

    def __init__(self, max_attempts: int = 5, lockout_seconds: float = 300.0) -> None:
        """Prépare le throttle avec son seuil d'échecs et sa durée de verrouillage."""
        self._max_attempts = max_attempts
        self._lockout_seconds = lockout_seconds
        self._entries: dict[str, _Entry] = {}
        self._lock = asyncio.Lock()

    async def locked(self, key: str) -> bool:
        """Indique si la clé est verrouillée ; un verrou expiré réinitialise le compteur."""
        async with self._lock:
            self._purge()
            entry = self._entries.get(key)
            if entry is None or entry.locked_until <= 0.0:
                return False
            if entry.locked_until > time.monotonic():
                return True
            entry.failures = 0
            entry.locked_until = 0.0
            return False

    async def record_failure(self, key: str) -> bool:
        """Accrmente le compteur d'échecs ; ``True`` si la clé vient d'être verrouillée."""
        async with self._lock:
            self._purge()
            entry = self._entries.setdefault(key, _Entry())
            entry.failures += 1
            entry.last_failure = time.monotonic()
            if entry.failures >= self._max_attempts:
                entry.locked_until = entry.last_failure + self._lockout_seconds
                return True
            return False

    async def reset(self, key: str) -> None:
        """Oublie la clé après une connexion réussie."""
        async with self._lock:
            self._entries.pop(key, None)

    def _purge(self) -> None:
        """Supprime les entrées sans verrou actif et inactives depuis une fenêtre.

        Appelé sous verrou par chaque opération publique (appel interne
        non protégé, usage réservé).
        """
        now = time.monotonic()
        stale = [
            key
            for key, entry in self._entries.items()
            if entry.locked_until <= now and now - entry.last_failure >= self._lockout_seconds
        ]
        for key in stale:
            del self._entries[key]
