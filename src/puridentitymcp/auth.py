"""Vérification du bearer du transport HTTP du serveur MCP (issue #387).

Le transport ``streamable-http`` ouvre un port : l'endpoint ``/mcp`` exige
alors un jeton de transport dédié, distinct du jeton admin porté par les
tools — le handshake et la liste des outils ne doivent jamais être
accessibles sans preuve. La comparaison se fait en temps constant.
"""

from __future__ import annotations

import hmac

from mcp.server.auth.provider import AccessToken


class StaticBearerVerifier:
    """Valide le jeton de transport statique configuré (``mcp_http_token``)."""

    def __init__(self, expected_token: str) -> None:
        """Conserve le jeton attendu pour les comparaisons à venir.

        Args:
            expected_token: Jeton de transport configuré par l'opérateur.
        """
        self._expected_token = expected_token

    # S7503 : async imposé par le Protocol TokenVerifier du SDK (le serveur await le vérificateur).
    async def verify_token(self, token: str) -> AccessToken | None:  # NOSONAR(S7503)
        """Vérifie le bearer présenté sur l'endpoint MCP.

        Args:
            token: Jeton extrait de l'en-tête ``Authorization`` de la requête.

        Returns:
            Le jeton vérifié si lui correspond, ``None`` sinon (401 côté SDK).
        """
        if not hmac.compare_digest(token, self._expected_token):
            return None
        return AccessToken(token=token, client_id="mcp-transport", scopes=[])
