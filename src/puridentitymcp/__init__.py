"""Serveur MCP d'administration de PurIdentityServer (issue #387).

Adaptateur en langage naturel sur l'API d'administration : chaque tool
reproduit une route existante, sans logique métier propre.
"""

from __future__ import annotations

from puridentitymcp.server import build_server, run

__all__ = ["build_server", "run"]
