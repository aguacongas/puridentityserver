"""Point d'entrée local : `uv run python -m puridentitymcp`."""

from puridentitymcp.server import run
from puridentityserver.infrastructure.settings import Settings


def main() -> None:
    """Lance le serveur MCP avec les réglages d'environnement (PURIDENTITYSERVER_*)."""
    run(Settings())


if __name__ == "__main__":
    main()
