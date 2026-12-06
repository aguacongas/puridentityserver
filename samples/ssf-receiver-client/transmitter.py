"""Transmitter statique de SET pour le sample receiver Shared Signals (issue #327).

Deux sous-commandes :

- ``serve`` publie la metadata SSF (``/.well-known/ssf-configuration``) et
  le JWKS de signature sur le port ``8011`` : le receiver de l'OP résout
  cette metadata pour vérifier la signature des SET qu'on lui pousse ;
- ``push`` signe un SET (RS256) **avec la même clé** et le pousse sur
  ``POST /sse/events`` d'un OP cible.

La clé RSA est créée à la volée et persistée dans un fichier temporaire
partagé : il suffit d'avoir lancé ``serve`` une première fois pour que
``push`` (processus séparé) signe avec la clé publiée au JWKS.

Usage (depuis la racine du dépôt)::

    uv run python samples/ssf-receiver-client/transmitter.py serve
    uv run python samples/ssf-receiver-client/transmitter.py push --sub <SUB>
"""

from __future__ import annotations

import argparse
import json
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

#: Issuer (et base URL) du transmitter statif du sample.
TX_ISSUER = "http://127.0.0.1:8011"
#: Port d'écoute de ``serve`` (aligné sur ``TX_ISSUER``).
TX_PORT = 8011
#: ``kid`` porté par le JWKS publié et par les SET signés.
KID = "ssf-receiver-sample-key"
#: Fichier de clé privée partagé entre ``serve`` et ``push``.
KEY_PATH = Path(tempfile.gettempdir()) / "puridentity-ssf-transmitter-key.pem"

#: RISC ``sessions-revoked`` : événement par défaut poussé par ``push``.
SESSIONS_REVOKED = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"
#: SSF ``verification`` : événement connu mais non traitable localement.
VERIFICATION = "https://schemas.openid.net/secevent/ssf/event-type/verification"

_METADATA_PATH = "/.well-known/ssf-configuration"
_JWKS_PATH = "/jwks.json"


def load_key() -> rsa.RSAPrivateKey:
    """Charge la clé de signature du transmitter, la créant si nécessaire.

    La clé est persistée en PEM dans le répertoire temporaire de l'OS afin
    que ``serve`` (qui la publie au JWKS) et ``push`` (qui signe) partagent
    la même paire, y compris dans deux processus distincts.
    """
    if KEY_PATH.exists():
        loaded = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
        if isinstance(loaded, rsa.RSAPrivateKey):
            return loaded
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    KEY_PATH.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


def public_jwks() -> dict[str, object]:
    """JWKS public (clé RSA + ``kid``/``alg``) publié par ``serve``."""
    jwk = RSAAlgorithm.to_jwk(load_key().public_key(), as_dict=True)
    jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})
    return {"keys": [jwk]}


def build_set(
    sub: str,
    aud: str,
    *,
    event: str = SESSIONS_REVOKED,
    iss: str = TX_ISSUER,
    subject_iss: str | None = None,
    key: rsa.RSAPrivateKey | None = None,
) -> str:
    """Signe un SET (RFC 8417) ciblant ``sub`` avec ``aud`` = issuer de l'OP.

    ``subject_iss`` porte le claim ``sub_id.iss`` (issuer local attendu du
    rapprochement, défaut : ``aud``) ; ``key`` permet de signer avec une
    autre paire (négatif de signature).
    """
    payload: dict[str, object] = {
        "iss": iss,
        "aud": aud,
        "iat": int(time.time()),
        "jti": str(uuid.uuid4()),
        "sub_id": {"format": "iss_sub", "iss": subject_iss or aud, "sub": sub},
        "events": {event: {"event_timestamp": int(time.time())}},
    }
    return str(
        pyjwt.encode(
            payload,
            key if key is not None else load_key(),
            algorithm="RS256",
            headers={"kid": KID, "typ": "secevent+jwt"},
        )
    )


class _TransmitterHandler(BaseHTTPRequestHandler):
    """Sert la metadata SSF et le JWKS du transmitter statique."""

    def do_GET(self) -> None:
        """Rend la metadata ou le JWKS selon le chemin demandé (404 sinon)."""
        if self.path == _METADATA_PATH:
            document: object = {
                "issuer": TX_ISSUER,
                "jwks_uri": f"{TX_ISSUER}{_JWKS_PATH}",
            }
        elif self.path == _JWKS_PATH:
            document = public_jwks()
        else:
            self.send_response(404)
            self.end_headers()
            return
        payload = json.dumps(document).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:
        """Silence les logs du transmitter statique."""


def start_server() -> ThreadingHTTPServer:
    """Charge la clé, ouvre le serveur HTTP sur le port du transmitter.

    Lève ``SystemExit`` si le port est déjà occupé (message explicite).
    """
    load_key()
    try:
        return ThreadingHTTPServer(("127.0.0.1", TX_PORT), _TransmitterHandler)
    except OSError as error:
        raise SystemExit(
            f"Port {TX_PORT} occupé : arrêtez le serveur qui écoute sur {TX_PORT}."
        ) from error


def serve() -> None:
    """Démarre le transmitter statique et le sert jusqu'à ``Ctrl+C``."""
    server = start_server()
    print(f"transmitter SSF statique sur {TX_ISSUER} (metadata + JWKS, clé {KID})")
    print(f"clé de signature : {KEY_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()


def push(target: str, set_token: str) -> tuple[int, str]:
    """Pousse un SET signé sur ``POST {target}/sse/events`` (RFC 8935 §2.2)."""
    response = httpx.post(
        f"{target.rstrip('/')}/sse/events",
        content=set_token,
        headers={"Content-Type": "application/secevent+jwt"},
        timeout=15,
    )
    return response.status_code, response.text


def start_background() -> ThreadingHTTPServer:
    """Démarre le transmitter sur un thread d'arrière-plan (usage par le smoke test)."""
    server = start_server()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    """Analyse la ligne de commande puis exécute ``serve`` ou ``push``."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("serve", help="publie metadata SSF + JWKS sur le port 8011")
    push_parser = subparsers.add_parser("push", help="pousse un SET signé vers un OP")
    push_parser.add_argument(
        "--target", default="http://127.0.0.1:8000", help="URL de base de l'OP cible"
    )
    push_parser.add_argument("--sub", required=True, help="sub_id.sub du SET (profil local)")
    push_parser.add_argument(
        "--aud", default="", help="issuer de l'OP (claim aud, défaut : --target)"
    )
    push_parser.add_argument("--event", default=SESSIONS_REVOKED, help="URI de l'événement")
    args = parser.parse_args()

    if args.command == "serve":
        serve()
        return 0
    set_token = build_set(args.sub, args.aud or args.target, event=args.event)
    print(f"SET signé : {set_token}")
    status, body = push(args.target, set_token)
    print(f"SET poussé vers {args.target}/sse/events -> HTTP {status} {body}")
    return 0 if status == 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())
