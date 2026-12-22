"""Smoke test du sample ``clients-admin-client`` (CRUD clients, issue #384).

Lance un serveur « protocole + administration » (port 8134) puis enchaîne :

1. obtention d'un jeton admin (``client_credentials``, scope ``admin``) ;
2. ``GET /clients`` sans jeton -> ``401`` ;
3. ``GET /clients`` avec le jeton -> ``200``, page paginée
   ``items``/``total``/``offset``/``limit`` ;
4. ``POST /clients`` (client public, identifiant choisi) -> ``201`` +
   ``Location``, sans ``client_secret`` ;
5. ``POST /clients`` (client confidentiel, identifiant choisi) -> ``201``
   avec ``client_secret`` + ``registration_access_token`` émis **une fois** ;
6. doublon du même ``client_id`` -> ``409`` ; ``GET /clients/{id}`` -> ``200``
   sans secret ;
7. ``PUT /clients/{id}`` -> ``200`` : secret renvoyé **seulement** s'il est
   fourni (rotation) ;
8. le client créé est immédiatement utilisable sans redémarrage :
   ``client_credentials`` avec le secret -> ``200`` ;
9. authorization code + PKCE avec le client public créé : ``/authorize`` ->
   login Alice -> code -> ``/token`` -> ``id_token`` ;
10. ``DELETE /clients/{id}`` -> ``204``, relecture -> ``404``, jeton refusé.

Usage (depuis la racine du dépôt) :

    uv run python samples/clients-admin-client/smoke_test.py
"""

from __future__ import annotations

import base64
import hashlib
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8134
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

ADMIN_CLIENT = "admin-app"
ADMIN_SECRET = "admin-demo-secret"
PUBLIC_ID = "sample-public-app"
CONFIDENTIAL_ID = "sample-confidential-app"
REDIRECT_URI = "https://app.example/callback"

_CLIENTS = (
    {
        "client_id": ADMIN_CLIENT,
        "client_secret": ADMIN_SECRET,
        "scopes": "openid admin",
        "grant_types": ["client_credentials"],
        "client_type": "confidential",
    },
)

_API_RESOURCES = ({"name": "management", "display_name": "API de gestion", "scopes": ["admin"]},)

_USERS = {"alice": {"email": "alice@example.com", "password": "password"}}

_HTTP_TIMEOUT = 10
_DEADLINE = 90
_STEPS = 10


def _token(client: httpx.Client) -> str:
    """Obtient le jeton admin ``client_credentials`` (scope ``admin``)."""
    response = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": ADMIN_CLIENT,
            "client_secret": ADMIN_SECRET,
            "scope": "admin",
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _bearer(token: str) -> dict[str, str]:
    """En-tête ``Authorization`` Bearer."""
    return {"Authorization": f"Bearer {token}"}


def _s256(verifier: str) -> str:
    """Calcule le ``code_challenge`` S256 (RFC 7636 §4.2) du ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _run_scenario() -> None:
    """Joue le scénario CRUD clients de bout en bout."""
    with httpx.Client(base_url=SERVER_URL, timeout=_HTTP_TIMEOUT) as http:
        admin_token = _token(http)
        print(f"  [1/{_STEPS}] jeton admin obtenu (scope=admin)")

        response = http.get("/clients")
        assert response.status_code == 401, response.text
        assert response.headers["www-authenticate"] == "Bearer"
        print(f"  [2/{_STEPS}] GET /clients sans jeton -> 401 (WWW-Authenticate: Bearer)")

        response = http.get("/clients", headers=_bearer(admin_token))
        assert response.status_code == 200, response.text
        page = response.json()
        assert {"items", "total", "offset", "limit"} <= page.keys(), page
        assert isinstance(page["items"], list)
        print(
            f"  [3/{_STEPS}] GET /clients avec jeton -> 200 "
            f"(total={page['total']}, offset={page['offset']}, limit={page['limit']})"
        )

        created_public = http.post(
            "/clients",
            json={
                "client_id": PUBLIC_ID,
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
                "scope": "openid",
            },
            headers=_bearer(admin_token),
        )
        assert created_public.status_code == 201, created_public.text
        assert created_public.headers["location"] == f"/clients/{PUBLIC_ID}"
        assert "client_secret" not in created_public.json()
        print(f"  [4/{_STEPS}] POST /clients (public {PUBLIC_ID}) -> 201 + Location, sans secret")

        created_conf = http.post(
            "/clients",
            json={
                "client_id": CONFIDENTIAL_ID,
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
                "scope": "openid",
            },
            headers=_bearer(admin_token),
        )
        assert created_conf.status_code == 201, created_conf.text
        body = created_conf.json()
        assert body.get("client_secret"), created_conf.text
        assert body.get("registration_access_token"), created_conf.text
        print(
            f"  [5/{_STEPS}] POST /clients (confidentiel {CONFIDENTIAL_ID}) -> 201 "
            "avec client_secret + registration_access_token (émis une fois)"
        )

        duplicate = http.post(
            "/clients",
            json={
                "client_id": CONFIDENTIAL_ID,
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "scope": "openid",
            },
            headers=_bearer(admin_token),
        )
        assert duplicate.status_code == 409, duplicate.text
        assert duplicate.json()["error"] == "invalid_client"
        reread = http.get(f"/clients/{CONFIDENTIAL_ID}", headers=_bearer(admin_token))
        assert reread.status_code == 200, reread.text
        assert "client_secret" not in reread.json()
        print(f"  [6/{_STEPS}] doublon -> 409 ; GET /clients/{{id}} -> 200 sans secret")

        rotated = http.put(
            f"/clients/{CONFIDENTIAL_ID}",
            json={
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
                "scope": "openid",
                "client_secret": "rotated-demo-secret",
            },
            headers=_bearer(admin_token),
        )
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["client_secret"] == "rotated-demo-secret"
        secret = "rotated-demo-secret"
        kept = http.put(
            f"/clients/{CONFIDENTIAL_ID}",
            json={
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
                "scope": "openid",
            },
            headers=_bearer(admin_token),
        )
        assert kept.status_code == 200, kept.text
        assert "client_secret" not in kept.json()
        print(f"  [7/{_STEPS}] PUT /clients/{{id}} -> 200 (secret renvoyé seulement si fourni)")

        m2m = http.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": CONFIDENTIAL_ID,
                "client_secret": secret,
            },
        )
        assert m2m.status_code == 200, m2m.text
        assert m2m.json()["access_token"]
        print(f"  [8/{_STEPS}] client créé utilisable sans redémarrage : client_credentials -> 200")

        verifier = "puridentity-code-verifier-0123456789abcdefghijklmnop"
        authorize_params = {
            "response_type": "code",
            "client_id": PUBLIC_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "state": "st-384",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
        }
        authorize_url = f"{SERVER_URL}/authorize?{urlencode(authorize_params)}"
        login = http.post(
            "/login",
            data={
                "username": "alice@example.com",
                "password": "password",
                "next": authorize_url,
            },
            follow_redirects=False,
        )
        assert login.status_code == 302, login.text
        authorize = http.get(authorize_url, follow_redirects=False)
        assert authorize.status_code == 302, authorize.text
        location = authorize.headers["location"]
        assert location.startswith(REDIRECT_URI), location
        code = parse_qs(urlparse(location).query)["code"][0]
        exchange = http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": PUBLIC_ID,
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )
        assert exchange.status_code == 200, exchange.text
        assert exchange.json()["id_token"]
        print(f"  [9/{_STEPS}] authorization code + PKCE avec le client créé -> id_token")

        deleted = http.delete(f"/clients/{CONFIDENTIAL_ID}", headers=_bearer(admin_token))
        assert deleted.status_code == 204, deleted.text
        gone = http.get(f"/clients/{CONFIDENTIAL_ID}", headers=_bearer(admin_token))
        assert gone.status_code == 404, gone.text
        refused = http.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": CONFIDENTIAL_ID,
                "client_secret": secret,
            },
        )
        assert refused.status_code in (400, 401), refused.text
        print(
            f"  [10/{_STEPS}] DELETE -> 204, relecture -> 404, "
            f"jeton du client supprimé refusé ({refused.status_code})"
        )
    print()


def main() -> None:
    """Lance le serveur dédié puis le scénario CRUD clients."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            api_resources=_API_RESOURCES,
            users=_USERS,
            extra_settings={
                "admin_required_claim_values": ["admin"],
                # Grants étendus ouverts : le client confidentiel créé exige
                # client_credentials (issue #176, validation DCR identique).
                "dcr_allow_full_grants": True,
            },
        ) as server_url,
    ):
        print(f"\nScénario CRUD clients (deadline={_DEADLINE}s, {server_url})...")
        _run_scenario()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
