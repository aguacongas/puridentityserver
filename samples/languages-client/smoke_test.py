"""Smoke test du sample ``languages-client`` (langues administrées, issue #382).

Lance un serveur complet (rôle ``full``, port 8136) — administration et
protocole sur les mêmes stores — et rejoue le cycle de vie d'une langue
ajoutée par un administrateur :

1. ``GET /languages`` sans jeton -> 401 (authorizer claim admin) ;
2. liste initiale : seules les langues livrées (`fr`/`en`/`es`) ;
3. ``POST /languages`` avec le catalogue ``de.po`` du sample -> 201 ;
4. rendu immédiat : ``/login`` en allemand (`Accept-Language: de`),
   sélecteur DE actif — sans redémarrage ;
5. clé absente du catalogue administré -> texte français livré (repli) ;
6. garde-fous : doublon -> 409, suppression d'une langue livrée -> 409,
   catalogue illisible -> 400 ;
7. ``PUT /languages/de`` (nouvelle entrée) -> version 2, servie à chaud ;
8. ``DELETE /languages/de`` -> 204, retour au repli français, sélecteur
   sans la langue.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/languages-client/smoke_test.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8136
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

_HTTP_TIMEOUT = 10
_DEADLINE = 90

_ADMIN_CLIENT = {
    "client_id": "admin-app",
    "client_secret": "admin-demo-secret",
    "scopes": "openid admin",
    "grant_types": ["client_credentials"],
    "client_type": "confidential",
}
_API_RESOURCES = (
    {"name": "management", "display_name": "API de gestion", "scopes": ["admin"]},
    {"name": "sample-api", "display_name": "API de démonstration", "scopes": ["api.read"]},
)

_DE_PO = Path(__file__).resolve().parent / "de.po"


def _token() -> str:
    """Jeton `client_credentials` portant le claim admin (`scope=admin`)."""
    response = httpx.post(
        f"{SERVER_URL}/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "admin-app",
            "client_secret": "admin-demo-secret",
            "scope": "admin",
        },
        timeout=_HTTP_TIMEOUT,
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _run_scenario() -> None:
    """Joue le cycle de vie complet d'une langue administrée."""
    po_bytes = _DE_PO.read_bytes()
    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        anonymous = http.get(f"{SERVER_URL}/languages")
        assert anonymous.status_code == 401, anonymous.text
        print("  [1/8] GET /languages sans jeton -> 401 (authorizer admin)")

        token = _token()
        listing = http.get(f"{SERVER_URL}/languages", headers=_auth(token))
        assert listing.status_code == 200, listing.text
        codes = {item["code"]: item for item in listing.json()}
        assert set(codes) == {"fr", "en", "es"}
        assert codes["fr"]["origin"] == "bundled"
        print("  [2/8] GET /languages : langues livrées seules (fr, en, es)")

        created = http.post(
            f"{SERVER_URL}/languages",
            data={"code": "de"},
            files={"file": ("de.po", po_bytes, "text/plain")},
            headers=_auth(token),
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["code"] == "de"
        assert body["origin"] == "custom"
        assert body["coverage"]["translated"] == 4
        print("  [3/8] POST /languages (code=de, de.po) -> 201, couverture 4 traduits")

        login_de = http.get(f"{SERVER_URL}/login", headers={"Accept-Language": "de"})
        assert login_de.status_code == 200, login_de.text
        assert '<html lang="de">' in login_de.text
        assert "Anmeldung bei PurIdentityServer" in login_de.text
        assert "Passwort" in login_de.text
        assert '<a href="/lang/de?next=/login" class="active">DE</a>' in login_de.text
        print("  [4/8] /login (Accept-Language: de) : allemand servi à chaud, DE actif")

        signup_de = http.get(f"{SERVER_URL}/signup", headers={"Accept-Language": "de"})
        assert '<html lang="de">' in signup_de.text
        # « Adresse email » n'est pas dans de.po : repli sur le français livré.
        assert "Adresse email" in signup_de.text
        print("  [5/8] /signup (de) : clé absente -> repli français (« Adresse email »)")

        duplicate = http.post(
            f"{SERVER_URL}/languages",
            data={"code": "de"},
            files={"file": ("de.po", po_bytes, "text/plain")},
            headers=_auth(token),
        )
        assert duplicate.status_code == 409, duplicate.text
        bundled_delete = http.delete(f"{SERVER_URL}/languages/fr", headers=_auth(token))
        assert bundled_delete.status_code == 409, bundled_delete.text
        invalid = http.post(
            f"{SERVER_URL}/languages",
            data={"code": "it"},
            files={"file": ("it.po", b"pas un catalogue", "text/plain")},
            headers=_auth(token),
        )
        assert invalid.status_code == 400, invalid.text
        print("  [6/8] doublon -> 409 ; DELETE livrée -> 409 ; catalogue illisible -> 400")

        updated_po = po_bytes + b'\nmsgid "Adresse email"\nmsgstr "E-Mail-Adresse"\n'
        updated = http.put(
            f"{SERVER_URL}/languages/de",
            files={"file": ("de.po", updated_po, "text/plain")},
            headers=_auth(token),
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["version"] == 2
        signup_v2 = http.get(f"{SERVER_URL}/signup", headers={"Accept-Language": "de"})
        assert "E-Mail-Adresse" in signup_v2.text
        print("  [7/8] PUT /languages/de -> version 2, nouvelle traduction servie à chaud")

        deleted = http.delete(f"{SERVER_URL}/languages/de", headers=_auth(token))
        assert deleted.status_code == 204, deleted.text
        login_after = http.get(f"{SERVER_URL}/login", headers={"Accept-Language": "de"})
        assert '<html lang="fr">' in login_after.text
        assert "/lang/de" not in login_after.text
        print("  [8/8] DELETE /languages/de -> 204, retour au repli français à chaud")


def main() -> None:
    """Lance le serveur puis le scénario."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(port=SERVER_PORT, clients=(_ADMIN_CLIENT,), api_resources=_API_RESOURCES),
    ):
        print(f"\nScénario langues administrées (port {SERVER_PORT})...")
        _run_scenario()
        print()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
