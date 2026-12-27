"""Smoke test du sample ``users-admin-client`` (comptes, issue #385).

Lance un serveur « protocole + administration » (port 8135) puis enchaîne :

1. obtention d'un jeton admin (``client_credentials``, scope ``admin``) ;
2. ``GET /users`` sans jeton -> ``401`` ;
3. ``GET /users`` avec le jeton -> ``200``, page paginée fusionnant compte et
   profil (rôles), sans aucun secret de connexion ;
4. ``GET /users/{subject}`` -> ``200`` ; subject inconnu -> ``404`` ;
5. ``PUT /users/{subject}`` -> ``200`` (email + rôles) ; email déjà pris ->
   ``409`` ; champ inconnu -> ``400`` ;
6. accord d'un consentement réel (login -> ``/authorize`` -> ``/consent``) puis
   ``GET /users/{subject}/consents`` -> ``200`` avec l'entrée, y compris filtré
   par ``?client_id=`` (autre client -> liste vide) ;
7. ``DELETE /users/{subject}/consents`` -> ``204`` (filtre sur un client sans
   accord -> idempotent), listing ensuite vide ;
8. ``POST /users/{subject}/password`` -> ``400`` (mot de passe faible) puis
   ``204`` ; l'ancien mot de passe est refusé, le nouveau accepté au login ;
9. ``POST /users/{subject}/mfa/reset`` -> ``204`` (idempotent) ;
10. ``PUT {"is_active": false}`` -> ``200`` puis login refusé (« ni token » :
    les sessions sont révoquées à la désactivation) et ``{"is_active": true}``
    restaure l'accès au login ;
11. ``DELETE /users/{subject}`` -> ``204``, relecture -> ``404``, compte
    absent de la liste.

Usage (depuis la racine du dépôt) :

    uv run python samples/users-admin-client/smoke_test.py
"""

from __future__ import annotations

import base64
import hashlib
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8135
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

ADMIN_CLIENT = "admin-app"
ADMIN_SECRET = "admin-demo-secret"
CONSENT_CLIENT = "sample-consent-app"
CONSENT_REDIRECT_URI = "https://app.example/callback"

ALICE_EMAIL = "alice@example.com"
ALICE_RENAMED_EMAIL = "alice.admin@example.com"
BOB_EMAIL = "bob@example.com"

# Conforme à la politique de mots de passe par défaut (12+ caractères, classes).
NEW_PASSWORD = "NouveauMotDePasse789!"

_UNKNOWN_SUBJECT = "00000000-0000-4000-8000-000000000000"

_CLIENTS = (
    {
        "client_id": ADMIN_CLIENT,
        "client_secret": ADMIN_SECRET,
        "scopes": "openid admin",
        "grant_types": ["client_credentials"],
        "client_type": "confidential",
    },
    {
        "client_id": CONSENT_CLIENT,
        "redirect_uris": [CONSENT_REDIRECT_URI],
        "scopes": "openid profile",
        "grant_types": ["authorization_code"],
        "client_type": "confidential",
        "require_consent": True,
    },
)

_API_RESOURCES = ({"name": "management", "display_name": "API de gestion", "scopes": ["admin"]},)

_USERS = {
    "alice": {"email": ALICE_EMAIL, "password": "password"},
    "bob": {"email": BOB_EMAIL, "password": "password"},
}

# Profils de claims rattachés aux comptes seedés (même clé que identity_seed_users).
_USERS_SEED = {"alice": {"roles": ["admin"]}, "bob": {"roles": ["member"]}}

_HTTP_TIMEOUT = 10
_DEADLINE = 90
_STEPS = 11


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
    """Joue le scénario d'administration des comptes de bout en bout."""
    with httpx.Client(base_url=SERVER_URL, timeout=_HTTP_TIMEOUT) as http:
        admin_token = _token(http)
        print(f"  [1/{_STEPS}] jeton admin obtenu (scope=admin)")

        response = http.get("/users")
        assert response.status_code == 401, response.text
        assert response.headers["www-authenticate"] == "Bearer"
        print(f"  [2/{_STEPS}] GET /users sans jeton -> 401 (WWW-Authenticate: Bearer)")

        response = http.get("/users", headers=_bearer(admin_token))
        assert response.status_code == 200, response.text
        page = response.json()
        assert {"items", "total", "offset", "limit"} <= page.keys(), page
        alice = next(item for item in page["items"] if item["email"] == ALICE_EMAIL)
        assert alice["roles"] == ["admin"], alice
        assert alice["claims"]["roles"] == ["admin"], alice
        assert alice["mfa_enabled"] is False, alice
        assert "password" not in alice and "hashed_password" not in alice, alice
        print(
            f"  [3/{_STEPS}] GET /users -> 200 "
            f"(total={page['total']}, rôles du profil fusionnés, aucun secret)"
        )

        subject = str(alice["subject"])
        found = http.get(f"/users/{subject}", headers=_bearer(admin_token))
        assert found.status_code == 200, found.text
        assert found.json()["subject"] == subject
        missing = http.get(f"/users/{_UNKNOWN_SUBJECT}", headers=_bearer(admin_token))
        assert missing.status_code == 404, missing.text
        assert missing.json()["error"] == "unknown_user"
        print(f"  [4/{_STEPS}] GET /users/{{subject}} -> 200 ; subject inconnu -> 404")

        renamed = http.put(
            f"/users/{subject}",
            json={"email": ALICE_RENAMED_EMAIL, "roles": ["admin", "billing"]},
            headers=_bearer(admin_token),
        )
        assert renamed.status_code == 200, renamed.text
        assert renamed.json()["email"] == ALICE_RENAMED_EMAIL
        assert renamed.json()["roles"] == ["admin", "billing"]
        conflict = http.put(
            f"/users/{subject}",
            json={"email": BOB_EMAIL},
            headers=_bearer(admin_token),
        )
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["error"] == "email_exists"
        invalid = http.put(
            f"/users/{subject}",
            json={"pseudo": "x"},
            headers=_bearer(admin_token),
        )
        assert invalid.status_code == 400, invalid.text
        assert invalid.json()["error"] == "invalid_request"
        print(
            f"  [5/{_STEPS}] PUT -> 200 (email + rôles) ; email pris -> 409 ; champ inconnu -> 400"
        )

        verifier = "puridentity-consent-verifier-0123456789abcdefghijklmnop"
        params = {
            "response_type": "code",
            "client_id": CONSENT_CLIENT,
            "redirect_uri": CONSENT_REDIRECT_URI,
            "scope": "openid profile",
            "state": "st-385",
            "code_challenge": _s256(verifier),
            "code_challenge_method": "S256",
        }
        authorize_url = f"{SERVER_URL}/authorize?{urlencode(params)}"
        login = http.post(
            "/login",
            data={
                "username": ALICE_RENAMED_EMAIL,
                "password": "password",
                "next": authorize_url,
            },
            follow_redirects=False,
        )
        assert login.status_code == 302, login.text
        authorize = http.get(authorize_url, follow_redirects=False)
        assert authorize.status_code == 302, authorize.text
        assert authorize.headers["location"].startswith("/consent?"), authorize.headers
        decision = http.post(
            "/consent",
            data={**params, "nonce": "", "response_mode": "", "action": "authorize"},
            follow_redirects=False,
        )
        assert decision.status_code == 302, decision.text
        assert decision.headers["location"].startswith(CONSENT_REDIRECT_URI)
        consents = http.get(f"/users/{subject}/consents", headers=_bearer(admin_token))
        assert consents.status_code == 200, consents.text
        entries = consents.json()["items"]
        assert [entry["client_id"] for entry in entries] == [CONSENT_CLIENT], entries
        filtered = http.get(
            f"/users/{subject}/consents",
            params={"client_id": CONSENT_CLIENT},
            headers=_bearer(admin_token),
        )
        assert filtered.status_code == 200, filtered.text
        assert [entry["client_id"] for entry in filtered.json()["items"]] == [CONSENT_CLIENT], (
            filtered.text
        )
        absent = http.get(
            f"/users/{subject}/consents",
            params={"client_id": "autre-app"},
            headers=_bearer(admin_token),
        )
        assert absent.status_code == 200, absent.text
        assert absent.json()["items"] == [], absent.text
        print(
            f"  [6/{_STEPS}] consentement accordé (login -> /authorize -> /consent), "
            "listé, filtré par client_id (autre client -> vide)"
        )

        kept = http.delete(
            f"/users/{subject}/consents",
            params={"client_id": "autre-app"},
            headers=_bearer(admin_token),
        )
        assert kept.status_code == 204, kept.text
        still_there = http.get(f"/users/{subject}/consents", headers=_bearer(admin_token))
        assert len(still_there.json()["items"]) == 1, still_there.text
        revoked = http.delete(f"/users/{subject}/consents", headers=_bearer(admin_token))
        assert revoked.status_code == 204, revoked.text
        emptied = http.get(f"/users/{subject}/consents", headers=_bearer(admin_token))
        assert emptied.json()["items"] == [], emptied.text
        print(
            f"  [7/{_STEPS}] DELETE .../consents filtré -> 204 (inchangé) ; "
            "tout révoqué -> 204, listing vide"
        )

        weak = http.post(
            f"/users/{subject}/password",
            json={"password": "court"},
            headers=_bearer(admin_token),
        )
        assert weak.status_code == 400, weak.text
        assert weak.json()["error"] == "invalid_password"
        applied = http.post(
            f"/users/{subject}/password",
            json={"password": NEW_PASSWORD},
            headers=_bearer(admin_token),
        )
        assert applied.status_code == 204, applied.text
        stale = http.post(
            "/login",
            data={"username": ALICE_RENAMED_EMAIL, "password": "password", "next": "/"},
            follow_redirects=False,
        )
        assert stale.status_code == 302, stale.text
        assert "error=" in stale.headers["location"], stale.headers
        fresh = http.post(
            "/login",
            data={"username": ALICE_RENAMED_EMAIL, "password": NEW_PASSWORD, "next": "/"},
            follow_redirects=False,
        )
        assert fresh.status_code == 302, fresh.text
        assert fresh.headers["location"] == "/", fresh.headers
        assert "set-cookie" in fresh.headers, fresh.headers
        print(
            f"  [8/{_STEPS}] reset mot de passe -> 204 (politique appliquée) ; "
            "ancien refusé, nouveau accepté"
        )

        first_reset = http.post(f"/users/{subject}/mfa/reset", headers=_bearer(admin_token))
        assert first_reset.status_code == 204, first_reset.text
        repeated_reset = http.post(f"/users/{subject}/mfa/reset", headers=_bearer(admin_token))
        assert repeated_reset.status_code == 204, repeated_reset.text
        print(f"  [9/{_STEPS}] POST .../mfa/reset -> 204 (idempotent)")

        bob = next(item for item in page["items"] if item["email"] == BOB_EMAIL)
        bob_subject = str(bob["subject"])
        deactivated = http.put(
            f"/users/{bob_subject}",
            json={"is_active": False},
            headers=_bearer(admin_token),
        )
        assert deactivated.status_code == 200, deactivated.text
        assert deactivated.json()["is_active"] is False, deactivated.text
        blocked = http.post(
            "/login",
            data={"username": BOB_EMAIL, "password": "password", "next": "/"},
            follow_redirects=False,
        )
        assert blocked.status_code == 302, blocked.text
        assert "error=" in blocked.headers["location"], blocked.headers
        assert "set-cookie" not in blocked.headers, blocked.headers
        reactivated = http.put(
            f"/users/{bob_subject}",
            json={"is_active": True},
            headers=_bearer(admin_token),
        )
        assert reactivated.status_code == 200, reactivated.text
        restored = http.post(
            "/login",
            data={"username": BOB_EMAIL, "password": "password", "next": "/"},
            follow_redirects=False,
        )
        assert restored.status_code == 302, restored.text
        assert restored.headers["location"] == "/", restored.headers
        print(
            f"  [10/{_STEPS}] PUT {{'is_active': false}} -> 200, login bloqué "
            "(« login ni token ») ; réactivation -> login restauré"
        )

        deleted = http.delete(f"/users/{bob_subject}", headers=_bearer(admin_token))
        assert deleted.status_code == 204, deleted.text
        gone = http.get(f"/users/{bob_subject}", headers=_bearer(admin_token))
        assert gone.status_code == 404, gone.text
        remaining = http.get("/users", headers=_bearer(admin_token)).json()
        assert all(item["email"] != BOB_EMAIL for item in remaining["items"]), remaining
        print(f"  [11/{_STEPS}] DELETE -> 204, relecture -> 404, compte absent de la liste")
    print()


def main() -> None:
    """Lance le serveur dédié puis le scénario d'administration des comptes."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            api_resources=_API_RESOURCES,
            users=_USERS,
            users_seed=_USERS_SEED,
            extra_settings={
                "admin_required_claim_values": ["admin"],
                # La fonction MFA est activée : la révocation d'enrollment
                # répond 204 (issue #385) au lieu du refus feature absente.
                "mfa_enabled": True,
            },
        ) as server_url,
    ):
        print(f"\nScénario administration des comptes (deadline={_DEADLINE}s, {server_url})...")
        _run_scenario()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
