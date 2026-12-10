"""Smoke test du sample ``authzen-pep`` : PEP AuthZEN 1.0 contre le PDP de l'OP.

Lance un serveur PurIdentityServer en sous-processus avec une configuration
**spécifique à ce test** (générée par ``smoke_common.py`` : port 8130, client
PEP ``sample-authzen-pep`` authentifié en ``Basic``, feature
``authzen_enabled`` et politique des 9 règles du scénario de certification
§4.4 plus une règle d'obligation), puis joue le scénario :

1. métadonnées du PDP (``/.well-known/authzen-configuration``, §9.1.1) ;
2. décision ``permit`` (règle sujet/action/ressource, §5.5) ;
3. décision ``deny`` (autre sujet) ;
4. décision sur une propriété de ressource (``status = archived``) ;
5. décision sur une propriété de sujet (``role = admin``, exception) ;
6. refus par défaut (aucune règle applicable) ;
7. obligation rendue dans ``context`` (§5.5.1) ;
8. PEP non authentifié → ``401`` + ``WWW-Authenticate`` (§11.3) ;
9. refus d'authentification avec un secret erroné ;
10. ``Content-Type`` non JSON → ``415``, corps malformé → ``400`` (§10.1) ;
11. méthode ``GET`` → ``405`` avec ``Allow: POST`` (§10.1) ;
12. écho de ``X-Request-ID`` sur les réponses (§10.1.3).

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/authzen-pep/smoke_test.py
"""

from __future__ import annotations

import base64
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8130
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

EVALUATION_URL = f"{SERVER_URL}/access/v1/evaluation"
METADATA_URL = f"{SERVER_URL}/.well-known/authzen-configuration"

CLIENT_ID = "sample-authzen-pep"
CLIENT_SECRET = "authzen-pep-demo-secret"

_CLIENTS = (
    {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scopes": "",
        "grant_types": ["client_credentials"],
        "client_type": "confidential",
        "token_endpoint_auth_method": "client_secret_basic",
    },
)

#: Politique des 9 décisions du scénario de certification §4.4 (les règles à
#: propriétés précèdent les règles à identifiants seuls, la règle
#: « administrateur » précède la règle « archivée »), plus une dixième règle de
#: démonstration qui rend une obligation dans ``context`` (§5.5.1).
_RULES: tuple[dict[str, object], ...] = (
    {
        "decision": "permit",
        "action": "write",
        "subject_properties": {"role": "admin"},
        "resource_properties": {"status": "archived"},
    },
    {
        "decision": "deny",
        "subject_id": "alice",
        "action": "write",
        "resource_properties": {"status": "archived"},
    },
    {
        "decision": "permit",
        "subject_id": "alice",
        "action": "delete",
        "resource_id": "record-1",
        "action_properties": {"soft": True},
    },
    {
        "decision": "deny",
        "subject_id": "alice",
        "action": "delete",
        "resource_id": "record-1",
        "action_properties": {"soft": False},
    },
    {"decision": "permit", "subject_id": "alice", "action": "read", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "alice", "action": "write", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "bob", "action": "read", "resource_id": "record-1"},
    {"decision": "deny", "subject_id": "bob", "action": "write", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "alice", "action": "read", "resource_id": "record-2"},
    {
        "decision": "deny",
        "action": "logout",
        "context": {"obligations": ["logout"]},
    },
)

_EXTRA_SETTINGS = {
    "authzen_enabled": True,
    "authzen_rules": _RULES,
}

_HTTP_TIMEOUT = 10
_DEADLINE = 60

#: Identifiant répercuté sur toutes les réponses d'erreur (§10.1.3).
_REQUEST_ID = "smoke-4f7a"


def _evaluate(
    http: httpx.Client,
    *,
    subject: dict[str, object],
    action: dict[str, object],
    resource: dict[str, object],
    secret: str = CLIENT_SECRET,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Soumet une demande d'évaluation avec l'en-tête ``Basic`` du PEP."""
    request_headers = {
        "Authorization": f"Basic {_basic(secret)}",
        "Content-Type": "application/json",
    }
    request_headers.update(headers or {})
    return http.post(
        EVALUATION_URL,
        json={
            "subject": subject,
            "action": action,
            "resource": resource,
        },
        headers=request_headers,
    )


def _basic(secret: str) -> str:
    """Encode ``client_id:secret`` en base64 (RFC 7617)."""
    return base64.b64encode(f"{CLIENT_ID}:{secret}".encode()).decode()


def _record(record_id: str = "record-1", **properties: object) -> dict[str, object]:
    """Construit l'entité ressource ``record`` du scénario §4.4."""
    resource: dict[str, object] = {"type": "record", "id": record_id}
    if properties:
        resource["properties"] = properties
    return resource


def _run_scenario() -> None:
    """Joue le scénario du PEP de bout en bout."""
    alice = {"type": "user", "id": "alice"}
    bob = {"type": "user", "id": "bob"}

    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        response = http.get(METADATA_URL)
        assert response.status_code == 200, response.text
        metadata = response.json()
        assert metadata == {
            "policy_decision_point": SERVER_URL,
            "access_evaluation_endpoint": EVALUATION_URL,
        }
        print(f"  [1/12] métadonnées du PDP OK ({metadata['access_evaluation_endpoint']})")

        response = _evaluate(http, subject=alice, action={"name": "read"}, resource=_record())
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": True}
        print("  [2/12] alice lit record-1 -> permit (règle 1)")

        response = _evaluate(http, subject=bob, action={"name": "write"}, resource=_record())
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": False}
        print("  [3/12] bob écrit record-1 -> deny (règle 4)")

        response = _evaluate(
            http,
            subject=alice,
            action={"name": "write"},
            resource=_record("record-2", status="archived"),
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": False}
        print("  [4/12] alice écrit une ressource archivée -> deny (propriété, règle 5)")

        response = _evaluate(
            http,
            subject={**bob, "properties": {"role": "admin"}},
            action={"name": "write"},
            resource=_record("record-2", status="archived"),
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": True}
        print("  [5/12] administrateur écrit une ressource archivée -> permit (règle 6)")

        response = _evaluate(
            http,
            subject=alice,
            action={"name": "read"},
            resource=_record("record-9"),
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": False}
        print("  [6/12] aucune règle applicable -> refus par défaut")

        response = _evaluate(http, subject=alice, action={"name": "logout"}, resource=_record())
        assert response.status_code == 200, response.text
        assert response.json() == {"decision": False, "context": {"obligations": ["logout"]}}
        print("  [7/12] obligation rendue dans `context` (§5.5.1)")

        response = http.post(
            EVALUATION_URL,
            json={
                "subject": alice,
                "action": {"name": "read"},
                "resource": _record(),
            },
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 401, response.text
        assert response.headers.get("www-authenticate", "").startswith("Basic")
        print("  [8/12] PEP non authentifié -> 401 + WWW-Authenticate")

        response = _evaluate(
            http,
            subject=alice,
            action={"name": "read"},
            resource=_record(),
            secret="mauvais-secret",
        )
        assert response.status_code == 401, response.text
        print("  [9/12] secret PEP erroné -> 401")

        response = http.post(
            EVALUATION_URL,
            content=b'{"subject": {}, }',
            headers={
                "Authorization": f"Basic {_basic(CLIENT_SECRET)}",
                "Content-Type": "text/plain",
            },
        )
        assert response.status_code == 415, response.text
        malformed = http.post(
            EVALUATION_URL,
            content=b"{not json",
            headers={
                "Authorization": f"Basic {_basic(CLIENT_SECRET)}",
                "Content-Type": "application/json",
            },
        )
        assert malformed.status_code == 400, malformed.text
        print("  [10/12] Content-Type non JSON -> 415, corps malformé -> 400 (§10.1)")

        response = http.get(
            EVALUATION_URL,
            headers={"Authorization": f"Basic {_basic(CLIENT_SECRET)}"},
        )
        assert response.status_code == 405, response.text
        assert response.headers.get("allow") == "POST"
        print("  [11/12] méthode GET -> 405 avec Allow: POST")

        rejected = http.post(
            EVALUATION_URL,
            json={"subject": alice, "action": {"name": "read"}, "resource": _record()},
            headers={"Content-Type": "text/plain", "X-Request-ID": _REQUEST_ID},
        )
        permitted = _evaluate(
            http,
            subject=alice,
            action={"name": "read"},
            resource=_record(),
            headers={"X-Request-ID": _REQUEST_ID},
        )
        assert rejected.headers.get("x-request-id") == _REQUEST_ID, rejected.headers
        assert permitted.headers.get("x-request-id") == _REQUEST_ID, permitted.headers
        print(f"  [12/12] écho de X-Request-ID sur les réponses (§10.1.3) : {_REQUEST_ID}")
    print()


def main() -> None:
    """Lance le serveur de test (config spécifique), puis le termine."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            extra_settings=_EXTRA_SETTINGS,
        ),
    ):
        print(f"\nScénario PEP AuthZEN (deadline={_DEADLINE}s)...")
        _run_scenario()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
