"""Test manuel du transmitter Shared Signals (SSF / CAEP, issue #326).

Smoke test du sample ``ssf-transmitter-client``.

Lance un serveur PurIdentityServer en sous-processus avec une
configuration **spécifique à ce test** (générée par ``smoke_common.py`` :
port 8127, flag ``ssf_enabled``, client ``sample-ssf-transmitter-client``
portant les scopes ``ssf.read``, ``ssf.manage`` et ``admin`` — ce dernier
déclaré par l'ApiResource seed ``management``), puis joue le
scénario :

1. la configuration publiée (``/.well-known/ssf-configuration``)
   annonce ``events_supported``, ``delivery_methods_supported`` et les
   endpoints ``/sse`` ;
2. ``/token`` (client credentials) émet un access_token avec les
   scopes ``ssf.read`` / ``ssf.manage`` ;
3. la création d'un stream poll (``POST /sse``) répond HTTP 201 avec un
   ``stream_id`` opaque, puis ``GET /sse`` le répertorie ;
4. ``POST /sse`` avec ``Content-Type: application/json`` mais un corps
   malformé répond 400 **sans** ``WWW-Authenticate`` (le corps est
   validé avant l'authentification, RFC 8935 §2.1) ;
5. ``/sse/verification`` (rejeu du SET de vérification) répond 204 et le
   SET signé RS256 vérifie contre le JWKS du serveur ;
6. ``POST /sse/{stream_id}/events`` rend le SET de vérification une
   seule fois (``sets`` = map ``jti -> SET JWT``, RFC 8936 §2.3), puis la
   file est vide (``moreAvailable: false``) ;
7. ``POST /admin/ssf/events`` (``session-revoked``) émet le SET CAEP
   correspondant sans aucune action concrète : le corps porte
   ``initiating_entity: admin`` et le ``reason_admin`` fourni
   (CAEPIOP-3.1) ;
8. ``POST /admin/ssf/events`` (``credential-change``) exécute la
   rotation réelle des clés : l'événement devient éligible (fenêtre de
   60 s) et le poll suivant livre le SET CAEP, dont le corps porte
   l'URI ``credential-change`` et l'identité opaque ``sub_id`` (aucune
   ``sub`` en clair, aucun ``exp``) ;
9. un **second client** (scopes ``ssf.read`` / ``ssf.manage``) est
   cloisonné du stream du premier (issue #346) : sa liste est vide et
   lecture, statut, suppression, vérification et poll du stream tier
   répondent tous 404 — sans révéler son existence ;
10. ``DELETE /sse?stream_id=…`` répond 204, puis ``GET``/``DELETE`` du
    stream supprimé répondent 404.

Exécution (le serveur est lancé par le test lui-même)::

    uv run python samples/ssf-transmitter-client/smoke_test.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import jwt
from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8127
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

CLIENT_ID = "sample-ssf-transmitter-client"
CLIENT_SECRET = "sample-ssf-secret"
SCOPES = "ssf.read ssf.manage admin"

#: Second client (issue #346) : scopes SSF mais aucun stream à lui.
_OTHER_CLIENT_ID = "sample-ssf-transmitter-other"
_OTHER_CLIENT_SECRET = "sample-ssf-other-secret"

_CLIENTS = (
    {
        "client_id": CLIENT_ID,
        "client_type": "confidential",
        "client_secret": CLIENT_SECRET,
        "scopes": SCOPES,
        "grant_types": ["client_credentials"],
    },
    {
        "client_id": _OTHER_CLIENT_ID,
        "client_type": "confidential",
        "client_secret": _OTHER_CLIENT_SECRET,
        "scopes": "ssf.read ssf.manage",
        "grant_types": ["client_credentials"],
    },
)

_API_RESOURCES = ({"name": "management", "display_name": "API de gestion", "scopes": ["admin"]},)

_SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
_CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"

_HTTP_TIMEOUT = 30
_DEADLINE = 90


def _auth(token: str) -> dict[str, str]:
    """En-tête ``Authorization`` Bearer."""
    return {"Authorization": f"Bearer {token}"}


def _create_stream(http: httpx.Client, token: str) -> tuple[int, dict]:
    """Tente la création d'un stream poll et renvoie ``(statut, corps)``."""
    body = {
        "aud": CLIENT_ID,
        "events_requested": [_SESSION_REVOKED, _CREDENTIAL_CHANGE],
        "delivery": {
            "method": "urn:ietf:rfc:8936",
            "endpoint_url": f"{SERVER_URL}/sse/{{stream_id}}/events",
        },
    }
    response = http.post("/sse", json=body, headers=_auth(token))
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    return response.status_code, payload


def _poll(http: httpx.Client, token: str, stream_id: str) -> dict:
    """Appelle le endpoint de poll et renvoie le corps (200 attendu)."""
    response = http.post(
        f"/sse/{stream_id}/events",
        json={"maxEvents": 10, "returnImmediately": True},
        headers=_auth(token),
    )
    if response.status_code != 200:
        raise AssertionError(f"poll HTTP {response.status_code} : {response.text}")
    return response.json()


def _verify_set(http: httpx.Client, set_token: str) -> dict:
    """Vérifie un SET contre le JWKS du serveur et renvoie son payload."""
    jwks = http.get("/.well-known/jwks.json").json()
    header = jwt.get_unverified_header(set_token)
    key = next(k for k in jwks["keys"] if k.get("kid") == header.get("kid"))
    payload = jwt.decode(
        set_token,
        jwt.algorithms.RSAAlgorithm.from_jwk(key),
        algorithms=["RS256"],
        audience=CLIENT_ID,
        issuer=SERVER_URL,
        options={"verify_exp": False},
    )
    if header.get("typ") != "secevent+jwt":
        raise AssertionError(f"typ de SET inattendu : {header.get('typ')!r}")
    return payload


def _check_metadata(http: httpx.Client) -> None:
    """Vérifie la découverte SSF (métadonnées publiques)."""
    metadata = http.get("/.well-known/ssf-configuration")
    if metadata.status_code != 200:
        raise AssertionError(f"ssf-configuration HTTP {metadata.status_code}")
    body = metadata.json()
    if _SESSION_REVOKED not in body["events_supported"]:
        raise AssertionError("ssf-configuration : session-revoked non annoncé")
    if "urn:ietf:rfc:8935" not in body["delivery_methods_supported"]:
        raise AssertionError("ssf-configuration : livraison push (RFC 8935) non annoncée")
    if "urn:ietf:rfc:8936" not in body["delivery_methods_supported"]:
        raise AssertionError("ssf-configuration : livraison poll (RFC 8936) non annoncée")
    for endpoint_key in (
        "configuration_endpoint",
        "status_endpoint",
        "verification_endpoint",
    ):
        if not str(body.get(endpoint_key, "")).startswith(f"{SERVER_URL}/sse"):
            raise AssertionError(f"ssf-configuration : {endpoint_key} absent ou inattendu")
    print("  [ok] /.well-known/ssf-configuration")


def _fetch_token(http: httpx.Client) -> str:
    """Obtient un access_token client credentials et vérifie les scopes SSF."""
    token_response = http.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "scope": SCOPES,
        },
    )
    if token_response.status_code != 200:
        raise AssertionError(f"/token HTTP {token_response.status_code} : {token_response.text}")
    token_body = token_response.json()
    granted = set(token_body.get("scope", "").split())
    if not {"ssf.read", "ssf.manage"} <= granted:
        raise AssertionError(f"scopes SSF non accordés : {granted}")
    print("  [ok] access_token client_credentials avec ssf.read / ssf.manage")
    return str(token_body["access_token"])


def _check_stream(http: httpx.Client, token: str) -> str:
    """Crée un stream poll, le répertorie et vérifie la rejetion d'un corps cassé."""
    status, created = _create_stream(http, token)
    if status != 201:
        raise AssertionError(f"création du stream HTTP {status} : {created}")
    stream_id = created["stream_id"]
    print(f"  [ok] POST /sse -> 201 (stream_id={stream_id[:12]}...)")

    listed = http.get("/sse", headers=_auth(token))
    if listed.status_code != 200 or stream_id not in [
        item.get("stream_id") for item in listed.json()
    ]:
        raise AssertionError(f"GET /sse : le stream créé manque ({listed.text})")
    print("  [ok] GET /sse répertorie le stream créé")

    broken = http.post(
        "/sse",
        content=b"{not json",
        headers={**_auth(token), "Content-Type": "application/json"},
    )
    if broken.status_code != 400:
        raise AssertionError(f"corps malformé : HTTP {broken.status_code} au lieu de 400")
    if "WWW-Authenticate" in broken.headers:
        raise AssertionError("corps malformé : WWW-Authenticate présent avant l'auth")
    print("  [ok] POST /sse corps malformé -> 400 sans WWW-Authenticate")
    return stream_id


def _check_verification(http: httpx.Client, token: str, stream_id: str) -> None:
    """Déclenche la vérification et contrôle le SET signé rendu au poll."""
    verify = http.post(
        "/sse/verification",
        json={"stream_id": stream_id, "state": "state-1234"},
        headers=_auth(token),
    )
    if verify.status_code != 204:
        raise AssertionError(f"/sse/verification HTTP {verify.status_code} : {verify.text}")
    print("  [ok] POST /sse/verification -> 204")

    fetched = _poll(http, token, stream_id)
    drained = _poll(http, token, stream_id)
    if len(fetched["sets"]) != 1 or drained["sets"] or drained["moreAvailable"]:
        raise AssertionError(
            f"poll : le SET de vérification n'est pas rendu une seule fois ({fetched} / {drained})"
        )
    (verification_token,) = fetched["sets"].values()
    verification_set = _verify_set(http, verification_token)
    if len(verification_set.get("events", {})) != 1:
        raise AssertionError(
            f"SET de vérification : événements inattendus {sorted(verification_set['events'])}"
        )
    print("  [ok] SET de vérification signé RS256 + rendu unique au poll")


def _check_session_revoked(http: httpx.Client, token: str, stream_id: str) -> None:
    """Déclenche ``session-revoked`` (administration) et contrôle le SET livré."""
    admin = http.post(
        "/admin/ssf/events",
        json={
            "event": "session-revoked",
            "sub": CLIENT_ID,
            "reason": "Révocation administrative (smoke test)",
        },
        headers=_auth(token),
    )
    if admin.status_code not in (200, 202):
        raise AssertionError(f"/admin/ssf/events HTTP {admin.status_code} : {admin.text}")
    print("  [ok] POST /admin/ssf/events -> session-revoked émis")

    delivered = _poll(http, token, stream_id)
    if len(delivered["sets"]) != 1:
        raise AssertionError(f"poll session-revoked : {len(delivered['sets'])} SET au lieu de 1")
    (set_token,) = delivered["sets"].values()
    session_set = _verify_set(http, set_token)
    body = session_set.get("events", {}).get(_SESSION_REVOKED)
    if not isinstance(body, dict):
        raise AssertionError(f"SET CAEP : session-revoked absent ({session_set.get('events')})")
    if body.get("initiating_entity") != "admin":
        raise AssertionError(f"initiating_entity inattendu : {body.get('initiating_entity')!r}")
    reason = body.get("reason_admin")
    if not isinstance(reason, dict) or reason.get("en") != "Révocation administrative (smoke test)":
        raise AssertionError(f"reason_admin absent ou incorrect : {reason!r}")
    print("  [ok] SET CAEP session-revoked (initiating_entity=admin, reason_admin)")


def _check_credential_change(http: httpx.Client, token: str, stream_id: str) -> None:
    """Déclenche une rotation de clés réelle et contrôle le SET CAEP livré."""
    admin = http.post(
        "/admin/ssf/events",
        json={
            "event": "credential-change",
            "sub": CLIENT_ID,
            "reason": "Rotation des clés de signature (smoke test)",
        },
        headers=_auth(token),
    )
    if admin.status_code not in (200, 202):
        raise AssertionError(f"/admin/ssf/events HTTP {admin.status_code} : {admin.text}")
    print("  [ok] POST /admin/ssf/events -> rotation de clés exécutée")

    delivered = _poll(http, token, stream_id)
    if len(delivered["sets"]) != 1:
        raise AssertionError(f"poll CAEP : {len(delivered['sets'])} SET au lieu de 1")
    (caep_token,) = delivered["sets"].values()
    caep_set = _verify_set(http, caep_token)
    after = _poll(http, token, stream_id)
    if after["sets"] or after["moreAvailable"]:
        raise AssertionError(f"poll CAEP : file non vidée après livraison ({after})")

    if _CREDENTIAL_CHANGE not in caep_set.get("events", {}):
        raise AssertionError(
            f"SET CAEP : credential-change absent ({sorted(caep_set.get('events', {}))})"
        )
    if caep_set.get("sub") or caep_set.get("exp"):
        raise AssertionError(f"SET CAEP : sub/exp interdits présents ({sorted(caep_set)})")
    sub_id = caep_set.get("sub_id")
    formats = sub_id.get("format") if isinstance(sub_id, dict) else None
    if formats == "iss_sub":
        if sub_id.get("iss") != SERVER_URL or not sub_id.get("sub"):
            raise AssertionError(f"sub_id iss_sub incomplet : {sub_id!r}")
    elif formats == "opaque":
        if not sub_id.get("sub"):
            raise AssertionError(f"sub_id opaque incomplet : {sub_id!r}")
    else:
        raise AssertionError(f"format de sub_id inattendu : {sub_id!r}")
    print("  [ok] SET CAEP credential-change (sub_id sans sub/exp en clair)")


def _check_delete(http: httpx.Client, token: str, stream_id: str) -> None:
    """Supprime le stream puis vérifie les 404 subséquents."""
    deleted = http.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token))
    if deleted.status_code != 204:
        raise AssertionError(f"DELETE /sse?stream_id= HTTP {deleted.status_code}")
    gone = http.get("/sse", params={"stream_id": stream_id}, headers=_auth(token))
    if gone.status_code != 404:
        raise AssertionError(f"GET du stream supprimé HTTP {gone.status_code} au lieu de 404")
    again = http.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token))
    if again.status_code != 404:
        raise AssertionError(f"DELETE du stream supprimé HTTP {again.status_code} au lieu de 404")
    print("  [ok] DELETE /sse?stream_id= -> 204, puis 404 après suppression")


def _check_isolation(http: httpx.Client, token_a: str, stream_id: str) -> None:
    """Vérifie qu'un second client est cloisonné du stream du premier (issue #346)."""
    response = http.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": _OTHER_CLIENT_ID,
            "client_secret": _OTHER_CLIENT_SECRET,
            "scope": "ssf.read ssf.manage",
        },
    )
    if response.status_code != 200:
        raise AssertionError(f"/token (2e client) HTTP {response.status_code} : {response.text}")
    token_b = str(response.json()["access_token"])

    listed = http.get("/sse", headers=_auth(token_b))
    if listed.status_code != 200 or listed.json():
        raise AssertionError(f"GET /sse (2e client) : liste non vide ({listed.text})")
    print("  [ok] 2e client : GET /sse -> liste vide (cloisonné)")

    checks = (
        http.get("/sse", params={"stream_id": stream_id}, headers=_auth(token_b)),
        http.get("/sse/status", params={"stream_id": stream_id}, headers=_auth(token_b)),
        http.delete("/sse", params={"stream_id": stream_id}, headers=_auth(token_b)),
        http.post(
            "/sse/verification",
            json={"stream_id": stream_id, "state": "s"},
            headers=_auth(token_b),
        ),
        http.post(
            f"/sse/{stream_id}/events",
            json={"maxEvents": 1, "returnImmediately": True},
            headers=_auth(token_b),
        ),
    )
    for response in checks:
        if response.status_code != 404:
            raise AssertionError(
                f"cloisonnement : HTTP {response.status_code} au lieu de 404 ({response.text})"
            )
    print("  [ok] 2e client : lecture / statut / suppression / vérification / poll -> 404")

    intact = http.get("/sse", params={"stream_id": stream_id}, headers=_auth(token_a))
    if intact.status_code != 200:
        raise AssertionError(f"le stream du 1er client a été altéré : HTTP {intact.status_code}")
    print("  [ok] le stream du 1er client est intact")


def _check_ssrf(http: httpx.Client, token: str, stream_id: str) -> None:
    """Refuse les destinations push dangereuses à la création (issue #347).

    Le contrôle d'adresse (loopback, RFC 1918, link-local) n'est pas
    démontré ici : l'OP local écoute en loopback, ce qui ouvre les
    destinations locales (même mécanique que les autres garde du
    dépôt). Les deux contrôles ci-dessous, eux, s'appliquent partout.
    """
    for endpoint in ("file:///etc/passwd", "http://user:pass@127.0.0.1:1/set"):
        response = http.post(
            "/sse",
            json={
                "events_requested": [_SESSION_REVOKED],
                "delivery": {"method": "urn:ietf:rfc:8935", "endpoint_url": endpoint},
            },
            headers=_auth(token),
        )
        if response.status_code != 400:
            raise AssertionError(
                f"push vers {endpoint} : HTTP {response.status_code} au lieu de 400"
            )
    intact = http.get("/sse", params={"stream_id": stream_id}, headers=_auth(token))
    if intact.status_code != 200:
        raise AssertionError(f"le stream existant a été altéré : HTTP {intact.status_code}")
    print("  [ok] POST /sse push (file://, identifiants) -> 400, stream intact")


def _scenario(http: httpx.Client) -> None:
    """Joue le scénario complet du transmitter SSF."""
    _check_metadata(http)
    token = _fetch_token(http)
    stream_id = _check_stream(http, token)
    _check_verification(http, token, stream_id)
    _check_session_revoked(http, token, stream_id)
    _check_credential_change(http, token, stream_id)
    _check_isolation(http, token, stream_id)
    _check_ssrf(http, token, stream_id)
    _check_delete(http, token, stream_id)


def _run_scenario() -> None:
    """Joue le scénario de bout en bout."""
    with httpx.Client(base_url=SERVER_URL, follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        _scenario(http)


def main() -> int:
    """Exécute le smoke test et renvoie le code de retour."""
    print(f"smoke SSF transmitter (port {SERVER_PORT})...")
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=_CLIENTS,
            api_resources=_API_RESOURCES,
            extra_settings={"ssf_enabled": True},
        ),
    ):
        _run_scenario()
    print("smoke SSF transmitter OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
