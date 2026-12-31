#!/usr/bin/env python3
"""Déclenche les événements CAEP exigés par le module interop SSF.

Le module ``openid-ssf-transmitter-stream-caep-interop`` de la suite de
certification attend que l'opérateur déclenche, côté transmitter, chaque
événement CAEP qualifié annoncé par ``events_delivered`` — chez
PurIdentityServer : ``session-revoked`` et ``credential-change`` — dans la
fenêtre de 60 s suivant l'écho de vérification (CAEPIOP-3.1 / 3.2). Les
événements arrivant avant l'écho (« pre-echo ») sont explicitement tolérés
par la suite : le déclencheur émet donc dès qu'un stream est créé.

Lancé par le patch ``conformance-ssf-trigger`` du driver juste avant la
création du module interop (et arrêté en fin de module), il prend d'abord
l'inventaire des streams existants (baseline) et en accuse réception sur
**stdout** (``BASELINE_OK <n>``) : le driver ne déclenche la création du module
qu'après cette ligne, ce qui garantit que le stream du module n'est pas
dans la baseline — sans cette poignée de main, le démarrage du script
(course à la création du stream) serait potentiellement perdu. Il surveille
ensuite ``GET /sse`` jusqu'à la création d'un stream puis appelle
``POST /admin/ssf/events`` une fois par événement. Seul l'accusé passe par
stdout ; toute la trace part sur stderr (visible dans le log du driver).
Inerte en dehors de ce module : aucun autre plan ne crée de stream.

Variables d'environnement :
    SSF_EVENT_TRIGGER_OP_URL          URL racine de l'OP (obligatoire).
    CERTIFICATION_SSF_CLIENT_SECRET   secret du client
        ``certification-ssf-transmitter`` (scope ``ssf.read``, liste des
        streams).
    CERTIFICATION_ADMIN_CLIENT_SECRET secret du client
        ``certification-admin`` (déclenchement administrateur).
    SSF_EVENT_TRIGGER_SECONDS         durée maximale de surveillance
        (défaut : 300).
    SSF_EVENT_TRIGGER_SUBJECT         sujet des événements (défaut :
        ``alice``).

Sortie : ``0`` si les deux événements ont été émis, ``1`` sinon (le module
interop échoue alors de lui-même sur la non-réception).
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

#: Client seed de la certification qui porte les scopes ``ssf.read``/``ssf.manage``.
_SSF_CLIENT_ID = "certification-ssf-transmitter"
#: Client seed administrateur (revendiqué par ``admin_required_claim``).
_ADMIN_CLIENT_ID = "certification-admin"
#: Délai entre deux relevés de la liste des streams.
_POLL_INTERVAL_SECONDS = 1.0
#: Délai maximal d'une requête HTTP vers l'OP.
_REQUEST_TIMEOUT_SECONDS = 10
#: Obtention d'un access token : tentatives et attente entre deux essais.
_TOKEN_ATTEMPTS = 6
_TOKEN_RETRY_SECONDS = 5
#: Relevé de la liste des streams : tentatives et attente entre deux essais.
_STREAM_ATTEMPTS = 3
_STREAM_RETRY_SECONDS = 2
#: Déclenchement d'un événement : tentatives et attente entre deux essais.
_EVENT_ATTEMPTS = 3
_EVENT_RETRY_SECONDS = 2
#: Durée de surveillance par défaut si ``SSF_EVENT_TRIGGER_SECONDS`` est absente.
_DEFAULT_WATCH_SECONDS = 300
#: Sujet des événements émis par défaut.
_DEFAULT_SUBJECT = "alice"
#: Raison fournie pour ``session-revoked`` (CAEPIOP-3.1 : non vide).
_SESSION_REVOKED_REASON = "Déclencheur de certification CAEP interop"


def _ssl_context() -> ssl.SSLContext:
    """Contexte TLS sans vérification (certificat auto-signé du harnais)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _required_env(name: str) -> str:
    """Lit une variable d'environnement obligatoire, sinon arrêt explicite."""
    value = os.environ.get(name, "").strip()
    if not value:
        print(f"[ssf-trigger] variable {name} manquante", file=sys.stderr)
        raise SystemExit(1)
    return value.rstrip("/")


def _client_token(base: str, client_id: str, client_secret: str, scope: str) -> str:
    """Obtient un access token par le grant ``client_credentials``.

    L'OP peut être en cold start (instance hébergée) : six tentatives
    espacées de 5 s, sur le modèle de ``certification/local/admin-token.sh``.
    """
    form: dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        form["scope"] = scope
    request = urllib.request.Request(
        f"{base}/token",
        data=urllib.parse.urlencode(form).encode("ascii"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    for attempt in range(1, _TOKEN_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(
                request, timeout=_REQUEST_TIMEOUT_SECONDS, context=_ssl_context()
            ) as response:
                payload = json.loads(response.read().decode("utf-8"))
            return str(payload["access_token"])
        except (urllib.error.URLError, ValueError, KeyError, OSError) as error:
            if attempt == _TOKEN_ATTEMPTS:
                print(
                    f"[ssf-trigger] jeton {client_id} indisponible après "
                    f"{_TOKEN_ATTEMPTS} tentatives : {error}",
                    file=sys.stderr,
                )
                raise SystemExit(1) from error
            time.sleep(_TOKEN_RETRY_SECONDS)
    raise AssertionError("inatteignable")


def _authorization(token: str) -> dict[str, str]:
    """En-tête ``Authorization`` Bearer."""
    return {"Authorization": f"Bearer {token}"}


def _get_json(base: str, token: str, path: str) -> object:
    """GET JSON de l'OP avec le jeton fourni."""
    request = urllib.request.Request(f"{base}{path}", headers=_authorization(token))
    with urllib.request.urlopen(
        request, timeout=_REQUEST_TIMEOUT_SECONDS, context=_ssl_context()
    ) as response:
        return json.loads(response.read().decode("utf-8"))


def _stream_ids(base: str, token: str) -> set[str]:
    """Identifiants des streams actuellement déclarés côté OP (``GET /sse``).

    Trois relevés espacés de 2 s : une erreur transitoire de l'OP ne doit
    pas interrompre ni l'inventaire initial ni la surveillance.
    """
    last_error: Exception | None = None
    for _ in range(_STREAM_ATTEMPTS):
        try:
            payload = _get_json(base, token, "/sse")
        except (urllib.error.URLError, OSError, ValueError) as error:
            last_error = error
            time.sleep(_STREAM_RETRY_SECONDS)
            continue
        if not isinstance(payload, list):
            return set()
        return {
            str(item.get("stream_id"))
            for item in payload
            if isinstance(item, dict) and item.get("stream_id")
        }
    raise RuntimeError(f"liste des streams injoignable : {last_error}")


def _emit(base: str, admin_token: str, event: str, subject: str, reason: str | None) -> None:
    """Déclenche un événement administrateur (``POST /admin/ssf/events``)."""
    body: dict[str, str] = {"event": event, "sub": subject}
    if reason is not None:
        body["reason"] = reason
    request = urllib.request.Request(
        f"{base}/admin/ssf/events",
        data=json.dumps(body).encode("utf-8"),
        headers={**_authorization(admin_token), "Content-Type": "application/json"},
        method="POST",
    )
    for attempt in range(1, _EVENT_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(
                request, timeout=_REQUEST_TIMEOUT_SECONDS, context=_ssl_context()
            ) as response:
                response.read()
            print(
                f"[ssf-trigger] événement {event} émis pour {subject}",
                file=sys.stderr,
            )
            return
        except (urllib.error.URLError, OSError) as error:
            if attempt == _EVENT_ATTEMPTS:
                raise SystemExit(
                    f"[ssf-trigger] déclenchement {event} impossible : {error}"
                ) from error
            time.sleep(_EVENT_RETRY_SECONDS)


def _wait_for_new_stream(
    base: str, token: str, baseline: set[str], watch_seconds: int
) -> str | None:
    """Surveille ``GET /sse`` jusqu'à l'apparition d'un stream hors baseline."""
    deadline = time.monotonic() + watch_seconds
    while time.monotonic() < deadline:
        created = sorted(_stream_ids(base, token) - baseline)
        if created:
            return created[0]
        time.sleep(_POLL_INTERVAL_SECONDS)
    return None


def main() -> int:
    """Surveille la création du stream interop puis émet les deux événements CAEP."""
    base = _required_env("SSF_EVENT_TRIGGER_OP_URL")
    watch_seconds = int(os.environ.get("SSF_EVENT_TRIGGER_SECONDS", str(_DEFAULT_WATCH_SECONDS)))
    ssf_token = _client_token(
        base,
        _SSF_CLIENT_ID,
        os.environ.get("CERTIFICATION_SSF_CLIENT_SECRET", ""),
        "ssf.read",
    )
    # Inventaire puis accusé sur stdout : le driver attend cette ligne avant
    # de créer le module, ce qui rend l'antériorité de la baseline absolue.
    baseline = _stream_ids(base, ssf_token)
    print(f"BASELINE_OK {len(baseline)}", flush=True)
    print(
        f"[ssf-trigger] inventaire initial : {len(baseline)} stream(s) existant(s)",
        file=sys.stderr,
    )
    admin_token = _client_token(
        base, _ADMIN_CLIENT_ID, os.environ.get("CERTIFICATION_ADMIN_CLIENT_SECRET", ""), "admin"
    )
    stream_id = _wait_for_new_stream(base, ssf_token, baseline, watch_seconds)
    if stream_id is None:
        print(f"[ssf-trigger] aucun stream créé en {watch_seconds} s", file=sys.stderr)
        return 1
    print(
        f"[ssf-trigger] stream {stream_id} détecté : déclenchement des événements",
        file=sys.stderr,
    )
    subject = os.environ.get("SSF_EVENT_TRIGGER_SUBJECT", _DEFAULT_SUBJECT)
    _emit(base, admin_token, "session-revoked", subject, _SESSION_REVOKED_REASON)
    # credential-change sans raison : l'OP exécute la rotation réelle des clés
    # et fournit sa raison par défaut (« OP signing key rotation »).
    _emit(base, admin_token, "credential-change", subject, None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
