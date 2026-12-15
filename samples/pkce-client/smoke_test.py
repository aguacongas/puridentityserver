"""Smoke test du flow Authorization Code + PKCE et du RP-Initiated Logout.

Lance le serveur puridentityserver et le client de démonstration en sous-processus,
exécute le flux complet et vérifie chaque étape :

1. `/authorize` sans `code_challenge` pour ce client public est refusé
   `invalid_request` (PKCE exigé, RFC 7636 §4.4, issue #349) ;
2. la page d'accueil du client répond ;
3. `/login` redirige le navigateur vers la page de login du serveur
   (`?next=<authorize>` avec challenge PKCE S256) ;
4. le login réel du serveur (`/login`, cookie de session) est validé et
   redirige vers l'URL `/authorize` construite par le client ;
5. le serveur émet un `code` d'autorisation pour l'utilisateur connecté ;
6. `/callback` échange le code, vérifie l'`id_token` (JWKS), appelle
   `/userinfo` avec le Bearer token et affiche les claims ;
7. le rejeu d'un code consommé est refusé ;
8. `/logout` déclenche le RP-Initiated Logout : `id_token_hint` + URI de
   sortie enregistrée + `state` vers `/end_session`, qui efface le cookie
   et redirige vers `/post-logout` (state rejoué) ;
9. la session locale du client est purgée (plus de bouton de déconnexion).

Les sous-processus sont terminés dans tous les cas (``finally``). Un
garde-fou borne la durée totale afin de ne jamais bloquer.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/pkce-client/smoke_test.py
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]

HOST = "127.0.0.1"
SERVER_PORT = 8000
CLIENT_PORT = 5173
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"
CLIENT_URL = f"http://{HOST}:{CLIENT_PORT}"

_HTTP_TIMEOUT = 10
_WAIT_PORT_TIMEOUT = 15
_DEADLINE = 30

_server_proc: subprocess.Popen[bytes] | None = None
_client_proc: subprocess.Popen[bytes] | None = None


def _port_in_use(port: int) -> bool:
    """Indique si un processus écoute déjà sur ``port``."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        return sock.connect_ex((HOST, port)) == 0


def _wait_port(port: int, timeout: float = _WAIT_PORT_TIMEOUT) -> None:
    """Attend que le port ``port`` accepte des connexions, ou expire."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"Port {port} non prêt après {timeout}s")


def _terminate(processes: list[subprocess.Popen[bytes]]) -> None:
    """Force l'arrêt des sous-processus restants."""
    for proc in processes:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _assert_login_redirect(authorize_url: str) -> tuple[str, str]:
    """Valide l'URL d'autorisation construite par le client et renvoie état + nonce."""
    params = parse_qs(urlparse(authorize_url).query)
    assert "code_challenge" in params
    assert params["code_challenge_method"] == ["S256"]
    assert "client_id" in params
    assert params["client_id"] == ["sample-pkce-client"]
    return params["state"][0], params["nonce"][0]


def _run_flow() -> None:
    """Exécute les neuf étapes du flow de bout en bout (login + logout)."""
    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        refused = http.get(
            f"{SERVER_URL}/authorize",
            params={
                "response_type": "code",
                "client_id": "sample-pkce-client",
                "redirect_uri": "http://127.0.0.1:5173/callback",
                "scope": "openid",
                "state": "pkce-refusal",
            },
        )
        assert refused.status_code == 302, refused.text
        refused_query = parse_qs(urlparse(refused.headers["location"]).query)
        assert refused_query["error"] == ["invalid_request"], refused_query
        assert "code_challenge requis" in refused_query["error_description"][0]
        assert "code" not in refused_query
        print(
            "  [1/9] PKCE requis : /authorize sans code_challenge -> invalid_request (issue #349)"
        )

        response = http.get(f"{CLIENT_URL}/")
        assert response.status_code == 200, response.text
        print(f"  [2/9] accueil OK (status={response.status_code})")

        response = http.get(f"{CLIENT_URL}/login")
        assert response.status_code == 302, response.text
        login_page_url = response.headers["location"]
        assert "/login" in urlparse(login_page_url).path, login_page_url
        authorize_url = parse_qs(urlparse(login_page_url).query)["next"][0]
        assert "authorize" in urlparse(authorize_url).path, authorize_url
        state, nonce = _assert_login_redirect(authorize_url)
        print(f"  [3/9] login OK (redirige vers la page de login du serveur, state={state[:8]}...)")

        response = http.post(
            f"{SERVER_URL}/login",
            data={
                "username": "alice@example.com",
                "password": "password",
                "next": authorize_url,
            },
            follow_redirects=False,
        )
        assert response.status_code == 302, response.text
        assert "fastapiusersauth" in response.headers.get("set-cookie", "")
        assert response.headers["location"] == authorize_url
        print("  [4/9] login serveur OK (cookie posé, retour vers /authorize)")

        response = http.get(authorize_url)
        assert response.status_code == 302, response.text
        callback_params = parse_qs(urlparse(response.headers["location"]).query)
        assert callback_params["state"] == [state]
        code = callback_params["code"][0]
        print(f"  [5/9] authorize OK (code={code[:8]}...)")

        callback_url = f"{CLIENT_URL}/callback?code={code}&state={state}"
        response = http.get(callback_url)
        assert response.status_code == 200, response.text
        assert "Connecté" in response.text
        assert "id_token" in response.text
        assert "access_token" in response.text
        assert "UserInfo" in response.text
        assert "alice.martin@example.com" in response.text
        print("  [6/9] callback OK (id_token vérifié + /userinfo interrogé)")

        response = http.get(callback_url)
        assert response.status_code == 400, response.text
        print("  [7/9] rejeu du code refusé OK")

        response = http.get(f"{CLIENT_URL}/logout")
        assert response.status_code == 302, response.text
        end_session_url = response.headers["location"]
        assert "/end_session" in urlparse(end_session_url).path, end_session_url
        logout_params = parse_qs(urlparse(end_session_url).query)
        assert "id_token_hint" in logout_params
        assert logout_params["post_logout_redirect_uri"] == ["http://127.0.0.1:5173/post-logout"]
        logout_state = logout_params["state"][0]
        print(f"  [8/9] logout OK (redirige vers /end_session, state={logout_state[:8]}...)")

        response = http.get(end_session_url)
        assert response.status_code == 302, response.text
        assert response.headers["location"].startswith("http://127.0.0.1:5173/post-logout"), (
            response.headers["location"]
        )
        assert parse_qs(urlparse(response.headers["location"]).query)["state"] == [logout_state]
        assert "fastapiusersauth" in response.headers.get("set-cookie", "")
        assert "Max-Age=0" in response.headers.get("set-cookie", "")
        post_logout_url = response.headers["location"]
        print("  [9/9] end_session OK (cookie effacé, redirection vers /post-logout)")

        response = http.get(post_logout_url)
        assert response.status_code == 200, response.text
        assert "Déconnecté" in response.text
        assert logout_state in response.text
        print("  post-logout OK (page de sortie + state rejoué)")

        response = http.get(f"{CLIENT_URL}/")
        assert response.status_code == 200, response.text
        assert "Se déconnecter" not in response.text
        print("  session locale purgée (accueil sans bouton de déconnexion)")
    print("\n=== FLOW OK ===")
    print(f"nonce contrôlé : {nonce[:8]}...")


def main() -> None:
    """Lance serveur et client, joue le flow, puis termine les processus."""
    global _server_proc, _client_proc

    watchdog = threading.Timer(_DEADLINE, _watchdog_exit)
    watchdog.daemon = True
    watchdog.start()

    if _port_in_use(SERVER_PORT) or _port_in_use(CLIENT_PORT):
        raise SystemExit(
            f"Ports {SERVER_PORT}/{CLIENT_PORT} occupés : arrêtez les serveurs dev "
            "avant de lancer le smoke test."
        )

    started_at = time.monotonic()
    env = os.environ.copy()
    try:
        print("Démarrage du serveur puridentityserver...")
        _server_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "puridentityserver.server:app",
                "--host",
                HOST,
                "--port",
                str(SERVER_PORT),
                "--log-level",
                "warning",
            ],
            cwd=REPO_ROOT,
            env=env,
        )
        _wait_port(SERVER_PORT)

        print("Démarrage du client de démonstration...")
        _client_proc = subprocess.Popen(
            [sys.executable, "samples/pkce-client/app.py"],
            cwd=REPO_ROOT,
            env=env,
        )
        _wait_port(CLIENT_PORT)

        print(f"\nSmoke test (deadline={_DEADLINE}s)...")
        _run_flow()
        print(f"\n=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")
    finally:
        watchdog.cancel()
        _terminate([_server_proc, _client_proc])


def _watchdog_exit() -> None:
    """Force une sortie en cas de blocage du scénario au-delà de `_DEADLINE`."""
    print(f"\nÉCHEC : smoke test bloqué au-delà de {_DEADLINE}s", file=sys.stderr)
    os._exit(2)


if __name__ == "__main__":
    main()
