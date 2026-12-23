"""Smoke test du sample ``external-oidc-client`` (login provider externe, issue #391).

Démarre un mini-IdP OIDC de démonstration (thread uvicorn dans ce processus,
port 8138) et un serveur PurIdentityServer complet (port 8137), puis rejoue :

1. ``GET /identity-providers`` sans jeton -> 401 (authorizer admin) ;
2. création du provider `mini` par l'API admin -> 201 (secret jamais relu) ;
3. bouton visible immédiatement sur la page de login (hot reload) ;
4. flux OIDC complet (découverte, PKCE, `id_token` vérifié) -> session locale
   `loa1`, compte provisionné (preuve : `/mfa` accessible) ;
5. reconnexion avec le même `sub` mais un email différent côté provider ->
   même compte lié, session retrouvée ;
6. suppression du provider -> bouton disparu, nouveau flux refusé ;
7. provider `oauth2` (issue #392) : endpoints configurés, token sans
   `id_token`, identité depuis `userinfo` seul -> session locale.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/external-oidc-client/smoke_test.py
"""

from __future__ import annotations

import secrets
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import jwt
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from jwt.algorithms import RSAAlgorithm

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

OP_PORT = 8137
IDP_PORT = 8138
OP_URL = f"http://{HOST}:{OP_PORT}"
IDP_ISSUER = f"http://127.0.0.1:{IDP_PORT}"

_HTTP_TIMEOUT = 15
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

_PROVIDER_SECRET = "mini-provider-secret"


def _pkce_challenge(verifier: str) -> str:
    import base64
    import hashlib

    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _build_mini_idp(issuer: str) -> FastAPI:
    """Mini-IdP OIDC minimal : discovery, authorize auto-approuvé, token, JWKS, userinfo."""
    app = FastAPI()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "mini-key-1"
    jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    app.state.private_pem = pem
    app.state.kid = kid
    app.state.jwk = jwk
    app.state.codes: dict[str, dict[str, str]] = {}
    app.state.tokens: dict[str, dict[str, object]] = {}
    app.state.claims: dict[str, object] = {
        "sub": "mini-sub-1",
        "email": "alice@external.example",
        "email_verified": True,
        "name": "Alice External",
    }
    app.state.omit_id_token = False

    @app.get("/.well-known/openid-configuration")
    async def discovery() -> dict[str, str]:
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "userinfo_endpoint": f"{issuer}/userinfo",
        }

    @app.get("/.well-known/jwks.json")
    async def jwks() -> dict[str, object]:
        return {"keys": [app.state.jwk]}

    @app.get("/authorize")
    async def authorize(request: Request) -> RedirectResponse:
        params = request.query_params
        code = secrets.token_urlsafe(16)
        app.state.codes[code] = {
            "nonce": params.get("nonce", ""),
            "challenge": params.get("code_challenge", ""),
            "client_id": params.get("client_id", ""),
            "redirect_uri": params.get("redirect_uri", ""),
        }
        separator = "&" if "?" in params.get("redirect_uri", "") else "?"
        target = f"{params['redirect_uri']}{separator}code={code}&state={params.get('state', '')}"
        return RedirectResponse(target, status_code=302)

    @app.post("/token")
    async def token(request: Request) -> JSONResponse:
        form = await request.form()
        stored = app.state.codes.pop(str(form.get("code", "")), None)
        if stored is None:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if _pkce_challenge(str(form.get("code_verifier", ""))) != stored["challenge"]:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        claims: dict[str, object] = {
            "iss": issuer,
            "aud": stored["client_id"],
            "sub": app.state.claims["sub"],
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
            "nonce": stored["nonce"],
            "email": app.state.claims.get("email", ""),
            "email_verified": app.state.claims.get("email_verified", False),
            "name": app.state.claims.get("name", ""),
        }
        access_token = secrets.token_urlsafe(24)
        app.state.tokens[access_token] = dict(app.state.claims)
        if app.state.omit_id_token:
            return JSONResponse({"access_token": access_token, "token_type": "Bearer"})
        id_token = jwt.encode(
            claims, app.state.private_pem, algorithm="RS256", headers={"kid": kid}
        )
        return JSONResponse(
            {"access_token": access_token, "id_token": id_token, "token_type": "Bearer"}
        )

    @app.get("/userinfo")
    async def userinfo(request: Request) -> JSONResponse:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        claims = app.state.tokens.get(token)
        if claims is None:
            return JSONResponse({"error": "invalid_token"}, status_code=401)
        return JSONResponse(dict(claims))

    return app


def _start_mini_idp() -> tuple[FastAPI, uvicorn.Server, threading.Thread]:
    issuer = f"http://127.0.0.1:{IDP_PORT}"
    app = _build_mini_idp(issuer)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=IDP_PORT, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "mini-IdP non démarré"
    return app, server, thread


def _token() -> str:
    response = httpx.post(
        f"{OP_URL}/token",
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


def _external_login(http: httpx.Client, name: str = "mini") -> httpx.Response:
    """Rejoue départ (OP) -> authorize (mini-IdP) -> callback (OP), sans suivre."""
    start = http.get(
        f"{OP_URL}/auth/external/{name}/login", params={"next": "/mfa"}, follow_redirects=False
    )
    assert start.status_code == 302, start.text
    with httpx.Client(timeout=_HTTP_TIMEOUT) as real:
        back = real.get(start.headers["location"], follow_redirects=False)
    assert back.status_code == 302, back.text
    callback = urlsplit(back.headers["location"])
    return http.get(f"{OP_URL}{callback.path}?{callback.query}", follow_redirects=False)


def _run_scenario(mini_app: FastAPI) -> None:
    """Joue le cycle de vie complet d'un provider externe de démonstration."""
    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        anonymous = http.get(f"{OP_URL}/identity-providers")
        assert anonymous.status_code == 401, anonymous.text
        print("  [1/10] GET /identity-providers sans jeton -> 401 (authorizer admin)")

        token = _token()
        created = http.post(
            f"{OP_URL}/identity-providers",
            json={
                "name": "mini",
                "type": "oidc",
                "issuer": IDP_ISSUER,
                "client_id": "op-client",
                "client_secret": _PROVIDER_SECRET,
                "button_label": "Mini IdP",
            },
            headers=_auth(token),
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["client_secret_configured"] is True
        assert "client_secret" not in body
        print("  [2/10] POST /identity-providers (mini) -> 201, secret jamais renvoyé")

        login_page = http.get(f"{OP_URL}/login")
        assert "/auth/external/mini/login" in login_page.text
        assert "Mini IdP" in login_page.text
        print("  [3/10] /login : bouton Mini IdP visible immédiatement (hot reload)")

        callback = _external_login(http)
        assert callback.status_code == 302, callback.text
        assert callback.headers["location"] == "/mfa"
        mfa_page = http.get(f"{OP_URL}/mfa")
        assert mfa_page.status_code == 200, mfa_page.text
        print("  [4/10] flux OIDC complet -> session locale (compte provisionné, /mfa OK)")

        mini_app.state.claims = {**mini_app.state.claims, "email": "alice.changed@example.com"}
        http.cookies.clear()
        assert http.get(f"{OP_URL}/mfa", follow_redirects=False).status_code == 302
        callback2 = _external_login(http)
        assert callback2.status_code == 302, callback2.text
        assert http.get(f"{OP_URL}/mfa").status_code == 200
        print("  [5/10] reconnexion (même sub, autre email) -> compte lié, session retrouvée")

        deleted = http.delete(f"{OP_URL}/identity-providers/mini", headers=_auth(token))
        assert deleted.status_code == 204, deleted.text
        login_after = http.get(f"{OP_URL}/login")
        assert "/auth/external/mini/login" not in login_after.text
        print("  [6/10] DELETE /identity-providers/mini -> 204, bouton disparu")

        refused = http.get(
            f"{OP_URL}/auth/external/mini/login", params={"next": "/mfa"}, follow_redirects=False
        )
        assert refused.status_code == 302
        assert refused.headers["location"].startswith("/login?error=")
        print("  [7/10] flux vers un provider retiré -> refusé (retour /login en erreur)")

        mini_app.state.omit_id_token = True
        mini_app.state.claims = {
            "sub": "oauth-sub-1",
            "email": "olga@external.example",
            "email_verified": True,
            "name": "Olga OAuth",
        }
        created_oauth = http.post(
            f"{OP_URL}/identity-providers",
            json={
                "name": "oauth-mini",
                "type": "oauth2",
                "authorization_endpoint": f"{IDP_ISSUER}/authorize",
                "token_endpoint": f"{IDP_ISSUER}/token",
                "userinfo_endpoint": f"{IDP_ISSUER}/userinfo",
                "client_id": "op-client",
                "client_secret": _PROVIDER_SECRET,
                "button_label": "OAuth Mini",
            },
            headers=_auth(token),
        )
        assert created_oauth.status_code == 201, created_oauth.text
        oauth_body = created_oauth.json()
        assert oauth_body["type"] == "oauth2"
        assert oauth_body["scopes"] == ["profile", "email"]
        assert "client_secret" not in oauth_body
        print("  [8/10] POST /identity-providers (oauth-mini, type oauth2) -> 201")

        login_oauth = http.get(f"{OP_URL}/login")
        assert "/auth/external/oauth-mini/login" in login_oauth.text
        print("  [9/10] /login : bouton OAuth Mini visible immédiatement")
        http.cookies.clear()
        callback_oauth = _external_login(http, name="oauth-mini")
        assert callback_oauth.status_code == 302, callback_oauth.text
        assert http.get(f"{OP_URL}/mfa").status_code == 200
        print("  [10/10] flux OAuth2 userinfo (sans id_token) -> session locale")

        deleted_oauth = http.delete(f"{OP_URL}/identity-providers/oauth-mini", headers=_auth(token))
        assert deleted_oauth.status_code == 204, deleted_oauth.text
        mini_app.state.omit_id_token = False


def main() -> None:
    """Démarre mini-IdP + OP puis le scénario."""
    started_at = time.monotonic()
    mini_app, idp_server, idp_thread = _start_mini_idp()
    try:
        with (
            watchdog(_DEADLINE),
            run_server(
                port=OP_PORT,
                clients=(_ADMIN_CLIENT,),
                api_resources=_API_RESOURCES,
                extra_settings={"mfa_enabled": True},
            ),
        ):
            print(
                f"\
Scénario provider externe OIDC (OP {OP_PORT}, mini-IdP {IDP_PORT})..."
            )
            _run_scenario(mini_app)
            print()
            print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")
    finally:
        idp_server.should_exit = True
        idp_thread.join(timeout=5)


if __name__ == "__main__":
    main()
