"""Tests des ``default_acr_values`` client (issue #374).

- seed statique : liste TOML ou chaîne séparée par des espaces, tuple
  vide si la clé est absente ;
- ``/authorize`` sans ``acr_values`` : le défaut du client sert de
  niveau demandé (cible step-up ``loa2`` comprise) ; une demande
  explicite prime toujours ;
- valeur hors ``acr_values_supported`` publiés : aucun ``acr`` inventé
  (non-régression) ;
- ``prompt=none`` face à un défaut non atteint →
  ``unmet_authentication_requirements`` (RFC 9470 §2) ;
- PAR : le défaut s'applique aussi à la demande poussée.

Le roundtrip DCR vit dans ``test_registration.py`` et la variante CIBA
dans ``test_ciba.py``. Compte dédié : le user store mémoire est partagé
entre les modules de test.
"""

import base64
import hashlib
import re
from urllib.parse import parse_qs, urlparse

import jwt
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.domain.authorization import URN_LOA1, URN_LOA2
from puridentityserver.identity.totp import compute_totp, current_step
from puridentityserver.infrastructure.settings import Settings, _parse_client
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_REDIRECT_URI = "https://app.example/callback"
_PASSWORD = "Motdepasse123!"
_VERIFIER = "verifier-verifier"
_UNPUBLISHED = "urn:example:non-publie"

_CLIENT_JSON = {
    "client_id": "web-app",
    "client_secret": "super-secret",
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
    "client_type": "confidential",
}

_SEED_USERS = {"defaultacr_alice": {"email": "defaultacr@example.com", "password": _PASSWORD}}


def _app(seed: tuple[dict[str, object], ...] | None = None, **settings: object) -> FastAPI:
    """Application de test : login obligatoire, MFA active, compte ``defaultacr`` seedé."""
    options: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "jwks_algorithms": ("RS256",),
        "clients_seed": tuple(seed or (_CLIENT_JSON,)),
        "identity_seed_users": _SEED_USERS,
        "require_login": True,
        "mfa_enabled": True,
    }
    options.update(settings)
    return create_app(Settings(**options))  # type: ignore[arg-type]


def _default_client(**overrides: object) -> dict[str, object]:
    """Client seed portant ``default_acr_values = [urn:openid:eap:loa2]``."""
    return {**_CLIENT_JSON, "default_acr_values": [URN_LOA2], **overrides}


def _s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _authorize_params(**extra: str) -> dict[str, str]:
    """Paramètres d'une demande valide (Authorization Code + PKCE)."""
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": "web-app",
        "redirect_uri": _REDIRECT_URI,
        "scope": "openid profile",
        "state": "st-default",
        "code_challenge": _s256_challenge(_VERIFIER),
        "code_challenge_method": "S256",
    }
    params.update(extra)
    return params


def _session_claims(set_cookie: str) -> dict[str, object]:
    """Décode les claims du cookie de session porté par un en-tête ``Set-Cookie``."""
    match = re.search(r"fastapiusersauth=([^;]+)", set_cookie)
    assert match is not None, set_cookie
    return jwt.decode(match.group(1), options={"verify_signature": False})


def _login(client: TestClient) -> dict[str, object]:
    """Ouvre une session ``defaultacr`` et retourne les claims du cookie posé."""
    response = client.post(
        "/login",
        data={"username": "defaultacr@example.com", "password": _PASSWORD, "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    return _session_claims(response.headers["set-cookie"])


def _query(location: str) -> dict[str, list[str]]:
    """Décode la query string d'une URL de redirection."""
    return parse_qs(urlparse(location).query)


def _current_code(secret: str) -> str:
    """Calcule le code TOTP courant pour ``secret``."""
    return compute_totp(secret, step=current_step())


def _decode(token: str) -> dict[str, object]:
    """Décode un JWT sans vérifier la signature (claims à contrôler)."""
    return jwt.decode(token, options={"verify_signature": False})


def _exchange(client: TestClient, code: str) -> dict[str, object]:
    """Échange un code contre les jetons et retourne les claims de l'``id_token``."""
    payload = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT_URI,
            "client_id": "web-app",
            "client_secret": "super-secret",
            "code_verifier": _VERIFIER,
        },
    ).json()
    return _decode(payload["id_token"])


def test_seed_default_acr_values_accepts_list_and_string() -> None:
    """Le seed lit la liste TOML et la chaîne séparée par des espaces (ordre conservé)."""
    from_list = _parse_client({**_CLIENT_JSON, "default_acr_values": [URN_LOA1, URN_LOA2]})
    from_string = _parse_client({**_CLIENT_JSON, "default_acr_values": f"{URN_LOA1} {URN_LOA2}"})
    absent = _parse_client(dict(_CLIENT_JSON))

    assert from_list.default_acr_values == (URN_LOA1, URN_LOA2)
    assert from_string.default_acr_values == (URN_LOA1, URN_LOA2)
    assert absent.default_acr_values == ()


def test_bare_request_applies_client_default_as_step_up() -> None:
    """Demande sans ``acr_values`` : le défaut ``loa2`` du client déclenche le step-up."""
    with TestClient(_app(seed=(_default_client(),))) as client:
        _login(client)

        response = client.get("/authorize", params=_authorize_params(), follow_redirects=False)

    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("/mfa?next=")
    next_target = _query(location)["next"][0]
    # Le ``next`` rejoue la query traitée (brute) : le défaut est
    # réappliqué à chaque reprise, idempotemment.
    assert urlparse(next_target).path == "/authorize"
    assert _query(next_target)["client_id"] == ["web-app"]
    assert "acr_values" not in _query(next_target)


def test_explicit_acr_values_override_client_default() -> None:
    """La demande explicite prime : ``acr_values=…loa1`` évite le step-up et fait foi."""
    with TestClient(_app(seed=(_default_client(),))) as client:
        _login(client)
        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA1),
            follow_redirects=False,
        )
        assert response.status_code == 302
        code = _query(response.headers["location"])["code"][0]
        claims = _exchange(client, code)

    assert claims["acr"] == URN_LOA1


def test_client_default_reaches_id_token_after_mfa() -> None:
    """Parcours complet par défaut client : /mfa → preuve → ``id_token.acr=loa2``."""
    with TestClient(_app(seed=(_default_client(),))) as client:
        login_claims = _login(client)
        auth = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert auth.status_code == 302
        next_target = _query(auth.headers["location"])["next"][0]

        page = client.get("/mfa", params={"next": next_target})
        assert page.status_code == 200
        match = re.search(r"Clé manuelle : <code>([A-Z2-7]+)</code>", page.text)
        assert match is not None, page.text
        secret = match.group(1)
        codes_page = client.post(
            "/mfa",
            data={"action": "enroll", "code": _current_code(secret), "next": next_target},
        )
        assert codes_page.status_code == 200, codes_page.text

        verify = client.post(
            "/mfa",
            data={"action": "verify", "code": _current_code(secret), "next": next_target},
            follow_redirects=False,
        )
        assert verify.status_code == 302, verify.text
        claims = _session_claims(verify.headers["set-cookie"])
        assert claims["acr"] == URN_LOA2
        assert claims["amr"] == ["pwd", "otp"]
        assert claims["sid"] == login_claims["sid"]

        target = urlparse(next_target)
        replay = client.get(f"{target.path}?{target.query}", follow_redirects=False)
        code = _query(replay.headers["location"])["code"][0]
        id_token = _exchange(client, code)

    assert id_token["acr"] == URN_LOA2


def test_unpublished_client_default_emits_no_acr() -> None:
    """Défaut hors ``acr_values_supported`` : aucun ``acr`` inventé (non-régression)."""
    seed = (_default_client(default_acr_values=[_UNPUBLISHED]),)
    with TestClient(_app(seed=seed, mfa_enabled=False)) as client:
        _login(client)
        response = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert response.status_code == 302
        assert "error" not in _query(response.headers["location"])
        code = _query(response.headers["location"])["code"][0]
        claims = _exchange(client, code)

    assert "acr" not in claims


def test_client_default_is_inert_without_mfa_flag() -> None:
    """``mfa_enabled`` éteint : le défaut ``loa2`` ne déclenche aucun step-up (inchangé)."""
    with TestClient(_app(seed=(_default_client(),), mfa_enabled=False)) as client:
        _login(client)
        response = client.get("/authorize", params=_authorize_params(), follow_redirects=False)

    assert response.status_code == 302
    location = response.headers["location"]
    assert not location.startswith("/mfa")
    assert "code" in _query(location)


def test_prompt_none_with_unmet_client_default() -> None:
    """RFC 9470 §2 : ``prompt=none`` + défaut ``loa2`` non atteint → refus standard."""
    with TestClient(_app(seed=(_default_client(),))) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(prompt="none"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert query["error"] == ["unmet_authentication_requirements"]
    assert query["state"] == ["st-default"]


def test_parity_par_request_applies_client_default() -> None:
    """PAR : la demande poussée sans ``acr_values`` bénéficie du défaut client."""
    with TestClient(_app(seed=(_default_client(),))) as client:
        _login(client)
        pushed = client.post("/par", data={**_authorize_params(), "client_secret": "super-secret"})
        assert pushed.status_code == 201, pushed.text
        request_uri = pushed.json()["request_uri"]

        response = client.get(
            "/authorize",
            params={"client_id": "web-app", "request_uri": request_uri},
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert response.headers["location"].startswith("/mfa?next=")
