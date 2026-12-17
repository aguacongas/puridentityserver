"""Tests du step-up MFA / ACR ``loa2`` (issue #373).

- ``/login`` pose ``acr=loa1`` + ``amr=[pwd]``, la preuve MFA réécrit le
  cookie en ``acr=loa2`` + ``amr=[pwd, otp]`` (sid et reauth conservés) ;
- ``acr_values=…loa2`` ou client ``require_mfa`` face à une session ``loa1``
  → ``/mfa?next=<URL d'autorisation>`` puis émission après vérification ;
- ``prompt=none`` non satisfait → ``unmet_authentication_requirements``
  (RFC 9470 §2) ; marqueur ``mfa=cancelled`` → ``access_denied``
  (anti-boucle : évalué seulement si l'exigence est non satisfaite) ;
- ``mfa_enabled`` éteint → aucun contrôle MFA (comportement inchangé) ;
- discovery ne publie ``loa2`` que si la MFA est active (jamais ``loa3``) ;
- mapping : ``acr_tier`` / ``effective_acr`` / ``first_supported_acr``.

Compte dédié : le user store mémoire est partagé entre les modules de test.
"""

import base64
import hashlib
import re
from urllib.parse import parse_qs, urlparse

import jwt
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.authorize import acr_tier, effective_acr, first_supported_acr
from puridentityserver.domain.authorization import URN_LOA1, URN_LOA2
from puridentityserver.identity.totp import compute_totp, current_step
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_REDIRECT_URI = "https://app.example/callback"
_PASSWORD = "Motdepasse123!"
_VERIFIER = "verifier-verifier"

_CLIENT_JSON = {
    "client_id": "web-app",
    "client_secret": "super-secret",
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
    "client_type": "confidential",
}

_SEED_USERS = {"stepup_alice": {"email": "stepup@example.com", "password": _PASSWORD}}


def _app(seed: tuple[dict[str, object], ...] | None = None, **settings: object) -> FastAPI:
    """Application de test : login obligatoire, MFA active, compte ``stepup`` seedé."""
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
        "state": "st-stepup",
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
    """Ouvre une session ``stepup`` et retourne les claims du cookie posé."""
    response = client.post(
        "/login",
        data={"username": "stepup@example.com", "password": _PASSWORD, "next": "/"},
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


def test_login_session_carries_password_level_acr() -> None:
    """La session posée par ``/login`` est au niveau ``loa1`` (mot de passe)."""
    with TestClient(_app()) as client:
        login = client.post(
            "/login",
            data={"username": "stepup@example.com", "password": _PASSWORD, "next": "/"},
            follow_redirects=False,
        )

        claims = _session_claims(login.headers["set-cookie"])

    assert claims["acr"] == URN_LOA1
    assert claims["amr"] == ["pwd"]


def test_loa2_request_redirects_authenticated_user_to_mfa_step_up() -> None:
    """Session ``loa1`` + ``acr_values=…loa2`` → ``/mfa`` avec la demande en ``next``."""
    with TestClient(_app()) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2),
            follow_redirects=False,
        )

    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("/mfa?next=")
    next_target = _query(location)["next"][0]
    assert urlparse(next_target).path == "/authorize"
    assert _query(next_target)["acr_values"] == [URN_LOA2]
    assert _query(next_target)["client_id"] == ["web-app"]


def test_step_up_flow_issues_id_token_at_reached_level() -> None:
    """Parcours complet : enrollment → vérification → ``id_token.acr=loa2``.

    Le cookie est réécrit ``loa2``/``[pwd, otp]`` (sid conservé) à la preuve,
    le rejeu de la demande émet alors un code dont l'``id_token`` reproduce
    le niveau atteint ; le marqueur ``mfa=cancelled`` est ignoré puisque
    l'exigence ``loa2`` est satisfaite (anti-boucle).
    """
    with TestClient(_app()) as client:
        login_claims = _login(client)
        auth = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2),
            follow_redirects=False,
        )
        assert auth.status_code == 302
        next_target = _query(auth.headers["location"])["next"][0]

        # Enrollment (QR otpauth) puis confirmation par le premier code TOTP.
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

        # Vérification : retour sur la demande + session réécrite au niveau loa2.
        verify = client.post(
            "/mfa",
            data={"action": "verify", "code": _current_code(secret), "next": next_target},
            follow_redirects=False,
        )
        assert verify.status_code == 302, verify.text
        assert verify.headers["location"] == next_target
        claims = _session_claims(verify.headers["set-cookie"])
        assert claims["acr"] == URN_LOA2
        assert claims["amr"] == ["pwd", "otp"]
        assert claims["sid"] == login_claims["sid"]

        # Rejeu de la demande : code émis, le marqueur d'annulation est ignoré.
        target = urlparse(next_target)
        replay = client.get(f"{target.path}?{target.query}", follow_redirects=False)
        code = _query(replay.headers["location"])["code"][0]
        cancelled = client.get(
            f"{target.path}?{target.query}&mfa=cancelled", follow_redirects=False
        )
        cancelled_query = _query(cancelled.headers["location"])
        assert "code" in cancelled_query
        assert "error" not in cancelled_query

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

    assert _decode(payload["id_token"])["acr"] == URN_LOA2


def test_prompt_none_with_unmet_loa2_returns_unmet_authentication_requirements() -> None:
    """RFC 9470 §2 : session active, exigence ``loa2`` inassumable + ``prompt=none``."""
    with TestClient(_app()) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2, prompt="none"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert query["error"] == ["unmet_authentication_requirements"]
    assert query["state"] == ["st-stepup"]


def test_mfa_cancelled_marker_returns_access_denied() -> None:
    """L'annulation de l'étape (marqueur ``mfa=cancelled``) vaut refus explicite."""
    with TestClient(_app()) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2, mfa="cancelled"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert query["error"] == ["access_denied"]
    assert query["state"] == ["st-stepup"]


def test_mfa_cancelled_marker_is_ignored_without_loa2_requirement() -> None:
    """Le marqueur ne s'applique qu'à une exigence ``loa2`` non satisfaite (anti-boucle)."""
    with TestClient(_app()) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(mfa="cancelled"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    query = _query(response.headers["location"])
    assert "code" in query
    assert "error" not in query


def test_client_require_mfa_triggers_step_up_without_acr_values() -> None:
    """Politique par client : ``require_mfa`` impose ``loa2`` sans ``acr_values``."""
    seed = ({**_CLIENT_JSON, "require_mfa": True},)
    with TestClient(_app(seed=seed)) as client:
        _login(client)

        response = client.get("/authorize", params=_authorize_params(), follow_redirects=False)

    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("/mfa?next=")
    next_target = _query(location)["next"][0]
    assert _query(next_target)["client_id"] == ["web-app"]


def test_client_require_mfa_is_ignored_when_mfa_disabled() -> None:
    """``mfa_enabled`` éteint : aucun contrôle MFA, ``require_mfa`` ignoré (inchangé)."""
    seed = ({**_CLIENT_JSON, "require_mfa": True},)
    with TestClient(_app(seed=seed, mfa_enabled=False)) as client:
        assert client.get("/mfa").status_code == 404
        _login(client)

        response = client.get("/authorize", params=_authorize_params(), follow_redirects=False)

    assert response.status_code == 302
    location = response.headers["location"]
    assert not location.startswith("/mfa")
    query = _query(location)
    assert "code" in query
    assert "error" not in query


def test_prompt_login_reprompts_before_mfa_step_up() -> None:
    """``prompt=login`` prime le step-up : une seule passe de vérification après reconnexion."""
    with TestClient(_app()) as client:
        _login(client)

        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2, prompt="login"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("/login?next=")
    assert not location.startswith("/mfa")


def test_prompt_none_anonymous_keeps_login_required() -> None:
    """RFC 9470 §3 : sans session, ``prompt=none`` reste ``login_required`` (hors code RFC 9470)."""
    with TestClient(_app()) as client:
        response = client.get(
            "/authorize",
            params=_authorize_params(acr_values=URN_LOA2, prompt="none"),
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert _query(response.headers["location"])["error"] == ["login_required"]


def test_discovery_publishes_loa2_only_when_mfa_enabled() -> None:
    """``loa2`` n'est publié que si l'authentification forte est active (jamais ``loa3``)."""
    with TestClient(_app()) as client:
        enabled = client.get("/.well-known/openid-configuration").json()["acr_values_supported"]
    with TestClient(_app(mfa_enabled=False)) as client:
        disabled = client.get("/.well-known/openid-configuration").json()["acr_values_supported"]

    assert URN_LOA2 in enabled
    assert URN_LOA2 not in disabled
    assert not any("loa3" in value for value in enabled)
    assert "puridentityserver:pwd" in disabled
    assert URN_LOA1 in disabled


def test_acr_tier_ranks_authentication_levels() -> None:
    """Niveaux EAP ACR Values 1.0 : ``loa2`` = second facteur, valeurs mot de passe = 1."""
    assert acr_tier(URN_LOA2) == 2
    assert acr_tier(URN_LOA1) == 1
    assert acr_tier("puridentityserver:pwd") == 1
    assert acr_tier("urn:inconnu:loa2") == 0
    assert acr_tier("") == 0


def test_effective_acr_is_capped_by_session_level() -> None:
    """Le claim ``acr`` n'est jamais supérieur à la preuve obtenue (issue #373)."""
    _app()  # établit la publication de ``loa2`` (mfa_enabled)
    assert effective_acr(f"{URN_LOA2} {URN_LOA1}", URN_LOA2) == URN_LOA2
    assert effective_acr(f"{URN_LOA2} {URN_LOA1}", URN_LOA1) == URN_LOA1
    assert effective_acr("puridentityserver:pwd", URN_LOA1) == "puridentityserver:pwd"
    assert effective_acr("", URN_LOA2) == ""


def test_effective_acr_omits_unpublished_loa2() -> None:
    """Sans publication (``mfa_enabled`` éteint), aucune valeur ``loa2`` n'est revendiquée."""
    _app(mfa_enabled=False)
    assert effective_acr(URN_LOA2, URN_LOA2) == ""


def test_first_supported_acr_returns_first_published_value() -> None:
    """Première valeur demandée présente dans ``acr_values_supported`` (OIDC Core §3.1.2.1)."""
    _app()
    assert first_supported_acr(f"urn:inconnu:x {URN_LOA2}") == URN_LOA2
    assert first_supported_acr(f"{URN_LOA1} {URN_LOA2}") == URN_LOA1
    assert first_supported_acr("urn:inconnu:x") == ""
    assert first_supported_acr("") == ""
