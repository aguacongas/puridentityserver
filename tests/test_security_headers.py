"""Tests des en-têtes de sécurité (alertes ZAP, issues #332/#396/#403).

- en-têtes globaux sur les pages HTML (CSP stricte avec
  ``form-action 'self'`` — ZAP 10055, X-Frame-Options, nosniff,
  Permissions-Policy, COOP/COEP/CORP) et sur les réponses JSON ;
- pages formulaire (``/login``, ``/signup``, ``/mfa``) : ``form-action``
  élargi à l'origine du RP portée par le paramètre ``next`` (chaîne
  ``POST /login → /authorize → RP``, issues #396/#400/#403) ;
- page ``/session_state`` : CSP propre avec ``frame-ancestors *`` et
  nonce, exemptée de ``X-Frame-Options`` et de CORP bloquant (iframe
  cross-origin légitime des RP) ;
- page ``form_post`` : CSP propre avec nonce unique et ``form-action``
  limité à l'origine du RP ;
- chemins Swagger : politique compatible CDN si ``docs_enabled``,
  politique stricte sinon.
"""

from __future__ import annotations

import base64
import hashlib
import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_REDIRECT_URI = "https://app.example/callback"

_CLIENT_JSON: dict[str, object] = {
    "client_id": "sec-headers-app",
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "client_type": "public",
}

_NONCE_IN_TAG = re.compile(r'nonce="([^"]+)"')
_NONCE_IN_CSP = re.compile(r"script-src 'nonce-([^']+)")


def _app(**settings: object) -> FastAPI:
    """Construit l'application complète avec le client de test."""
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            clients_seed=(_CLIENT_JSON,),
            **settings,
        )
    )


def _authorize_form_post_params() -> dict[str, str]:
    """Paramètres d'une demande ``form_post`` valide (code + PKCE)."""
    verifier = "verifier-verifier"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return {
        "response_type": "code",
        "client_id": "sec-headers-app",
        "redirect_uri": _REDIRECT_URI,
        "scope": "openid profile",
        "state": "st-sec",
        "code_challenge": challenge.rstrip(b"=").decode("ascii"),
        "code_challenge_method": "S256",
        "response_mode": "form_post",
    }


def test_landing_carries_security_headers() -> None:
    """La page d'accueil porte les sept en-têtes de durcissement."""
    with TestClient(_app()) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "camera=()" in response.headers["permissions-policy"]
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    assert response.headers["cross-origin-embedder-policy"] == "credentialless"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    policy = response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in policy
    assert "form-action 'self';" in policy
    assert "script-src 'self'" in policy
    assert "'unsafe-inline'" not in policy.split("script-src")[1].split(";")[0]
    assert "style-src 'self';" in policy
    assert "'unsafe-inline'" not in policy


def test_json_response_carries_security_headers() -> None:
    """Les réponses JSON (discovery) portent aussi les en-têtes."""
    with TestClient(_app()) as client:
        response = client.get("/.well-known/openid-configuration")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"]


def test_csp_global_carries_form_action_self() -> None:
    """La CSP globale porte ``form-action 'self'`` (ZAP 10055, #403).

    Sans la directive, elle ne se replie pas sur ``default-src`` et
    équivaut à « tout autoriser » pour la soumission de formulaires.
    Le RP du flux n'y figure pas (propre à chaque flux) : il est ajouté
    par le middleware sur les pages formulaire (test ci-dessous).
    """
    with TestClient(_app()) as client:
        response = client.get("/")

    policy = response.headers["content-security-policy"]
    assert "form-action 'self';" in policy
    assert "frame-ancestors 'none'" in policy


@pytest.mark.parametrize("path", ["/login", "/signup", "/mfa"])
def test_form_pages_admit_flow_rp_origin(path: str) -> None:
    """La page de formulaire admet le RP du flux dans ``form-action``.

    Chromium applique ``form-action`` à **toute la chaîne de
    redirection** d'une soumission, en intersection avec la politique du
    document de départ : la page de départ doit lister l'origine du
    ``redirect_uri`` portée par ``next``, sinon la finale
    cross-origin est annulée (``net::ERR_ABORTED``, issues #396/#400),
    ainsi que l'origine du ``next`` lui-même quand l'URL d'autorisation
    absolue porte un hôte différent de celui de navigation (harness
    local : issuer ``op:9443``, navigateur ``localhost:9443``, #406).
    """
    next_url = (
        "https://id.example/authorize?response_type=code"
        "&client_id=sec-headers-app"
        "&redirect_uri=https%3A%2F%2Frp.example%2Fcb"
    )
    with TestClient(_app()) as client:
        response = client.get(path, params={"next": next_url}, follow_redirects=False)

    policy = response.headers["content-security-policy"]
    form_action = policy.split("form-action")[1].split(";")[0]
    assert "https://id.example" in form_action
    assert "https://rp.example" in form_action


def test_login_page_without_next_keeps_form_action_self() -> None:
    """Sans ``next`` exploitable, la page garde ``form-action 'self'``."""
    with TestClient(_app()) as client:
        response = client.get("/login")

    policy = response.headers["content-security-policy"]
    assert "form-action 'self';" in policy
    assert "https://" not in policy.split("form-action")[1].split(";")[0]


def test_session_state_has_own_csp_and_no_frame_deny() -> None:
    """L'iframe RP garde ``frame-ancestors *`` et n'est jamais bloquée."""
    with TestClient(_app()) as client:
        response = client.get("/session_state")

    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    assert "frame-ancestors *" in policy
    assert "x-frame-options" not in response.headers
    assert response.headers["cross-origin-resource-policy"] == "cross-origin"
    assert response.headers["x-content-type-options"] == "nosniff"

    page_nonce = _NONCE_IN_TAG.search(response.text)
    csp_nonce = _NONCE_IN_CSP.search(policy)
    assert page_nonce is not None
    assert csp_nonce is not None
    assert page_nonce.group(1) == csp_nonce.group(1)


def test_session_state_nonce_is_unique_per_response() -> None:
    """Chaque réponse reçoit un nonce différent (jamais réutilisable)."""
    with TestClient(_app()) as client:
        first = client.get("/session_state")
        second = client.get("/session_state")

    first_nonce = _NONCE_IN_CSP.search(first.headers["content-security-policy"])
    second_nonce = _NONCE_IN_CSP.search(second.headers["content-security-policy"])
    assert first_nonce is not None
    assert second_nonce is not None
    assert first_nonce.group(1) != second_nonce.group(1)


def test_form_post_page_carries_nonce_and_rp_form_action() -> None:
    """La page auto-soumise limite ``form-action`` à l'origine du RP."""
    with TestClient(_app()) as client:
        response = client.get(
            "/authorize", params=_authorize_form_post_params(), follow_redirects=False
        )

    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    assert "form-action https://app.example" in policy
    assert "default-src 'none'" in policy

    page_nonce = _NONCE_IN_TAG.search(response.text)
    csp_nonce = _NONCE_IN_CSP.search(policy)
    assert page_nonce is not None
    assert csp_nonce is not None
    assert page_nonce.group(1) == csp_nonce.group(1)
    assert "onload=" not in response.text
    assert f'<script nonce="{csp_nonce.group(1)}">' in response.text
    assert "document.forms[0].submit()" in response.text


def test_docs_paths_get_swagger_policy_when_enabled() -> None:
    """``/docs`` reçoit la politique Swagger compatible CDN.

    Chaque directive admet l'origine des assets réellement référencés par
    les gabarits FastAPI/ReDoc (issue #412) : `swagger-ui.css` jsdelivr en
    `style-src` (sinon panneau sans styles), favicon fastapi.tiangolo.com
    en `img-src`, polices Google Fonts en `style-src`/`font-src`.
    """
    with TestClient(_app(docs_enabled=True)) as client:
        response = client.get("/docs")

    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    directives = {part.strip().split(" ", 1)[0]: part for part in policy.split(";") if part.strip()}
    assert "https://cdn.jsdelivr.net" in directives["script-src"]
    assert "https://cdn.jsdelivr.net" in directives["style-src"]
    assert "https://fonts.googleapis.com" in directives["style-src"]
    assert "https://fastapi.tiangolo.com" in directives["img-src"]
    assert "https://fonts.gstatic.com" in directives["font-src"]
    assert response.headers["x-frame-options"] == "DENY"


def test_docs_paths_get_strict_policy_when_disabled() -> None:
    """Sans ``docs_enabled``, ``/docs`` est absent et reçoit la CSP stricte."""
    with TestClient(_app(docs_enabled=False)) as client:
        response = client.get("/docs")

    assert response.status_code == 404
    policy = response.headers["content-security-policy"]
    assert "cdn.jsdelivr.net" not in policy
    assert "frame-ancestors 'none'" in policy
