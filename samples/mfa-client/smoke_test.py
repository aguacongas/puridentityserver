r"""Test manuel de l'authentification forte MFA (enrollment TOTP + codes de secours).

Smoke test du sample ``mfa-client``.

Lance un serveur PurIdentityServer en sous-processus avec une configuration
**spécifique à ce test** (générée par ``smoke_common.py`` : port 8132,
``mfa_enabled = true``, compte seed ``alice``) puis joue le cycle de vie
complet du second facteur : sans session, enrollment d'un authenticator
TOTP (QR ``otpauth://``), confirmation par le premier code, livraison des
codes de secours, vérification, anti-rejeu, régénération, puis le
parcours **step-up ACR** ``loa1`` -> ``loa2`` (issue #373). Le code TOTP
est calculé par le script lui-même (``puridentityserver.identity.totp``,
RFC 6238), exactement comme le ferait une application d'authentification
tierce. Un second serveur (port 8133, configuration par défaut) prouve
que ``mfa_enabled`` éteint expose **aucune** route ``/mfa`` (404) et ne
publie **aucun** ``loa2`` en discovery.

Scénario :

1. ``GET /mfa`` sans session -> **302** vers ``/login`` avec ``next``
   reconduit (aucune page MFA hors session) ;
2. connexion puis ``GET /mfa`` -> page d'enrollment : QR code SVG en
   data URI, clé manuelle base32 et lien d'annulation ``mfa=cancelled`` ;
3. ``POST /mfa`` ``action=enroll`` avec le code TOTP courant -> page des
   **10 codes de secours** (affichée une seule fois) ;
4. ``GET /mfa`` -> la page bascule sur la vérification (« 10 codes de
   secours restants ») ;
5. ``POST /mfa`` ``action=verify`` (TOTP) -> **302** de retour ; rejeu du
   même code -> erreur « code invalide » (anti-rejeu ``last_totp_step``) ;
6. vérification par un code de secours -> **302** ; son rejeu -> refus,
   les autres codes restent valides ;
7. ``action=regenerate`` avec un code de secours valide -> 10 nouveaux
   codes, sans recouvrement avec les précédents ;
8. reconnexion (la session repasse ``loa1``) puis demande
   ``acr_values=urn:openid:eap:loa2`` -> **302**
   ``/mfa?next=<URL d'autorisation>`` (step-up, issue #373) — discovery
   publie bien ``loa2`` tant que ``mfa_enabled`` est actif ;
9. vérification MFA avec ``next`` = la demande -> **302** de retour sur
   ``/authorize``, cookie réécrit au niveau ``loa2`` ;
10. rejeu de la demande -> ``code`` -> échange ``/token`` ->
    ``id_token.acr = urn:openid:eap:loa2`` (jamais supérieur à la
    preuve obtenue) ;
11. client seedé avec ``default_acr_values = [urn:openid:eap:loa2]``
    (issue #374) : demande ``/authorize`` **sans** ``acr_values`` ->
    ``302`` ``/mfa?next=…`` (le défaut du client vaut de cible
    step-up) -> vérification -> rejeu -> ``id_token.acr =
    urn:openid:eap:loa2`` ;
12. serveur par défaut (``mfa_enabled`` absent) -> ``GET /mfa`` **404**
    et ``loa2`` absent de ``acr_values_supported`` (inchangé par
    défaut).

Le sous-processus est terminé dans tous les cas (``finally``) et un
garde-fou borne la durée totale.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/mfa-client/smoke_test.py
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import jwt as pyjwt

from puridentityserver.identity.totp import compute_totp, current_step

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8132
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"
# Serveur de contrôle : configuration par défaut, MFA désactivée.
OFF_PORT = 8133

_PASSWORD = "Motdepasse123!"
_USERS = {"alice": {"email": "alice@example.com", "password": _PASSWORD}}
_CODE_PATTERN = r"[A-Z2-9]{4}(?:-[A-Z2-9]{4}){3}"

_URN_LOA2 = "urn:openid:eap:loa2"
_CLIENT_ID = "mfa-stepup"
_CLIENT_SECRET = "stepup-secret"
_REDIRECT_URI = f"{SERVER_URL}/callback"
_VERIFIER = "verifier-verifier"

_STEP_UP_CLIENT: dict[str, object] = {
    "client_id": _CLIENT_ID,
    "client_secret": _CLIENT_SECRET,
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code"],
    "client_type": "confidential",
}

# Client ``default_acr_values`` (issue #374) : ses demandes nues
# demandent ``loa2`` par défaut — cible step-up sans ``acr_values``.
_DEFAULT_ACR_CLIENT_ID = "mfa-default-acr"
_DEFAULT_ACR_CLIENT_SECRET = "default-acr-secret"
_DEFAULT_ACR_CLIENT: dict[str, object] = {
    "client_id": _DEFAULT_ACR_CLIENT_ID,
    "client_secret": _DEFAULT_ACR_CLIENT_SECRET,
    "redirect_uris": [_REDIRECT_URI],
    "scopes": "openid profile",
    "grant_types": ["authorization_code"],
    "client_type": "confidential",
    "default_acr_values": [_URN_LOA2],
}

_HTTP_TIMEOUT = 10
_DEADLINE = 90


def _current_code(secret: str) -> str:
    """Calcule le code TOTP courant pour ``secret`` (comme un authenticator)."""
    return compute_totp(secret, step=current_step())


def _secret_of(page_text: str) -> str:
    """Extrait la clé manuelle base32 affichée sur la page d'enrollment."""
    match = re.search(r"Clé manuelle : <code>([A-Z2-7]+)</code>", page_text)
    assert match is not None, page_text
    return match.group(1)


def _codes_of(page_text: str) -> list[str]:
    """Extrait les codes de secours d'une page (format ``XXXX-XXXX-XXXX-XXXX``)."""
    return re.findall(_CODE_PATTERN, page_text)


def _post_mfa(http: httpx.Client, action: str, code: str, next_url: str = "/") -> httpx.Response:
    """Soumet une action ``/mfa`` (le client porte la session, ``next`` au retour)."""
    return http.post(
        f"{SERVER_URL}/mfa",
        data={"action": action, "code": code, "next": next_url},
    )


def _s256_challenge(verifier: str) -> str:
    """Calcule le défi PKCE ``S256`` de ``verifier`` (RFC 7636 §4.2)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _error_of(response: httpx.Response) -> str:
    """Décode le message d'erreur inline porté par la redirection résultat."""
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    assert "error=" in location, location
    return parse_qs(urlparse(location).query)["error"][0]


def _login(http: httpx.Client) -> None:
    """Ouvre une session sur le serveur de test (formulaire ``/login``)."""
    response = http.post(
        f"{SERVER_URL}/login",
        data={"username": "alice@example.com", "password": _PASSWORD, "next": "/"},
    )
    assert response.status_code == 302, response.text


def _run_scenario() -> None:
    """Joue le cycle de vie MFA complet (enrollment -> régénération -> step-up ACR)."""
    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        anonymous = http.get(f"{SERVER_URL}/mfa")
        assert anonymous.status_code == 302, anonymous.text
        location = anonymous.headers["location"]
        assert location.startswith("/login?next="), location
        nested = parse_qs(urlparse(location).query)["next"][0]
        assert nested.startswith("/mfa"), nested
        print("  [1/12] GET /mfa sans session -> 302 vers /login (next reconduit) OK")

        _login(http)
        page = http.get(f"{SERVER_URL}/mfa")
        assert page.status_code == 200, page.text
        assert 'src="data:image/svg+xml;base64,' in page.text, page.text[:400]
        assert "mfa=cancelled" in page.text
        secret = _secret_of(page.text)
        print("  [2/12] GET /mfa connecté -> page d'enrollment (QR SVG + clé) OK")

        enrolled = _post_mfa(http, "enroll", _current_code(secret))
        assert enrolled.status_code == 200, enrolled.text
        old_codes = _codes_of(enrolled.text)
        assert len(old_codes) == 10, old_codes
        assert "une seule" in enrolled.text
        print("  [3/12] confirmation TOTP -> 10 codes de secours (affichés une fois) OK")

        verify_page = http.get(f"{SERVER_URL}/mfa")
        assert verify_page.status_code == 200, verify_page.text
        assert "10 codes de secours restants" in verify_page.text
        print("  [4/12] GET /mfa -> page de vérification (facteur actif) OK")

        code = _current_code(secret)
        accepted = _post_mfa(http, "verify", code)
        assert accepted.status_code == 302, accepted.text
        assert accepted.headers["location"] == "/", accepted.headers["location"]
        replay = _post_mfa(http, "verify", code)
        assert "code invalide" in _error_of(replay)
        print("  [5/12] vérification TOTP -> retour OK, rejeu du même code refusé OK")

        first = _post_mfa(http, "verify", old_codes[0])
        assert first.status_code == 302, first.text
        assert first.headers["location"] == "/", first.headers["location"]
        replayed = _post_mfa(http, "verify", old_codes[0])
        assert "code invalide" in _error_of(replayed)
        second = _post_mfa(http, "verify", old_codes[1])
        assert second.status_code == 302, second.text
        print("  [6/12] code de secours -> usage unique (rejeu refusé, autres valides) OK")

        regenerated = _post_mfa(http, "regenerate", old_codes[2])
        assert regenerated.status_code == 200, regenerated.text
        new_codes = _codes_of(regenerated.text)
        assert len(new_codes) == 10, new_codes
        assert not set(new_codes) & set(old_codes), (new_codes, old_codes)
        print("  [7/12] régénération des codes de secours -> nouvel ensemble disjoint OK")

        _run_step_up_scenario(http, new_codes)
        _run_default_acr_scenario(http, new_codes)


def _authorize_params(client_id: str, **extra: str) -> dict[str, str]:
    """Paramètres d'une demande ``/authorize`` valide (Authorization Code + PKCE)."""
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": _REDIRECT_URI,
        "scope": "openid profile",
        "state": "st-default",
        "code_challenge": _s256_challenge(_VERIFIER),
        "code_challenge_method": "S256",
    }
    params.update(extra)
    return params


def _exchange(
    http: httpx.Client, code: str, client_id: str, client_secret: str
) -> dict[str, object]:
    """Échange un code contre les jetons et retourne les claims de l'``id_token``."""
    token = http.post(
        f"{SERVER_URL}/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT_URI,
            "client_id": client_id,
            "client_secret": client_secret,
            "code_verifier": _VERIFIER,
        },
    )
    assert token.status_code == 200, token.text
    return pyjwt.decode(token.json()["id_token"], options={"verify_signature": False})


def _run_step_up_scenario(http: httpx.Client, fresh_codes: list[str]) -> None:
    """Step-up ACR : session ``loa1`` -> exigence ``loa2`` -> ``id_token`` au niveau atteint.

    Issue #373 : la reconnexion repose la session au niveau mot de passe
    seul, la demande ``acr_values=…loa2`` conduit alors à
    ``/mfa?next=<URL d'autorisation>`` ; la vérification (code de secours
    — le pas TOTP de l'étape 5 reste consommé) réécrit la session en
    ``loa2`` et le rejeu de la demande émet un code dont l'``id_token``
    porte ``acr = urn:openid:eap:loa2``.
    """
    metadata = http.get(f"{SERVER_URL}/.well-known/openid-configuration")
    assert metadata.status_code == 200, metadata.text
    supported = metadata.json()["acr_values_supported"]
    assert _URN_LOA2 in supported, supported

    # Reconnexion au niveau mot de passe seul : la session repasse ``loa1``.
    _login(http)
    authorize = http.get(
        f"{SERVER_URL}/authorize",
        params={
            "response_type": "code",
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "scope": "openid profile",
            "state": "st-stepup",
            "code_challenge": _s256_challenge(_VERIFIER),
            "code_challenge_method": "S256",
            "acr_values": _URN_LOA2,
        },
    )
    assert authorize.status_code == 302, authorize.text
    location = authorize.headers["location"]
    assert location.startswith("/mfa?next="), location
    next_target = parse_qs(urlparse(location).query)["next"][0]
    print("  [8/12] discovery publie loa2 + acr_values=…loa2 -> 302 /mfa?next OK")

    # Le facteur est déjà enrollé (étape 3) : la page attend un code.
    page = http.get(f"{SERVER_URL}/mfa", params={"next": next_target})
    assert page.status_code == 200, page.text
    assert "mfa=cancelled" in page.text
    verified = _post_mfa(http, "verify", fresh_codes[0], next_url=next_target)
    assert verified.status_code == 302, verified.text
    assert verified.headers["location"] == next_target, verified.headers["location"]
    print("  [9/12] vérification MFA avec retour sur la demande -> 302 /authorize OK")

    # La session est ``loa2`` : le rejeu de la demande passe la gate ACR.
    replay = http.get(next_target)
    assert replay.status_code == 302, replay.text
    callback = replay.headers["location"]
    assert callback.startswith(_REDIRECT_URI), callback
    code = parse_qs(urlparse(callback).query)["code"][0]
    token = http.post(
        f"{SERVER_URL}/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _REDIRECT_URI,
            "client_id": _CLIENT_ID,
            "client_secret": _CLIENT_SECRET,
            "code_verifier": _VERIFIER,
        },
    )
    assert token.status_code == 200, token.text
    claims = pyjwt.decode(token.json()["id_token"], options={"verify_signature": False})
    assert claims["acr"] == _URN_LOA2, claims
    print("  [10/12] rejeu -> code -> id_token.acr = urn:openid:eap:loa2 OK")


def _run_default_acr_scenario(http: httpx.Client, fresh_codes: list[str]) -> None:
    """Défaut client : demande **sans** ``acr_values`` -> step-up ``loa2`` (issue #374).

    Le client ``mfa-default-acr`` seede ``default_acr_values =
    [urn:openid:eap:loa2]`` : une demande nue sert de cible step-up,
    la vérification MFA puis le rejeu émettent un ``id_token`` portant
    ``acr = urn:openid:eap:loa2`` — sans jamais écrire ``acr_values``
    dans la demande.
    """
    # Reconnexion au niveau mot de passe seul : la session repasse ``loa1``.
    _login(http)
    authorize = http.get(
        f"{SERVER_URL}/authorize",
        params=_authorize_params(_DEFAULT_ACR_CLIENT_ID),
    )
    assert authorize.status_code == 302, authorize.text
    location = authorize.headers["location"]
    assert location.startswith("/mfa?next="), location
    next_target = parse_qs(urlparse(location).query)["next"][0]
    print("  [11/12] défaut client (sans acr_values) -> 302 /mfa?next OK")

    verified = _post_mfa(http, "verify", fresh_codes[1], next_url=next_target)
    assert verified.status_code == 302, verified.text
    assert verified.headers["location"] == next_target, verified.headers["location"]

    replay = http.get(next_target)
    assert replay.status_code == 302, replay.text
    callback = replay.headers["location"]
    assert callback.startswith(_REDIRECT_URI), callback
    code = parse_qs(urlparse(callback).query)["code"][0]
    claims = _exchange(http, code, _DEFAULT_ACR_CLIENT_ID, _DEFAULT_ACR_CLIENT_SECRET)
    assert claims["acr"] == _URN_LOA2, claims
    print("  [11/12] rejeu -> code -> id_token.acr = urn:openid:eap:loa2 (défaut) OK")


def _run_flag_off_scenario(base_url: str) -> None:
    """Prouve que ``mfa_enabled`` éteint n'expose ni route ``/mfa`` ni ``loa2``."""
    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        response = http.get(f"{base_url}/mfa")
        assert response.status_code == 404, response.status_code
        post = http.post(f"{base_url}/mfa", data={"action": "verify", "code": "123456"})
        assert post.status_code == 404, post.status_code
        metadata = http.get(f"{base_url}/.well-known/openid-configuration")
        assert metadata.status_code == 200, metadata.text
        supported = metadata.json()["acr_values_supported"]
        assert _URN_LOA2 not in supported, supported
        print("  [12/12] serveur par défaut (mfa_enabled éteint) -> /mfa 404 + loa2 absent OK")


def main() -> None:
    """Lance les deux serveurs de test (MFA activée puis par défaut)."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT,
            clients=(_STEP_UP_CLIENT, _DEFAULT_ACR_CLIENT),
            users=_USERS,
            extra_settings={"mfa_enabled": True},
        ),
    ):
        print(f"\nScénario authentification forte MFA (deadline={_DEADLINE}s)...")
        _run_scenario()
    with watchdog(_DEADLINE), run_server(port=OFF_PORT, clients=(), users=_USERS) as base_url:
        _run_flag_off_scenario(base_url)
    print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
