r"""Test manuel de l'authentification forte MFA (enrollment TOTP + codes de secours).

Smoke test du sample ``mfa-client``.

Lance un serveur PurIdentityServer en sous-processus avec une configuration
**spécifique à ce test** (générée par ``smoke_common.py`` : port 8132,
``mfa_enabled = true``, compte seed ``alice``) puis joue le cycle de vie
complet du second facteur : sans session, enrollment d'un authenticator
TOTP (QR ``otpauth://``), confirmation par le premier code, livraison des
codes de secours, vérification, anti-rejeu et régénération. Le code TOTP
est calculé par le script lui-même (``puridentityserver.identity.totp``,
RFC 6238), exactement comme le ferait une application d'authentification
tierce. Un second serveur (port 8133, configuration par défaut) prouve
que ``mfa_enabled`` éteint expose **aucune** route ``/mfa`` (404).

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
8. serveur par défaut (``mfa_enabled`` absent) -> ``GET /mfa`` **404**
   (zéro route, comportement inchangé).

Le sous-processus est terminé dans tous les cas (``finally``) et un
garde-fou borne la durée totale.

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/mfa-client/smoke_test.py
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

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


def _post_mfa(http: httpx.Client, action: str, code: str) -> httpx.Response:
    """Soumet une action ``/mfa`` (le client porte la session)."""
    return http.post(
        f"{SERVER_URL}/mfa",
        data={"action": action, "code": code, "next": "/"},
    )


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
    """Joue le cycle de vie MFA complet (enrollment -> vérification -> régénération)."""
    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        anonymous = http.get(f"{SERVER_URL}/mfa")
        assert anonymous.status_code == 302, anonymous.text
        location = anonymous.headers["location"]
        assert location.startswith("/login?next="), location
        nested = parse_qs(urlparse(location).query)["next"][0]
        assert nested.startswith("/mfa"), nested
        print("  [1/8] GET /mfa sans session -> 302 vers /login (next reconduit) OK")

        _login(http)
        page = http.get(f"{SERVER_URL}/mfa")
        assert page.status_code == 200, page.text
        assert 'src="data:image/svg+xml;base64,' in page.text, page.text[:400]
        assert "mfa=cancelled" in page.text
        secret = _secret_of(page.text)
        print("  [2/8] GET /mfa connecté -> page d'enrollment (QR SVG + clé) OK")

        enrolled = _post_mfa(http, "enroll", _current_code(secret))
        assert enrolled.status_code == 200, enrolled.text
        old_codes = _codes_of(enrolled.text)
        assert len(old_codes) == 10, old_codes
        assert "une seule" in enrolled.text
        print("  [3/8] confirmation TOTP -> 10 codes de secours (affichés une fois) OK")

        verify_page = http.get(f"{SERVER_URL}/mfa")
        assert verify_page.status_code == 200, verify_page.text
        assert "10 codes de secours restants" in verify_page.text
        print("  [4/8] GET /mfa -> page de vérification (facteur actif) OK")

        code = _current_code(secret)
        accepted = _post_mfa(http, "verify", code)
        assert accepted.status_code == 302, accepted.text
        assert accepted.headers["location"] == "/", accepted.headers["location"]
        replay = _post_mfa(http, "verify", code)
        assert "code invalide" in _error_of(replay)
        print("  [5/8] vérification TOTP -> retour OK, rejeu du même code refusé OK")

        first = _post_mfa(http, "verify", old_codes[0])
        assert first.status_code == 302, first.text
        assert first.headers["location"] == "/", first.headers["location"]
        replayed = _post_mfa(http, "verify", old_codes[0])
        assert "code invalide" in _error_of(replayed)
        second = _post_mfa(http, "verify", old_codes[1])
        assert second.status_code == 302, second.text
        print("  [6/8] code de secours -> usage unique (rejeu refusé, autres valides) OK")

        regenerated = _post_mfa(http, "regenerate", old_codes[2])
        assert regenerated.status_code == 200, regenerated.text
        new_codes = _codes_of(regenerated.text)
        assert len(new_codes) == 10, new_codes
        assert not set(new_codes) & set(old_codes), (new_codes, old_codes)
        print("  [7/8] régénération des codes de secours -> nouvel ensemble disjoint OK")


def _run_flag_off_scenario(base_url: str) -> None:
    """Prouve que ``mfa_enabled`` éteint n'expose aucune route ``/mfa``."""
    with httpx.Client(follow_redirects=False, timeout=_HTTP_TIMEOUT) as http:
        response = http.get(f"{base_url}/mfa")
        assert response.status_code == 404, response.status_code
        post = http.post(f"{base_url}/mfa", data={"action": "verify", "code": "123456"})
        assert post.status_code == 404, post.status_code
        print("  [8/8] serveur par défaut (mfa_enabled éteint) -> /mfa 404 OK")


def main() -> None:
    """Lance les deux serveurs de test (MFA activée puis par défaut)."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(
            port=SERVER_PORT, clients=(), users=_USERS, extra_settings={"mfa_enabled": True}
        ),
    ):
        print(f"\nScénario authentification forte MFA (deadline={_DEADLINE}s)...")
        _run_scenario()
    with watchdog(_DEADLINE), run_server(port=OFF_PORT, clients=(), users=_USERS) as base_url:
        _run_flag_off_scenario(base_url)
    print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
