"""Smoke test du sample ``i18n-client`` (pages HTML multilingues, issue #381).

Lance **deux** serveurs PurIdentityServer et vérifie la résolution de la
langue des pages HTML (cookie > ``Accept-Language`` > ``default_locale``) :

1. **Scénario défaut** (port 8134, ``default_locale`` absent donc ``fr``) :
   page rendue en français sans en-tête, en anglais via
   ``Accept-Language``, bascule explicite fr→en→es via le sélecteur
   ``/lang/<code>`` (cookie persisté, prioritaire sur l'en-tête), page
   ``/device`` traduite, ``next`` externe refusé (anti open-redirect) et
   code non supporté retombant sur le défaut ;
2. **Scénario ``default_locale=en``** (port 8135) : l'anglais est servi
   sans aucun en-tête ni cookie ;
3. **Fail-fast** : un ``default_locale`` non supporté est refusé au
   démarrage (jamais une 500 à l'exécution).

Usage (depuis n'importe où dans le dépôt) :

    uv run python samples/i18n-client/smoke_test.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smoke_common import HOST, run_server, watchdog

SERVER_PORT = 8134
SERVER_URL = f"http://{HOST}:{SERVER_PORT}"

ENGLISH_SERVER_PORT = 8135
ENGLISH_SERVER_URL = f"http://{HOST}:{ENGLISH_SERVER_PORT}"

_HTTP_TIMEOUT = 10
_DEADLINE = 60


def _get(path: str, **kwargs: object) -> httpx.Response:
    """GET sans cookie persistant (client neuf à chaque appel)."""
    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        return http.get(path, **kwargs)  # type: ignore[arg-type]


def _check_default_scenario() -> None:
    """Vérifie la résolution cookie > Accept-Language > défaut (fr)."""
    landing = _get(f"{SERVER_URL}/")
    assert landing.status_code == 200, landing.text
    assert '<html lang="fr">' in landing.text
    assert "Comptes démo" in landing.text
    assert '<a href="/lang/fr?next=/" class="active">FR</a>' in landing.text
    assert 'href="/lang/en?next=/"' in landing.text
    assert 'href="/lang/es?next=/"' in landing.text
    print('  [1/6] / sans en-tête : français par défaut (<html lang="fr">, FR actif)')

    login_en = _get(f"{SERVER_URL}/login", headers={"Accept-Language": "en-US,en;q=0.9"})
    assert login_en.status_code == 200, login_en.text
    assert '<html lang="en">' in login_en.text
    assert "Password" in login_en.text
    print('  [2/6] /login + Accept-Language: en : anglais (<html lang="en">)')

    with httpx.Client(timeout=_HTTP_TIMEOUT) as http:
        switch = http.get(f"{SERVER_URL}/lang/es", params={"next": "/login"})
        assert switch.status_code == 302, switch.text
        assert switch.headers["location"] == "/login"
        set_cookie = switch.headers["set-cookie"]
        assert "puridentityserver_locale=es" in set_cookie
        assert "Path=/" in set_cookie
        assert "SameSite=lax" in set_cookie
        print("  [3/6] /lang/es?next=/login : cookie posé (SameSite=Lax), 302 vers /login")

        # Le cookie du sélecteur prime sur l'en-tête Accept-Language.
        login_es = http.get(f"{SERVER_URL}/login", headers={"Accept-Language": "en"})
        assert '<html lang="es">' in login_es.text
        assert "Contraseña" in login_es.text
        print("  [4/6] /login avec cookie es : espagnol, prioritaire sur Accept-Language: en")

        device_es = http.get(f"{SERVER_URL}/device", params={"user_code": "WDJB-MJHT"})
        assert device_es.status_code == 200, device_es.text
        assert "Autorizar este dispositivo" in device_es.text
        print("  [5/6] /device (cookie es) : page appareil en espagnol")

    evil = _get(f"{SERVER_URL}/lang/en", params={"next": "https://evil.example/phish"})
    assert evil.status_code == 302, evil.text
    assert evil.headers["location"] == "/", evil.headers.get("location")
    unsupported = _get(f"{SERVER_URL}/lang/de", params={"next": "/login"})
    assert unsupported.status_code == 302, unsupported.text
    assert "puridentityserver_locale=fr" in unsupported.headers["set-cookie"]
    print("  [6/6] next externe refusé (302 vers /) ; code non supporté : défaut fr")


def _check_english_default_scenario() -> None:
    """Vérifie que ``default_locale=en`` sert l'anglais sans en-tête."""
    landing = _get(f"{ENGLISH_SERVER_URL}/")
    assert landing.status_code == 200, landing.text
    assert '<html lang="en">' in landing.text
    assert "Demo accounts" in landing.text
    print("  [1/1] / sans en-tête : anglais par défaut (default_locale=en)")


def _check_fail_fast() -> None:
    """Vérifie qu'un ``default_locale`` non supporté lève une erreur claire."""
    from pydantic import ValidationError

    from puridentityserver.infrastructure.settings import Settings

    try:
        Settings(default_locale="de")
    except ValidationError:
        pass
    else:
        raise AssertionError("default_locale='de' doit être refusé au démarrage")
    print("  [fail-fast] default_locale non supporté -> erreur claire au démarrage")


def main() -> None:
    """Lance les serveurs puis les scénarios."""
    started_at = time.monotonic()
    with (
        watchdog(_DEADLINE),
        run_server(port=SERVER_PORT, clients=()) as _url,
        run_server(
            port=ENGLISH_SERVER_PORT,
            clients=(),
            extra_settings={"default_locale": "en"},
        ) as _en_url,
    ):
        print(f"\nScénario défaut — fr puis sélecteur fr->en->es (port {SERVER_PORT})...")
        _check_default_scenario()
        print()
        print(f"Scénario default_locale=en (port {ENGLISH_SERVER_PORT})...")
        _check_english_default_scenario()
        print()
        print("Scénario fail-fast (in-process)...")
        _check_fail_fast()
        print()
        print(f"=== SCÉNARIO OK en {time.monotonic() - started_at:.1f}s ===")


if __name__ == "__main__":
    main()
