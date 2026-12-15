"""Durcissement du login (issue #343) — throttle, anti open-redirect, cookies.

Couvre :

- ``LoginThrottle`` : verrouillage après un seuil d'échecs, remise à zéro
  sur connexion réussie, expiration du verrou ;
- ``POST /login`` : refus différencié après verrouillage, clé
  adresse + identifiant, verrou **avant** le test des identifiants ;
- ``_safe_next`` : assainissement des URL de retour (open redirect) ;
- ``_login_client_key`` : honnêteté de ``X-Forwarded-For`` ;
- ``cookie_secure`` : drapeau ``Secure`` du cookie de session ;
- ``POST /auth/register`` : application de la ``PasswordPolicy``.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from puridentityserver.identity.config import _login_client_key, _safe_next
from puridentityserver.identity.login_throttle import LoginThrottle
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

if TYPE_CHECKING:
    from fastapi import FastAPI

_ISSUER = "https://id.example"

_CLIENT_JSON = {
    "client_id": "web-app",
    "client_secret": "super-secret",
    "redirect_uris": ["https://app.example/callback"],
    "scopes": "openid profile",
    "client_type": "confidential",
}

_SEED = {
    "alice": {"email": "alice-hardening@example.com", "password": "password"},
}

# Mot conforme à la PasswordPolicy par défaut (≥12 car., majuscule,
# minuscule, chiffre, spécial) — issue #343 : POST /auth/register l'applique.
_STRONG_PASSWORD = "MotDePasse.2026!"


def _app(**settings: object) -> FastAPI:
    """Construit une application de test avec les réglages fournis."""
    return create_app(
        Settings(
            issuer=_ISSUER,
            base_url=_ISSUER,
            jwks_algorithms=("RS256",),
            clients_seed=(_CLIENT_JSON,),
            identity_seed_users=_SEED,
            **settings,
        )
    )


def _use_fresh_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isole les globals du module identity en mémoire vierge (restaurés après le test)."""
    from puridentityserver.identity import config as mod

    monkeypatch.setattr(mod, "_storage_type", "memory")
    monkeypatch.setattr(mod, "_memory_users", None)
    monkeypatch.setattr(mod, "_engine", None)


def _post_login(
    client: TestClient, *, username: str, password: str, next_url: str = "/"
) -> httpx.Response:
    """Joue un ``POST /login`` sans suivre les redirections."""
    return client.post(
        "/login",
        data={"username": username, "password": password, "next": next_url},
        follow_redirects=False,
    )


def _error_of(location: str) -> str:
    """Extrait le paramètre ``error`` d'une redirection vers ``/login``."""
    errors = parse_qs(urlparse(location).query).get("error", [""])
    return errors[0]


def _make_request(
    headers: dict[str, str] | None = None,
    client: tuple[str, int] | None = ("10.0.0.9", 44000),
) -> Request:
    """Fabrique une ``Request`` HTTP minimale pour les tests de clé d'adresse."""
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/login",
            "headers": [
                (key.lower().encode("latin-1"), value.encode("latin-1"))
                for key, value in (headers or {}).items()
            ],
            "client": client,
        }
    )


class TestLoginThrottle:
    """Compteur d'échecs ``LoginThrottle`` (motif dict + asyncio.Lock)."""

    @pytest.mark.anyio
    async def test_verrouille_apres_seuil_dechecs(self) -> None:
        """``max_attempts`` échecs verrouillent la clé pour les tentatives suivantes."""
        throttle = LoginThrottle(max_attempts=3, lockout_seconds=60.0)

        assert not await throttle.locked("k")
        assert not await throttle.record_failure("k")
        assert not await throttle.record_failure("k")
        assert await throttle.record_failure("k")  # 3e échec : verrou posé
        assert await throttle.locked("k")

    @pytest.mark.anyio
    async def test_reset_oublie_la_cle(self) -> None:
        """Une connexion réussie remet la clé à zéro (verrou levé, compteur oublié)."""
        throttle = LoginThrottle(max_attempts=2, lockout_seconds=60.0)

        await throttle.record_failure("k")
        await throttle.record_failure("k")
        assert await throttle.locked("k")

        await throttle.reset("k")
        assert not await throttle.locked("k")
        assert not await throttle.record_failure("k")  # reparti de zéro

    @pytest.mark.anyio
    async def test_verrou_expire_repart_a_zero(self) -> None:
        """Un verrou expiré remet le compteur à zéro (fenêtre saine)."""
        throttle = LoginThrottle(max_attempts=2, lockout_seconds=0.05)

        await throttle.record_failure("k")
        await throttle.record_failure("k")
        assert await throttle.locked("k")

        await asyncio.sleep(0.06)
        assert not await throttle.locked("k")
        assert not await throttle.record_failure("k")  # compteur réinitialisé

    @pytest.mark.anyio
    async def test_cle_inconnue_nest_pas_verrouillee(self) -> None:
        """Une clé jamais vue n'est pas verrouillée."""
        throttle = LoginThrottle()

        assert not await throttle.locked("jamais-vue")


class TestSafeNext:
    """Assainissement des URL de retour des formulaires (anti open-redirect)."""

    @pytest.mark.parametrize(
        "value",
        [
            "/",
            "/authorize?client_id=web-app&state=s1",
            "/consent?next=%2F",
            "/a?u=https%3A%2F%2Fapp.example%2Fcb",  # URL absolue en query conservée
        ],
    )
    def test_chemins_relatifs_sont_acceptes_tels_quels(self, value: str) -> None:
        """Un chemin relatif simple est rendu à l'identique (hash reauth préservé)."""
        assert _safe_next(value) == value

    @pytest.mark.parametrize(
        "value",
        [
            "//evil.example/phish",  # "//" vaut URL externe en navigation
            "/\\evil.example",
            "https://evil.example/authorize",
            "http://evil.example/",
            "javascript:alert(1)",
            "mailto:victime@example.com",
            '"><script>alert(1)</script>',
            "authorize-relatif",
        ],
    )
    def test_urls_non_conformes_replient_sur_racine(self, value: str) -> None:
        """Toute valeur hors origine de l'OP replie sur ``/``."""
        assert _safe_next(value) == "/"

    def test_url_absolue_de_lop_est_acceptee(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """L'origine de l'OP (``base_url``/``issuer``) est acceptée en absolu."""
        from puridentityserver.identity import config as mod

        monkeypatch.setattr(mod, "_trusted_origin", _ISSUER)
        absolute = f"{_ISSUER}/authorize?client_id=web-app"

        assert _safe_next(absolute) == absolute

    def test_origine_confinante_est_refusee(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Une autre origine https (même schéma) reste refusée."""
        from puridentityserver.identity import config as mod

        monkeypatch.setattr(mod, "_trusted_origin", _ISSUER)

        assert _safe_next("https://app.example/callback") == "/"


class TestLoginClientKey:
    """Clé d'adresse du throttle : ``X-Forwarded-For`` conditionnel."""

    @pytest.mark.anyio
    async def test_xff_ignore_sans_confiance(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Sans ``trust_proxy_headers``, l'adresse socket fait foi (XFF forgeable ignoré)."""
        from puridentityserver.identity import config as mod

        monkeypatch.setattr(mod, "_trust_proxy_headers", False)
        request = _make_request(headers={"X-Forwarded-For": "1.2.3.4"})

        assert _login_client_key(request) == "10.0.0.9"

    @pytest.mark.anyio
    async def test_xff_premier_saut_avec_confiance(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Avec confiance, le premier saut de ``X-Forwarded-For`` est la clé."""
        from puridentityserver.identity import config as mod

        monkeypatch.setattr(mod, "_trust_proxy_headers", True)
        request = _make_request(headers={"X-Forwarded-For": "1.2.3.4, 10.10.10.10"})

        assert _login_client_key(request) == "1.2.3.4"

    @pytest.mark.anyio
    async def test_repli_sur_socket_sans_xff(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Sans en-tête, l'adresse de connexion sert de repli."""
        from puridentityserver.identity import config as mod

        monkeypatch.setattr(mod, "_trust_proxy_headers", True)

        assert _login_client_key(_make_request()) == "10.0.0.9"

    @pytest.mark.anyio
    async def test_client_absent_rend_chaine_vide(self) -> None:
        """Une connexion sans adresse client produit une clé vide (pas de crash)."""
        assert _login_client_key(_make_request(client=None)) == ""


class TestThrottleLoginHttp:
    """Refus différencié après verrouillage sur ``POST /login`` (issue #343)."""

    def test_cinq_echecs_verrouillent_la_cle(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """5 échecs consécutifs verrouillent la clé, la 6e tentative est refusée."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            for attempt in range(4):
                response = _post_login(
                    client, username="alice-hardening@example.com", password="faux"
                )
                assert response.status_code == 302
                assert _error_of(response.headers["location"]) == "identifiants invalides", attempt

            # 5e échec : le verrou est posé, le message change immédiatement.
            locked = _post_login(client, username="alice-hardening@example.com", password="faux")
            assert (
                _error_of(locked.headers["location"])
                == "trop de tentatives : connexion temporairement bloquée"
            )

            blocked = _post_login(client, username="alice-hardening@example.com", password="faux")
            assert blocked.status_code == 302
            assert "trop de tentatives" in _error_of(blocked.headers["location"])

    def test_verrou_precede_le_test_des_identifiants(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Une clé verrouillée est refusée même avec les bons identifiants."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            for _ in range(5):
                _post_login(client, username="alice-hardening@example.com", password="faux")

            legit = _post_login(client, username="alice-hardening@example.com", password="password")
            assert legit.status_code == 302
            assert "trop de tentatives" in _error_of(legit.headers["location"])

    def test_identifiant_verrouille_nempeche_pas_un_autre(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """La clé inclut l'identifiant : un compte verrouillé n'impacte pas les autres."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            for _ in range(5):
                _post_login(client, username="alice-hardening@example.com", password="faux")

            other = _post_login(client, username="inconnu@example.com", password="faux")
            assert other.status_code == 302
            assert _error_of(other.headers["location"]) == "identifiants invalides"

    def test_connexion_reussie_remet_le_compteur_a_zero(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Après un succès, les échecs repartent de zéro (pas de verrou résiduel)."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            for _ in range(4):
                _post_login(client, username="alice-hardening@example.com", password="faux")

            success = _post_login(
                client, username="alice-hardening@example.com", password="password"
            )
            assert success.status_code == 302
            assert _error_of(success.headers["location"]) == ""

            # 4 échecs supplémentaires : compteur remis à zéro par le succès
            # (sinon le cumul 4 + 4 ≥ 5 aurait verrouillé au 1er).
            for _ in range(4):
                response = _post_login(
                    client, username="alice-hardening@example.com", password="faux"
                )
                assert _error_of(response.headers["location"]) == "identifiants invalides"

            fifth = _post_login(client, username="alice-hardening@example.com", password="faux")
            assert "trop de tentatives" in _error_of(fifth.headers["location"])


class TestCookieSecure:
    """Drapeau ``Secure`` du cookie de session (réglage ``cookie_secure``)."""

    def test_cookie_non_secure_sur_http_de_test(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Défaut des tests (``cookie_secure=false``) : cookie sans ``Secure``."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            response = _post_login(
                client, username="alice-hardening@example.com", password="password"
            )
        set_cookie = response.headers.get("set-cookie", "")
        assert "fastapiusersauth" in set_cookie
        assert "Secure" not in set_cookie

    def test_cookie_secure_si_configure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``cookie_secure=true`` : le cookie porte ``Secure`` (RFC 6265 §5.3)."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app(cookie_secure=True)) as client:
            response = _post_login(
                client, username="alice-hardening@example.com", password="password"
            )
        set_cookie = response.headers.get("set-cookie", "")
        assert "fastapiusersauth" in set_cookie
        assert "Secure" in set_cookie


class TestPasswordPolicySurRegister:
    """``POST /auth/register`` applique la ``PasswordPolicy`` (issue #343)."""

    def test_mot_de_passe_faible_refuse(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Un mot de passe non conforme est refusé avec le détail des violations."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            response = client.post(
                "/auth/register",
                json={"email": "faible-hardening@example.com", "password": "mot-de-passe-42"},
            )
        assert response.status_code == 400
        detail = str(response.json().get("detail", "")).lower()
        assert detail
        assert "12" in detail or "majuscule" in detail or "spécial" in detail

    def test_mot_de_passe_conforme_accepte(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Un mot de passe conforme crée le compte (201)."""
        _use_fresh_memory(monkeypatch)
        with TestClient(_app()) as client:
            response = client.post(
                "/auth/register",
                json={"email": "conforme-hardening@example.com", "password": _STRONG_PASSWORD},
            )
        assert response.status_code == 201
        assert response.json()["email"] == "conforme-hardening@example.com"
