"""Tests de l'authentification forte MFA (enrollment TOTP + codes de secours, issue #286).

- vecteurs RFC 6238 annexe B (SHA-1/256/512) et anti-rejeu du TOTP ;
- codes de secours : format, unicité, empreinte SHA-256 et usage unique ;
- ``mfa_enabled`` éteint → aucune route ``/mfa`` (404, comportement inchangé) ;
- sans session, ``GET /mfa`` repasse par ``/login`` avec ``next`` reconduit ;
- enrollment complet : QR otpauth + confirmation par le premier code → page
  unique des codes de secours → page de vérification → succès redirigeable ;
- rejeu d'un code déjà consommé refusé (``last_totp_step``) ;
- code de secours consommable une seule fois ;
- ``mfa_factors`` vide → page d'indisponibilité (aucune erreur serveur) ;
- throttle anti force brute : 5 échecs verrouillent la vérification ;
- persistance SQL du credential (moteur ``sqlite+aiosqlite``).

Les comptes de ce module ont des **emails dédiés** (`mfa-alice@…`) : le
user store mémoire est un singleton partagé par tout le processus de
test et ``seed_users`` ne recharge pas le mot de passe d'un compte déjà
créé — réutiliser ``alice@example.com`` (semé par d'autres modules) rendrait
la connexion silencieusement invalide selon l'ordre d'exécution.
"""

import asyncio
import base64
import re
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.domain.mfa import MfaCredential
from puridentityserver.identity.backup_codes import (
    generate_backup_codes,
    hash_backup_code,
    match_backup_code,
    normalize_backup_code,
)
from puridentityserver.identity.totp import (
    build_otpauth_uri,
    compute_totp,
    current_step,
    generate_totp_secret,
    verify_totp,
)
from puridentityserver.infrastructure.persistence.sql.mfa import SQLMfaRepository
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_ISSUER = "https://id.example"
_PASSWORD = "Motdepasse123!"
_CODE_PATTERN = r"[A-Z2-9]{4}(?:-[A-Z2-9]{4}){3}"

_IDENTITY_SEED = {
    "mfa_alice": {"email": "mfa-alice@example.com", "password": _PASSWORD},
    "mfa_bob": {"email": "mfa-bob@example.com", "password": _PASSWORD},
}


def _app(**settings: object) -> FastAPI:
    """Construit l'application complète avec la MFA activée par défaut."""
    options: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "jwks_algorithms": ("RS256",),
        "identity_seed_users": _IDENTITY_SEED,
        "mfa_enabled": True,
    }
    options.update(settings)
    return create_app(Settings(**options))  # type: ignore[arg-type]


def _login(client: TestClient, email: str = "mfa-alice@example.com") -> None:
    """Ouvre une session (formulaire ``/login``) pour le compte ``email``."""
    response = client.post(
        "/login",
        data={"username": email, "password": _PASSWORD, "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text


def _enroll_secret(page_text: str) -> str:
    """Extrait la clé manuelle (base32) affichée sur la page d'enrollment."""
    match = re.search(r"Clé manuelle : <code>([A-Z2-7]+)</code>", page_text)
    assert match is not None, page_text
    return match.group(1)


def _current_code(secret: str) -> str:
    """Calcule le code TOTP courant pour ``secret`` (l'horloge avance pendant les tests)."""
    return compute_totp(secret, step=current_step())


def _codes_of(page_text: str) -> list[str]:
    """Extrait les codes de secours d'une page (format ``XXXX-XXXX-XXXX-XXXX``)."""
    return re.findall(_CODE_PATTERN, page_text)


def _post_mfa(client: TestClient, action: str, code: str, next_url: str = "/") -> str:
    """Soumet une action ``/mfa`` qui doit rediriger et retourne la ``Location``."""
    response = client.post(
        "/mfa",
        data={"action": action, "code": code, "next": next_url},
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    return response.headers["location"]


def _post_mfa_page(client: TestClient, action: str, code: str, next_url: str = "/") -> str:
    """Soumet une action ``/mfa`` qui doit rendre une page (codes) et retourne son HTML."""
    response = client.post(
        "/mfa",
        data={"action": action, "code": code, "next": next_url},
    )
    assert response.status_code == 200, response.text
    return response.text


def _error_of(location: str) -> str:
    """Décode le message d'erreur inline porté par une redirection ``/mfa``."""
    assert "error=" in location, location
    return parse_qs(urlparse(location).query)["error"][0]


# ── TOTP (RFC 6238) ──────────────────────────────────────────────────────────


def test_totp_rfc6238_appendix_b_vectors() -> None:
    """Les vecteurs de l'annexe B (8 chiffres, 3 algorithmes) sont reproduits."""
    secrets_by_algorithm = {
        "sha1": b"12345678901234567890",
        "sha256": b"12345678901234567890123456789012",
        "sha512": (b"1234567890123456789012345678901234567890123456789012345678901234"),
    }
    expected = {"sha1": "94287082", "sha256": "46119246", "sha512": "90693936"}
    for algorithm, raw in secrets_by_algorithm.items():
        secret = base64.b32encode(raw).decode("ascii").rstrip("=")
        # Temps de référence 59 s → pas 1 (RFC 6238 §B.2).
        code = compute_totp(secret, step=1, digits=8, algorithm=algorithm)
        assert code == expected[algorithm], algorithm


def test_totp_rejects_replayed_and_out_of_window_codes() -> None:
    """Un code déjà consommé ou hors fenêtre est refusé, un code courant accepté."""
    secret = generate_totp_secret()
    step = 1_000
    now = step * 30
    code = compute_totp(secret, step=step)
    assert verify_totp(secret, code, last_step=step - 1, now=now) == step
    # Rejeu immédiat du même pas : refusé.
    assert verify_totp(secret, code, last_step=step, now=now) is None
    # Code d'un pas antérieur à la fenêtre : refusé.
    stale = compute_totp(secret, step=step - 5)
    assert verify_totp(secret, stale, last_step=-1, now=now) is None
    # Saisie non numérique : refusée.
    assert verify_totp(secret, "abcd", last_step=-1, now=now) is None


def test_otpauth_uri_carries_account_and_issuer() -> None:
    """L'URI otpauth nomme l'issuer et le compte (Key URI Format)."""
    uri = build_otpauth_uri("JBSWY3DPEHPK3PXP", account="alice@example.com", issuer="id.example")
    assert uri.startswith("otpauth://totp/id.example:alice%40example.com?")
    assert "secret=JBSWY3DPEHPK3PXP" in uri
    assert "issuer=id.example" in uri


# ── codes de secours ─────────────────────────────────────────────────────────


def test_backup_codes_are_unique_hashed_and_single_use() -> None:
    """10 codes uniques au format groupé, empreintes non réversibles, usage unique."""
    codes = generate_backup_codes()
    assert len(codes) == 10
    assert len(set(codes)) == 10
    for code in codes:
        assert re.fullmatch(_CODE_PATTERN, code), code
        # L'empreinte n'est jamais le code (stockage non réversible).
        assert hash_backup_code(code) != code
    # La saisie tolère minuscules et séparateurs.
    messy = codes[0].lower().replace("-", " ")
    assert normalize_backup_code(messy) == codes[0].replace("-", "")
    hashes = tuple(hash_backup_code(item) for item in codes)
    assert match_backup_code(messy, hashes) is not None
    assert match_backup_code("XXXX-XXXX-XXXX-XXXX", hashes) is None
    assert match_backup_code("", hashes) is None


# ── routes ``/mfa`` ──────────────────────────────────────────────────────────


def test_mfa_routes_absent_when_feature_disabled() -> None:
    """``mfa_enabled`` éteint : aucune route ``/mfa`` n'est montée (404)."""
    with TestClient(_app(mfa_enabled=False)) as client:
        assert client.get("/mfa").status_code == 404
        response = client.post("/mfa", data={"action": "verify", "code": "123456"})
        assert response.status_code == 404


def test_mfa_redirects_anonymous_visitors_to_login() -> None:
    """Sans session, la page MFA reconduit par ``/login`` avec ``next`` conservé."""
    with TestClient(_app()) as client:
        response = client.get("/mfa", follow_redirects=False)
        assert response.status_code == 302
        location = response.headers["location"]
        assert location.startswith("/login?next=")
        nested = parse_qs(urlparse(location).query)["next"][0]
        # ``next`` de /mfa reconduit la destination d'origine (``/``).
        assert nested.startswith("/mfa")
        assert parse_qs(urlparse(nested).query)["next"] == ["/"]


def test_enrollment_verify_and_replay_flow() -> None:
    """Enrollment complet : QR + confirmation → codes → vérification → anti-rejeu."""
    with TestClient(_app()) as client:
        _login(client)
        page = client.get("/mfa")
        assert page.status_code == 200
        # QR rendu en data URI SVG (aucune dépendance d'image).
        assert 'src="data:image/svg+xml;base64,' in page.text
        assert "Annuler" in page.text
        assert "mfa=cancelled" in page.text

        secret = _enroll_secret(page.text)
        # Confirmation par le premier code TOTP → page des codes (affichée une fois).
        codes_page = _post_mfa_page(client, "enroll", _current_code(secret))
        codes = _codes_of(codes_page)
        assert len(codes) == 10
        assert "une seule" in codes_page

        # Le facteur est actif : la page bascule sur la vérification.
        verify_page = client.get("/mfa")
        assert "Vérification" in verify_page.text
        assert "10 codes de secours restants" in verify_page.text

        # Vérification réussie → retour sur ``next`` (défaut ``/``).
        code = _current_code(secret)
        location = _post_mfa(client, "verify", code)
        assert location == "/"
        # Rejeu du même code : refusé (pas déjà consommé).
        location = _post_mfa(client, "verify", code)
        assert "code invalide" in _error_of(location)


def test_backup_code_verification_consumes_the_code() -> None:
    """Un code de secours vérifie la session puis devient inutilisable."""
    with TestClient(_app()) as client:
        _login(client)
        page = client.get("/mfa")
        secret = _enroll_secret(page.text)
        codes = _codes_of(_post_mfa_page(client, "enroll", _current_code(secret)))

        location = _post_mfa(client, "verify", codes[0])
        assert location == "/"
        # Le même code rejoué est refusé, les autres restent valides.
        location = _post_mfa(client, "verify", codes[0])
        assert "code invalide" in _error_of(location)
        location = _post_mfa(client, "verify", codes[1])
        assert location == "/"


def test_regenerate_backup_codes_requires_a_valid_code() -> None:
    """La régénération exige un code valide puis remplace l'ensemble des codes."""
    with TestClient(_app()) as client:
        _login(client)
        page = client.get("/mfa")
        secret = _enroll_secret(page.text)
        old_codes = _codes_of(_post_mfa_page(client, "enroll", _current_code(secret)))

        # Code invalide : refus inline (302), pas de page de codes.
        location = _post_mfa(client, "regenerate", "000000")
        assert "code invalide" in _error_of(location)

        # Code de secours valide : nouvel ensemble affiché.
        new_codes_page = _post_mfa_page(client, "regenerate", old_codes[0])
        new_codes = _codes_of(new_codes_page)
        assert len(new_codes) == 10
        assert not set(new_codes) & set(old_codes)


def test_verify_without_enrollment_reports_inline_error() -> None:
    """Aucun credential : la vérification renvoie une erreur inline, pas un 500."""
    with TestClient(_app()) as client:
        _login(client, "mfa-bob@example.com")
        location = _post_mfa(client, "verify", "123456")
        assert "non configurée" in _error_of(location)
        # GET : le facteur absent ouvre un enrollment (pas de page fantôme).
        page = client.get("/mfa")
        assert "Scannez ce QR code" in page.text


def test_page_reports_missing_factors_without_error() -> None:
    """``mfa_factors`` vide : page d'indisponibilité explicite (aucun 500)."""
    with TestClient(_app(mfa_factors=())) as client:
        _login(client)
        page = client.get("/mfa")
        assert page.status_code == 200
        assert "indisponible" in page.text


def test_unknown_action_and_premature_enrollment_are_refused() -> None:
    """Actions inconnues et enrollments prématurés renvoient des erreurs inline."""
    with TestClient(_app()) as client:
        _login(client, "mfa-bob@example.com")
        location = _post_mfa(client, "oups", "123456")
        assert "action inconnue" in _error_of(location)
        # Aucun enrollment démarré (pas de GET /mfa préalable).
        location = _post_mfa(client, "enroll", "123456")
        assert "non démarré" in _error_of(location)
        # Aucun credential : régénération impossible.
        location = _post_mfa(client, "regenerate", "123456")
        assert "non configurée" in _error_of(location)

        # Rejeu du formulaire d'enrollment après activation : retour à /mfa.
        page = client.get("/mfa")
        secret = _enroll_secret(page.text)
        _post_mfa_page(client, "enroll", _current_code(secret))
        location = _post_mfa(client, "enroll", _current_code(secret))
        assert location.startswith("/mfa?next="), location


def test_throttle_blocks_after_repeated_failures() -> None:
    """5 codes invalides verrouillent temporairement la vérification (anti force brute)."""
    with TestClient(_app()) as client:
        _login(client, "mfa-bob@example.com")
        page = client.get("/mfa")
        secret = _enroll_secret(page.text)
        _post_mfa_page(client, "enroll", _current_code(secret))
        for _ in range(5):
            location = _post_mfa(client, "verify", "000000")
        assert "trop de tentatives" in _error_of(location)
        # Dès le verrou, un code pourtant valide est refusé sans test.
        location = _post_mfa(client, "verify", _current_code(secret))
        assert "trop de tentatives" in _error_of(location)


def test_sql_repository_roundtrip() -> None:
    """Le credential survit à la persistance SQL (moteur ``sqlite+aiosqlite``)."""
    with tempfile.TemporaryDirectory() as directory:
        dsn = f"sqlite+aiosqlite:///{Path(directory) / 'mfa.db'}"
        repository = SQLMfaRepository(dsn, lock_wait_timeout_ms=5_000)
        asyncio.run(repository.initialise())
        credential = MfaCredential(
            user_id="alice",
            totp_secret_ciphertext="chiffre",
            backup_code_hashes=(hash_backup_code("ABCD-EFGH-JKLM-NPQR"),),
            last_totp_step=42,
        )
        asyncio.run(repository.save(credential))
        loaded = asyncio.run(repository.get("alice"))
        assert loaded is not None
        assert loaded.totp_secret_ciphertext == "chiffre"
        assert loaded.backup_code_hashes == credential.backup_code_hashes
        assert loaded.last_totp_step == 42
        assert asyncio.run(repository.get("inconnu")) is None
        asyncio.run(repository.close())
