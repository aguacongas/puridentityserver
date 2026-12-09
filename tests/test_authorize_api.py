"""Tests de la feature AuthZEN 1.0 (issue #174) : PDP et endpoint d'évaluation.

- unitaires : validation du corps (§10.1.1), ordre des règles et refus par
  défaut, seed invalide refusé au démarrage ;
- intégration HTTP : métadonnées du PDP (§9.1.1), authentification du PEP
  (§11.2/§11.3), décisions de la fixture de certification (§4.4), réponses
  d'erreur 400/405/415 (§10.1), écho ``X-Request-ID`` (§10.1.3) et
  feature désactivée par défaut (404 sur les deux chemins).
"""

import asyncio
import base64
import json
from collections.abc import Awaitable
from pathlib import Path
from typing import TypeVar
from urllib.parse import quote_plus

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from puridentityserver.application.authorize_api import AuthorizeApiUseCase
from puridentityserver.domain.authzen import (
    AccessEvaluation,
    Action,
    DecisionRule,
    Entity,
    InvalidAccessEvaluationError,
    evaluate,
    parse_access_evaluation,
    rules_from_seed,
)
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.server import create_app

_T = TypeVar("_T")

_ISSUER = "https://id.example"

_EVALUATION_PATH = "/access/v1/evaluation"

_METADATA_PATH = "/.well-known/authzen-configuration"

_PEP_CLIENT = {
    "client_id": "authzen-pep",
    "client_secret": "pep-super-secret",
    "client_type": "confidential",
    "token_endpoint_auth_method": "client_secret_basic",
}

_PUBLIC_CLIENT = {
    "client_id": "public-app",
    "client_type": "public",
}

#: Politique du scénario de certification §4.4 (9 règles, ordre significatif) :
#: les règles à propriétés précèdent les règles à identifiants seuls, et la
#: règle administrateur (§4.4, règle 6) précède la règle « archivée » (5).
_RULES: tuple[dict[str, object], ...] = (
    {
        "decision": "permit",
        "subject_properties": {"role": "admin"},
        "action": "write",
        "resource_properties": {"status": "archived"},
    },
    {
        "decision": "deny",
        "subject_id": "alice",
        "action": "write",
        "resource_properties": {"status": "archived"},
    },
    {
        "decision": "permit",
        "subject_id": "alice",
        "action": "delete",
        "resource_id": "record-1",
        "action_properties": {"soft": True},
    },
    {
        "decision": "deny",
        "subject_id": "alice",
        "action": "delete",
        "resource_id": "record-1",
        "action_properties": {"soft": False},
    },
    {"decision": "permit", "subject_id": "alice", "action": "read", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "alice", "action": "write", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "bob", "action": "read", "resource_id": "record-1"},
    {"decision": "deny", "subject_id": "bob", "action": "write", "resource_id": "record-1"},
    {"decision": "permit", "subject_id": "alice", "action": "read", "resource_id": "record-2"},
)


def run(awaitable: Awaitable[_T]) -> _T:
    """Exécute une coroutine de manière synchrone (tests sans event loop externe)."""
    return asyncio.run(awaitable)


def _app(**settings: object) -> FastAPI:
    """Application de test : AuthZEN activé, politique §4.4, client PEP seedé."""
    options: dict[str, object] = {
        "issuer": _ISSUER,
        "base_url": _ISSUER,
        "authzen_enabled": True,
        "authzen_rules": _RULES,
        "clients_seed": (_PEP_CLIENT, _PUBLIC_CLIENT),
    }
    options.update(settings)
    return create_app(Settings(**options))  # type: ignore[arg-type]


def _headers(
    secret: str = "pep-super-secret",  # ruff: ignore[hardcoded-password-default] (secret de test)
    request_id: str = "",
    client_id: str = "authzen-pep",
) -> dict[str, str]:
    """En-têtes d'un appel PEP : Basic (RFC 7617) + éventuel ``X-Request-ID``."""
    credentials = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    headers = {"Authorization": f"Basic {credentials}", "Content-Type": "application/json"}
    if request_id:
        headers["X-Request-ID"] = request_id
    return headers


def _payload(**overrides: object) -> dict[str, object]:
    """Demande d'évaluation de base : alice lit record-1 (règle 1, permit)."""
    payload: dict[str, object] = {
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "read"},
        "resource": {"type": "record", "id": "record-1"},
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# Tests unitaires : domaine (validation + règles)
# ---------------------------------------------------------------------------
def test_parse_access_evaluation_accepts_minimal_request() -> None:
    evaluation = parse_access_evaluation(
        {
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "read"},
            "resource": {"type": "record", "id": "record-1"},
        }
    )

    assert evaluation.subject.entity_type == "user"
    assert evaluation.subject.entity_id == "alice"
    assert evaluation.action.name == "read"
    assert evaluation.resource.entity_id == "record-1"
    assert evaluation.context == {}


def test_parse_access_evaluation_ignores_unknown_members() -> None:
    evaluation = parse_access_evaluation(
        {
            "subject": {"type": "user", "id": "alice", "unknown": 1},
            "action": {"name": "read"},
            "resource": {"type": "record", "id": "record-1"},
            "unexpected": {"nested": True},
        }
    )

    assert evaluation.subject.entity_id == "alice"


def test_parse_access_evaluation_rejects_malformed_requests() -> None:
    """Champ requis absent ou de type invalide = requête refusée (§10.1.1)."""
    invalid = (
        [],
        {},
        {"subject": "alice", "action": {"name": "read"}, "resource": {}},
        {"subject": {"id": "alice"}, "action": {"name": "read"}, "resource": {}},
        {"subject": {"type": "user"}, "action": {"name": "read"}, "resource": {}},
        {"subject": {"type": "user", "id": "a"}, "resource": {}},
        {"subject": {"type": "user", "id": "a"}, "action": {"name": 42}, "resource": {}},
        {
            "subject": {"type": "user", "id": "a"},
            "action": {"name": "read"},
            "resource": {"type": "record", "id": "r"},
            "context": "not-an-object",
        },
        {
            "subject": {"type": "user", "id": "a", "properties": "nope"},
            "action": {"name": "read"},
            "resource": {"type": "record", "id": "r"},
        },
    )

    for payload in invalid:
        try:
            parse_access_evaluation(payload)
        except InvalidAccessEvaluationError:
            continue
        raise AssertionError(f"payload devait être refusé : {payload!r}")


def test_evaluate_refuses_by_default() -> None:
    rules = rules_from_seed(({"decision": "permit", "subject_id": "alice"},))
    evaluation = AccessEvaluation(
        subject=Entity(entity_type="user", entity_id="bob"),
        action=Action(name="read"),
        resource=Entity(entity_type="record", entity_id="record-1"),
    )

    decision = evaluate(rules, evaluation)

    assert decision.permit is False
    assert decision.context == {}


def test_evaluate_uses_first_applicable_rule_and_its_context() -> None:
    """L'ordre du seed exprime la priorité : l'exception précède la règle générale."""
    rules = rules_from_seed(
        (
            {
                "decision": "deny",
                "resource_properties": {"status": "archived"},
                "context": {"reason": "archived"},
            },
            {"decision": "permit", "subject_id": "alice"},
        )
    )
    evaluation = AccessEvaluation(
        subject=Entity(entity_type="user", entity_id="alice"),
        action=Action(name="write"),
        resource=Entity(
            entity_type="record", entity_id="record-1", properties={"status": "archived"}
        ),
    )

    decision = evaluate(rules, evaluation)

    assert decision.permit is False
    assert decision.context == {"reason": "archived"}


def test_evaluate_matches_action_and_subject_properties() -> None:
    rules = rules_from_seed(
        (
            {
                "decision": "permit",
                "subject_properties": {"role": "admin"},
                "action": "write",
            },
        )
    )
    allowed = AccessEvaluation(
        subject=Entity(entity_type="user", entity_id="bob", properties={"role": "admin"}),
        action=Action(name="write"),
        resource=Entity(entity_type="record", entity_id="record-2"),
    )
    denied = AccessEvaluation(
        subject=Entity(entity_type="user", entity_id="bob", properties={"role": "manager"}),
        action=Action(name="write"),
        resource=Entity(entity_type="record", entity_id="record-2"),
    )

    assert evaluate(rules, allowed).permit is True
    assert evaluate(rules, denied).permit is False


def test_rules_from_seed_refuses_invalid_configuration() -> None:
    invalid = (
        {"decision": "maybe"},
        {"decision": "permit", "unknown_criterion": "x"},
        {"decision": "permit", "subject_id": 42},
        {"decision": "deny", "subject_properties": "role=admin"},
    )

    for seed in invalid:
        try:
            rules_from_seed((seed,))
        except ValueError:
            continue
        raise AssertionError(f"seed devait être refusé : {seed!r}")


def test_usecase_builds_metadata_from_base_url() -> None:
    usecase = AuthorizeApiUseCase(_RULES, _client_reader(), base_url=_ISSUER)

    metadata = usecase.metadata

    assert metadata.policy_decision_point == _ISSUER
    assert metadata.access_evaluation_endpoint == f"{_ISSUER}/access/v1/evaluation"


def _client_reader() -> object:
    """Lecteur de clients vide : l'authentification est couverte en HTTP plus bas."""

    class _Empty:
        async def find_by_id(self, client_id: str) -> None:
            return None

    return _Empty()


# ---------------------------------------------------------------------------
# Tests d'intégration HTTP
# ---------------------------------------------------------------------------
def test_feature_disabled_by_default_returns_404(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sans réglage (config.toml de démo écarté), les deux chemins répondent 404."""
    empty_config = tmp_path / "config.toml"
    empty_config.write_text("[settings]\n", encoding="utf-8")
    monkeypatch.setenv("PURIDENTITYSERVER_SETTINGS_FILE", str(empty_config))
    settings = Settings(_env_file=None)

    with TestClient(create_app(settings)) as client:
        metadata = client.get(_METADATA_PATH)
        evaluation = client.post(_EVALUATION_PATH, json=_payload())

    assert settings.authzen_enabled is False
    assert metadata.status_code == 404
    assert evaluation.status_code == 404


def test_metadata_publishes_required_pdp_identifiers() -> None:
    with TestClient(_app()) as client:
        response = client.get(_METADATA_PATH)

    assert response.status_code == 200
    assert response.json() == {
        "policy_decision_point": _ISSUER,
        "access_evaluation_endpoint": f"{_ISSUER}{_EVALUATION_PATH}",
    }
    assert response.headers["content-type"].startswith("application/json")


def test_evaluation_requires_pep_authentication() -> None:
    with TestClient(_app()) as client:
        response = client.post(
            _EVALUATION_PATH, json=_payload(), headers={"Content-Type": "application/json"}
        )

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Basic")


def test_evaluation_rejects_invalid_credentials() -> None:
    with TestClient(_app()) as client:
        wrong_secret = client.post(
            _EVALUATION_PATH, json=_payload(), headers=_headers(secret="wrong")
        )
        public_client = client.post(
            _EVALUATION_PATH, json=_payload(), headers=_headers(client_id="public-app")
        )
        unknown_client = client.post(
            _EVALUATION_PATH, json=_payload(), headers=_headers(client_id="ghost")
        )

    assert wrong_secret.status_code == 401
    # Un client public (méthode `none`) ne peut pas porter l'appel du PEP (§11.2).
    assert public_client.status_code == 401
    assert unknown_client.status_code == 401


def test_evaluation_accepts_form_url_encoded_credentials() -> None:
    """RFC 6749 §2.3.1 : le serveur décode l'url-encoding du Basic.

    Le driver de certification encode ``client_id`` et ``client_secret`` en
    ``application/x-www-form-urlencoded`` avant Base64 : un secret portant
    ``+`` ou ``=`` (comme le secret de certification hébergée) doit donc
    correspondre à son exemplaire stocké après décodage.
    """
    pep = {**_PEP_CLIENT, "client_id": "authzen-pep-b64", "client_secret": "pep+secret=part"}
    encoded = quote_plus("authzen-pep-b64") + ":" + quote_plus("pep+secret=part")
    headers = {
        "Authorization": f"Basic {base64.b64encode(encoded.encode()).decode()}",
        "Content-Type": "application/json",
    }

    with TestClient(_app(clients_seed=(pep, _PUBLIC_CLIENT))) as client:
        response = client.post(_EVALUATION_PATH, json=_payload(), headers=headers)

    assert response.status_code == 200
    assert response.json() == {"decision": True}


def test_evaluation_decodes_raw_plus_in_basic_as_space() -> None:
    """Sémantique ``application/x-www-form-urlencoded`` : un ``+`` brut vaut espace.

    Le client doit encoder ses identifiants (RFC 6749 §2.3.1) : envoyé brut,
    un ``+`` est interprété comme un espace et le secret stocké ne correspond
    plus — d'où le 401.
    """
    raw = "authzen-pep-b64:pep+secret=part"
    headers = {
        "Authorization": f"Basic {base64.b64encode(raw.encode()).decode()}",
        "Content-Type": "application/json",
    }
    pep = {**_PEP_CLIENT, "client_id": "authzen-pep-b64", "client_secret": "pep+secret=part"}

    with TestClient(_app(clients_seed=(pep, _PUBLIC_CLIENT))) as client:
        response = client.post(_EVALUATION_PATH, json=_payload(), headers=headers)

    assert response.status_code == 401


def test_evaluation_returns_permit_for_fixture_rule() -> None:
    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=_payload(), headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": True}


def test_evaluation_returns_deny_for_fixture_rule() -> None:
    payload = _payload(
        subject={"type": "user", "id": "bob"},
        action={"name": "write"},
        resource={"type": "record", "id": "record-1"},
    )

    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": False}


def test_evaluation_evaluates_resource_properties() -> None:
    payload = _payload(
        action={"name": "write"},
        resource={"type": "record", "id": "record-2", "properties": {"status": "archived"}},
    )

    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": False}


def test_evaluation_evaluates_subject_properties() -> None:
    payload = _payload(
        subject={"type": "user", "id": "bob", "properties": {"role": "admin"}},
        action={"name": "write"},
        resource={"type": "record", "id": "record-2", "properties": {"status": "archived"}},
    )

    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": True}


def test_evaluation_evaluates_action_properties() -> None:
    soft_delete = _payload(
        action={"name": "delete", "properties": {"soft": True}},
        resource={"type": "record", "id": "record-1"},
    )
    hard_delete = _payload(
        action={"name": "delete", "properties": {"soft": False}},
        resource={"type": "record", "id": "record-1"},
    )

    with TestClient(_app()) as client:
        permitted = client.post(_EVALUATION_PATH, json=soft_delete, headers=_headers())
        denied = client.post(_EVALUATION_PATH, json=hard_delete, headers=_headers())

    assert permitted.json() == {"decision": True}
    assert denied.json() == {"decision": False}


def test_evaluation_returns_rule_obligations_in_context() -> None:
    """Les obligations de la règle sont rendues dans ``context`` (§5.5.1)."""
    rules = (
        *_RULES,
        {"decision": "deny", "action": "logout", "context": {"obligations": ["logout"]}},
    )
    payload = _payload(
        subject={"type": "user", "id": "anyone"},
        action={"name": "logout"},
        resource={"type": "record", "id": "record-1"},
    )

    with TestClient(_app(authzen_rules=rules)) as client:
        response = client.post(_EVALUATION_PATH, json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": False, "context": {"obligations": ["logout"]}}


def test_evaluation_accepts_optional_context_and_extra_properties() -> None:
    payload = _payload(
        subject={
            "type": "user",
            "id": "alice",
            "properties": {"department": "Sales", "role": "manager"},
        },
        action={"name": "read", "properties": {"method": "GET"}},
        resource={
            "type": "record",
            "id": "record-1",
            "properties": {"status": "active", "owner": "bob"},
        },
        context={"time": "2025-06-27T18:03-07:00", "ip": "192.168.1.1"},
    )

    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=payload, headers=_headers())

    assert response.status_code == 200
    assert response.json() == {"decision": True}


def test_evaluation_rejects_malformed_requests() -> None:
    empty = _headers()
    with TestClient(_app()) as client:
        missing_subject = client.post(
            _EVALUATION_PATH,
            json={"action": {"name": "read"}, "resource": {"type": "record", "id": "r"}},
            headers=empty,
        )
        string_subject = client.post(
            _EVALUATION_PATH,
            json={
                "subject": "alice",
                "action": {"name": "read"},
                "resource": {"type": "record", "id": "r"},
            },
            headers=empty,
        )
        numeric_name = client.post(
            _EVALUATION_PATH,
            json={
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": 42},
                "resource": {"type": "record", "id": "r"},
            },
            headers=empty,
        )
        empty_body = client.post(_EVALUATION_PATH, content=b"", headers=empty)
        malformed = client.post(_EVALUATION_PATH, content=b"{not json", headers=empty)
        top_level_array = client.post(_EVALUATION_PATH, content=b"[]", headers=empty)

    for response in (
        missing_subject,
        string_subject,
        numeric_name,
        empty_body,
        malformed,
        top_level_array,
    ):
        assert response.status_code == 400
        assert response.text


def test_evaluation_rejects_unsupported_content_types() -> None:
    body = json.dumps(_payload()).encode()
    headers = {k: v for k, v in _headers().items() if k != "Content-Type"}

    with TestClient(_app()) as client:
        missing = client.post(_EVALUATION_PATH, content=body, headers=headers)
        text_plain = client.post(
            _EVALUATION_PATH, content=body, headers={**headers, "Content-Type": "text/plain"}
        )

    assert missing.status_code == 400
    assert text_plain.status_code == 415


def test_evaluation_accepts_json_charset_content_type() -> None:
    headers = _headers()
    headers["Content-Type"] = "application/json; charset=utf-8"

    with TestClient(_app()) as client:
        response = client.post(_EVALUATION_PATH, json=_payload(), headers=headers)

    assert response.status_code == 200
    assert response.json() == {"decision": True}


def test_evaluation_rejects_other_http_methods_with_allow_post() -> None:
    with TestClient(_app()) as client:
        get = client.get(_EVALUATION_PATH, headers=_headers())
        put = client.put(_EVALUATION_PATH, json=_payload(), headers=_headers())

    for response in (get, put):
        assert response.status_code == 405
        assert response.headers["allow"] == "POST"


def test_evaluation_echoes_request_id() -> None:
    request_id = "conformance-3f2b"

    with TestClient(_app()) as client:
        permitted = client.post(
            _EVALUATION_PATH, json=_payload(), headers=_headers(request_id=request_id)
        )
        rejected = client.post(
            _EVALUATION_PATH,
            json=_payload(),
            headers={"Content-Type": "text/plain", "X-Request-ID": request_id},
        )
        unauthenticated = client.post(
            _EVALUATION_PATH, json=_payload(), headers={"X-Request-ID": request_id}
        )

    assert permitted.headers["x-request-id"] == request_id
    assert rejected.headers["x-request-id"] == request_id
    assert unauthenticated.headers["x-request-id"] == request_id


def test_evaluation_is_idempotent() -> None:
    with TestClient(_app()) as client:
        first = client.post(_EVALUATION_PATH, json=_payload(), headers=_headers())
        second = client.post(_EVALUATION_PATH, json=_payload(), headers=_headers())

    assert first.json() == second.json() == {"decision": True}


def test_invalid_rules_seed_refuses_startup() -> None:
    try:
        _app(authzen_rules=({"decision": "maybe"},))
    except ValueError:
        return
    raise AssertionError("un seed de règles invalide doit refuser le démarrage")


def test_decision_rule_helpers_do_not_constrain_empty_criteria() -> None:
    """Un critère vide ne contraint rien : règle de déni large, sans identifiant."""
    rule = DecisionRule(decision=False)

    assert rule.matches(_evaluation()) is True


def _evaluation() -> AccessEvaluation:
    """Demande d'évaluation de référence pour les tests de règles."""
    return AccessEvaluation(
        subject=Entity(entity_type="user", entity_id="alice"),
        action=Action(name="read"),
        resource=Entity(entity_type="record", entity_id="record-1"),
    )
