"""Routes FastAPI de l'API d'autorisation AuthZEN (Authorization API 1.0).

Deux routes montées ensemble, uniquement quand la feature est activée :

- ``POST /access/v1/evaluation`` (§6) : le PEP s'authentifie en
  ``Basic`` (RFC 7617, §11.2) puis soumet sujet / action / ressource ;
  la réponse porte la seule décision du PDP (§5.5) ;
- ``GET /.well-known/authzen-configuration`` (§9.2.1) : métadonnées
  dérivées de l'identifiant du PDP, dont ``access_evaluation_endpoint``.

Chaque réponse — succès comme refus — répercute l'en-tête ``X-Request-ID``
du PEP (§10.1.3), y compris les 400/401. Les autres méthodes HTTP sont
rejetées par le routeur en 405 avec ``Allow: POST`` (§10.1, RFC 9110 §15.5.6).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from puridentityserver.application.authorize_api import (
    AUTHZEN_EVALUATION_PATH,
    AUTHZEN_METADATA_PATH,
    AccessEvaluationFailure,
    AccessEvaluationResult,
    AuthorizeApiUseCase,
)
from puridentityserver.interfaces.api.http_client_auth import parse_basic_auth
from puridentityserver.interfaces.schemas.authorize_api import (
    AuthzenDecision,
    AuthzenPdpMetadata,
)

#: En-tête d'identifiant de requête répercuté sur toutes les réponses (§10.1.3).
_REQUEST_ID_HEADER = "X-Request-ID"

#: Code HTTP d'un media type autre que ``application/json`` (§10.1).
_UNSUPPORTED_MEDIA_TYPE = 415


#: Corps déclaré dans ``/docs`` pour l'opération d'évaluation (§6.1).
_REQUEST_BODY_MEDIA = {
    "application/json": {
        "schema": {"$ref": "#/components/schemas/AuthzenAccessEvaluation"},
    }
}


def authorize_api_router(usecase: AuthorizeApiUseCase) -> APIRouter:
    """Construit le routeur FastAPI de l'API AuthZEN (évaluation + métadonnées)."""
    router = APIRouter(tags=["AuthZEN"])

    @router.get(
        AUTHZEN_METADATA_PATH,
        summary="Métadonnées du PDP (AuthZEN §9)",
        response_model=AuthzenPdpMetadata,
    )
    async def pdp_metadata() -> AuthzenPdpMetadata:
        """Publie les métadonnées du point de décision (§9.1.1)."""
        metadata = usecase.metadata
        return AuthzenPdpMetadata(
            policy_decision_point=metadata.policy_decision_point,
            access_evaluation_endpoint=metadata.access_evaluation_endpoint,
        )

    @router.post(
        AUTHZEN_EVALUATION_PATH,
        summary="Évaluation d'accès (AuthZEN §6)",
        responses={
            200: {"description": "Décision du PDP (§5.5)", "model": AuthzenDecision},
            400: {"description": "Demande mal formée (§10.1.1 / §10.1.2)"},
            401: {"description": "PEP non authentifié (§11.3)"},
            405: {"description": "Méthode non autorisée : Allow: POST (§10.1)"},
            _UNSUPPORTED_MEDIA_TYPE: {
                "description": "Media type attendu : application/json (§10.1)"
            },
        },
        openapi_extra={"requestBody": {"required": True, "content": _REQUEST_BODY_MEDIA}},
    )
    async def access_evaluation(request: Request) -> Response:
        """Évalue une demande d'accès et rend la décision du PDP (§6.1)."""
        return await _evaluate(request, usecase)

    return router


async def _evaluate(request: Request, usecase: AuthorizeApiUseCase) -> Response:
    """Orchestre une évaluation : authentification, corps, décision, écho d'identifiant."""
    request_id = request.headers.get(_REQUEST_ID_HEADER, "")
    if not await _pep_authenticated(request, usecase):
        return _error_response(
            401,
            "Authentification du PEP requise (AuthZEN §11.2)",
            request_id=request_id,
            challenge=f'Basic realm="{usecase.metadata.policy_decision_point}"',
        )
    payload, failure = await _read_payload(request)
    if failure is not None:
        return _error_response(failure[0], failure[1], request_id=request_id)
    result = usecase.execute(payload)
    if isinstance(result, AccessEvaluationFailure):
        return _error_response(400, result.error_description, request_id=request_id)
    return _decision_response(result, request_id=request_id)


async def _pep_authenticated(request: Request, usecase: AuthorizeApiUseCase) -> bool:
    """Vérifie l'en-tête ``Authorization: Basic`` du PEP contre le registre (§11.2)."""
    client_id, client_secret = parse_basic_auth(request)
    return await usecase.authenticate_pep(client_id, client_secret)


async def _read_payload(request: Request) -> tuple[object | None, tuple[int, str] | None]:
    """Décode le corps JSON ; retourne ``(payload, None)`` ou ``(None, erreur)``.

    L'ordre des refus suit §10.1 : media type d'abord (400 si l'en-tête est
    absent, 415 s'il n'est pas ``application/json``), puis corps vide,
    JSON invalide ou racine non objet — chacun un 400 (§10.1.1).
    """
    media_type = request.headers.get("content-type", "")
    if not media_type:
        return None, (400, "En-tête Content-Type requis : application/json (AuthZEN §10.1)")
    if media_type.partition(";")[0].strip().lower() != "application/json":
        return None, (
            _UNSUPPORTED_MEDIA_TYPE,
            "Content-Type attendu : application/json (AuthZEN §10.1)",
        )
    body = await request.body()
    if not body:
        return None, (400, "Corps de requête vide (AuthZEN §10.1.1)")
    try:
        payload = json.loads(body)
    except ValueError:
        return None, (400, "Corps de requête : JSON invalide (AuthZEN §10.1.1)")
    if not isinstance(payload, dict):
        return None, (400, "Corps de requête : objet JSON attendu (AuthZEN §10.1.1)")
    return payload, None


def _decision_response(result: AccessEvaluationResult, *, request_id: str) -> JSONResponse:
    """Construit la réponse 200 portant la décision (§5.5)."""
    payload: dict[str, object] = {"decision": result.decision}
    if result.context:
        payload["context"] = dict(result.context)
    return JSONResponse(status_code=200, content=payload, headers=_request_id_headers(request_id))


def _error_response(
    status: int, message: str, *, request_id: str, challenge: str = ""
) -> JSONResponse:
    """Construit une réponse d'erreur (§10.1.2) répercutant l'identifiant (§10.1.3)."""
    headers = _request_id_headers(request_id)
    if challenge:
        headers["WWW-Authenticate"] = challenge
    return JSONResponse(status_code=status, content=message, headers=headers)


def _request_id_headers(request_id: str) -> dict[str, str]:
    """En-tête ``X-Request-ID`` à répercuter, vide si l'identifiant est inutilisable."""
    if not request_id or any(ord(char) < 0x20 or ord(char) > 0x7E for char in request_id):
        return {}
    return {_REQUEST_ID_HEADER: request_id}
