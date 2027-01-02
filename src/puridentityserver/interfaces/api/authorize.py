"""Routes FastAPI de l'endpoint d'autorisation (RFC 6749 §4.1, OIDC Core 1.0 §3)."""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Annotated, Protocol, cast
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunsplit

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from puridentityserver.application.authorize import (
    AuthorizeError,
    AuthorizeRedirect,
    AuthorizeRequest,
    AuthorizeUseCase,
    acr_tier,
    first_acr_value,
    parse_max_age,
    validate_authorization_request,
)
from puridentityserver.application.consent import ConsentUseCase
from puridentityserver.application.jarm import JarmSigner, jarm_signing_alg
from puridentityserver.application.par import PushedAuthorizationUseCase, PushError
from puridentityserver.application.request_object import (
    RequestObjectError,
    RequestObjectResolver,
    is_pushed_request_uri,
    unverified_issuer,
    unverified_redirect_uri,
)
from puridentityserver.application.resource_indicators import encode_resource_parameter
from puridentityserver.domain.authorization import URN_LOA2, Client, ResponseMode, Scope
from puridentityserver.identity.config import (
    CurrentUser,
    CurrentUserOptional,
    reauth_context,
    session_acr,
    session_auth_time,
    session_reauth,
    session_sid,
)
from puridentityserver.interfaces.api.authorize_error import error_redirect, error_response
from puridentityserver.interfaces.api.consent import consent_url
from puridentityserver.interfaces.api.form_post import authorization_response
from puridentityserver.interfaces.repositories.readers import ClientReader
from puridentityserver.templating import Renderer, default_renderer

_AUTHORIZE_ERROR_TITLE_LABEL = "erreur de la demande d'autorisation"


@dataclass
class _PreExecutionContext:
    """Contexte des réponses pré-exécution de ``GET /authorize`` (S107).

    Regroupe tout ce qu'``_pre_execution_response`` doit porter : la
    demande, la requête, l'utilisateur, la résolution client et les
    marqueurs de retour (``register=``, ``mfa=``).
    """

    auth_request: AuthorizeRequest
    request: Request
    user: CurrentUserOptional
    client_repository: ClientReader | None
    require_login: bool
    base_url: str
    jarm_signer: JarmSigner | None = None
    issuer: str = ""
    register_marker: str = ""
    mfa_marker: str = ""
    mfa_enabled: bool = False
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None
    renderer: Renderer | None = None
    request_jwt: str = ""


@dataclass
class _AuthorizeContext:
    """Contexte de ``GET /authorize`` : requête HTTP et utilisateur courant.

    Regroupé en dépendance : la route ne porte plus que ce contexte en plus
    de ses query parameters (S107), l'utilisateur étant déjà résolu par la
    chaîne de dépendances FastAPI Users.
    """

    request: Request
    user: CurrentUserOptional = None


def _authorize_context(request: Request, user: CurrentUserOptional = None) -> _AuthorizeContext:
    """Résout le couple (requête, utilisateur) injecté dans la route GET."""
    return _AuthorizeContext(request=request, user=user)


class AuthorizeQueryParams(BaseModel):
    """Query parameters de ``GET /authorize`` (RFC 6749 §4.1, OIDC Core 1.0 §3.1.2.1).

    Regroupés en modèle Pydantic injecté comme dépendance ``Query()`` : la
    route ne porte plus que ce modèle et son contexte (S107), chaque champ
    restant un query parameter distinct dans l'OpenAPI. Les paramètres
    inconnus sont ignorés (RFC 6749 §3.1 : « no constraints ») — des
    propriétés non standard ne doivent pas produire d'erreur 422.
    """

    model_config = ConfigDict(extra="ignore")

    response_type: str = ""
    client_id: str = ""
    redirect_uri: str = ""
    scope: str = ""
    state: str = ""
    nonce: str = ""
    code_challenge: str = ""
    code_challenge_method: str = "S256"
    response_mode: str = ""
    prompt: str = ""
    max_age: str = ""
    request: str = ""
    request_uri: str = ""
    acr_values: str = ""
    claims: str = ""
    openid2_realm: str = ""
    dpop_jkt: str = ""
    resource: list[str] = []
    authorization_details: str = ""
    # Marqueur OP du parcours ``prompt=create`` (issue #166) : ``cancelled``
    # (annulation sur /signup) ou ``refused`` (création refusée) →
    # ``access_denied`` redirigeable. Sans effet hors ``prompt=create``.
    # Alias requis : ``register`` écraserait un attribut de ``BaseModel``.
    register_marker: str = Field("", alias="register")
    # Marqueur OP du step-up MFA (issue #373) : ``cancelled`` (annulation
    # sur /mfa) → ``access_denied`` redirigeable, uniquement si l'exigence
    # ``loa2`` est encore non satisfaite (anti-boucle).
    mfa_marker: str = Field("", alias="mfa")


class _FederatedClientRedirectView(Protocol):
    """Vue minimale d'un client fédéré résolu par la trust chain."""

    redirect_uris: tuple[str, ...]


class _TrustChainRedirectResolver(Protocol):
    """Résolveur de redirect_uri à partir d'un Entity Identifier federé."""

    async def resolve(self, entity_identifier: str) -> _FederatedClientRedirectView | None: ...


def authorize_router(
    usecase: AuthorizeUseCase,
    par_usecase: PushedAuthorizationUseCase | None = None,
    client_repository: ClientReader | None = None,
    consent_usecase: ConsentUseCase | None = None,
    *,
    request_object_resolver: RequestObjectResolver,
    par_required: bool = False,
    require_login: bool = False,
    mfa_enabled: bool = False,
    base_url: str = "",
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur FastAPI exposant ``GET /authorize``.

    ``request_object_resolver`` incorpore le request object (RFC 9101) aux
    paramètres d'une demande non poussée, ``par_usecase`` résout au contraire
    la référence opaque ``request_uri`` (RFC 9126 §6.2) — ``None`` (PAR
    désactivé) rejette toute référence poussée. ``request_uris`` RFC 9101
    pointant un document hébergé ailleurs n'ont besoin que du resolver.
    ``client_repository`` permet d'appliquer l'obligation PAR par client
    (``par_required``, RFC 9126 §6.1) et de résoudre le client pour le
    consentement ; ``par_required`` (serveur) l'étend à **tous** les
    clients. ``consent_usecase`` active l'écran de consentement
    (``require_consent``, OIDC Core 1.0 §3.1.2.2) : la demande est alors
    redirigée vers ``/consent`` quand les scopes demandés ne sont pas déjà
    couverts par un consentement mémorisé. ``require_login`` : la demande non
    authentifiée est redirigée vers ``/login`` (OIDC Core 1.0 §3.1.2.1), ou
    renvoyée en erreur ``login_required`` quand ``prompt=none`` (§3.1.2.6).
    ``mfa_enabled`` (authentification forte, issue #373) active le step-up
    ACR : une session encore au niveau ``loa1`` face à une exigence
    ``loa2`` (demande ``acr_values`` ou client ``require_mfa``) est
    conduite à l'étape ``/mfa`` avant émission — sans le flag, aucun
    contrôle MFA n'est appliqué (comportement historique).
    ``prompt=create`` redirige vers la page d'inscription ``/signup``
    (Initiating User Registration via OIDC 1.0, issue #166) : ``create`` +
    ``none`` renvoie ``login_required``, l'annulation ou un refus de création
    émet ``access_denied`` redirigeable (marqueur ``register=``).
    ``jarm_signer`` signe les erreurs redirigeables en ``response_mode=jwt``
    (JARM Final 1.0 §3) ; sans injection, elles restent en query/fragment.
    ``issuer`` porte l'identifiant d'émetteur publié par discovery, réfléchi
    en ``iss`` dans les erreurs soumises en ``response_mode=form_post``
    (RFC 9207 §2, Form Post Response Mode 1.0 §4) — ignoré hors ``form_post``.
    ``renderer`` rend les pages HTML via les gabarits (marque blanche) ;
    défaut : ``default_renderer()``.
    """
    router = APIRouter(tags=["authorize"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get(
        "/authorize",
        summary="Endpoint d'autorisation OAuth 2.0",
        response_model=None,
        responses={
            400: {
                "description": "Erreur OAuth 2.0 (invalid_request, invalid_client, "
                "obligation PAR par client…)."
            },
            422: {"description": "Paramètres requis manquants."},
        },
    )
    async def authorize(
        context: Annotated[_AuthorizeContext, Depends(_authorize_context)],
        query: Annotated[AuthorizeQueryParams, Query()],
    ) -> RedirectResponse | HTMLResponse | Response:
        return await _handle_authorize(
            context.request,
            _query_params(query),
            context.user,
            renderer=rendered,
        )

    @router.post(
        "/authorize",
        summary="Endpoint d'autorisation OAuth 2.0 (POST, RFC 6749 §4.1)",
        response_model=None,
        responses={
            400: {"description": "Erreur OAuth 2.0 (invalid_request, invalid_client…)."},
            422: {"description": "Paramètres requis manquants."},
        },
    )
    async def authorize_post(
        request: Request,
        user: CurrentUserOptional = None,
    ) -> RedirectResponse | HTMLResponse | Response:
        """Traitement d'une demande ``POST /authorize`` (corps form-urlencoded)."""
        form = await request.form()
        params = {name: str(value) for name, value in form.items()}
        params["resource"] = encode_resource_parameter([str(v) for v in form.getlist("resource")])
        # RFC 6749 §4.1.2 note : la demande voyage dans le corps, mais la
        # redirection vers /login part en query string. On mémorise le corps
        # traité pour que `next` (et le hash de réauthentification) rejoue
        # exactement les mêmes paramètres après connexion — sinon le retour
        # arrive sur /authorize nu et la suite de certification ne voit jamais
        # le callback (warning `ensure-post-request-succeeds`).
        request.state.form_query = urlencode(params)
        return await _handle_authorize(request, params, user, renderer=rendered)

    async def _handle_authorize(
        request: Request,
        params: dict[str, str],
        user: CurrentUserOptional,
        *,
        renderer: Renderer | None = None,
    ) -> RedirectResponse | HTMLResponse | Response:
        auth_request, pushed_reference = await _authorize_entry(
            params,
            par_usecase=par_usecase,
            request_object_resolver=request_object_resolver,
            client_repository=client_repository,
            par_required=par_required,
            session_scope=await session_sid(request),
            jarm_signer=jarm_signer,
            issuer=issuer,
            federated_redirect_resolver=federated_redirect_resolver,
            renderer=renderer,
        )
        if isinstance(auth_request, Response):
            return auth_request
        auth_request = await _with_default_acr(auth_request, client_repository)
        pre = await _pre_execution_response(
            _PreExecutionContext(
                auth_request=auth_request,
                request=request,
                user=user,
                client_repository=client_repository,
                require_login=require_login,
                base_url=base_url,
                jarm_signer=jarm_signer,
                issuer=issuer,
                register_marker=params.get("register", ""),
                mfa_marker=params.get("mfa", ""),
                mfa_enabled=mfa_enabled,
                federated_redirect_resolver=federated_redirect_resolver,
                renderer=renderer,
                request_jwt=params.get("request", ""),
            )
        )
        if pre is not None:
            return pre

        if user is not None:
            auth_request = await _with_authenticated_subject(auth_request, request, user)
        consent_redirect = await _consent_redirect_if_required(
            auth_request, consent_usecase, client_repository, pushed_reference
        )
        if consent_redirect is not None:
            return consent_redirect
        result = await usecase.execute(auth_request)
        if isinstance(result, AuthorizeRedirect):
            return await _success_redirect(result, par_usecase, pushed_reference, renderer=renderer)
        return await error_response(result, jarm_signer, issuer=issuer, renderer=renderer)

    return router


async def _success_redirect(
    result: AuthorizeRedirect,
    par_usecase: PushedAuthorizationUseCase | None,
    pushed_reference: str,
    *,
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse:
    """Redirection de succès ; consomme la référence poussée le cas échéant.

    La consommation unique de la demande poussée est appliquée à
    l'émission réussie de la réponse (RFC 9126 §4) : la visite de
    ``/authorize`` reste répétable jusqu'à l'achèvement du flux
    (conformance-suite #1296). En ``response_mode=form_post``, la page
    auto-soumise de :func:`~puridentityserver.interfaces.api.form_post.authorization_response`
    remplace la redirection 302 (Form Post Response Mode 1.0 §2).
    """
    if par_usecase is not None and pushed_reference:
        await par_usecase.complete(pushed_reference)
    return authorization_response(result, renderer=renderer)


async def _direct_authorize_request(
    params: dict[str, str],
    request_object_resolver: RequestObjectResolver,
    client_repository: ClientReader | None,
    par_required: bool = False,
    *,
    session_scope: str = "",
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
) -> AuthorizeRequest | RedirectResponse | HTMLResponse:
    """Construit la demande d'une requête **non poussée** (RFC 6749 §3.1).

    Le request object (RFC 9101) est résolu en premier : ses claims priment
    sur la query (OIDC Core 1.0 §6.1), qui n'est plus qu'un repli. Puis les
    paramètres requis sont contrôlés et l'obligation PAR du client appliquée
    (RFC 9126 §6.1). Un request object refusé suit le transport
    ``/authorize`` (RFC 6749 §4.1.2.1, issue #178) : redirection vers la
    ``redirect_uri`` de la query quand elle est exactement enregistrée,
    page HTML sinon — c'est l'observable du placeholder
    ``ExpectAuthorizationRequestWithoutRequestObjectErrorPage`` de la
    suite. Les paramètres manquants restent rendus en **page HTML**
    (check ``ExpectResponseTypeMissingErrorPage`` exigé par la suite),
    sauf ``response_type`` seul manquant en ``response_mode=form_post``
    avec callback sûr : le refus voyage alors dans le même transport que
    la réponse de succès (issue #165, CA 4 — cf.
    :func:`_form_post_missing_response_type`). Le refus PAR, lui, se
    redirige vers la ``redirect_uri`` de la query quand elle est enregistrée
    (issue #160), page HTML sinon. ``jarm_signer`` signe ces refus
    redirigeables quand la demande porte ``response_mode=jwt`` et que le
    client est signable ; ``issuer`` porte la valeur ``iss`` des erreurs
    ``form_post`` (RFC 9207 §2). ``session_scope`` (empreinte de session
    navigateur, ``""`` si anonyme) est reporté au resolver pour cloisonner
    l'anti-replay ``jti`` du request object fédéré par session.
    """
    resolved = await request_object_resolver.resolve(params, session_scope=session_scope)
    if isinstance(resolved, RequestObjectError):
        return await _request_object_error_response(
            resolved,
            params,
            client_repository,
            jarm_signer,
            issuer=issuer,
            trust_chain_resolver=federated_redirect_resolver,
            renderer=renderer,
        )
    params = resolved
    scope_value = params.get("scope", "")
    authorization_details_value = params.get("authorization_details", "")
    missing = [
        name
        for name, value in (
            ("response_type", params.get("response_type", "")),
            ("client_id", params.get("client_id", "")),
            ("redirect_uri", params.get("redirect_uri", "")),
        )
        if not value
    ]
    if not scope_value and not authorization_details_value:
        missing.append("scope")
    if missing:
        refused = await _form_post_missing_response_type(
            params, missing, client_repository, issuer, renderer=renderer
        )
        if refused is not None:
            return refused
        return _missing_parameters_page(missing, renderer=renderer)
    enforced = await _enforce_par_requirement(
        params,
        client_repository,
        par_required,
        jarm_signer=jarm_signer,
        issuer=issuer,
        renderer=renderer,
    )
    if enforced is not None:
        return enforced
    return AuthorizeRequest(
        response_type=params.get("response_type", ""),
        client_id=params.get("client_id", ""),
        redirect_uri=params.get("redirect_uri", ""),
        scope=params.get("scope", ""),
        state=params.get("state", ""),
        nonce=params.get("nonce", ""),
        code_challenge=params.get("code_challenge", ""),
        code_challenge_method=params.get("code_challenge_method", "S256"),
        response_mode=params.get("response_mode", ""),
        prompt=params.get("prompt", ""),
        max_age=parse_max_age(params.get("max_age", "")),
        acr_values=params.get("acr_values", ""),
        claims=params.get("claims", ""),
        openid2_realm=params.get("openid2_realm", ""),
        dpop_jkt=params.get("dpop_jkt", ""),
        resource=params.get("resource", ""),
        authorization_details=params.get("authorization_details", ""),
    )


def _query_params(query: AuthorizeQueryParams) -> dict[str, str]:
    """Plat le modèle de query en paramètres de chaînes (RFC 8707 inclus).

    ``resource`` peut être répété (``?resource=a&resource=b``) : les
    occurrences sont repliées en tableau JSON compact, forme décodée par
    ``parse_resource_parameter`` — les dictionnaires de params ne gardent
    qu'une valeur par clé.
    """
    raw = query.model_dump()
    resources = raw.pop("resource", [])
    values = resources if isinstance(resources, list) else [resources]
    raw["resource"] = encode_resource_parameter([str(value) for value in values])
    # Le champ aliasé `register` est lu sous son nom de query par le handler.
    raw["register"] = raw.pop("register_marker", "")
    # Idem pour le marqueur d'annulation du step-up MFA.
    raw["mfa"] = raw.pop("mfa_marker", "")
    return {name: str(value) for name, value in raw.items()}


def _missing_parameters_page(
    missing: list[str],
    *,
    renderer: Renderer | None = None,
) -> HTMLResponse:
    """Page d'erreur 400 listant les paramètres requis absents (RFC 6749 §3.1.1)."""
    rendered = renderer if renderer is not None else default_renderer()
    return HTMLResponse(
        status_code=400,
        content=rendered.render(
            "missing_parameters.html",
            {
                "title_label": _AUTHORIZE_ERROR_TITLE_LABEL,
                "missing": missing,
            },
        ),
    )


async def _form_post_missing_response_type(
    params: dict[str, str],
    missing: list[str],
    client_repository: ClientReader | None,
    issuer: str,
    *,
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse | None:
    """Refus ``form_post`` d'une demande dont ``response_type`` est absent (issue #165).

    Seul ``response_type`` manquant + ``response_mode=form_post`` demandé +
    client connu et actif + ``redirect_uri`` exactement enregistrée : la
    réponse de refus voyage alors par le même transport que l'aurait fait
    la réponse de succès (Form Post Response Mode 1.0 §4). RFC 6749
    §4.1.2.1 qualifie l'absence d'un paramètre requis d'``invalid_request``
    et exige le retour de ``state``. ``None`` sinon — la page de
    :func:`_missing_parameters_page` fait foi (autre paramètre manquant,
    client ou callback non vérifiables).
    """
    if set(missing) != {"response_type"}:
        return None
    if params.get("response_mode") != ResponseMode.FORM_POST.value:
        return None
    if client_repository is None:
        return None
    client = await client_repository.find_by_id(params.get("client_id", ""))
    if client is None or not client.is_active:
        return None
    redirect_uri = params.get("redirect_uri", "")
    if redirect_uri not in client.redirect_uris:
        return None
    return await error_redirect(
        AuthorizeError(
            error="invalid_request",
            error_description="Paramètre requis manquant : response_type (RFC 6749 §3.1.1)",
            redirect_uri=redirect_uri,
            state=params.get("state", ""),
            response_mode=ResponseMode.FORM_POST,
            redirectable=True,
            client_id=client.client_id,
        ),
        issuer=issuer,
        renderer=renderer,
    )


def _request_object_error_page(
    error: RequestObjectError,
    *,
    renderer: Renderer | None = None,
) -> HTMLResponse:
    """Page d'erreur 400 d'un request object refusé sans callback sûr (RFC 9101 §6, §7).

    Repli de :func:`_request_object_error_response` (issue #178) : sans
    ``redirect_uri`` de la query exactement enregistrée pour le client —
    la RFC 6749 §4.1.2.1 interdit alors de rediriger.
    """
    rendered = renderer if renderer is not None else default_renderer()
    return HTMLResponse(
        status_code=400,
        content=rendered.render(
            "auth_error.html",
            {
                "title_label": _AUTHORIZE_ERROR_TITLE_LABEL,
                "error": error.error,
                "description": error.error_description,
                "footnote": "",
            },
        ),
    )


def _requested_error_mode(client: Client, requested_mode: str, has_tokens: bool) -> ResponseMode:
    """Mode d'encodage d'une erreur pour un client déjà résolu.

    ``response_mode=form_post`` (Form Post Response Mode 1.0 §4) prime : la
    même exigence de transport s'applique à l'erreur et à la réponse de
    succès, jetons compris. ``response_mode=jwt`` n'est honoré que si le
    client porte un ``authorization_signed_response_alg`` géré par l'OP
    (JARM Final 1.0 §4) : sans lui — ou quand ``response_type`` lui-même
    exige le fragment (RFC 6749 §4.2.2.1) — l'erreur repart en transport
    clair ``fragment`` / ``query``. Le contrôle de l'algorithme lui-même
    reste le fait de ``validate_authorization_request`` (refus
    ``unsupported_response_mode`` transporté en clair).
    """
    if requested_mode == ResponseMode.FORM_POST.value:
        return ResponseMode.FORM_POST
    if jarm_signing_alg(client, requested_mode):
        return ResponseMode.JWT
    if requested_mode == ResponseMode.FRAGMENT.value or has_tokens:
        return ResponseMode.FRAGMENT
    return ResponseMode.QUERY


def _is_entity_identifier(value: str) -> bool:
    """Indique si ``value`` est une URL https sans query ni fragment (Entity Identifier §1.2)."""
    return value.startswith("https://") and "?" not in value and "#" not in value


async def _resolve_federated_allowed_redirect_uris(
    client_id: str,
    resolver: _TrustChainRedirectResolver | None,
) -> set[str] | None:
    if resolver is None:
        return None
    try:
        derived = await resolver.resolve(client_id)
        if derived is not None:
            uris = derived.redirect_uris
            if uris:
                return set(uris)
    except Exception:
        return None
    return None


async def _request_object_error_response(
    error: RequestObjectError,
    params: dict[str, str],
    client_repository: ClientReader | None,
    jarm_signer: JarmSigner | None = None,
    *,
    issuer: str = "",
    trust_chain_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse:
    """Transporte un refus de request object (RFC 6749 §4.1.2.1, issue #178).

    La ``redirect_uri`` de la **query** reçoit une redirection 302 portant
    ``error``, ``error_description`` et ``state`` quand elle fait un exact
    match sur les ``redirect_uris`` du client (URI validée à
    l'enregistrement, même garantie que les erreurs PAR de l'issue #160) :
    les claims du request object rejeté — qui n'est pas fiable par
    définition — ne sont jamais utilisés pour choisir la cible. Sans
    callback sûr (URI absente ou non enregistrée, client inconnu), la
    page HTML d'erreur est servie.

    Pour l'enregistrement automatique fédéré (OpenID Federation 1.1 §12.1),
    le client n'est pas pré-enregistré : son ``client_id`` est un Entity
    Identifier et la ``redirect_uri`` ne figure que **dans** le request
    object (§12.1.1.1), jamais dans la query. L'OP lit alors la ``redirect_uri``
    du request object comme **candidat** et la valide contre les
    ``redirect_uris`` de la trust chain : le refus repart au RP émetteur
    (modules federation ``invalid-request-object-*``,
    ``invalid-missing-request-object-*``, ``invalid-signature-*``,
    ``invalid-client-id-*``), au lieu d'un avis d'erreur que la suite exige
    de photographier (issue #211). Candidat hors liste ou illisible : page
    d'erreur — jamais une URI choisie arbitrairement dans la trust chain.

    L'enveloppe suit le ``response_mode`` demandé quand le client est
    signable JARM (``response=jwt`` signé), sinon le ``response_type`` du
    transport : le fragment d'entrée (implicit/hybrid, FAPI1
    ``code id_token``) impose de renvoyer l'erreur dans le fragment de la
    callback (RFC 6749 §4.1.2.1, §4.2.2.1 — ``response_mode=query`` y est
    interdit), la query sinon. Le ``state`` écho vient du request object
    lui-même quand il est lisible (RFC 9101 §6.3), de la query à défaut.
    """
    if client_repository is None:
        return _request_object_error_page(error, renderer=renderer)
    client_id = params.get("client_id", "")
    client = await client_repository.find_by_id(client_id)
    if client is None and not _is_entity_identifier(client_id):
        return _request_object_error_page(error, renderer=renderer)
    allowed = await _federated_error_redirect_uris(params, client, client_id, trust_chain_resolver)
    redirect_uri = _pick_error_redirect_uri(params, allowed)
    if not redirect_uri:
        return _request_object_error_page(error, renderer=renderer)
    if client is None:
        # Client fédéré non résolu : confidentiel supposé, pas de JARM sans
        # algorithme publié — le transport du ``response_type`` fait foi.
        return await error_redirect(
            AuthorizeError(
                error=error.error,
                error_description=error.error_description,
                redirect_uri=redirect_uri,
                state=error.state or params.get("state", ""),
                response_mode=_federated_error_mode(params),
                client_id=client_id,
            ),
            jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    has_tokens = bool({"token", "id_token"} & set(params.get("response_type", "").split()))
    return await error_redirect(
        AuthorizeError(
            error=error.error,
            error_description=error.error_description,
            redirect_uri=redirect_uri,
            state=error.state or params.get("state", ""),
            response_mode=_requested_error_mode(
                client, params.get("response_mode", ""), has_tokens
            ),
            client_id=client.client_id,
        ),
        jarm_signer,
        issuer=issuer,
        renderer=renderer,
    )


async def _federated_error_redirect_uris(
    params: dict[str, str],
    client: Client | None,
    client_id: str,
    resolver: _TrustChainRedirectResolver | None,
) -> set[str]:
    """Liste des ``redirect_uris`` de confiance pour un refus (issue #211).

    Retourne la **liste** admise — registre ou trust chain — contre laquelle
    :func:`_pick_error_redirect_uri` valide le candidat. Pour un client
    **fédéré** (§12.1) non pré-enregistré, cette liste vient de la trust
    chain : le RP fédéré ne place sa ``redirect_uri`` que dans le request
    object (§12.1.1.1). Un client standard doit la passer dans la query
    (RFC 6749 §3.1.2.3) : sans elle, la page d'erreur fait foi. Sans
    ``client``, l'``iss`` lisible du request object nomme l'entité émetteuse
    dont la trust chain valide la cible — le jeton refuse ne choisit jamais
    la cible seul.
    """
    if client is not None:
        if (
            client.federated
            or _is_entity_identifier(client.client_id)
            or (params.get("redirect_uri", "") or "").strip()
        ):
            return set(client.redirect_uris)
        return set()
    allowed = await _resolve_federated_allowed_redirect_uris(client_id, resolver)
    if allowed:
        return allowed
    return (
        await _resolve_federated_allowed_redirect_uris(
            unverified_issuer(params.get("request", "")), resolver
        )
        or set()
    )


def _pick_error_redirect_uri(params: dict[str, str], allowed: set[str]) -> str:
    """Choisit la cible du refus parmi ``allowed`` ; ``""`` si aucune n'est sûre.

    Le candidat vient de la ``redirect_uri`` de la query (RFC 6749 §3.1.2.3),
    ou — client fédéré, qui ne la passe jamais en query (OpenID Federation
    1.1 §12.1.1.1) — du claim ``redirect_uri`` lisible du request object.
    Dans les deux cas il doit appartenir à ``allowed`` (registre ou trust
    chain) : hors liste ou absent, aucune redirection, page d'erreur. La
    cible est toujours celle demandée par le RP, jamais une URI choisie
    arbitrairement dans la configuration.
    """
    if not allowed:
        return ""
    candidate = (params.get("redirect_uri", "") or "").strip()
    if not candidate:
        candidate = unverified_redirect_uri(params.get("request", ""))
    return candidate if candidate in allowed else ""


def _federated_error_mode(params: dict[str, str]) -> ResponseMode:
    """Mode d'encodage d'un refus fédéré : ``response_mode`` demandé, sinon transport."""
    if params.get("response_mode") == ResponseMode.FORM_POST.value:
        return ResponseMode.FORM_POST
    has_tokens = bool({"token", "id_token"} & set(params.get("response_type", "").split()))
    return ResponseMode.FRAGMENT if has_tokens else ResponseMode.QUERY


async def _pre_execution_response(
    context: _PreExecutionContext,
) -> RedirectResponse | HTMLResponse | None:
    """Réponses possibles **avant** émission : page d'erreur, reconnexion, ``prompt``.

    Regroupe ``_non_redirectable_error`` (la ``redirect_uri`` doit être
    vérifiée avant toute redirection sortante) puis ``_authentication_gate``
    (reconnexion exigée par ``prompt=login`` / ``max_age``, page
    d'inscription pour ``prompt=create``, step-up MFA pour ``mfa_enabled``,
    issue #373). Le contexte porte ``register_marker`` (marqueur
    ``register=`` de l'URL — annulation/refus d'inscription, issue #166),
    ``mfa_marker`` (marqueur ``mfa=cancelled`` de l'étape ``/mfa`` —
    annulation du step-up) et ``request_jwt`` (request object brut, lu
    comme ancrage ``iss`` par le repli fédéré de ``_non_redirectable_error``,
    issue #352). ``None`` : la demande peut être exécutée.
    """
    error_page = await _non_redirectable_error(
        context.auth_request,
        context.client_repository,
        federated_redirect_resolver=context.federated_redirect_resolver,
        renderer=context.renderer,
        request_jwt=context.request_jwt,
    )
    if error_page is not None:
        return error_page
    return await _authentication_gate(
        context.auth_request,
        context.request,
        context.user,
        context.client_repository,
        context.require_login,
        context.base_url,
        jarm_signer=context.jarm_signer,
        issuer=context.issuer,
        register_marker=context.register_marker,
        renderer=context.renderer,
        mfa_marker=context.mfa_marker,
        mfa_enabled=context.mfa_enabled,
    )


async def _with_default_acr(
    auth_request: AuthorizeRequest, client_repository: ClientReader | None
) -> AuthorizeRequest:
    """Applique les ``default_acr_values`` du client à une demande nue (issue #374).

    OIDC Dynamic Client Registration 1.0 §2 : les valeurs par défaut du
    client (ordre de préférence) servent de niveau demandé — et donc de
    cible step-up — quand la demande ne porte **aucun** ``acr_values`` ;
    une demande explicite prime toujours. Le défaut est posé ici, avant
    la gate : ``_unsupported_acr``, le step-up ``loa2``, l'émission du
    claim ``acr`` et la conservation sur le code voient la valeur
    effective (GET, POST, PAR et reprise de session compris). Une valeur
    hors ``acr_values_supported`` publiés suit le traitement commun :
    aucun ``acr`` inventé (non-régression).
    """
    if auth_request.acr_values or client_repository is None:
        return auth_request
    client = await client_repository.find_by_id(auth_request.client_id)
    if client is None or not client.default_acr_values:
        return auth_request
    # ``cast`` + ignore mypy localisé : typeshed rend ``replace`` générique
    # sur le dataclass (mypy y voit déjà ``AuthorizeRequest`` d'où l'ignore),
    # mais Sonar résout le ``bound`` ``DataclassInstance`` et refuse le
    # retour (S5886) comme l'affectation (S5890) — le cast est nécessaire
    # pour satisfaire les deux analyseurs.
    return cast(  # type: ignore[redundant-cast]
        AuthorizeRequest,
        replace(auth_request, acr_values=" ".join(client.default_acr_values)),
    )


async def _with_authenticated_subject(
    auth_request: AuthorizeRequest, request: Request, user: CurrentUser
) -> AuthorizeRequest:
    """Rejoue la demande en portant ``subject``, ``auth_time`` et ``session_id``."""
    return AuthorizeRequest(
        response_type=auth_request.response_type,
        client_id=auth_request.client_id,
        redirect_uri=auth_request.redirect_uri,
        scope=auth_request.scope,
        subject=str(user.id),
        state=auth_request.state,
        nonce=auth_request.nonce,
        code_challenge=auth_request.code_challenge,
        code_challenge_method=auth_request.code_challenge_method,
        response_mode=auth_request.response_mode,
        prompt=auth_request.prompt,
        max_age=auth_request.max_age,
        session_id=await session_sid(request),
        auth_time=await session_auth_time(request),
        session_acr=await session_acr(request),
        acr_values=auth_request.acr_values,
        claims=auth_request.claims,
        dpop_jkt=auth_request.dpop_jkt,
        openid2_realm=auth_request.openid2_realm,
    )


async def _non_redirectable_error(
    auth_request: AuthorizeRequest,
    client_repository: ClientReader | None,
    *,
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
    request_jwt: str = "",
) -> RedirectResponse | HTMLResponse | None:
    """Affiche la page d'erreur pour les erreurs qui interdisent la redirection.

    ``redirect_uri`` non enregistrée ou ``client_id`` invalide ne doivent
    jamais repartir en redirection (RFC 6749 §4.1.2.1) : la validation est
    menée **avant** toute redirection vers ``/login`` ou ``/consent`` pour
    que l'utilisateur voie immédiatement la page d'erreur. ``None`` quand
    rien n'empêche de poursuivre (demande valide ou erreur redirigeable,
    traitée plus loin après l'éventuelle reconnexion). ``request_jwt`` est
    transmis au repli fédéré (issue #352).
    """
    if client_repository is None:
        return None
    validated = await validate_authorization_request(auth_request, client_repository)
    if isinstance(validated, AuthorizeError) and not validated.redirectable:
        federated = await _federated_error_redirect(
            auth_request,
            validated,
            federated_redirect_resolver,
            client_repository=client_repository,
            request_jwt=request_jwt,
            renderer=renderer,
        )
        if federated is not None:
            return federated
        return await error_response(validated, renderer=renderer)
    return None


async def _issuer_fallback_redirect_uris(
    issuer_id: str,
    client_repository: ClientReader | None,
    resolver: _TrustChainRedirectResolver | None,
) -> set[str]:
    """``redirect_uris`` admises pour le repli sur l'``iss`` du request object.

    L'``iss`` lisible (non vérifié, RFC 9101 §6.1) nomme l'entité signataire
    du request object : son **client enregistré**, quand il existe, fait foi
    (même autorité que dans :func:`_request_object_error_response`), sinon sa
    trust chain — même ordre d'arbitrage que le chemin du refus de request
    object. Seuls les Entity Identifier https sont retenus ; sans entité
    résoluble, ``set()`` : échec fermé, jamais de cible arbitraire
    (issue #352).
    """
    if not _is_entity_identifier(issuer_id):
        return set()
    if client_repository is not None:
        issuer_client = await client_repository.find_by_id(issuer_id)
        if issuer_client is not None:
            return set(issuer_client.redirect_uris)
    return await _resolve_federated_allowed_redirect_uris(issuer_id, resolver) or set()


async def _federated_error_redirect(
    auth_request: AuthorizeRequest,
    validated: AuthorizeError,
    resolver: _TrustChainRedirectResolver | None,
    *,
    renderer: Renderer | None = None,
    client_repository: ClientReader | None = None,
    request_jwt: str = "",
) -> RedirectResponse | HTMLResponse | None:
    """Redirige un refus fédéré vers la ``redirect_uri`` demandée si elle est admise.

    Un client fédéré (Entity Identifier, OpenID Federation 1.1 §12.1) n'est
    pas pré-enregistré : la liste de ses ``redirect_uris`` vient de la trust
    chain. L'erreur ne repart en redirection (RFC 6749 §4.1.2.1) que vers la
    cible que le RP a demandée et qui figure sur cette liste ; hors liste ou
    absente, ``None`` pour servir la page d'erreur — jamais une cible choisie
    arbitrairement dans la configuration (issue #211).

    Quand la trust chain du ``client_id`` est elle-même injoignable (entity
    que la fédération ne connaît pas, ex. ``<entity>/INVALID`` — module
    ``…invalid-client-id-in-request-object``, issue #352), le repli lit
    l'``iss`` lisible du request object ``request_jwt`` et arbitre ses
    ``redirect_uris`` via :func:`_issuer_fallback_redirect_uris` (registre,
    puis trust chain). Sans ``iss`` lisible ou entité résoluble, échec
    fermé : page d'erreur.
    """
    if not _is_entity_identifier(auth_request.client_id):
        return None
    if validated.error not in {"invalid_client", "invalid_request"}:
        return None
    allowed = await _resolve_federated_allowed_redirect_uris(auth_request.client_id, resolver)
    if not allowed and request_jwt:
        allowed = await _issuer_fallback_redirect_uris(
            unverified_issuer(request_jwt), client_repository, resolver
        )
    redirect_uri = _pick_error_redirect_uri(
        {"redirect_uri": auth_request.redirect_uri}, allowed or set()
    )
    if not redirect_uri:
        return None
    return await error_redirect(
        AuthorizeError(
            error=validated.error,
            error_description=validated.error_description,
            redirect_uri=redirect_uri,
            state=validated.state or auth_request.state,
            response_mode=validated.response_mode,
            client_id=auth_request.client_id,
        ),
        renderer=renderer,
    )


async def _authentication_gate(
    auth_request: AuthorizeRequest,
    request: Request,
    user: CurrentUserOptional,
    client_repository: ClientReader | None,
    require_login: bool,
    base_url: str,
    *,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    register_marker: str = "",
    renderer: Renderer | None = None,
    mfa_marker: str = "",
    mfa_enabled: bool = False,
) -> RedirectResponse | HTMLResponse | None:
    """Contrôle d'accès avant émission : reconnexion, ``prompt``, ``max_age``, step-up.

    - ``prompt=login`` ou ``max_age`` expiré impose une authentification plus
      récente que la demande (OIDC Core 1.0 §3.1.2.1) : l'utilisateur connecté
      est renvoyé vers ``/login`` même s'il a déjà une session, la reconnexion
      rafraîchissant ``auth_time`` ;
    - ``prompt=none`` dans ce cas renvoie ``login_required`` (§3.1.2.6), ou
      ``unmet_authentication_requirements`` (RFC 9470 §2, issue #167) quand une
      exigence ``max_age`` est inassumable par la session active ;
    - ``prompt=none`` + session + ``acr_values`` hors ``acr_values_supported``
      → ``unmet_authentication_requirements`` (RFC 9470 §2) : une valeur
      étrangère est inassumable quel que soit le relogin ;
    - step-up MFA (issue #373, ``mfa_enabled``) : session encore ``loa1``
      face à une exigence ``loa2`` (demande ``acr_values=…loa2`` ou client
      ``require_mfa``) → ``/mfa?next=<URL d'autorisation>`` ; ``prompt=none``
      renvoie ``unmet_authentication_requirements`` (RFC 9470 §2) et le
      marqueur ``mfa=cancelled`` de l'annulation produit ``access_denied`` —
      dans les deux cas, **aucune** re-redirection ``/mfa`` (anti-boucle) ;
      le contrôle vient après ``prompt=login`` / ``max_age`` pour n'imposer
      qu'une seule passe de vérification (un login réinitialise le niveau
      ``loa1``) ;
    - non connecté : ``prompt=login`` ou ``require_login`` déclenchent le
      formulaire de connexion, ``prompt=none`` renvoie ``login_required``
      — jamais le code RFC 9470, aucune session n'est authentifiée (§3) ;
    - ``prompt=create`` est délégué à ``_registration_gate`` (Initiating User
      Registration via OIDC 1.0, issue #166) — ``register_marker`` porte le
      marqueur ``register=`` de l'URL de retour d'inscription.
    """
    if "create" in auth_request.prompt.split():
        return await _registration_gate(
            auth_request,
            request,
            user,
            client_repository,
            base_url,
            register_marker,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    if (
        user is not None
        and "none" in auth_request.prompt.split()
        and _unsupported_acr(auth_request)
    ):
        return await _login_or_error(
            auth_request,
            request,
            client_repository,
            base_url,
            jarm_signer=jarm_signer,
            issuer=issuer,
            error_code="unmet_authentication_requirements",
            renderer=renderer,
        )
    if user is not None and await _reauthentication_required(auth_request, request, base_url):
        if "none" in auth_request.prompt.split():
            return await _login_or_error(
                auth_request,
                request,
                client_repository,
                base_url,
                jarm_signer=jarm_signer,
                issuer=issuer,
                error_code=await _reauthentication_error_code(auth_request, request, base_url),
                renderer=renderer,
            )
        return _login_redirect(request, base_url, auth_request.redirect_uri)
    if user is not None:
        step_up = await _mfa_step_up_gate(
            auth_request,
            request,
            client_repository,
            base_url,
            mfa_enabled=mfa_enabled,
            mfa_marker=mfa_marker,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
        if step_up is not None:
            return step_up
    if user is None and (require_login or "login" in auth_request.prompt.split()):
        return await _login_or_error(
            auth_request,
            request,
            client_repository,
            base_url,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    return None


async def _reauthentication_required(
    auth_request: AuthorizeRequest, request: Request, base_url: str
) -> bool:
    """Indique si ``prompt=login`` / ``max_age`` exigent une reconnexion.

    ``prompt=login`` est satisfait par une session issue d'un ``POST /login``
    dont le ``next`` était **cette** URL d'autorisation : le claim ``reauth``
    de la session porte son empreinte, ce qui évite toute boucle de
    reconnexion — un login déclenché par la demande la valide toujours.
    ``max_age`` est délégué à ``_max_age_requirement_unmet`` (même mécanisme
    anti-boucle #137).
    """
    session_reauth_hash = await session_reauth(request)
    url_hash = reauth_context(_authorize_url_from_base(base_url, request))
    if "login" in auth_request.prompt.split() and session_reauth_hash != url_hash:
        return True
    return await _max_age_requirement_unmet(auth_request, request, session_reauth_hash, url_hash)


async def _max_age_requirement_unmet(
    auth_request: AuthorizeRequest,
    request: Request,
    session_reauth_hash: str,
    url_hash: str,
) -> bool:
    """Indique si l'exigence ``max_age`` n'est pas satisfaite par la session.

    ``max_age=0`` exige une authentification immédiate (OIDC Core 1.0
    §3.1.2.1), ``max_age>0`` compare l'âge de la session à la valeur
    demandée ; l'``auth_time`` est lu sur la session courante et un ``0``
    (session sans ``iat``) rend l'exigence inassumable. Un login déclenché
    par **cette** URL d'autorisation (empreinte ``reauth``) satisfait toujours
    l'exigence — la latence de l'OP n'est pas un dépassement (#137).
    ``max_age`` absent (``-1``) : aucune exigence.
    """
    max_age = auth_request.max_age
    if max_age == 0:
        return session_reauth_hash != url_hash
    if max_age < 0:
        return False
    auth_time = await session_auth_time(request)
    if auth_time == 0:
        return True
    if (int(time.time()) - auth_time) <= max_age:
        return False
    return session_reauth_hash != url_hash


async def _reauthentication_error_code(
    auth_request: AuthorizeRequest, request: Request, base_url: str
) -> str:
    """Code d'erreur d'authentification pour ``prompt=none`` avec session active.

    ``unmet_authentication_requirements`` (RFC 9470 §2) quand une exigence
    ``max_age`` est inassumable : la session existe, seul le niveau
    demandé n'est pas atteint — ``login_required`` serait impropre (§3).
    ``prompt=login`` seul reste ``login_required`` : instruction d'interaction
    et non exigence d'authentification (OIDC Core 1.0 §3.1.2.6).
    """
    session_reauth_hash = await session_reauth(request)
    url_hash = reauth_context(_authorize_url_from_base(base_url, request))
    if await _max_age_requirement_unmet(auth_request, request, session_reauth_hash, url_hash):
        return "unmet_authentication_requirements"
    return "login_required"


def _unsupported_acr(auth_request: AuthorizeRequest) -> bool:
    """``True`` si la première ``acr_values`` demandée est hors ACR supportés.

    L'OP publie ses ACR atteignables dans ``acr_values_supported`` (OIDC
    Discovery 1.0 §2) : une valeur étrangère est inassumable par la session,
    aucun relogin ne la rendrait atteignable.
    """
    acr = first_acr_value(auth_request.acr_values)
    import puridentityserver.application.authorize as _authorize

    return bool(acr) and acr not in _authorize.SUPPORTED_ACR_VALUES


async def _step_up_required(
    auth_request: AuthorizeRequest,
    request: Request,
    client_repository: ClientReader | None,
    mfa_enabled: bool,
) -> bool:
    """Indique si la session doit s'élever au niveau ``loa2`` avant émission.

    Exigence satisfaite si ``mfa_enabled`` (interrupteur maître, issue
    #373) **et** que le niveau de la session (claim ``acr``, ``loa1`` par
    défaut) est en dessous de ``loa2``, pour l'une des deux raisons : la
    demande porte ``urn:openid:eap:loa2`` dans ``acr_values``, ou le
    client résolu est marqué ``require_mfa`` (politique par client).
    """
    if not mfa_enabled:
        return False
    if acr_tier(await session_acr(request)) >= 2:
        return False
    if URN_LOA2 in auth_request.acr_values.split():
        return True
    if client_repository is None:
        return False
    client = await client_repository.find_by_id(auth_request.client_id)
    return client is not None and client.require_mfa


def _mfa_redirect(request: Request, base_url: str) -> RedirectResponse:
    """Redirige vers ``/mfa`` en portant l'URL d'autorisation complète en ``next``."""
    return RedirectResponse(
        f"/mfa?next={quote(_authorize_url_from_base(base_url, request), safe='')}",
        status_code=302,
    )


async def _mfa_step_up_gate(
    auth_request: AuthorizeRequest,
    request: Request,
    client_repository: ClientReader | None,
    base_url: str,
    *,
    mfa_enabled: bool,
    mfa_marker: str,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse | None:
    """Applique l'exigence ``loa2`` (step-up MFA, issue #373) si elle est non satisfaite.

    ``None`` : rien à faire (feature éteinte, niveau ``loa2`` déjà atteint
    ou aucune exigence). Sinon, selon ``prompt`` : ``prompt=none`` renvoie
    ``unmet_authentication_requirements`` redirigé au client (RFC 9470 §2,
    la session active ne peut pas satisfaire la demande) et le marqueur
    ``mfa=cancelled`` de l'annulation de l'étape produit ``access_denied``
    (jamais une re-redirection ``/mfa`` : anti-boucle). Interactif :
    ``/mfa?next=<URL d'autorisation>`` — le ``reauth`` de la session est
    conservé à la vérification, ``prompt=login`` reste satisfait ensuite.
    """
    if not await _step_up_required(auth_request, request, client_repository, mfa_enabled):
        return None
    if mfa_marker == "cancelled":
        return await _access_denied_response(
            auth_request,
            client_repository,
            "Authentification forte refusée (annulation de l'étape MFA)",
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    if "none" in auth_request.prompt.split():
        return await _login_or_error(
            auth_request,
            request,
            client_repository,
            base_url,
            jarm_signer=jarm_signer,
            issuer=issuer,
            error_code="unmet_authentication_requirements",
            renderer=renderer,
        )
    return _mfa_redirect(request, base_url)


def _with_redirect_uri(url: str, redirect_uri: str) -> str:
    """Porte ``redirect_uri`` en query de ``url`` quand elle n'y figure pas.

    Le middleware CSP dérive l'origine du RP à admettre dans ``form-action``
    des pages formulaire du paramètre ``redirect_uri`` **visible en query**
    de ``next`` (issues #403/#443). Dans les flux JAR (``request=``) et PAR
    (``request_uri=``), la ``redirect_uri`` résolue est cachée : sans injection,
    le navigateur de la suite de conformance avorte le saut final cross-origin
    vers le callback (HtmlUnit contrôle la chaîne de redirections d'une
    soumission contre ``form-action``). L'OP ignore le paramètre supplémentaire
    à la rejeu : le request object / la charge poussée prime sur la query.
    """
    if not redirect_uri:
        return url
    parts = urlparse(url)
    if parse_qs(parts.query).get("redirect_uri"):
        return url
    pair = f"redirect_uri={quote(redirect_uri, safe='')}"
    query = f"{parts.query}&{pair}" if parts.query else pair
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _login_redirect(request: Request, base_url: str, redirect_uri: str = "") -> RedirectResponse:
    """Redirige vers ``/login`` en portant l'URL d'autorisation complète en ``next``.

    ``redirect_uri`` (valeur résolue) est ajoutée en query de ``next`` quand
    elle n'y figure pas déjà (issue #443) — cf. :func:`_with_redirect_uri`.
    """
    next_url = _with_redirect_uri(_authorize_url_from_base(base_url, request), redirect_uri)
    return RedirectResponse(f"/login?next={quote(next_url)}", status_code=302)


#: Descriptions jointes aux codes d'authentification ``prompt=none``
#: (OIDC Core 1.0 §3.1.2.6, RFC 9470 §2 — issue #167).
_AUTHENTICATION_ERROR_DESCRIPTIONS = {
    "login_required": "Authentification requise (prompt=none)",
    "unmet_authentication_requirements": (
        "Exigences d'authentification non satisfaites (max_age/acr_values, RFC 9470 §2)"
    ),
}


async def _login_or_error(
    auth_request: AuthorizeRequest,
    http_request: Request,
    client_repository: ClientReader | None,
    base_url: str = "",
    *,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    error_code: str = "login_required",
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse:
    """Gère une demande ``/authorize`` non réauthentifiée (``prompt``/``require_login``).

    ``prompt=none`` (OIDC Core 1.0 §3.1.2.6) : aucune redirection vers le
    formulaire n'est autorisée — ``error_code`` est renvoyé au client via sa
    ``redirect_uri`` (la ``redirect_uri`` a déjà été validée en amont par
    ``_non_redirectable_error``). ``login_required`` par défaut ;
    ``unmet_authentication_requirements`` (RFC 9470 §2) quand une exigence
    ``max_age``/``acr_values`` est inassumable par une session existante,
    la description suit le code (``_AUTHENTICATION_ERROR_DESCRIPTIONS``).
    Sinon : redirection vers ``/login?next=<url complète d'/authorize>``,
    après connexion le ``subject`` est porté par le cookie et la demande est
    rejouée telle quelle.

    Le ``next`` est reconstruit depuis ``base_url`` (URL externe explicite de
    l'émetteur, jamais ``request.url`` : derrière un proxy de terminaison TLS
    l'en-tête Host ne porte pas le port non standard, ce qui cassait la
    redirection post-login avec e.g. ``https://host.example:8445``).

    L'erreur suit ``response_mode`` (signée JARM pour un client signable,
    ``POST`` auto-soumis pour ``response_mode=form_post`` portant alors
    ``iss`` — RFC 9207 §2 —, query/fragment sinon) via ``jarm_signer`` et
    ``issuer``.
    """
    if "none" in auth_request.prompt.split():
        validated = (
            await validate_authorization_request(auth_request, client_repository)
            if client_repository is not None
            else None
        )
        if isinstance(validated, AuthorizeError):
            return await error_response(validated, jarm_signer, issuer=issuer, renderer=renderer)
        error = AuthorizeError(
            error=error_code,
            error_description=_AUTHENTICATION_ERROR_DESCRIPTIONS.get(
                error_code, _AUTHENTICATION_ERROR_DESCRIPTIONS["login_required"]
            ),
            redirect_uri=auth_request.redirect_uri,
            state=auth_request.state,
            response_mode=validated.response_mode if validated is not None else ResponseMode.QUERY,
            client_id=auth_request.client_id,
        )
        return await error_response(error, jarm_signer, issuer=issuer, renderer=renderer)
    return _login_redirect(http_request, base_url, auth_request.redirect_uri)


async def _registration_gate(
    auth_request: AuthorizeRequest,
    request: Request,
    user: CurrentUserOptional,
    client_repository: ClientReader | None,
    base_url: str,
    register_marker: str,
    *,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse | None:
    """Traite ``prompt=create`` (Initiating User Registration via OIDC 1.0, issue #166).

    - ``create`` + ``none`` : aucune interaction possible → ``login_required``
      redirigé au client (spec §3), quel que soit l'état de session ;
    - marqueur ``register=cancelled`` (annulation sur la page d'inscription)
      ou ``register=refused`` (création refusée — marqueur défensif, les
      refus de l'OP sont désormais rendus en erreur inline sur le
      formulaire) → ``access_denied`` redirigeable, transporté selon le
      ``response_mode`` résolu (query/fragment, JARM signé, form_post avec
      ``iss``) ;
    - session dont l'empreinte ``reauth`` porte **cette** URL d'autorisation :
      l'inscription (ou la connexion) vient d'être faite pour cette demande —
      anti-boucle, la demande poursuit (``None``). Cela satisfait aussi
      ``create login`` : la création fonde une session fraîche (spec §2) ;
    - sinon : page d'inscription ``/signup``, y compris pour un utilisateur
      déjà connecté (création directe d'un second compte — comportement §2
      documenté dans l'échantillon ``samples/prompt-create-client``).
    """
    if "none" in auth_request.prompt.split():
        return await _login_or_error(
            auth_request,
            request,
            client_repository,
            base_url,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    if register_marker in {"cancelled", "refused"}:
        description = (
            "Inscription annulée par l'utilisateur (prompt=create)"
            if register_marker == "cancelled"
            else "Création du compte refusée (prompt=create)"
        )
        return await _access_denied_response(
            auth_request,
            client_repository,
            description,
            jarm_signer=jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    if user is not None:
        session_hash = await session_reauth(request)
        if session_hash == reauth_context(_authorize_url_from_base(base_url, request)):
            return None
    return _signup_redirect(request, base_url, auth_request.redirect_uri)


async def _access_denied_response(
    auth_request: AuthorizeRequest,
    client_repository: ClientReader | None,
    description: str,
    *,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse:
    """Émet ``access_denied`` pour une interaction annulée ou refusée (issues #166, #373).

    Même discipline que ``_login_or_error`` pour ``prompt=none`` : la
    ``redirect_uri`` a déjà été validée par ``_non_redirectable_error`` —
    l'erreur part en ``response_mode`` résolu de la demande (JARM signé pour
    un client signable, ``form_post`` avec ``iss`` RFC 9207 §2, query/fragment
    sinon). ``state`` toujours réfléchi (RFC 6749 §4.1.2.1). S'applique
    quelle que soit la valeur de ``prompt`` : l'annulation est un refus
    explicite de l'utilisateur, pas une exigence d'authentification.
    """
    validated = (
        await validate_authorization_request(auth_request, client_repository)
        if client_repository is not None
        else None
    )
    if isinstance(validated, AuthorizeError):
        return await error_response(validated, jarm_signer, issuer=issuer, renderer=renderer)
    error = AuthorizeError(
        error="access_denied",
        error_description=description,
        redirect_uri=auth_request.redirect_uri,
        state=auth_request.state,
        response_mode=validated.response_mode if validated is not None else ResponseMode.QUERY,
        client_id=auth_request.client_id,
    )
    return await error_response(error, jarm_signer, issuer=issuer, renderer=renderer)


def _signup_redirect(request: Request, base_url: str, redirect_uri: str = "") -> RedirectResponse:
    """Redirige vers ``/signup`` en portant l'URL d'autorisation complète en ``next``.

    Même injection de la ``redirect_uri`` résolue en query que
    :func:`_login_redirect` (issue #443).
    """
    next_url = _with_redirect_uri(_authorize_url_from_base(base_url, request), redirect_uri)
    return RedirectResponse(f"/signup?next={quote(next_url)}", status_code=302)


def _authorize_url_from_base(base_url: str, http_request: Request) -> str:
    """URL ``/authorize`` absolue reconstruite depuis la base explicite.

    La query string de référence est celle que la demande a **traitée** : la
    query string ASGI d'un GET, sinon le corps form d'un POST (mémorisé par
    ``authorize_post``) — sans quoi la redirection vers ``/login`` perd les
    paramètres et le retour après connexion arrive sur ``/authorize`` nu.
    Elle est conservée brute (déjà encodée) ; la base sert d'autorité
    (schéma + hôte + port), indépendamment des en-têtes du proxy.
    """
    url = base_url.rstrip("/") + (http_request.scope.get("path") or "")
    query = getattr(http_request.state, "form_query", "") or (
        http_request.scope.get("query_string") or b""
    ).decode("latin-1")
    if query:
        url += "?" + query
    return url


async def _authorize_entry(
    params: dict[str, str],
    *,
    par_usecase: PushedAuthorizationUseCase | None,
    request_object_resolver: RequestObjectResolver,
    client_repository: ClientReader | None,
    par_required: bool,
    session_scope: str = "",
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    federated_redirect_resolver: _TrustChainRedirectResolver | None = None,
    renderer: Renderer | None = None,
) -> tuple[AuthorizeRequest | Response, str]:
    """Résout l'entrée ``/authorize`` : poussée (``request_uri``) ou directe.

    Retourne ``(demande, pushed_reference)`` — la ``Response`` d'erreur
    tient la place de la demande quand la résolution échoue (page HTML,
    cf. :func:`_pushed_param_response`, issue #160) ; ``pushed_reference``
    (vide hors PAR) accompagne le reste du parcours pour consommer la
    demande poussée à l'émission. ``session_scope`` (empreinte de session
    navigateur) cloisonne l'anti-replay ``jti`` du request object fédéré
    par session (reprise post-login acceptée, cf.
    :meth:`RequestObjectResolver.resolve`).
    """
    request_uri = params.get("request_uri", "")
    if request_uri and is_pushed_request_uri(request_uri):
        resolved = await _resolve_pushed_request(
            params.get("client_id", ""), request_uri, par_usecase, issuer=issuer, renderer=renderer
        )
        return resolved, request_uri
    built = await _direct_authorize_request(
        params,
        request_object_resolver,
        client_repository,
        par_required,
        session_scope=session_scope,
        jarm_signer=jarm_signer,
        issuer=issuer,
        federated_redirect_resolver=federated_redirect_resolver,
        renderer=renderer,
    )
    if isinstance(built, HTMLResponse):
        return built, ""
    return built, ""


async def _resolve_pushed_request(
    client_id: str,
    request_uri: str,
    par_usecase: PushedAuthorizationUseCase | None,
    *,
    issuer: str = "",
    renderer: Renderer | None = None,
) -> AuthorizeRequest | Response:
    """Résout une référence poussée (RFC 9126 §4).

    La query string de ``/authorize`` peut contenir d'autres paramètres que
    ``client_id`` et ``request_uri`` (la suite de certification en ajoute) :
    ils sont ignorés — seule la charge utile poussée fait foi (RFC 9126 §4 :
    la requête issue du PAR se valide comme n'importe quelle requête
    d'autorisation, son contenu venant du ``request_uri`` ; §7.5 : l'intégrité
    de la requête est portée par la charge poussée, les paramètres de la
    redirection ne peuvent donc rien y changer). Les erreurs de résolution
    (référence inconnue, expirée, consommée → ``invalid_request_uri`` ;
    client incohérent → ``invalid_request`` ; PAR désactivé →
    ``invalid_request``) suivent le transport ``/authorize`` (RFC 6749
    §4.1.2.1, issue #160) : une redirection 302 vers le callback de la
    demande poussée quand ce callback reste connu du store (référence
    expirée, déjà consommée ou d'un autre client), page HTML d'erreur
    sinon (référence inconnue, PAR désactivé).
    """
    if par_usecase is None:
        return await _pushed_param_response(
            PushError(
                error="invalid_request",
                error_description="Pushed Authorization Request désactivé",
                status_code=400,
            ),
            issuer=issuer,
            renderer=renderer,
        )

    resolved = await par_usecase.resolve(request_uri=request_uri, client_id=client_id)
    if isinstance(resolved, PushError):
        return await _pushed_param_response(resolved, issuer=issuer, renderer=renderer)
    return resolved


async def _pushed_param_response(
    error: PushError, *, issuer: str = "", renderer: Renderer | None = None
) -> Response:
    """Transporte une erreur de résolution poussée (RFC 6749 §4.1.2.1, issue #160).

    Une ``redirect_uri`` poussée encore connue (référence expirée, déjà
    consommée ou présentée par un autre client) reçoit une redirection 302
    portant ``error``, ``error_description`` et ``state`` (redirection sûre :
    cette URI a été validée à l'enregistrement puis au push). Sans
    ``redirect_uri`` exploitable (référence inconnue, PAR désactivé), une
    page HTML d'erreur est servie au user agent (RFC 6749 §4.1.2.1 : pas de
    redirection vers un callback inconnu). La charge poussée peut exiger
    ``response_mode=jwt``, mais sa résolution n'est pas encore acquise :
    l'erreur reste en transport clair (query/fragment), acceptée telle quelle
    par la suite (``allowPlainErrorResponseForJarm``, JARM Final 1.0 §3) ;
    ``response_mode=form_post``, en revanche, est honoré — le refus part
    dans le ``POST`` auto-soumis avec ``iss`` (issue #165, RFC 9207 §2).
    """
    if not error.redirect_uri:
        return _pushed_error_page(error, renderer=renderer)
    return await error_redirect(
        AuthorizeError(
            error=error.error,
            error_description=error.error_description,
            redirect_uri=error.redirect_uri,
            state=error.state,
            response_mode=error.response_mode,
            redirectable=True,
        ),
        issuer=issuer,
        renderer=renderer,
    )


def _pushed_error_page(
    error: PushError,
    *,
    renderer: Renderer | None = None,
) -> HTMLResponse:
    """Page d'erreur 400 d'une résolution poussée sans callback sûr (issue #160)."""
    rendered = renderer if renderer is not None else default_renderer()
    return HTMLResponse(
        status_code=400,
        content=rendered.render(
            "auth_error.html",
            {
                "title_label": _AUTHORIZE_ERROR_TITLE_LABEL,
                "error": error.error,
                "description": error.error_description,
                "footnote": "",
            },
        ),
    )


async def _enforce_par_requirement(
    params: dict[str, str],
    client_repository: ClientReader | None,
    server_par_required: bool = False,
    *,
    jarm_signer: JarmSigner | None = None,
    issuer: str = "",
    renderer: Renderer | None = None,
) -> RedirectResponse | HTMLResponse | None:
    """Refuse une demande directe à /authorize si PAR est exigé (RFC 9126 §6.1).

    Un client marqué ``par_required`` (ou ``fapi2_enabled``, FAPI2-SP-5.3.2.2-4 :
    FAPI2 n'admet que les demandes poussées) doit passer par ``POST /par``
    puis présenter le ``request_uri`` à l'endpoint d'autorisation ; le
    drapeau serveur ``server_par_required`` impose la même discipline à
    **tous** les clients. Toute demande non poussée est rejetée en
    ``invalid_request`` (issue #160) : une redirection 302 quand la
    ``redirect_uri`` de la query est exactement enregistrée pour le client
    (redirection sûre), page HTML d'erreur sinon — ``None`` quand aucune
    exigence PAR ne s'applique. La redirection porte l'enveloppe JARM quand
    la demande exige ``response_mode=jwt`` et que le client est signable
    (JARM Final 1.0 §3).
    """
    if client_repository is None:
        return None
    client = await client_repository.find_by_id(params.get("client_id", ""))
    if client is None:
        return None
    if not (client.par_required or client.fapi2_enabled or server_par_required):
        return None
    description = "Ce client exige l'utilisation de Pushed Authorization Request (RFC 9126 §6.1)"
    redirect_uri = params.get("redirect_uri", "")
    if redirect_uri and redirect_uri in client.redirect_uris:
        response_types = set(params.get("response_type", "").split())
        response_mode = _requested_error_mode(
            client,
            params.get("response_mode", ""),
            bool({"token", "id_token"} & response_types),
        )
        return await error_redirect(
            AuthorizeError(
                error="invalid_request",
                error_description=description,
                redirect_uri=redirect_uri,
                state=params.get("state", ""),
                response_mode=response_mode,
                client_id=client.client_id,
            ),
            jarm_signer,
            issuer=issuer,
            renderer=renderer,
        )
    return _pushed_error_page(
        PushError(error="invalid_request", error_description=description),
        renderer=renderer,
    )


async def _consent_redirect_if_required(
    request: AuthorizeRequest,
    consent_usecase: ConsentUseCase | None,
    client_repository: ClientReader | None,
    pushed_reference: str = "",
) -> RedirectResponse | None:
    """Retourne la redirection vers ``/consent`` quand le consentement est requis.

    Délégué à ``ConsentUseCase.is_required`` : un client sans
    ``require_consent`` ne passe jamais par la page ; un consentement déjà
    mémorisé couvrant la demande (``Consent.covers``) n'est pas redemandé,
    sauf ``prompt=consent`` (OIDC Core 1.0 §3.1.2.1) qui force l'écran
    même quand la demande est couverte. Utilisateur non connecté
    (``subject`` vide) : la page de consentement redirigera elle-même vers
    ``/login`` — aucun code ou jeton n'est émis sans confirmation pour les
    clients ``require_consent``.
    ``pushed_reference`` (PAR) accompagne la page : l'approbation consomme
    la demande poussée à l'émission du code.
    """
    if consent_usecase is None or client_repository is None:
        return None
    client = await client_repository.find_by_id(request.client_id)
    scopes = Scope.from_space_separated(request.scope)
    forced = "consent" in request.prompt.split()
    if client is not None and await consent_usecase.is_required(
        client, request.subject, scopes, force=forced
    ):
        return RedirectResponse(consent_url(request, pushed_reference), status_code=302)
    return None
