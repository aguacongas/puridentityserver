"""Routes de connexion externe OIDC/OAuth2 (départ + callback, #391/#392).

``GET /auth/external/{name}/login`` démarre le flux authorization code + PKCE
vers le provider configuré (actif uniquement), en mémorisant la transaction
(`state` à usage unique lié au cookie du navigateur, TTL court). Le callback
échange le code puis, selon le type du provider, vérifie l'`id_token` OIDC
(#391) ou lit les claims du `userinfo` OAuth2 (#392, sans `id_token` — voir
``application/external_login.py`` pour la différence de garantie), puis
résout le compte local selon la règle du cœur #391 : identité déjà liée ->
ce compte ; sinon email vérifié exigé — compte existant lié, ou compte créé
(auto-provisioning, mot de passe aléatoire donc inutilisable en local) — et
la session locale est ouverte en `loa1` (MFA/step-up inchangés ensuite).
Le type SAML (#393) démarre par un `AuthnRequest` HTTP-Redirect et se
termine à `POST /auth/external/{name}/acs` (assertion signée vérifiée,
`InResponseTo` = identifiant de la requête mémorisé dans la transaction).
"""

from __future__ import annotations

import secrets
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, Path, Query, Request
from fastapi.responses import RedirectResponse

from puridentityserver.application.external_login import (
    REASON_DISCOVERY_FAILED,
    REASON_EXCHANGE_FAILED,
    REASON_INVALID_IDENTITY,
    REASON_USERINFO_FAILED,
    ExternalClaims,
    ExternalLoginError,
    ExternalOidcFlow,
    pkce_challenge,
)
from puridentityserver.application.saml_login import ExternalSamlFlow
from puridentityserver.domain.authorization import URN_LOA1
from puridentityserver.domain.identity_provider import (
    OAUTH2_PROVIDER_TYPE,
    SAML_PROVIDER_TYPE,
    ExternalIdentity,
    ExternalLoginTransaction,
    IdentityProvider,
)
from puridentityserver.identity.config import (
    UserManager,
    _client_for_flow,
    _client_id_from_next,
    _cookie_lifetime_seconds,
    _resolve_cookie_lifetime,
    _session_strategy,
    _SessionCookieTransport,
    _user_db,
    reauth_context,
    safe_next,
)
from puridentityserver.identity.user import User
from puridentityserver.interfaces.domain.secrets import SecretCipher
from puridentityserver.interfaces.repositories.identity_provider_repository import (
    ExternalIdentityRepository,
    ExternalLoginTransactionRepository,
    IdentityProviderRepository,
)
from puridentityserver.interfaces.repositories.readers import ClientReader

#: Cookie de liaison du flux (porte le `state`, comparé au callback).
FLOW_COOKIE_NAME = "puridentityserver_external_state"
_FLOW_COOKIE_PATH = "/auth/external"
_FLOW_TTL_SECONDS = 600

_MSG_UNAVAILABLE = "Connexion externe impossible pour le moment"
_MSG_REFUSED = "Connexion externe refusée par le fournisseur"
_MSG_STATE = "Lien de connexion externe invalide ou expiré"
_MSG_EMAIL = "Email non vérifié par le fournisseur"

_REASON_MESSAGES = {
    REASON_DISCOVERY_FAILED: _MSG_UNAVAILABLE,
    REASON_EXCHANGE_FAILED: _MSG_UNAVAILABLE,
    REASON_USERINFO_FAILED: _MSG_UNAVAILABLE,
}


class _RefusedError(Exception):
    """Refus métier du callback (message affiché par le formulaire de login)."""

    def __init__(self, message: str) -> None:
        """Enregistre le message de refus."""
        super().__init__(message)
        self.message = message


@dataclass(frozen=True, slots=True)
class _ExternalLoginDeps:
    """Dépendances du routeur de connexion externe (handlers délégués, S3776)."""

    providers: IdentityProviderRepository
    external_identities: ExternalIdentityRepository
    transactions: ExternalLoginTransactionRepository
    cipher: SecretCipher
    base_url: str
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None = None
    cookie_secure: bool = True
    flow: ExternalOidcFlow = field(default_factory=ExternalOidcFlow)
    client_reader: ClientReader | None = None
    saml_flow: ExternalSamlFlow = field(default_factory=ExternalSamlFlow)


def external_login_router(
    providers: IdentityProviderRepository,
    external_identities: ExternalIdentityRepository,
    transactions: ExternalLoginTransactionRepository,
    *,
    cipher: SecretCipher,
    base_url: str,
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None = None,
    cookie_secure: bool = True,
    flow: ExternalOidcFlow | None = None,
    client_reader: ClientReader | None = None,
    saml_flow: ExternalSamlFlow | None = None,
) -> APIRouter:
    """Construit le routeur des flux de connexion externe (départ + callback).

    Args:
        providers: configurations administrables (lues à chaque requête —
            hot reload sans redémarrage).
        external_identities: liens `(provider, sub)` vers les comptes locaux.
        transactions: états éphémères des flux en cours (usage unique).
        cipher: chiffrement des secrets provider (scellement du store).
        base_url: base publique de l'OP (construction du `redirect_uri`).
        resolve_session_lifetime: durée de session par client du flow
            (même contrat que `login_router`).
        cookie_secure: drapeau `Secure` du cookie de flux.
        flow: flux OIDC injectable (tests) ; défaut : client HTTP réel.
        client_reader: lecture des clients pour le filtrage par client
            (providers autorisés du client du flow, issue #391).
        saml_flow: flux SAML injectable (tests) ; défaut : client réel (#393).
    """
    deps = _ExternalLoginDeps(
        providers=providers,
        external_identities=external_identities,
        transactions=transactions,
        cipher=cipher,
        base_url=base_url,
        resolve_session_lifetime=resolve_session_lifetime,
        cookie_secure=cookie_secure,
        flow=flow if flow is not None else ExternalOidcFlow(),
        client_reader=client_reader,
        saml_flow=saml_flow if saml_flow is not None else ExternalSamlFlow(),
    )
    router = APIRouter(tags=["identity"])

    @router.get("/auth/external/{name}/login", name="external_oidc_start", include_in_schema=False)
    async def external_start(
        name: Annotated[str, Path()],
        next_url: Annotated[str, Query(alias="next")] = "/",
    ) -> RedirectResponse:
        """Démarre le flux vers le provider (provider inconnu/désactivé : refus)."""
        return await _start(deps, name, next_url)

    @router.get(
        "/auth/external/{name}/callback", name="external_oidc_callback", include_in_schema=False
    )
    async def external_callback(
        request: Request,
        name: Annotated[str, Path()],
        code: Annotated[str, Query()] = "",
        state: Annotated[str, Query()] = "",
        error: Annotated[str, Query()] = "",
    ) -> RedirectResponse:
        """Callback provider : vérifie, lie/provisionne, ouvre la session locale."""
        return await _callback(deps, request, name, code, state, error)

    @router.post("/auth/external/{name}/acs", name="external_saml_acs", include_in_schema=False)
    async def external_saml_acs(
        request: Request,
        name: Annotated[str, Path()],
        saml_response: Annotated[str, Form(alias="SAMLResponse")] = "",
        relay_state: Annotated[str, Form(alias="RelayState")] = "",
    ) -> RedirectResponse:
        """ACS SAML (#393) : assertion signée, lie/provisionne, session locale."""
        return await _saml_callback(deps, request, name, saml_response, relay_state)

    return router


async def _start(deps: _ExternalLoginDeps, name: str, next_url: str) -> RedirectResponse:
    """Démarre le flux : découverte, transaction serveur, redirection provider."""
    provider = await deps.providers.find_by_name(name)
    if provider is None or not provider.enabled:
        return _login_error(_MSG_UNAVAILABLE)
    sanitized_next = safe_next(next_url)
    client = await _client_for_flow(_client_id_from_next(sanitized_next), deps.client_reader)
    if client is not None and not client.allows_external_provider(provider.name):
        return _login_error(_MSG_UNAVAILABLE)
    if provider.provider_type == SAML_PROVIDER_TYPE:
        return await _start_saml(deps, provider, sanitized_next)
    try:
        discovery = await deps.flow.discover(provider)
    except ExternalLoginError:
        return _login_error(_MSG_UNAVAILABLE)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    redirect_uri = _redirect_uri(deps.base_url, provider.name)
    await deps.transactions.save(
        ExternalLoginTransaction(
            state=state,
            provider=provider.name,
            code_verifier=verifier,
            nonce=nonce,
            next_url=sanitized_next,
            expires_at=int(time.time()) + _FLOW_TTL_SECONDS,
        )
    )
    url = deps.flow.authorization_url(
        provider,
        discovery,
        redirect_uri=redirect_uri,
        state=state,
        nonce=nonce,
        code_challenge=pkce_challenge(verifier),
    )
    return _state_redirect(deps, url, state)


async def _start_saml(
    deps: _ExternalLoginDeps, provider: IdentityProvider, sanitized_next: str
) -> RedirectResponse:
    """Départ SAML (#393) : métadonnées, transaction (`nonce` = request ID), Redirect."""
    try:
        metadata = await deps.saml_flow.resolve_metadata(provider)
    except ExternalLoginError:
        return _login_error(_MSG_UNAVAILABLE)
    state = secrets.token_urlsafe(32)
    request_id = "_" + secrets.token_urlsafe(24)
    await deps.transactions.save(
        ExternalLoginTransaction(
            state=state,
            provider=provider.name,
            code_verifier="",
            nonce=request_id,
            next_url=sanitized_next,
            expires_at=int(time.time()) + _FLOW_TTL_SECONDS,
        )
    )
    url = deps.saml_flow.build_redirect_url(
        metadata,
        sp_entity_id=_sp_entity_id(deps.base_url),
        acs_url=_acs_uri(deps.base_url, provider.name),
        request_id=request_id,
        relay_state=state,
    )
    return _state_redirect(deps, url, state)


def _state_redirect(deps: _ExternalLoginDeps, url: str, state: str) -> RedirectResponse:
    """Redirection de départ avec le cookie de liaison du `state` (TTL du flux)."""
    response = RedirectResponse(url, status_code=302)
    response.set_cookie(
        FLOW_COOKIE_NAME,
        state,
        max_age=_FLOW_TTL_SECONDS,
        path=_FLOW_COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=deps.cookie_secure,
    )
    return response


async def _callback(
    deps: _ExternalLoginDeps,
    request: Request,
    name: str,
    code: str,
    state: str,
    error: str,
) -> RedirectResponse:
    """Callback : consomme la transaction, vérifie, résout le compte, ouvre la session."""
    provider = await deps.providers.find_by_name(name)
    if provider is None or not provider.enabled or provider.provider_type == SAML_PROVIDER_TYPE:
        return _login_error(_MSG_UNAVAILABLE)
    transaction = await _consume_transaction(deps.transactions, request, provider.name, state)
    if transaction is None:
        return _login_error(_MSG_STATE)
    client = await _client_for_flow(_client_id_from_next(transaction.next_url), deps.client_reader)
    if client is not None and not client.allows_external_provider(provider.name):
        return _login_error(_MSG_UNAVAILABLE)
    if error or not code:
        return _login_error(_MSG_REFUSED)
    try:
        claims = await _claims_from_callback(
            deps.flow, provider, deps.cipher, transaction, code, deps.base_url
        )
        user = await _resolve_user(provider.name, claims, deps.external_identities)
    except ExternalLoginError as failure:
        return _login_error(_message_for_reason(failure.reason))
    except _RefusedError as refused:
        return _login_error(refused.message)
    response = await _session_redirect(user, transaction.next_url, deps.resolve_session_lifetime)
    response.delete_cookie(FLOW_COOKIE_NAME, path=_FLOW_COOKIE_PATH)
    return response


async def _saml_callback(
    deps: _ExternalLoginDeps,
    request: Request,
    name: str,
    saml_response: str,
    relay_state: str,
) -> RedirectResponse:
    """ACS SAML (#393) : consomme la transaction, vérifie l'assertion, ouvre la session."""
    provider = await deps.providers.find_by_name(name)
    if provider is None or not provider.enabled or provider.provider_type != SAML_PROVIDER_TYPE:
        return _login_error(_MSG_UNAVAILABLE)
    transaction = await _consume_transaction(deps.transactions, request, provider.name, relay_state)
    if transaction is None:
        return _login_error(_MSG_STATE)
    client = await _client_for_flow(_client_id_from_next(transaction.next_url), deps.client_reader)
    if client is not None and not client.allows_external_provider(provider.name):
        return _login_error(_MSG_UNAVAILABLE)
    if not saml_response:
        return _login_error(_MSG_REFUSED)
    try:
        metadata = await deps.saml_flow.resolve_metadata(provider)
        claims = deps.saml_flow.verify_response(
            metadata,
            saml_response,
            audience=_sp_entity_id(deps.base_url),
            acs_url=_acs_uri(deps.base_url, provider.name),
            in_response_to=transaction.nonce,
        )
        user = await _resolve_user(provider.name, claims, deps.external_identities)
    except ExternalLoginError as failure:
        return _login_error(_message_for_reason(failure.reason))
    except _RefusedError as refused:
        return _login_error(refused.message)
    response = await _session_redirect(user, transaction.next_url, deps.resolve_session_lifetime)
    response.delete_cookie(FLOW_COOKIE_NAME, path=_FLOW_COOKIE_PATH)
    return response


def _redirect_uri(base_url: str, provider_name: str) -> str:
    """URI de callback absolue du provider (base publique configurée)."""
    return f"{base_url.rstrip('/')}/auth/external/{quote(provider_name, safe='')}/callback"


def _acs_uri(base_url: str, provider_name: str) -> str:
    """Assertion Consumer Service SAML absolue (`POST`, issue #393)."""
    return f"{base_url.rstrip('/')}/auth/external/{quote(provider_name, safe='')}/acs"


def _sp_entity_id(base_url: str) -> str:
    """EntityID du SP SAML : la base publique de l'OP (audience attendue)."""
    return base_url.rstrip("/")


def _login_error(message: str) -> RedirectResponse:
    """Retour au formulaire de connexion avec le message (erreur inline)."""
    response = RedirectResponse(f"/login?error={quote(message)}", status_code=302)
    response.delete_cookie(FLOW_COOKIE_NAME, path=_FLOW_COOKIE_PATH)
    return response


def _message_for_reason(reason: str) -> str:
    """Message utilisateur d'un échec de flux (cause détaillée jamais affichée)."""
    if reason in _REASON_MESSAGES:
        return _REASON_MESSAGES[reason]
    return _MSG_REFUSED


async def _consume_transaction(
    transactions: ExternalLoginTransactionRepository,
    request: Request,
    provider_name: str,
    state: str,
) -> ExternalLoginTransaction | None:
    """Valide puis consomme la transaction du callback (usage unique).

    Le `state` de query doit égaler celui porté par le cookie du navigateur
    et correspondre à une transaction non expirée du même provider. Dès que
    le cookie concorde, la transaction est supprimée — tout rejeu échoue.
    """
    if not state or request.cookies.get(FLOW_COOKIE_NAME) != state:
        return None
    transaction = await transactions.find_by_state(state)
    if transaction is None:
        return None
    await transactions.delete(state)
    if transaction.provider != provider_name or transaction.expires_at < int(time.time()):
        return None
    return transaction


async def _claims_from_callback(
    flow: ExternalOidcFlow,
    provider: IdentityProvider,
    cipher: SecretCipher,
    transaction: ExternalLoginTransaction,
    code: str,
    base_url: str,
) -> ExternalClaims:
    """Échange + vérification + claims du callback (échecs typés du flux)."""
    discovery = await flow.discover(provider)
    try:
        secret = await cipher.decrypt(provider.client_secret_ciphertext)
    except ValueError as error:
        raise ExternalLoginError(REASON_DISCOVERY_FAILED) from error
    tokens = await flow.exchange_code(
        provider,
        discovery,
        code=code,
        redirect_uri=_redirect_uri(base_url, provider.name),
        code_verifier=transaction.code_verifier,
        client_secret=secret,
    )
    if provider.provider_type == OAUTH2_PROVIDER_TYPE:
        access_token = tokens.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ExternalLoginError(REASON_EXCHANGE_FAILED)
        profile = await flow.fetch_userinfo(discovery, access_token)
        return flow.extract_oauth2_claims(profile)
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise ExternalLoginError(REASON_INVALID_IDENTITY)
    jwks = await flow.fetch_jwks(discovery)
    id_claims = flow.verify_id_token(
        id_token,
        jwks,
        issuer=discovery.issuer,
        client_id=provider.client_id,
        nonce=transaction.nonce,
    )
    userinfo: dict[str, object] | None = None
    if not id_claims.get("email") and discovery.userinfo_endpoint:
        access_token = str(tokens.get("access_token", ""))
        userinfo = await flow.fetch_userinfo(discovery, access_token)
    return flow.extract_claims(id_claims, userinfo)


async def _resolve_user(
    provider_name: str,
    claims: ExternalClaims,
    external_identities: ExternalIdentityRepository,
) -> User:
    """Résout le compte local : lien existant, linking, ou auto-provisioning.

    Jamais de lien ni de compte sans email vérifié par le provider. Un
    compte créé ici reçoit un mot de passe aléatoire haché (inutilisable :
    l'authentification locale par mot de passe lui est fermée).
    """
    linked = await external_identities.find_by_provider_sub(provider_name, claims.sub)
    async with _user_db() as user_db:
        if linked is not None:
            user = await user_db.get(uuid.UUID(linked.user_id))
            if user is None or not user.is_active:
                raise _RefusedError(_MSG_REFUSED)
            return user
        if not claims.email or not claims.email_verified:
            raise _RefusedError(_MSG_EMAIL)
        user = await user_db.get_by_email(claims.email)
        if user is None:
            hashed = UserManager(user_db).password_helper.hash(secrets.token_urlsafe(48))
            user = await user_db.create(
                {"email": claims.email, "hashed_password": hashed, "is_verified": True}
            )
        if not user.is_active:
            raise _RefusedError(_MSG_REFUSED)
        await external_identities.save(
            ExternalIdentity(
                provider=provider_name,
                sub=claims.sub,
                user_id=str(user.id),
                created_at=datetime.now(timezone.utc).isoformat(),
            )
        )
        return user


async def _session_redirect(
    user: User,
    next_url: str,
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None,
) -> RedirectResponse:
    """Ouvre la session locale `loa1` (mêmes réglages que le login par mot de passe)."""
    target = safe_next(next_url)
    lifetime = await _resolve_cookie_lifetime(
        _client_id_from_next(target), target, resolve_session_lifetime, _cookie_lifetime_seconds
    )
    strategy = _session_strategy(lifetime_seconds=lifetime)
    token = await strategy.write_token(
        user,
        sid=uuid.uuid4().hex,
        reauth=reauth_context(target),
        acr=URN_LOA1,
        amr=("external",),
    )
    login_response = await _SessionCookieTransport(cookie_max_age=lifetime).get_login_response(
        token
    )
    redirect = RedirectResponse(target or "/", status_code=302)
    cookie = login_response.headers.get("set-cookie")
    if cookie:
        redirect.headers["set-cookie"] = cookie
    return redirect
