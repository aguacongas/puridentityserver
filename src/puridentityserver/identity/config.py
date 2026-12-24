"""Configuration FastAPI Users — backend cookie (JWT rotatif) + routes /auth.

Fournit l'identité utilisateur du serveur OIDC :

- ``auth_router``            : routes ``/auth/cookie/login``, ``/logout``, ``/refresh``
- ``register_router``        : route ``/auth/register``
- ``login_router``           : page ``/login`` (formulaire HTML, spike navigateur)
- ``signup_router``          : page ``/signup`` (inscription, ``prompt=create`` — issue #166,
  politique de mots de passe ``PasswordPolicy`` configurable par client)
- ``mfa_router``             : page ``/mfa`` (authentification forte : enrollment TOTP +
  codes de secours, vérification — issue #286, montée si ``mfa_enabled``)
- ``CurrentUser``            : dependency d'utilisateur authentifié (requis)
- ``CurrentUserOptional``    : dependency d'utilisateur authentifié (facultatif)
- ``apply_schema``           : initialise le backend identité (dict mémoire ou table ``user``)
- ``seed_users``             : crée les comptes décrits par ``Settings.identity_seed_users``
- ``user_manager``           : ``UserManager`` public pour l'administration des comptes (issue #385)
- ``list_identity_users``    : liste des comptes pour ``GET /users`` (issue #385)
- ``configure_identity``     : injecte les KeyManagers (config.toml / PURIDENTITYSERVER_* / .env)

Aucun secret statique ne signe les jetons : cookies de session
(``KeyUse.SESSION``), jetons de réinitialisation de mot de passe
(``KeyUse.RESET``) et de vérification de compte (``KeyUse.VERIFY``) sont
signés RS256 par un ``RotatingTokenSigner`` dédié à chaque famille, sur la
base d'un KeyManager rotatif distinct des clés de signature des tokens OIDC.

Backend identité piloté par ``Settings.identity_storage_type`` :
``memory`` (défaut) utilise ``InMemoryUserDatabase`` — aucun driver SQL, le
serveur démarre sans l'extra ``sql`` ; ``sql`` conserve le SQLite en mémoire
(``StaticPool``), perdu au redémarrage comme le mode mémoire. En production
un magasin durable (DSN dédié ou ``STORAGE_DSN``) pourra le remplacer.
"""

from __future__ import annotations

import base64
import hashlib
import html
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Annotated
from urllib.parse import parse_qs, quote, urlparse, urlsplit

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import OAuth2PasswordRequestForm
from fastapi_users import BaseUserManager, FastAPIUsers, exceptions
from fastapi_users.authentication import AuthenticationBackend, CookieTransport
from fastapi_users.db import BaseUserDatabase, SQLAlchemyUserDatabase
from fastapi_users.manager import (
    RESET_PASSWORD_TOKEN_AUDIENCE,
    VERIFY_USER_TOKEN_AUDIENCE,
)
from fastapi_users.schemas import BaseUser, BaseUserCreate
from markupsafe import Markup
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.pool import StaticPool

from puridentityserver.domain.authorization import URN_LOA1, URN_LOA2, Client
from puridentityserver.domain.mfa import MfaCredential
from puridentityserver.domain.password_policy import PasswordPolicy
from puridentityserver.identity.backup_codes import (
    generate_backup_codes,
    hash_backup_code,
    match_backup_code,
)
from puridentityserver.identity.login_throttle import LoginThrottle
from puridentityserver.identity.memory_db import InMemoryUserDatabase
from puridentityserver.identity.rotating_signer import RotatingTokenSigner
from puridentityserver.identity.session_strategy import SessionJWTStrategy
from puridentityserver.identity.totp import (
    build_otpauth_uri,
    generate_totp_secret,
    verify_totp,
)
from puridentityserver.identity.user import Base, User
from puridentityserver.interfaces.domain.jwks import KeyManager
from puridentityserver.interfaces.domain.secrets import SecretCipher
from puridentityserver.interfaces.repositories.identity_provider_repository import (
    IdentityProviderRepository,
)
from puridentityserver.interfaces.repositories.mfa_repository import MfaRepository
from puridentityserver.interfaces.repositories.readers import ClientReader
from puridentityserver.templating import Renderer, default_renderer, safe_fragment

# ── configuration d'exécution (injectée par ``configure_identity``) ─────────
# Valeurs de repli de démonstration : la composition root (``server.py``)
# injecte celles de ``Settings`` (config.toml, ``PURIDENTITYSERVER_*``, ``.env``).
# Chaque famille de jetons privés (session / reset / verify) possède son
# propre signataire rotatif, jamais publié dans le JWKS.
_session_signer: RotatingTokenSigner | None = None
_reset_signer: RotatingTokenSigner | None = None
_verify_signer: RotatingTokenSigner | None = None
_cookie_lifetime_seconds = 3600
_DEFAULT_PASSWORD_POLICY = PasswordPolicy()
_password_policy = _DEFAULT_PASSWORD_POLICY
_NOT_CONFIGURED = "configure_identity() n'a pas encore été appelé"
_SESSION_COOKIE_NAME = "fastapiusersauth"

# ── durcissement du login (issue #343) ───────────────────────────────────────
# ``_cookie_secure`` : drapeau ``Secure`` des cookies de session (Settings
# ``cookie_secure``, défaut ``true``). ``_trusted_origin`` : origine de
# l'OP (``base_url`` ou ``issuer``) dont seules les URL absolues de retour
# sont acceptées (anti open-redirect). ``_trust_proxy_headers`` : confiance
# accordée à ``X-Forwarded-For`` pour la clé du throttle.
_cookie_secure = True
_trusted_origin = ""
_trust_proxy_headers = False
_login_throttle = LoginThrottle()

# ── base de données users (async, séparée des stores OIDC) ──────────────────
_IDENTITY_STORAGE_TYPES = ("memory", "sql")
_storage_type: str = "memory"
_session_factory: async_sessionmaker[AsyncSession] | None = None
_engine: AsyncEngine | None = None
_memory_users: InMemoryUserDatabase | None = None


def _get_session_factory() -> async_sessionmaker[AsyncSession]:
    if _session_factory is None:
        raise RuntimeError("init_users_db() n'a pas encore été appelé")
    return _session_factory


def _memory_db() -> InMemoryUserDatabase:
    """Retourne l'adaptateur mémoire courant, le créant au premier usage."""
    global _memory_users
    if _memory_users is None:
        _memory_users = InMemoryUserDatabase()
    return _memory_users


@asynccontextmanager
async def _user_db() -> AsyncIterator[BaseUserDatabase[User, uuid.UUID]]:
    """Fournit l'adaptateur identité du mode courant pour une opération.

    Mode ``memory`` : dict éphémère, créé à la volée si ``init_users_db()``
    n'a pas encore tourné. Mode ``sql`` : session SQLite liée à l'opération,
    fermée avec le contexte.
    """
    if _storage_type == "memory":
        yield _memory_db()
        return
    factory = _get_session_factory()
    async with factory() as session:
        yield SQLAlchemyUserDatabase(session, User)


async def _manager_dependency() -> AsyncGenerator[UserManager, None]:
    """Dependency FastAPI fournissant un user manager par requête."""
    async with _user_db() as user_db:
        yield UserManager(user_db)


@asynccontextmanager
async def user_manager() -> AsyncIterator[UserManager]:
    """Fournit un ``UserManager`` sur le backend identité courant (issue #385).

    Point d'entrée public pour l'administration des comptes (CRUD
    ``/users``) : le manager vit le temps d'une opération, la session SQL
    étant libérée avec le contexte comme pour ``_manager_dependency``.
    """
    async with _user_db() as user_db:
        yield UserManager(user_db)


class UserManager(BaseUserManager[User, uuid.UUID]):
    """Manager d'authentification — tokens de gestion signés en RS256 rotatif.

    Les jetons ``request_verify``/``verify`` et ``forgot_password``/
    ``reset_password`` sont signés par des ``RotatingTokenSigner`` dédiés
    (``KeyUse.VERIFY`` / ``KeyUse.RESET``) injectés par ``configure_identity`` :
    plus aucun secret statique en configuration.
    """

    reset_password_token_lifetime_seconds = 3600
    verification_token_lifetime_seconds = 3600

    def parse_id(self, value: str) -> uuid.UUID:
        """Convertit le ``sub`` (string) du JWT en ``uuid.UUID`` (clé primaire)."""
        return uuid.UUID(value)

    async def request_verify(self, user: User, request: Request | None = None) -> None:
        """Émet un jeton de vérification signé avec la clé ``verify`` active.

        Déclenche ``on_after_request_verify`` en cas de succès.
        """
        if _verify_signer is None:
            raise RuntimeError(_NOT_CONFIGURED)
        if not user.is_active:
            raise exceptions.UserInactive()
        if user.is_verified:
            raise exceptions.UserAlreadyVerified()

        token_data = {
            "sub": str(user.id),
            "email": user.email,
            "aud": VERIFY_USER_TOKEN_AUDIENCE,
        }
        token = await _verify_signer.write(token_data, self.verification_token_lifetime_seconds)
        await self.on_after_request_verify(user, token, request)

    async def verify(self, token: str, request: Request | None = None) -> User:
        """Valide un jeton de vérification (signature, ``aud``, email) et active le compte."""
        if _verify_signer is None:
            raise RuntimeError(_NOT_CONFIGURED)
        data = await _verify_signer.read(token)
        if data is None:
            raise exceptions.InvalidVerifyToken()

        try:
            user_id = str(data["sub"])
            email = str(data["email"])
        except KeyError:
            raise exceptions.InvalidVerifyToken() from None

        try:
            user = await self.get_by_email(email)
        except exceptions.UserNotExists:
            raise exceptions.InvalidVerifyToken() from None

        try:
            parsed_id = self.parse_id(user_id)
        except exceptions.InvalidID:
            raise exceptions.InvalidVerifyToken() from None

        if parsed_id != user.id:
            raise exceptions.InvalidVerifyToken()

        if user.is_verified:
            raise exceptions.UserAlreadyVerified()

        verified_user = await self._update(user, {"is_verified": True})

        await self.on_after_verify(verified_user, request)

        return verified_user

    async def forgot_password(self, user: User, request: Request | None = None) -> None:
        """Émet un jeton de réinitialisation signé avec la clé ``reset`` active.

        Déclenche ``on_after_forgot_password`` en cas de succès.
        """
        if _reset_signer is None:
            raise RuntimeError(_NOT_CONFIGURED)
        if not user.is_active:
            raise exceptions.UserInactive()

        token_data = {
            "sub": str(user.id),
            "password_fgpt": self.password_helper.hash(user.hashed_password),
            "aud": RESET_PASSWORD_TOKEN_AUDIENCE,
        }
        token = await _reset_signer.write(token_data, self.reset_password_token_lifetime_seconds)
        await self.on_after_forgot_password(user, token, request)

    async def reset_password(
        self, token: str, password: str, request: Request | None = None
    ) -> User:
        """Valide un jeton de réinitialisation et applique la nouvelle politique.

        Le nouveau mot de passe est soumis à la ``PasswordPolicy`` serveur
        (classes, denylist, séquences…) et ne doit pas figurer parmi les
        ``history_depth`` derniers mots de passe du compte ; l'empreinte du
        mot de passe quittant l'actif rejoint l'historique (décalage en
        tête, plafonné à la profondeur configurée).
        """
        if _reset_signer is None:
            raise RuntimeError(_NOT_CONFIGURED)
        data = await _reset_signer.read(token)
        if data is None:
            raise exceptions.InvalidResetPasswordToken()

        try:
            user_id = str(data["sub"])
            password_fingerprint = str(data["password_fgpt"])
        except KeyError:
            raise exceptions.InvalidResetPasswordToken() from None

        try:
            parsed_id = self.parse_id(user_id)
        except exceptions.InvalidID:
            raise exceptions.InvalidResetPasswordToken() from None

        user = await self.get(parsed_id)

        valid_password_fingerprint, _ = self.password_helper.verify_and_update(
            user.hashed_password, password_fingerprint
        )
        if not valid_password_fingerprint:
            raise exceptions.InvalidResetPasswordToken()

        if not user.is_active:
            raise exceptions.UserInactive()

        violations = list(_password_policy.validate(password, user.email))
        if await self._password_in_history(user, password, _password_policy.history_depth):
            violations.append("mot de passe déjà utilisé (historique récent)")
        if violations:
            raise exceptions.InvalidPasswordException(", ".join(violations))

        history = [user.hashed_password, *user.password_history][: _password_policy.history_depth]
        updated_user = await self._update(user, {"password": password, "password_history": history})

        await self.on_after_reset_password(user, request)

        return updated_user

    async def _password_in_history(self, user: User, password: str, depth: int) -> bool:
        """Vrai si ``password`` correspond à l'une des ``depth`` dernières empreintes.

        La comparaison vérifie le candidat contre chaque empreinte conservée
        (``User.password_history``) via le ``PasswordHelper`` — jamais un
        stockage en clair. ``depth = 0`` désactive le contrôle.
        """
        for fingerprint in user.password_history[:depth]:
            reused, _ = self.password_helper.verify_and_update(password, fingerprint)
            if reused:
                return True
        return False

    async def validate_password(self, password: str, user: User | BaseUserCreate) -> None:
        """Applique la ``PasswordPolicy`` serveur à toute création ou mise à jour.

        Point d'attache officiel fastapi-users : ``create`` (donc
        ``POST /auth/register``, issue #343) et ``_update`` (reset via le
        routeur, mise à jour admin) l'invoquent — les parcours ``prompt=create``
        et ``reset_password`` conservent leur contrôle préalable, rendu ici
        unique. L'historique n'est vérifié que pour un compte existant ;
        la première violation lève ``InvalidPasswordException``.
        """
        violations = list(_password_policy.validate(password, getattr(user, "email", "")))
        if isinstance(user, User) and await self._password_in_history(
            user, password, _password_policy.history_depth
        ):
            violations.append("mot de passe déjà utilisé (historique récent)")
        if violations:
            raise exceptions.InvalidPasswordException(", ".join(violations))

    async def set_password(self, user: User, password: str) -> User:
        """Applique un mot de passe imposé par un opérateur (issue #385).

        Réinitialisation administrative sans jeton (le projet n'envoie
        aucun email) : la ``PasswordPolicy`` et l'historique sont appliqués
        par ``validate_password`` via ``_update``, et l'empreinte quittant
        l'actif rejoint ``password_history`` (décalage en tête, plafonné à
        la profondeur configurée) — mêmes règles que ``reset_password``.
        """
        history = [user.hashed_password, *user.password_history][: _password_policy.history_depth]
        return await self._update(user, {"password": password, "password_history": history})


def configure_identity(
    *,
    session_key_manager: KeyManager,
    reset_token_key_manager: KeyManager,
    verification_token_key_manager: KeyManager,
    cookie_lifetime_seconds: int,
    session_rotation_days: int = 90,
    session_grace_period_days: int = 7,
    password_policy: PasswordPolicy | None = None,
    cookie_secure: bool = True,
    trusted_origin: str = "",
    trust_proxy_headers: bool = False,
) -> None:
    """Injecte les KeyManagers rotatifs (session, reset, verify) depuis la configuration.

    Appelée par la composition root avec les valeurs de ``Settings`` : la
    hiérarchie config.toml → `PURIDENTITYSERVER_*` → ``.env`` permet de remplacer
    les valeurs de démonstration sans toucher au code. Chaque famille de
    jetons privés est signée RS256 par un ``RotatingTokenSigner`` dédié,
    jamais un secret statique : seules les durées, la politique de
    rotation et la politique de mots de passe (réinitialisation) sont
    injectées ici — la page ``/signup`` reçoit la sienne via
    ``signup_router``.

    ``cookie_secure`` pilote le drapeau ``Secure`` des cookies de session
    (défaut ``true``), ``trusted_origin`` l'origine acceptée dans les URL
    de retour ``next`` (anti open-redirect) et ``trust_proxy_headers`` la
    confiance en ``X-Forwarded-For`` pour la clé du throttle de login.
    Chaque (re)configuration repart d'un throttle de login vierge.
    """
    global _session_signer, _reset_signer, _verify_signer
    global _cookie_lifetime_seconds, _password_policy
    global _cookie_secure, _trusted_origin, _trust_proxy_headers
    global _login_throttle
    _session_signer = RotatingTokenSigner(
        session_key_manager,
        token_audience=["fastapi-users:auth"],
        rotation_days=session_rotation_days,
        grace_period_days=session_grace_period_days,
    )
    _reset_signer = RotatingTokenSigner(
        reset_token_key_manager,
        token_audience=[RESET_PASSWORD_TOKEN_AUDIENCE],
        rotation_days=session_rotation_days,
        grace_period_days=session_grace_period_days,
    )
    _verify_signer = RotatingTokenSigner(
        verification_token_key_manager,
        token_audience=[VERIFY_USER_TOKEN_AUDIENCE],
        rotation_days=session_rotation_days,
        grace_period_days=session_grace_period_days,
    )
    _cookie_lifetime_seconds = cookie_lifetime_seconds
    _password_policy = password_policy if password_policy is not None else PasswordPolicy()
    _cookie_secure = cookie_secure
    _trusted_origin = trusted_origin
    _trust_proxy_headers = trust_proxy_headers
    _login_throttle = LoginThrottle()


def _session_strategy(lifetime_seconds: int | None = None) -> SessionJWTStrategy[User, uuid.UUID]:
    """Construit la stratégie de session, avec la durée demandée (défaut serveur sinon)."""
    if _session_signer is None:
        raise RuntimeError(_NOT_CONFIGURED)
    return SessionJWTStrategy(
        signer=_session_signer,
        lifetime_seconds=(
            lifetime_seconds if lifetime_seconds is not None else _cookie_lifetime_seconds
        ),
    )


class _SessionCookieTransport(CookieTransport):
    """Transport de cookie de session dont le drapeau ``Secure`` est dynamique.

    ``cookie_secure`` est une propriété : la valeur de ``_cookie_secure``
    (réglage ``Settings.cookie_secure``, issue #343) est lue à chaque
    émission de cookie et non à la construction du backend — les routes
    fastapi-users et les deux formulaires (``/login``, ``/signup``)
    partagent ainsi le même réglage.
    """

    @property
    def cookie_secure(self) -> bool:
        """Drapeau ``Secure`` courant (configuration serveur)."""
        return _cookie_secure

    @cookie_secure.setter
    def cookie_secure(self, value: bool) -> None:
        """Ignore la valeur de construction : la configuration serveur prime."""


cookie_backend = AuthenticationBackend(
    name="cookie",
    transport=_SessionCookieTransport(cookie_max_age=3600),
    get_strategy=_session_strategy,
)

fastapi_users = FastAPIUsers[User, uuid.UUID](_manager_dependency, [cookie_backend])


class UserRead(BaseUser[uuid.UUID]):
    """Schéma de lecture d'un utilisateur (pour le routeur de registre)."""


class UserCreate(BaseUserCreate):
    """Schéma de création d'un utilisateur (inscription)."""


CurrentUser = Annotated[User, Depends(fastapi_users.current_user(active=True))]
CurrentUserOptional = Annotated[
    User | None,
    Depends(fastapi_users.authenticator.current_user(optional=True, active=True)),
]

auth_router = fastapi_users.get_auth_router(cookie_backend)
register_router = fastapi_users.get_register_router(UserRead, UserCreate)


async def session_sid(request: Request) -> str:
    """Retourne le ``sid`` de la session navigateur (OIDC Session Management §2).

    Lit le cookie ``fastapiusersauth`` de la requête et le décode via le
    signataire de session rotatif — jamais de signature sur données non
    vérifiées. ``""`` si le cookie est absent, invalide, ou sans claim
    ``sid`` (session créée avant la feature ou non connecté).
    """
    if _session_signer is None:
        return ""
    token = request.cookies.get(_SESSION_COOKIE_NAME)
    if not token:
        return ""
    data = await _session_signer.read(token)
    if data is None:
        return ""
    sid = data.get("sid")
    return str(sid) if sid else ""


async def session_auth_time(request: Request) -> int:
    """Retourne l'heure d'authentification (claim ``iat``) de la session navigateur.

    Le JWT de session est signé par le ``RotatingTokenSigner`` qui pose
    ``iat`` lors de la connexion : c'est le moment où l'utilisateur s'est
    authentifié, reproduit ensuite dans le claim ``auth_time`` des
    ``id_token`` (OIDC Core 1.0 §5.1). ``0`` si le cookie est absent ou
    invalide (l'appelant émet alors un id_token sans ``auth_time``).
    """
    if _session_signer is None:
        return 0
    token = request.cookies.get(_SESSION_COOKIE_NAME)
    if not token:
        return 0
    data = await _session_signer.read(token)
    if data is None:
        return 0
    iat = data.get("iat")
    return int(iat) if isinstance(iat, int) else 0


def reauth_context(url: str) -> str:
    """Empreinte de l'URL de retour d'un formulaire de login (``next``).

    Posée dans le claim ``reauth`` de la session à chaque connexion, elle
    permet à ``/authorize`` de savoir si la session courante résulte d'une
    connexion **déclenchée par cette demande** : la condition pour satisfaire
    ``prompt=login`` / ``max_age`` (OIDC Core 1.0 §3.1.2.1) sans boucle de
    reconnexion — un login avec ``next`` = X valide toujours la requête
    reprenant exactement X.
    """
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:32]


async def session_reauth(request: Request) -> str:
    """Retourne l'empreinte ``reauth`` de la session, ou ``""`` si absente.

    Absente pour une session antérieure au dernier ``POST /login`` (cookie
    posé par ``/auth/cookie/login`` par exemple) : ``prompt=login`` devra
    alors imposer une nouvelle connexion.
    """
    if _session_signer is None:
        return ""
    token = request.cookies.get(_SESSION_COOKIE_NAME)
    if not token:
        return ""
    data = await _session_signer.read(token)
    if data is None:
        return ""
    reauth = data.get("reauth")
    return reauth if isinstance(reauth, str) else ""


async def session_acr(request: Request) -> str:
    """Retourne le niveau de preuve de la session (claim ``acr``), ``loa1`` par défaut.

    Le claim est posé au login (``loa1``) puis réécrit en ``loa2`` après
    vérification MFA (step-up, issue #373) : c'est lui que ``/authorize``
    compare à l'ACR demandé pour déclencher l'étape ``/mfa`` et pour
    émettre un ``acr`` d'``id_token`` fidèle à la preuve obtenue. Un cookie
    antérieur à la feature (sans claim) vaut ``loa1`` ; ``""`` si le
    signataire n'est pas initialisé ou le cookie absent/invalide.
    """
    if _session_signer is None:
        return ""
    token = request.cookies.get(_SESSION_COOKIE_NAME)
    if not token:
        return ""
    data = await _session_signer.read(token)
    if data is None:
        return ""
    acr = data.get("acr")
    return acr if isinstance(acr, str) and acr else URN_LOA1


def init_users_db(storage_type: str | None = None) -> None:
    """Initialise le backend identité du mode ``storage_type``.

    ``memory`` (défaut) : adaptateur éphémère, aucun driver SQL ; ``sql`` :
    moteur SQLite en mémoire et session factory. Sans argument, le mode
    courant est conservé ; une valeur inconnue lève ``ValueError``.
    """
    global _storage_type, _session_factory, _engine
    if storage_type is not None:
        if storage_type not in _IDENTITY_STORAGE_TYPES:
            raise ValueError(f"identity_storage_type non supporté : {storage_type}")
        _storage_type = storage_type
    if _storage_type == "memory":
        _memory_db()
        return
    if _session_factory is None:
        from sqlalchemy.ext.asyncio import create_async_engine

        _engine = create_async_engine(
            "sqlite+aiosqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False)


async def apply_schema(storage_type: str | None = None) -> None:
    """Initialise le backend identité : table ``user`` (``sql``) ou dict mémoire.

    En mode ``memory``, l'adaptateur suffit : aucune table n'est créée et
    aucun driver SQL n'est chargé. Sans argument, le mode courant est gardé.
    """
    init_users_db(storage_type)
    if _storage_type == "memory":
        return
    if _engine is None:
        raise RuntimeError("application_schema() : moteur non initialisé")
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def seed_users(seed: Mapping[str, Mapping[str, str]]) -> dict[str, User]:
    """Crée ou recharge les comptes décrits par ``seed`` et les retourne par subject.

    Chaque entrée associe un ``subject`` à ses identifiants de connexion
    (``email``, ``password``). Source : ``Settings.identity_seed_users``
    (config.toml / `PURIDENTITYSERVER_IDENTITY_SEED_USERS` / ``.env``). Les comptes
    existants sont rechargés plutôt que recréés (idempotent entre démarrages).

    Le seed échappe à la ``PasswordPolicy`` (issue #343) : les mots de passe
    de démonstration (``password``) sont volontairement non conformes et ne
    doivent pas bloquer le démarrage — le hachage et l'insertion passent
    directement par l'adaptateur, ``UserManager.create`` appliquant la
    politique à ``POST /auth/register`` et aux parcours utilisateur.
    """
    if not seed:
        return {}
    result: dict[str, User] = {}
    async with _user_db() as user_db:
        for subject, credentials in seed.items():
            email = str(credentials["email"])
            password = str(credentials["password"])
            existing = await user_db.get_by_email(email)
            if existing is not None:
                result[subject] = existing
                continue
            hashed_password = UserManager(user_db).password_helper.hash(password)
            user = await user_db.create({"email": email, "hashed_password": hashed_password})
            result[subject] = user
    return result


async def list_identity_users() -> list[User]:
    """Retourne tous les comptes de connexion du backend courant (issue #385).

    Alimente la liste paginée ``GET /users`` de l'administration : le
    mode ``memory`` lit le dict du processus, le mode ``sql`` interroge la
    table ``user`` triée par email (ordre stable pour la pagination).
    """
    async with _user_db() as user_db:
        if isinstance(user_db, InMemoryUserDatabase):
            return user_db.all()
        if isinstance(user_db, SQLAlchemyUserDatabase):
            result = await user_db.session.execute(select(User).order_by(User.email))
            return list(result.scalars().all())
        raise RuntimeError("list_identity_users() : backend identité inattendu")


def _client_id_from_next(next_url: str) -> str:
    """Extrait ``client_id`` de la query de l'URL de retour (RFC 6749 §4.1.1)."""
    query = urlparse(next_url).query
    return parse_qs(query).get("client_id", [""])[0]


def _safe_next(next_url: str) -> str:
    r"""Assainit l'URL de retour d'un formulaire de connexion (anti open-redirect, issue #343).

    N'accepte que les chemins relatifs de même origine (``/…`` à l'exclusion
    de ``//`` et ``/\``, qui valent URL externe en navigation) ou une URL
    absolue ``http(s)`` dont l'hôte est celui de l'OP — les flux ``/authorize``
    produisent des retours absolus sur leur propre origine. Toute autre
    valeur (autre hôte, schéma exotique, URL d'identifiants) replie sur ``/``.
    La chaîne acceptée est rendue **telle quelle** : son empreinte ``reauth``
    doit rester identique à celle recalculée par ``/authorize`` (sinon
    boucle de reconnexion, cf. ``reauth_context``).
    """
    if next_url.startswith("/") and not next_url.startswith(("//", "/\\")):
        return next_url
    parts = urlsplit(next_url)
    origin = urlsplit(_trusted_origin)
    if parts.scheme in ("http", "https") and parts.netloc and parts.netloc == origin.netloc:
        return next_url
    return "/"


def safe_next(next_url: str) -> str:
    """Assainit une URL de retour (anti open-redirect) — voir :func:`_safe_next`.

    Exposé pour le sélecteur de langue (``interfaces/api/lang.py``, issue
    #381), qui redirige vers la page courante après pose du cookie de langue
    avec la même garantie que les formulaires ``/login`` et ``/signup``.
    """
    return _safe_next(next_url)


def _login_client_key(request: Request) -> str:
    """Clé d'adresse du client pour le throttle de ``POST /login``.

    ``X-Forwarded-For`` (premier saut) n'est honoré que si
    ``trust_proxy_headers`` est activé — sinon l'adresse socket de la
    connexion fait foi. Sert de préfixe de clé avec l'identifiant soumis,
    pour ne pas verrouiller les comptes d'autres clients.
    """
    if _trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        candidate = forwarded.split(",")[0].strip() if forwarded else ""
        if candidate:
            return candidate
    return request.client.host if request.client else ""


def _login_error_redirect(next_url: str, message: str) -> RedirectResponse:
    """Retour sur le formulaire de connexion avec un message (erreur inline)."""
    return RedirectResponse(
        f"/login?next={quote(next_url, safe='')}&error={quote(message)}",
        status_code=302,
    )


async def _resolve_cookie_lifetime(
    client_id: str,
    next_url: str,
    resolver: Callable[[str], Awaitable[int | None]] | None,
    default_lifetime: int,
) -> int:
    """Durée du cookie pour le client du flow, sinon la durée serveur par défaut."""
    resolved_client = client_id or _client_id_from_next(next_url)
    lifetime = default_lifetime
    if resolved_client and resolver is not None:
        client_lifetime = await resolver(resolved_client)
        if client_lifetime is not None and client_lifetime > 0:
            lifetime = client_lifetime
    return lifetime


async def _client_for_flow(client_id: str, reader: ClientReader | None) -> Client | None:
    """Client du flow désigné par ``client_id`` (``None`` si inconnu/non injecté)."""
    if reader is None or not client_id:
        return None
    return await reader.find_by_id(client_id)


async def _external_provider_buttons(
    providers: IdentityProviderRepository | None,
    client: Client | None = None,
) -> list[dict[str, object]]:
    """Boutons des providers externes actifs pour la page de login (issue #391).

    Lus à chaque requête dans le store : un provider ajouté/désactivé par
    l'administration apparaît/disparaît immédiatement, sans redémarrage.
    Sans repository injecté (tests historiques), aucun bouton. Quand un
    client du flow est résolu, seuls les providers qu'il autorise
    (``Client.allows_external_provider``) sont proposés.
    """
    if providers is None:
        return []
    rows = await providers.find_all()
    enabled = sorted(
        (
            provider
            for provider in rows
            if provider.enabled
            and (client is None or client.allows_external_provider(provider.name))
        ),
        key=lambda p: p.name,
    )
    return [
        {
            "name": provider.name,
            "label": provider.button_label or provider.name,
            "icon": safe_fragment(provider.button_icon),
        }
        for provider in enabled
    ]


async def _local_login_disabled(client_id: str, next_url: str, reader: ClientReader | None) -> bool:
    """Indique si le client du flow interdit le login local (issue #391)."""
    client = await _client_for_flow(client_id or _client_id_from_next(next_url), reader)
    return client is not None and not client.local_login_enabled


def _direct_provider_redirect(
    client: Client | None, buttons: list[dict[str, object]], next_url: str
) -> RedirectResponse | None:
    """Redirection directe vers l'unique provider autorisé (login local désactivé)."""
    if client is None or client.local_login_enabled or len(buttons) != 1:
        return None
    only = buttons[0]
    return RedirectResponse(
        f"/auth/external/{only['name']}/login?next={quote(next_url, safe='')}",
        status_code=302,
    )


async def _render_login_page(
    rendered: Renderer,
    identity_providers: IdentityProviderRepository | None,
    client_reader: ClientReader | None,
    next_url: str,
    error: str,
) -> str | RedirectResponse:
    """Affiche le formulaire de connexion filtré par client (issue #391)."""
    next_url = _safe_next(next_url)
    client_id = _client_id_from_next(next_url)
    client = await _client_for_flow(client_id, client_reader)
    buttons = await _external_provider_buttons(identity_providers, client)
    local_enabled = client.local_login_enabled if client is not None else True
    direct = _direct_provider_redirect(client, buttons, next_url)
    if direct is not None:
        return direct
    hidden = (
        f'<input type="hidden" name="client_id" value="{html.escape(client_id)}">'
        if client_id
        else ""
    )
    return rendered.render(
        "login.html",
        {
            "title_label": "connexion",
            "error": _error_block(error),
            "next": safe_fragment(html.escape(next_url, quote=True)),
            "next_url": next_url,
            "client_hidden": safe_fragment(hidden),
            "external_providers": buttons,
            "local_login_enabled": local_enabled,
        },
    )


async def _submit_login(
    *,
    username: str,
    password: str,
    next_url: str,
    client_id: str,
    client_key: str,
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None,
    client_reader: ClientReader | None,
) -> RedirectResponse:
    """Authentifie, pose le cookie de session puis redirige vers ``next``."""
    next_url = _safe_next(next_url)
    if await _local_login_disabled(client_id, next_url, client_reader):
        return _login_error_redirect(next_url, "Connexion locale désactivée pour ce client")
    throttle_key = f"{client_key}|{username.strip().lower()}"
    if await _login_throttle.locked(throttle_key):
        return _login_error_redirect(
            next_url, "trop de tentatives : connexion temporairement bloquée"
        )
    credentials = OAuth2PasswordRequestForm(username=username, password=password)
    async with _user_db() as user_db:
        user = await UserManager(user_db).authenticate(credentials)
        if user is None or not user.is_active:
            if await _login_throttle.record_failure(throttle_key):
                return _login_error_redirect(
                    next_url, "trop de tentatives : connexion temporairement bloquée"
                )
            return _login_error_redirect(next_url, "identifiants invalides")
        await _login_throttle.reset(throttle_key)
        lifetime = await _resolve_cookie_lifetime(
            client_id, next_url, resolve_session_lifetime, _cookie_lifetime_seconds
        )
        strategy = _session_strategy(lifetime_seconds=lifetime)
        token = await strategy.write_token(
            user,
            sid=uuid.uuid4().hex,
            reauth=reauth_context(next_url),
            acr=URN_LOA1,
            amr=("pwd",),
        )
        login_response = await _SessionCookieTransport(cookie_max_age=lifetime).get_login_response(
            token
        )
        redirect = RedirectResponse(next_url or "/", status_code=302)
        cookie = login_response.headers.get("set-cookie")
        if cookie:
            redirect.headers["set-cookie"] = cookie
        return redirect


def login_router(
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None = None,
    *,
    renderer: Renderer | None = None,
    identity_providers: IdentityProviderRepository | None = None,
    client_reader: ClientReader | None = None,
) -> APIRouter:
    """Construit le routeur ``/login`` (formulaire HTML de démonstration).

    ``resolve_session_lifetime`` permet d'appliquer une durée de session
    cookie par client (ex. ``session_lifetime_seconds`` du client) : le
    ``client_id`` du flow est transmis dans le champ caché (lorsqu'il est
    présent dans l'URL de retour) et reconduit par le formulaire.
    ``renderer`` rend la page via le gabarit ``login.html`` (marque blanche
    et gabarits versionnés) ; défaut : ``default_renderer()``.
    ``identity_providers`` (issue #391), quand il est fourni, alimente les
    boutons de connexion externe des providers actifs — lus à chaque
    requête, donc visibles immédiatement après un ajout administratif.
    ``client_reader``, quand il est fourni, filtre ces boutons par client
    du flow (``Client.external_providers``) et masque le formulaire local
    si ``Client.local_login_enabled`` est faux ; login local désactivé +
    un seul provider autorisé -> redirection directe vers ce provider.
    """
    router = APIRouter(tags=["identity"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get("/login", response_class=HTMLResponse, response_model=None)
    async def login_page(
        next_url: Annotated[str, Query(alias="next")] = "/",
        error: Annotated[str, Query()] = "",
    ) -> str | RedirectResponse:
        """Affiche le formulaire de connexion (client_id du flow en champ caché).

        ``next`` est assaini (anti open-redirect, issue #343) avant d'être
        réfléchi dans le champ caché et le lien d'annulation. Filtrage par
        client (issue #391) : boutons limités aux providers autorisés du
        client du flow, formulaire local masqué si désactivé — et, login
        local désactivé avec un seul provider autorisé, redirection directe
        vers le départ de ce provider (pas de page de login affichée).
        """
        return await _render_login_page(
            rendered, identity_providers, client_reader, next_url, error
        )

    @router.post("/login")
    async def login(
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        next_url: Annotated[str, Form(alias="next")] = "/",
        client_id: Annotated[str, Form()] = "",
        client_key: Annotated[str, Depends(_login_client_key)] = "",
    ) -> RedirectResponse:
        """Authentifie, pose le cookie de session puis redirige vers ``next``.

        La durée du cookie est celle du client du flow si elle est
        configurée (sinon la durée serveur par défaut). ``next`` est
        assaini (anti open-redirect) et la tentative est soumise au
        throttle : après ``max_attempts`` échecs consécutifs la clé
        (adresse + identifiant) est verrouillée temporairement et le
        formulaire est renvoyé avec un message explicite (issue #343).
        """
        return await _submit_login(
            username=username,
            password=password,
            next_url=next_url,
            client_id=client_id,
            client_key=client_key,
            resolve_session_lifetime=resolve_session_lifetime,
            client_reader=client_reader,
        )

    return router


def _register_marker_url(next_url: str, value: str) -> str:
    """Ajoute le marqueur ``register=<value>`` à l'URL de retour d'un flow ``prompt=create``.

    Ce marqueur (paramètre OP, ignoré comme inconnu par la validation de la
    demande) fait émettre à ``/authorize`` l'``access_denied`` final dans le
    transport résolu (query/fragment/JARM/form_post) : ``cancelled`` pour
    l'annulation utilisateur — seul marqueur émis par la page depuis
    l'erreur inline des créations refusées ; ``refused`` reste honoré par
    ``/authorize`` (compatibilité, émissions défensives éventuelles).
    """
    separator = "&" if "?" in next_url else "?"
    return f"{next_url}{separator}register={value}"


def _error_block(error: str) -> Markup:
    """Rend le bloc d'erreur inline du formulaire (lignes HTML échappées)."""
    if not error:
        return safe_fragment("")
    lines = "<br>".join(html.escape(line) for line in error.splitlines() if line)
    return safe_fragment(f'<p class="error">{lines}</p>')


def _signup_error_redirect(next_url: str, violations: Sequence[str]) -> RedirectResponse:
    """Renvoie sur ``/signup`` avec le détail des violations en query (``error``).

    L'erreur est ré-affichée en clair sur le formulaire : l'utilisateur
    corrige et retente ; ``access_denied`` redirigeable reste réservé à
    l'annulation explicite (lien « Refuser l'inscription »).
    """
    details = quote("\n".join(violations))
    return RedirectResponse(
        f"/signup?next={quote(next_url, safe='')}&error={details}",
        status_code=302,
    )


async def _resolve_signup_policy(
    client_id: str,
    resolver: Callable[[str], Awaitable[PasswordPolicy]] | None,
    default_policy: PasswordPolicy,
) -> PasswordPolicy:
    """Politique de mots de passe du client du flow, sinon la politique défaut."""
    if client_id and resolver is not None:
        return await resolver(client_id)
    return default_policy


def signup_router(
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None = None,
    *,
    resolve_password_policy: Callable[[str], Awaitable[PasswordPolicy]] | None = None,
    default_password_policy: PasswordPolicy = _DEFAULT_PASSWORD_POLICY,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur ``/signup`` (formulaire d'inscription HTML).

    Page de création de compte exigée par ``prompt=create`` (Initiating User
    Registration via OpenID Connect 1.0) : ``GET /signup?next=<url
    d'autorisation>`` rend le formulaire (exigences de la politique du
    client du flow affichées sous le champ), ``POST /signup`` crée le compte
    (UserManager : email unique + ``PasswordPolicy``), ouvre une session
    **fraîche** (cookie ``sid`` + empreinte ``reauth`` de l'URL de retour —
    la création fonde l'authentification et satisfait aussi
    ``prompt=create login``, spec §2) puis redirige vers ``next``.

    Création refusée (politique de mots de passe, email déjà inscrit ou
    malformé) : retour sur le formulaire avec le détail en clair (erreur
    inline, correction et nouvelle tentative) ; seul le lien d'annulation
    (``register=cancelled``) conduit à ``access_denied`` redirigeable au
    client (spec §3, CA de l'issue #166). ``resolve_password_policy``
    résout la surcharge éventuelle du client du flow (``password_policy``
    de ``clients_seed``) ; sans client ou sans surcharge,
    ``default_password_policy`` (politique serveur) s'applique.
    ``resolve_session_lifetime`` s'applique comme sur ``/login`` (durée de
    session cookie par client du flow). ``renderer`` rend la page via le
    gabarit ``signup.html`` (marque blanche et gabarits versionnés) ;
    défaut : ``default_renderer()``.
    """
    router = APIRouter(tags=["identity"])
    rendered = renderer if renderer is not None else default_renderer()

    @router.get("/signup", response_class=HTMLResponse)
    async def signup_page(
        next_url: Annotated[str, Query(alias="next")] = "/",
        error: Annotated[str, Query()] = "",
    ) -> str:
        """Affiche le formulaire d'inscription (annulation = ``register=cancelled``).

        ``next`` est assaini (anti open-redirect, issue #343) avant d'être
        réfléchi dans le champ caché et le lien d'annulation.
        """
        next_url = _safe_next(next_url)
        client_id = _client_id_from_next(next_url)
        hidden = (
            f'<input type="hidden" name="client_id" value="{html.escape(client_id)}">'
            if client_id
            else ""
        )
        policy = await _resolve_signup_policy(
            client_id, resolve_password_policy, default_password_policy
        )
        return rendered.render(
            "signup.html",
            {
                "title_label": "inscription",
                "error": _error_block(error),
                "next": safe_fragment(html.escape(next_url, quote=True)),
                "client_hidden": safe_fragment(hidden),
                "min_length": policy.min_length,
                "max_length": policy.max_length,
                "requirements": policy.describe(),
                "cancel_url": safe_fragment(
                    html.escape(_register_marker_url(next_url, "cancelled"), quote=True)
                ),
            },
        )

    @router.post("/signup")
    async def signup(
        email: Annotated[str, Form()],
        password: Annotated[str, Form()],
        next_url: Annotated[str, Form(alias="next")] = "/",
        client_id: Annotated[str, Form()] = "",
    ) -> RedirectResponse:
        """Crée le compte, ouvre une session puis redirige vers ``next``.

        La durée du cookie de session est celle du client du flow si elle est
        configurée (sinon la durée serveur par défaut), comme ``/login``.
        Mot de passe contraire à la politique, email déjà inscrit ou
        malformé : retour sur le formulaire avec le détail (erreur inline).
        ``next`` est assaini comme sur ``/login`` (anti open-redirect).
        """
        next_url = _safe_next(next_url)
        policy = await _resolve_signup_policy(
            client_id or _client_id_from_next(next_url),
            resolve_password_policy,
            default_password_policy,
        )
        violations = policy.validate(password, email)
        if violations:
            return _signup_error_redirect(next_url, violations)
        try:
            async with _user_db() as user_db:
                user = await UserManager(user_db).create(
                    BaseUserCreate(email=email, password=password)
                )
        except exceptions.UserAlreadyExists:
            return _signup_error_redirect(next_url, ("cette adresse email est déjà inscrite",))
        except exceptions.InvalidPasswordException:
            return _signup_error_redirect(next_url, ("mot de passe refusé par le serveur",))
        except ValidationError:
            return _signup_error_redirect(next_url, ("adresse email invalide",))

        lifetime = await _resolve_cookie_lifetime(
            client_id, next_url, resolve_session_lifetime, _cookie_lifetime_seconds
        )

        strategy = _session_strategy(lifetime_seconds=lifetime)
        token = await strategy.write_token(
            user,
            sid=uuid.uuid4().hex,
            reauth=reauth_context(next_url),
            acr=URN_LOA1,
            amr=("pwd",),
        )
        transport = _SessionCookieTransport(cookie_max_age=lifetime)
        login_response = await transport.get_login_response(token)
        redirect = RedirectResponse(next_url or "/", status_code=302)
        cookie = login_response.headers.get("set-cookie")
        if cookie:
            redirect.headers["set-cookie"] = cookie
        return redirect

    return router


# ── authentification forte (MFA, issue #286) ─────────────────────────────────

# Message d'erreur inline quand un code soumis est refusé (TOTP ou secours) :
# littéral unique partagé par enrollment, vérification et régénération.
_MFA_INVALID_CODE = "code invalide"


def _mfa_cancel_url(next_url: str) -> str:
    """Lien d'annulation : retour à ``next`` avec le marqueur ``mfa=cancelled``.

    Marqueur OP ignoré comme inconnu par la validation de la demande
    (motif ``register=`` du ``prompt=create``) : ``/authorize`` en fera
    le commentaire d'annulation au transport résolu (étape step-up,
    issue #373).
    """
    separator = "&" if "?" in next_url else "?"
    return f"{next_url}{separator}mfa=cancelled"


def _mfa_login_redirect(next_url: str) -> RedirectResponse:
    """Conduit au formulaire de connexion avec retour ``/mfa`` reconduit.

    ``next`` de la page MFA est ré-encodé dans le ``next`` de ``/login``
    pour survivre à l'aller-retour (jamais de page MFA hors session).
    """
    target = f"/mfa?next={quote(next_url, safe='')}"
    return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=302)


def _mfa_error_redirect(next_url: str, message: str) -> RedirectResponse:
    """Retour sur ``/mfa`` avec un message (erreur inline, motif ``/login``)."""
    return RedirectResponse(
        f"/mfa?next={quote(next_url, safe='')}&error={quote(message)}",
        status_code=302,
    )


def _mfa_issuer_label(issuer: str) -> str:
    """Libellé ``issuer`` de l'URI otpauth (hôte de l'issuer, sinon la valeur brute)."""
    return urlsplit(issuer).netloc or issuer


def _mfa_qr_data_uri(uri: str) -> str:
    """Rend le QR code de l'URI otpauth en data URI SVG (import paresseux).

    ``qrcode`` n'est chargé que lors d'un affichage d'enrollment — le
    démarrage du serveur reste indépendant de la bibliothèque (et le SVG
    évite la dépendance ``pillow``).
    """
    import qrcode  # type: ignore[import-untyped]
    from qrcode.image.svg import SvgPathImage  # type: ignore[import-untyped]

    qr_code = qrcode.QRCode(image_factory=SvgPathImage)
    qr_code.add_data(uri)
    qr_code.make(fit=True)
    svg = qr_code.make_image().to_string()
    return "data:image/svg+xml;base64," + base64.b64encode(svg).decode("ascii")


def _mfa_codes_response(
    codes: Sequence[str], next_url: str, *, renderer: Renderer | None = None
) -> HTMLResponse:
    """Page unique des codes de secours (affichée une seule fois, sans cache)."""
    rendered = renderer if renderer is not None else default_renderer()
    response = HTMLResponse(
        rendered.render(
            "mfa_codes.html",
            {
                "title_label": "codes de secours",
                "codes": "\n".join(codes),
                "continue_url": safe_fragment(html.escape(next_url or "/", quote=True)),
            },
        )
    )
    response.headers["cache-control"] = "no-store"
    return response


def _consume_mfa_code(credential: MfaCredential, secret: str, code: str) -> bool:
    """Tente la consommation d'un code saisi sur ``credential`` (muté en place).

    TOTP d'abord (le pas consommé interdit tout rejeu, ``last_totp_step``),
    code de secours ensuite (l'empreinte correspondante est retirée). Le
    credential n'est persisté qu'après succès par l'appelant.
    """
    step = verify_totp(secret, code, last_step=credential.last_totp_step)
    if step is not None:
        credential.last_totp_step = step
        return True
    matched = match_backup_code(code, credential.backup_code_hashes)
    if matched is None:
        return False
    credential.backup_code_hashes = tuple(
        item for item in credential.backup_code_hashes if item != matched
    )
    return True


class _MfaFlow:
    """Logique des pages ``/mfa`` : enrollment, vérification, codes (issue #286).

    Extrait du routeur pour que chaque méthode reste sous le seuil de
    complexité cognitive (règle S3776 du dépôt) et se teste hors FastAPI.
    """

    def __init__(
        self,
        mfa_repository: MfaRepository,
        secret_cipher: SecretCipher,
        *,
        factors: Sequence[str],
        issuer_label: str,
        renderer: Renderer | None = None,
    ) -> None:
        """Réunit le store MFA, le chiffreur de secrets et la politique de facteurs."""
        self._mfa_repository = mfa_repository
        self._secret_cipher = secret_cipher
        self._factors = tuple(factors)
        self._issuer_label = issuer_label
        self._rendered = renderer if renderer is not None else default_renderer()

    async def render(self, *, user_id: str, email: str, next_url: str, error: str) -> HTMLResponse:
        """Rend la page adaptée : vérification, enrollment ou indisponibilité."""
        credential = await self._mfa_repository.get(user_id)
        if credential is not None and credential.activated:
            return HTMLResponse(
                self._rendered.render(
                    "mfa_verify.html",
                    {
                        "title_label": "vérification",
                        "error": _error_block(error),
                        "next": safe_fragment(html.escape(next_url, quote=True)),
                        "remaining": len(credential.backup_code_hashes),
                        "cancel_url": safe_fragment(
                            html.escape(_mfa_cancel_url(next_url), quote=True)
                        ),
                    },
                )
            )
        if "totp" not in self._factors:
            return HTMLResponse(
                self._rendered.render(
                    "mfa_unavailable.html",
                    {
                        "title_label": "authentification forte indisponible",
                        "cancel_url": safe_fragment(
                            html.escape(_mfa_cancel_url(next_url), quote=True)
                        ),
                    },
                )
            )
        return await self._render_enrollment(
            credential, user_id=user_id, email=email, next_url=next_url, error=error
        )

    async def submit(
        self, *, action: str, user_id: str, code: str, next_url: str, throttle_key: str
    ) -> tuple[HTMLResponse | RedirectResponse, bool]:
        """Exécute l'action POST ``enroll`` / ``verify`` / ``regenerate``.

        Toute action manipulant un code passe d'abord par le verrou du
        throttle (anti force brute sur les 6 chiffres) ; les échecs
        incrémentent le compteur, les succès le remettent à zéro.

        Le second élément du couple vaut ``True`` quand un code a été
        **validé** dans cet appel (enrollment confirmé, vérification ou
        régénération) : le routeur réécrit alors la session au niveau
        ``loa2`` (step-up, issue #373).
        """
        if action not in ("enroll", "verify", "regenerate"):
            return _mfa_error_redirect(next_url, "action inconnue"), False
        if await _login_throttle.locked(throttle_key):
            return (
                _mfa_error_redirect(
                    next_url, "trop de tentatives : vérification temporairement bloquée"
                ),
                False,
            )
        if action == "enroll":
            return await self._enroll(user_id, code, next_url, throttle_key)
        if action == "verify":
            return await self._verify(user_id, code, next_url, throttle_key)
        return await self._regenerate(user_id, code, next_url, throttle_key)

    async def _render_enrollment(
        self,
        credential: MfaCredential | None,
        *,
        user_id: str,
        email: str,
        next_url: str,
        error: str,
    ) -> HTMLResponse:
        """Affiche le QR otpauth : secret en attente créé (ou réutilisé) au besoin."""
        if credential is None:
            credential = MfaCredential(user_id=user_id)
        if not credential.pending_secret_ciphertext:
            credential.pending_secret_ciphertext = await self._secret_cipher.encrypt(
                generate_totp_secret()
            )
            await self._mfa_repository.save(credential)
        pending = await self._secret_cipher.decrypt(credential.pending_secret_ciphertext)
        uri = build_otpauth_uri(pending, account=email, issuer=self._issuer_label)
        return HTMLResponse(
            self._rendered.render(
                "mfa_enroll.html",
                {
                    "title_label": "authentification forte",
                    "error": _error_block(error),
                    "next": safe_fragment(html.escape(next_url, quote=True)),
                    "qr": _mfa_qr_data_uri(uri),
                    "secret": pending,
                    "cancel_url": safe_fragment(html.escape(_mfa_cancel_url(next_url), quote=True)),
                },
            )
        )

    async def _enroll(
        self, user_id: str, code: str, next_url: str, throttle_key: str
    ) -> tuple[HTMLResponse | RedirectResponse, bool]:
        """Confirme l'enrollment (premier code TOTP) puis émet les codes de secours."""
        credential = await self._mfa_repository.get(user_id)
        if credential is None or not credential.pending_secret_ciphertext:
            return _mfa_error_redirect(next_url, "enrollment non démarré"), False
        if credential.activated:
            # Rejeu du formulaire après confirmation : retour à la vérification.
            return (
                RedirectResponse(f"/mfa?next={quote(next_url, safe='')}", status_code=302),
                False,
            )
        pending = await self._secret_cipher.decrypt(credential.pending_secret_ciphertext)
        step = verify_totp(pending, code, last_step=credential.last_totp_step)
        if step is None:
            failure = await self._code_failure(next_url, throttle_key, _MFA_INVALID_CODE)
            return failure, False
        # L'enrollment ne consomme pas le pas : la confirmation prouve la
        # maîtrise du secret ; l'anti-rejeu s'établit à la première
        # vérification (une même valeur reste utilisable de bout en bout).
        credential.totp_secret_ciphertext = credential.pending_secret_ciphertext
        credential.pending_secret_ciphertext = ""
        codes = generate_backup_codes()
        credential.backup_code_hashes = tuple(hash_backup_code(item) for item in codes)
        await self._mfa_repository.save(credential)
        return _mfa_codes_response(codes, next_url, renderer=self._rendered), True

    async def _verify(
        self, user_id: str, code: str, next_url: str, throttle_key: str
    ) -> tuple[RedirectResponse, bool]:
        """Vérifie un code (TOTP ou secours) : succès = retour à ``next``."""
        credential = await self._mfa_repository.get(user_id)
        if credential is None or not credential.activated:
            return (
                _mfa_error_redirect(next_url, "authentification forte non configurée"),
                False,
            )
        secret = await self._secret_cipher.decrypt(credential.totp_secret_ciphertext)
        if not _consume_mfa_code(credential, secret, code):
            failure = await self._code_failure(next_url, throttle_key, _MFA_INVALID_CODE)
            return failure, False
        await self._mfa_repository.save(credential)
        await _login_throttle.reset(throttle_key)
        return RedirectResponse(next_url or "/", status_code=302), True

    async def _regenerate(
        self, user_id: str, code: str, next_url: str, throttle_key: str
    ) -> tuple[HTMLResponse | RedirectResponse, bool]:
        """Remplace les codes de secours après preuve d'un code valide (TOTP/secours)."""
        credential = await self._mfa_repository.get(user_id)
        if credential is None or not credential.activated:
            return (
                _mfa_error_redirect(next_url, "authentification forte non configurée"),
                False,
            )
        secret = await self._secret_cipher.decrypt(credential.totp_secret_ciphertext)
        if not _consume_mfa_code(credential, secret, code):
            failure = await self._code_failure(next_url, throttle_key, _MFA_INVALID_CODE)
            return failure, False
        codes = generate_backup_codes()
        credential.backup_code_hashes = tuple(hash_backup_code(item) for item in codes)
        await self._mfa_repository.save(credential)
        await _login_throttle.reset(throttle_key)
        return _mfa_codes_response(codes, next_url, renderer=self._rendered), True

    async def _code_failure(
        self, next_url: str, throttle_key: str, message: str
    ) -> RedirectResponse:
        """Enregistre l'échec au throttle (anti force brute) et renvoie l'erreur inline."""
        if await _login_throttle.record_failure(throttle_key):
            return _mfa_error_redirect(
                next_url, "trop de tentatives : vérification temporairement bloquée"
            )
        return _mfa_error_redirect(next_url, message)


async def _upgrade_mfa_session(
    request: Request,
    response: Response,
    user: User,
    next_url: str,
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None,
) -> None:
    """Réécrit le cookie de session au niveau ``loa2`` après preuve d'un code.

    La preuve MFA élève le niveau de session (step-up, issue #373) : le
    jeton est resigné avec ``acr=urn:openid:eap:loa2`` et ``amr`` enrichi
    (``otp``), en conservant ``sid`` et l'empreinte ``reauth`` — sinon
    ``prompt=login`` bouclerait après l'étape. ``iat`` est rafraîchi : la
    preuve MFA est postérieure à la connexion et ``auth_time`` reflète la
    dernière authentification. La durée du cookie suit la même règle que
    ``/login`` (client du ``next``, sinon défaut serveur).
    """
    lifetime = await _resolve_cookie_lifetime(
        _client_id_from_next(next_url),
        next_url,
        resolve_session_lifetime,
        _cookie_lifetime_seconds,
    )
    strategy = _session_strategy(lifetime_seconds=lifetime)
    token = await strategy.write_token(
        user,
        sid=await session_sid(request),
        reauth=await session_reauth(request),
        acr=URN_LOA2,
        amr=("pwd", "otp"),
    )
    login_response = await _SessionCookieTransport(cookie_max_age=lifetime).get_login_response(
        token
    )
    cookie = login_response.headers.get("set-cookie")
    if cookie:
        response.headers["set-cookie"] = cookie


def mfa_router(
    mfa_repository: MfaRepository,
    *,
    secret_cipher: SecretCipher,
    factors: Sequence[str],
    issuer: str,
    resolve_session_lifetime: Callable[[str], Awaitable[int | None]] | None = None,
    renderer: Renderer | None = None,
) -> APIRouter:
    """Construit le routeur ``/mfa`` (authentification forte, issue #286).

    ``GET /mfa`` affiche l'enrollment (QR otpauth + confirmation par le
    premier code) au premier passage, la page de vérification une fois le
    facteur actif, ou l'indisponibilité si ``factors`` n'admet aucun
    mécanisme. ``POST /mfa`` exécute ``enroll`` / ``verify`` /
    ``regenerate`` (throttle anti force brute sur les codes) ; le lien
    d'annulation part avec le marqueur ``mfa=cancelled``. Sans session,
    tout renvoie par ``/login`` avec ``next`` reconduit. Une action
    validant un code réécrit la session au niveau ``loa2`` (step-up,
    issue #373), ``resolve_session_lifetime`` appliquant la durée de
    cookie du client du ``next`` (motif ``login_router``). ``renderer``
    rend les pages via les gabarits (marque blanche, issue #368) ; défaut :
    ``default_renderer()``.

    Montée par la composition root seulement si ``Settings.mfa_enabled``
    (motif ``federation_enabled``) ; ``issuer`` fournit le libellé de
    l'URI otpauth (hôte de l'issuer).
    """
    router = APIRouter(tags=["identity"])
    flow = _MfaFlow(
        mfa_repository,
        secret_cipher,
        factors=factors,
        issuer_label=_mfa_issuer_label(issuer),
        renderer=renderer,
    )

    @router.get("/mfa", response_class=HTMLResponse)
    async def mfa_page(
        user: CurrentUserOptional,
        next_url: Annotated[str, Query(alias="next")] = "/",
        error: Annotated[str, Query()] = "",
    ) -> Response:
        """Affiche la page MFA adaptée (sans session : retour par ``/login``)."""
        next_url = _safe_next(next_url)
        if user is None:
            return _mfa_login_redirect(next_url)
        return await flow.render(
            user_id=str(user.id), email=user.email, next_url=next_url, error=error
        )

    @router.post("/mfa")
    async def mfa_submit(
        request: Request,
        user: CurrentUserOptional,
        action: Annotated[str, Form()],
        code: Annotated[str, Form()] = "",
        next_url: Annotated[str, Form(alias="next")] = "/",
    ) -> Response:
        """Exécute l'action demandée (sans session : retour par ``/login``)."""
        next_url = _safe_next(next_url)
        if user is None:
            return _mfa_login_redirect(next_url)
        throttle_key = f"{_login_client_key(request)}|mfa:{user.id}"
        response, proven = await flow.submit(
            action=action,
            user_id=str(user.id),
            code=code,
            next_url=next_url,
            throttle_key=throttle_key,
        )
        if proven:
            await _upgrade_mfa_session(request, response, user, next_url, resolve_session_lifetime)
        return response

    return router
