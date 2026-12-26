"""Cas d'utilisation : administration des comptes utilisateurs (issue #385).

Liste paginée, lecture, mise à jour (email, rôles, activation, mot de
passe), suppression avec cascade, réinitialisation de mot de passe,
révocation d'enrollment MFA, gestion des consentements (liste filtrable
par ``client_id``) et révocation des sessions à la désactivation, depuis
le serveur d'administration à l'exécution. Les comptes de connexion sont
accessibles via le port ``AccountRepository`` (fastapi-users), les
rôles via le profil ``UserClaims`` — les deux sont reliés par le
``subject`` (UUID du compte).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from puridentityserver.application.pagination import DEFAULT_PAGE_SIZE
from puridentityserver.domain.account import (
    Account,
    AccountNotFoundError,
    EmailAlreadyUsedError,
    InvalidAccountEmailError,
    InvalidAccountPasswordError,
)
from puridentityserver.domain.authorization import Consent
from puridentityserver.domain.revocation import RevokedSubject
from puridentityserver.domain.userinfo import UserClaims
from puridentityserver.interfaces.repositories.account_repository import AccountRepository
from puridentityserver.interfaces.repositories.consent_repository import ConsentRepository
from puridentityserver.interfaces.repositories.mfa_repository import MfaRepository
from puridentityserver.interfaces.repositories.refresh_token_repository import (
    RefreshTokenRepository,
)
from puridentityserver.interfaces.repositories.revoked_token_repository import (
    RevokedTokenRepository,
)
from puridentityserver.interfaces.repositories.user_repository import UserRepository

#: Champs acceptés par ``PUT /users/{subject}``.
_PATCH_FIELDS = frozenset({"email", "is_active", "password", "roles"})


@dataclass(frozen=True, slots=True)
class UserAccount:
    """Compte administré retourné par les routes ``/users`` (issues #385, #423).

    ``claims`` est le profil OIDC complet tel que stocké (``UserClaims``),
    en lecture seule : il contient notamment ``address`` quand il est
    renseigné, et ``roles`` (aussi projeté en champ dédié ci-dessus).
    """

    subject: str
    email: str
    is_active: bool
    is_verified: bool
    roles: tuple[str, ...]
    mfa_enabled: bool
    claims: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UserPage:
    """Page de comptes retournée par la liste paginée."""

    items: list[UserAccount]
    total: int
    offset: int
    limit: int


@dataclass(frozen=True, slots=True)
class ConsentEntry:
    """Consentement listé par ``GET /users/{subject}/consents``."""

    client_id: str
    scopes: tuple[str, ...]
    granted_at: datetime


@dataclass(frozen=True, slots=True)
class UserPatch:
    """Champs modifiables par ``PUT /users/{subject}`` (``None`` = inchangé)."""

    email: str | None = None
    is_active: bool | None = None
    password: str | None = None
    roles: list[str] | None = None


@dataclass(frozen=True, slots=True)
class UserAdminError:
    """Rejet d'une opération d'administration, traduit en HTTP par la route."""

    error: str
    error_description: str
    status_code: int


#: Alias de typage : ``list`` est masqué par la méthode ``UserAdminUseCase.list``.
_ConsentEntryList = list[ConsentEntry]
_RolesList = list[str]


def unknown_user_error(subject: str) -> UserAdminError:
    """Rejet « utilisateur inconnu » (404)."""
    return UserAdminError("unknown_user", f"Utilisateur inconnu : {subject}", 404)


def invalid_request_error(description: str) -> UserAdminError:
    """Rejet de corps ou de champ invalide (400)."""
    return UserAdminError("invalid_request", description, 400)


def parse_patch(payload: object) -> UserPatch | UserAdminError:
    """Valide le corps JSON d'un ``PUT /users/{subject}``.

    Seuls ``email``, ``is_active``, ``password`` et ``roles`` sont
    acceptés (typage strict : un champ mal typé ou inconnu est refusé
    plutôt qu'ignoré silencieusement).
    """
    if not isinstance(payload, dict):
        return invalid_request_error("Objet JSON attendu")
    for name in sorted(set(payload) - _PATCH_FIELDS):
        return invalid_request_error(f"Champ inconnu : {name}")
    email = _string_field(payload, "email")
    if isinstance(email, UserAdminError):
        return email
    is_active = payload.get("is_active")
    if is_active is not None and not isinstance(is_active, bool):
        return invalid_request_error("is_active doit être un booléen")
    password = _string_field(payload, "password")
    if isinstance(password, UserAdminError):
        return password
    roles = payload.get("roles")
    if roles is not None and not (
        isinstance(roles, list) and all(isinstance(role, str) for role in roles)
    ):
        return invalid_request_error("roles doit être une liste de chaînes")
    return UserPatch(email=email, is_active=is_active, password=password, roles=roles)


def _string_field(payload: dict[str, object], name: str) -> str | UserAdminError | None:
    """Lit un champ chaîne optionnel non vide, ou retourne son rejet."""
    raw = payload.get(name)
    if raw is None:
        return None
    if isinstance(raw, str) and raw:
        return raw
    return invalid_request_error(f"{name} doit être une chaîne non vide")


def _roles_of(profile: UserClaims | None) -> tuple[str, ...]:
    """Extrait les rôles du profil (``claims["roles"]``), tuple vide si absent."""
    if profile is None:
        return ()
    roles = profile.claims.get("roles")
    if not isinstance(roles, (list, tuple)):
        return ()
    return tuple(str(role) for role in roles)


class UserAdminUseCase:
    """Administre les comptes et leurs dépendances à l'exécution.

    Les stores (comptes, profils, consentements, MFA, refresh tokens)
    sont la source de vérité : une modification est immédiatement
    visible du protocole (déploiement ``full`` ou magasin partagé),
    sans redémarrage.
    """

    def __init__(
        self,
        accounts: AccountRepository,
        profiles: UserRepository,
        consents: ConsentRepository,
        mfa: MfaRepository | None,
        refresh: RefreshTokenRepository,
        revoked: RevokedTokenRepository,
        revocation_window: timedelta,
    ) -> None:
        """Injection des ports : comptes, profils, consentements, MFA, jetons.

        ``mfa`` est ``None`` quand la fonction MFA est désactivée
        (``Settings.mfa_enabled``) : les comptes sont alors toujours
        listés avec ``mfa_enabled = False`` et la révocation est refusée.

        ``revoked`` + ``revocation_window`` couvrent le critère « un
        compte désactivé ne peut plus s'authentifier (login ni token) »
        (issue #385) : la désactivation ou la suppression révoque le
        sujet dans le denylist pour ``revocation_window`` (fenêtre
        ``access_token_ttl_seconds``, pattern SSF issue #327) et purge
        ses refresh tokens.
        """
        self._accounts = accounts
        self._profiles = profiles
        self._consents = consents
        self._mfa = mfa
        self._refresh = refresh
        self._revoked = revoked
        self._revocation_window = revocation_window

    async def list(self, offset: int = 0, limit: int = DEFAULT_PAGE_SIZE) -> UserPage:
        """Retourne une page de comptes, triés par email puis ``subject``.

        Le tri stable rend les bornes de page déterministes d'une requête
        à l'autre ; ``total`` est le nombre total de comptes (hors page).
        """
        accounts = await self._accounts.list()
        described = [await self._describe(account) for account in accounts]
        ordered = sorted(described, key=lambda account: (account.email.lower(), account.subject))
        page = ordered[offset : offset + limit]
        return UserPage(items=page, total=len(ordered), offset=offset, limit=limit)

    async def read(self, subject: str) -> UserAccount | UserAdminError:
        """Relit un compte (404 si inconnu ou ``subject`` non UUID)."""
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        return await self._describe(account)

    async def update(self, subject: str, payload: object) -> UserAccount | UserAdminError:
        """Met à jour email / statut / mot de passe / rôles d'un compte.

        Un changement d'email réinitialise ``is_verified`` (sémantique
        fastapi-users) ; les rôles sont écrits dans le profil ``UserClaims``
        lu par l'authorizer d'administration. Désactiver un compte actif
        révoque en plus ses sessions : denylist du sujet et purge de ses
        refresh tokens (« login ni token », issue #385).
        """
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        patch = parse_patch(payload)
        if isinstance(patch, UserAdminError):
            return patch
        updated = await self._apply(account, patch)
        if isinstance(updated, UserAdminError):
            return updated
        if patch.is_active is False and account.is_active:
            await self._revoke_sessions(subject)
        if patch.roles is not None:
            await self._save_roles(subject, patch.roles)
        return await self._describe(updated)

    async def delete(self, subject: str) -> UserAdminError | None:
        """Supprime un compte et tout ce qui s'y rattache (404 si inconnu).

        Cascade : profil, consentements et enrollment MFA sont retirés
        avant le compte lui-même — une panne intermédiaire laisse un
        compte orphelin (relisible), jamais l'inverse. Les refresh
        tokens sont purgés et le sujet révoqué au denylist, ses access
        tokens déjà émis mourant avec la fenêtre de révocation.
        """
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        await self._profiles.delete(subject)
        await self._consents.delete_by_subject(subject)
        await self._revoke_sessions(subject)
        if self._mfa is not None:
            await self._mfa.delete(subject)
        try:
            await self._accounts.delete(account)
        except AccountNotFoundError:
            return unknown_user_error(subject)
        return None

    async def set_password(self, subject: str, payload: object) -> UserAdminError | None:
        """Réinitialise le mot de passe d'un compte (204, 400, 404).

        Le mot de passe est fourni par l'opérateur (le projet n'envoie
        aucun email) et soumis à la même ``PasswordPolicy`` et au même
        historique qu'un changement utilisateur ; il n'est jamais renvoyé.
        """
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        password = _password_field(payload)
        if isinstance(password, UserAdminError):
            return password
        try:
            await self._accounts.update(account, password=password)
        except InvalidAccountPasswordError as exc:
            return UserAdminError("invalid_password", exc.description, 400)
        except AccountNotFoundError:
            return unknown_user_error(subject)
        return None

    async def reset_mfa(self, subject: str) -> UserAdminError | None:
        """Révoque l'enrollment MFA d'un compte (204, 400, 404).

        Compte perdu son TOTP : la révocation par un opérateur rend le
        compte de nouveau accessible sans second facteur. Refusée (400)
        si la fonction MFA est désactivée sur le serveur.
        """
        if self._mfa is None:
            return UserAdminError("mfa_disabled", "Fonction MFA désactivée sur ce serveur", 400)
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        await self._mfa.delete(subject)
        return None

    async def list_consents(
        self, subject: str, client_id: str | None = None
    ) -> _ConsentEntryList | UserAdminError:
        """Liste les consentements d'un compte (404 si inconnu).

        ``client_id`` filtre sur une application : client sans accord ou
        inconnu → liste vide (aucune erreur, la liste reflète l'état).
        """
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        stored = await self._consents.list_by_subject(subject)
        if client_id is not None:
            stored = [consent for consent in stored if consent.client_id == client_id]
        return [_consent_entry(consent) for consent in stored]

    async def revoke_consents(
        self, subject: str, client_id: str | None = None
    ) -> UserAdminError | None:
        """Révoque les consentements d'un compte (204, 404).

        Sans ``client_id`` : tous les consentements du compte ; avec :
        celui de l'application seule (idempotent si absent).
        """
        account = await self._accounts.find(subject)
        if account is None:
            return unknown_user_error(subject)
        if client_id is None:
            await self._consents.delete_by_subject(subject)
        else:
            await self._consents.delete(subject, client_id)
        return None

    async def _revoke_sessions(self, subject: str) -> None:
        """Révoque les sessions du compte (denylist sujet + purge refresh).

        La fenêtre de révocation couvre tout access token émis avant
        elle ; les refresh tokens sont retirés immédiatement, un
        compte réactivé devant alors se reconnecter (issue #385,
        pattern SSF issue #327).
        """
        await self._revoked.save_subject(
            RevokedSubject(
                subject=subject,
                expires_at=datetime.now(timezone.utc) + self._revocation_window,
            )
        )
        await self._refresh.delete_by_subject(subject)

    async def _apply(self, account: Account, patch: UserPatch) -> Account | UserAdminError:
        """Délègue l'écriture des champs compte et traduit les erreurs métier."""
        try:
            return await self._accounts.update(
                account,
                email=patch.email,
                is_active=patch.is_active,
                password=patch.password,
            )
        except EmailAlreadyUsedError:
            return UserAdminError("email_exists", "Email déjà utilisé par un autre compte", 409)
        except InvalidAccountEmailError as exc:
            return invalid_request_error(exc.description)
        except InvalidAccountPasswordError as exc:
            return UserAdminError("invalid_password", exc.description, 400)
        except AccountNotFoundError:
            return unknown_user_error(account.subject)

    async def _describe(self, account: Account) -> UserAccount:
        """Fusionne le compte avec son profil (rôles, claims) et son enrollment MFA."""
        profile = await self._profiles.find_by_subject(account.subject)
        return UserAccount(
            subject=account.subject,
            email=account.email,
            is_active=account.is_active,
            is_verified=account.is_verified,
            roles=_roles_of(profile),
            mfa_enabled=await self._mfa_enabled(account.subject),
            claims=dict(profile.claims) if profile is not None else {},
        )

    async def _mfa_enabled(self, subject: str) -> bool:
        """Vrai si le compte possède un enrollment MFA activé."""
        if self._mfa is None:
            return False
        credential = await self._mfa.get(subject)
        return credential is not None and credential.activated

    async def _save_roles(self, subject: str, roles: _RolesList) -> None:
        """Écrit les rôles dans le profil (création du profil si absent)."""
        profile = await self._profiles.find_by_subject(subject)
        claims: dict[str, object] = dict(profile.claims) if profile is not None else {}
        claims["roles"] = list(roles)
        await self._profiles.save(UserClaims(subject=subject, claims=claims))


def _password_field(payload: object) -> str | UserAdminError:
    """Extrait et valide le champ ``password`` d'un corps JSON."""
    if not isinstance(payload, dict):
        return invalid_request_error("Objet JSON attendu")
    for name in sorted(set(payload) - {"password"}):
        return invalid_request_error(f"Champ inconnu : {name}")
    password = payload.get("password")
    if not isinstance(password, str) or not password:
        return invalid_request_error("password doit être une chaîne non vide")
    return password


def _consent_entry(consent: Consent) -> ConsentEntry:
    """Projette un ``Consent`` domaine sur l'entrée de liste exposée."""
    return ConsentEntry(
        client_id=consent.client_id,
        scopes=tuple(sorted(scope.value for scope in consent.scopes)),
        granted_at=consent.granted_at,
    )
