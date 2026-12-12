"""Autorisation d'un jeton Bearer par claim configurable et rôle utilisateur.

``BearerClaimAuthorizer`` valide d'abord le JWT (port
``BearerTokenVerifier`` : signature, ``iss``, ``exp``, ``typ`` et — quand
``management_jwt_audience`` est configurée — l'audience du jeton, RFC
9068 §4) puis exige qu'un claim configurable porte une valeur autorisée.
Le claim ``scope`` (chaîne séparée par des espaces) est interprété comme
une appartenance ; les autres claims sont comparés par égalité (valeur
unique ou liste).

Avec un ``AdminRoleAuthorizer`` injecté (issue #345), un jeton émis à un
**utilisateur** doit en plus porter le rôle ``admin`` du profil de cet
utilisateur : le scope d'un client ne suffit plus à ouvrir les routes
d'administration. Un jeton machine (grant ``client_credentials``, où
``sub`` vaut ``client_id``) reste admis sur le seul claim, ce qui préserve
le M2M (samples, préparation de certification).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from puridentityserver.interfaces.domain.bearer import BearerTokenVerifier
from puridentityserver.interfaces.repositories.readers import UserReader

#: Rôle de profil exigé pour un jeton émis à un utilisateur (issue #345).
ADMIN_ROLE = "admin"


class AccessDecision(Enum):
    """Décision d'accès à une route protégée par jeton Bearer."""

    #: Jeton valide, claim conforme et rôle suffisant.
    AUTHORISED = "authorised"
    #: Jeton absent, invalide ou sans le claim attendu → 401.
    UNAUTHORISED = "unauthorised"
    #: Jeton valide mais rôle utilisateur insuffisant → 403.
    FORBIDDEN = "forbidden"


@dataclass(frozen=True, slots=True)
class ClaimRule:
    """Claim attendu et valeurs autorisées (``scope`` : appartenance)."""

    claim_name: str
    allowed_values: frozenset[str]

    def matches(self, claims: dict[str, object]) -> bool:
        """Vrai si ``claims`` porte le claim attendu avec une valeur autorisée."""
        value = claims.get(self.claim_name)
        if value is None:
            return False
        if isinstance(value, str):
            if self.claim_name == "scope":
                return bool(self.allowed_values.intersection(value.split()))
            return value in self.allowed_values
        if isinstance(value, (list, tuple)):
            return any(str(item) in self.allowed_values for item in value)
        return False


class AdminRoleAuthorizer:
    """Exige le rôle ``admin`` du profil pour un jeton émis à un utilisateur.

    Le contrôle complète le claim administrateur (issue #345) : le scope
    d'un client ne suffit plus quand le jeton a été émis à un compte
    utilisateur (authorization code, ``prompt=create``, Swagger UI).
    """

    def __init__(self, users: UserReader) -> None:
        """Injection du lecteur de profils utilisateurs (port ``UserReader``)."""
        self._users = users

    async def allows(self, claims: dict[str, object]) -> bool:
        """Vrai si les claims du jeton donnent accès aux routes d'administration.

        Un jeton machine (``sub`` égal à ``client_id``, grant
        ``client_credentials``) est admis sur le seul claim administrateur ;
        un jeton émis à un utilisateur exige que son profil local porte le
        rôle ``admin``. Un utilisateur sans profil local est refusé
        (comptes fraîchement créés : ``prompt=create``, inscription).

        Args:
            claims: Claims validés du jeton d'accès.

        Returns:
            ``True`` si l'appelant est habilité, ``False`` sinon.
        """
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            return False
        if subject == claims.get("client_id"):
            return True
        profile = await self._users.find_by_subject(subject)
        if profile is None:
            return False
        roles = profile.claims.get("roles")
        if not isinstance(roles, (list, tuple)):
            return False
        return ADMIN_ROLE in {str(role) for role in roles}


class BearerClaimAuthorizer:
    """Valide un JWT puis vérifie le claim configuré (jeton de gestion)."""

    def __init__(
        self,
        verifier: BearerTokenVerifier,
        rule: ClaimRule,
        role_authorizer: AdminRoleAuthorizer | None = None,
    ) -> None:
        """Injection du vérificateur, de la règle de claim et du contrôle de rôle.

        ``role_authorizer`` est ``None`` pour les autorisations qui ne
        concernent pas les routes d'administration (registration ``jwt``) :
        le comportement est alors celui du seul claim.
        """
        self._verifier = verifier
        self._rule = rule
        self._role_authorizer = role_authorizer

    async def authorise(self, token: str) -> bool:
        """Vrai si le jeton est valide, conforme à la règle et au rôle exigé."""
        return await self.check(token) is AccessDecision.AUTHORISED

    async def check(self, token: str) -> AccessDecision:
        """Décision complète d'accès (401 sans claim, 403 avec rôle insuffisant).

        Args:
            token: Jeton Bearer présenté à la route protégée.

        Returns:
            ``UNAUTHORISED`` si le jeton est invalide ou sans le claim
            attendu, ``FORBIDDEN`` si le contrôle de rôle le refuse,
            ``AUTHORISED`` sinon.
        """
        claims = await self._verifier.verify(token)
        if claims is None or not self._rule.matches(claims):
            return AccessDecision.UNAUTHORISED
        if self._role_authorizer is not None and not await self._role_authorizer.allows(claims):
            return AccessDecision.FORBIDDEN
        return AccessDecision.AUTHORISED
