"""Stratégie de cookie de session JWT — signature RS256 rotative.

Délègue la signature/validation au ``RotatingTokenSigner`` (par clé
``KeyUse.SESSION``, jamais publiée — seule le serveur la valide) :

- ``write_token`` signe le jeton de session avec la clé de session la
  plus récente, ``kid`` dans le header JWS, ``iat``/``exp`` renseignés.
- ``read_token`` résout la clé par ``kid`` : une clé inactive mais encore
  dans sa période de grâce valide toujours la session, une session signée
  avec une clé supprimée (expiration + grâce) force un nouveau login.
"""

from __future__ import annotations

from fastapi_users import exceptions, models
from fastapi_users.authentication.strategy.base import (
    Strategy,
    StrategyDestroyNotSupportedError,
)
from fastapi_users.manager import BaseUserManager

from puridentityserver.identity.rotating_signer import RotatingTokenSigner


class SessionJWTStrategy(Strategy[models.UP, models.ID]):
    """Stratégie de session signée avec une clé rotative et typée par ``kid``."""

    def __init__(self, signer: RotatingTokenSigner, lifetime_seconds: int) -> None:
        """Injecte le signataire rotatif et la durée de vie du cookie de session."""
        self._signer = signer
        self._lifetime_seconds = lifetime_seconds

    async def write_token(
        self,
        user: models.UP,
        sid: str = "",
        reauth: str = "",
        acr: str = "",
        amr: tuple[str, ...] = (),
    ) -> str:
        """Signe le JWT de session (``sub``/``aud``) avec la clé active, ``kid`` inclus.

        ``sid`` (OIDC Session Management 1.0 §2) identifie la session
        navigateur du ``sub`` : il est émis au login par l'OP et reproduit
        dans l'``id_token`` (claim ``sid``) ainsi que dans les notifications
        front/back-channel de ``/end_session``. Absent (``""``) : claim omis.

        ``reauth`` mémorise l'empreinte de l'URL de retour (``next``) du
        formulaire de login : ``prompt=login`` / ``max_age`` s'en servent
        pour savoir si la session courante résulte d'une connexion déclenchée
        par **cette** demande d'autorisation (OIDC Core 1.0 §3.1.2.1).
        Absent (``""``) : claim omis.

        ``acr`` porte le niveau de preuve atteint (EAP ACR Values 1.0) :
        ``urn:openid:eap:loa1`` posé au login, réécrit en
        ``urn:openid:eap:loa2`` après vérification MFA (step-up, issue
        #373) ; absent (``""``) : claim omis (session antérieure à la
        feature). ``amr`` liste les méthodes d'authentification employées
        (``pwd``, ``otp`` — RFC 6750 §2). La réécriture du jeton rafraîchit
        ``iat`` : la preuve MFA est postérieure à la connexion et
        ``auth_time`` reflète la dernière authentification.
        """
        data: dict[str, object] = {"sub": str(user.id), "aud": self._signer.audience}
        if sid:
            data["sid"] = sid
        if reauth:
            data["reauth"] = reauth
        if acr:
            data["acr"] = acr
        if amr:
            data["amr"] = list(amr)
        return await self._signer.write(data, self._lifetime_seconds)

    async def read_token(
        self, token: str | None, user_manager: BaseUserManager[models.UP, models.ID]
    ) -> models.UP | None:
        """Valide la session : résout la clé par ``kid`` puis vérifie la signature."""
        data = await self._signer.read(token)
        if data is None:
            return None
        user_id = data.get("sub")
        if user_id is None:
            return None
        try:
            parsed_id = user_manager.parse_id(user_id)
            return await user_manager.get(parsed_id)
        except (exceptions.UserNotExists, exceptions.InvalidID, ValueError):
            return None

    async def destroy_token(self, token: str, user: models.UP) -> None:
        """Les sessions JWT restent valides jusqu'à expiration (aucune révocation)."""
        raise StrategyDestroyNotSupportedError()
