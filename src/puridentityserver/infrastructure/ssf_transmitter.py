"""Construction du transmitter Shared Signals partagé (issues #326 et #386).

Le même usecase est requis par le serveur protocole (routes publiques
``/sse``) et par le serveur administration (route ``/admin/ssf/events``) :
la construction vit ici une seule fois pour que les deux compositions
restent identiques (configuration issuer/api_resources, livraison push,
rotation des clés de signature).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from puridentityserver.application.ssf import SsfConfig, SsfTransmitterUseCase
from puridentityserver.infrastructure.jwks import DefaultKeyManager
from puridentityserver.infrastructure.persistence.stores import Stores
from puridentityserver.infrastructure.request_object import loopback_bind
from puridentityserver.infrastructure.settings import Settings
from puridentityserver.infrastructure.ssf_delivery import HTTPSetPushNotifier
from puridentityserver.interfaces.domain.tokens import TokenManager


def build_ssf_transmitter(
    settings: Settings,
    stores: Stores,
    token_manager: TokenManager,
    key_manager: DefaultKeyManager,
    rotate_signing_keys: Callable[[], Awaitable[object]] | None,
) -> SsfTransmitterUseCase | None:
    """Construit le transmitter SSF, ou ``None`` si la feature est désactivée.

    ``rotate_signing_keys`` exécute la rotation réelle des clés pour le
    déclenchement ``credential-change`` ; sans lui, l'événement répond 500
    (comportement du usecase).
    """
    if not settings.ssf_enabled:
        return None
    return SsfTransmitterUseCase(
        SsfConfig(issuer=settings.issuer, api_resources=stores.api_resource),
        stores.ssf_stream,
        token_manager,
        stores.revoked,
        key_manager,
        push_notifier=HTTPSetPushNotifier(
            allow_local_targets=loopback_bind(settings.host)
            or settings.ssf_push_allow_local_targets
        ),
        rotate_signing_keys=rotate_signing_keys,
    )
