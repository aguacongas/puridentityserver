"""Fixtures globales des tests — environnement de test non TLS (issue #343).

Les tests parlent au serveur via ``TestClient`` sur ``http://testserver`` :
un cookie de session ``Secure`` ne serait jamais renvoyé par le client
(httpx applique RFC 6265 §5.3 et limite ``Secure`` aux origines HTTPS),
ce qui casserait toute session de test après ``POST /login``.

``cookie_secure`` passe donc à ``false`` ici — le défaut de production
reste ``true`` (réglage ``PURIDENTITYSERVER_COOKIE_SECURE``) et un test
qui veut exercer le drapeau le demande explicitement :
``Settings(cookie_secure=True)``.

La sous-classe est posée **au niveau module** : ``conftest.py`` est
importé avant les modules de test, qui récupèrent ainsi ``Settings``
dans leur ``from … import Settings``.
"""

from puridentityserver.infrastructure import settings as _settings


class _TestSettings(_settings.Settings):
    """Settings des tests : cookie de session non ``Secure`` (HTTP de test)."""

    cookie_secure: bool = False


_settings.Settings = _TestSettings
