"""Validation de l'audience d'un access token à la réception (RFC 9068 §4).

Référence de la règle : RFC 9068 §4 — un resource server MUST valider le
claim ``aud`` contre une liste d'audiences attendues et rejeter le jeton
sinon (RFC 6750 §3.1, ``invalid_token``). Ce module centralise :

- la normalisation du claim ``aud`` (chaîne ou liste) ;
- la résolution de la liste par défaut documentée — l'issuer, le
  ``client_id`` émettant dans le jeton (claim privé RFC 9068 §2.2) et
  les valeurs des ApiResources enregistrées (noms et indicators —
  valeurs que l'émission légitime peut produire : RFC 8707 §2 et
  déduction depuis les scopes) ;
- le test d'appartenance (au moins une valeur attendue dans ``aud``).
"""

from __future__ import annotations

from collections.abc import Collection

from puridentityserver.interfaces.repositories.readers import ApiResourceReader

__all__ = ["aud_values", "audience_matches", "expected_audience_set"]


def aud_values(aud: object) -> tuple[str, ...]:
    """Normalise le claim ``aud`` du jeton en valeurs non vides.

    Le claim ``aud`` est une chaîne ou une liste de chaînes (RFC 7519 §4.1.3) ;
    toute forme inattendue (nb, bool, absent) donne un tuple vide — un jeton
    sans ``aud`` ne peut régler aucune audience attendue.
    """
    if isinstance(aud, str):
        return (aud,) if aud else ()
    if isinstance(aud, (list, tuple)):
        return tuple(value for value in aud if isinstance(value, str) and value)
    return ()


async def expected_audience_set(
    configured: Collection[str],
    *,
    issuer: str,
    client_id: object,
    api_resources: ApiResourceReader | None,
) -> frozenset[str]:
    """Liste d'audiences attendues pour un endpoint en rôle resource server.

    Une liste explicite (``configured`` non vide) remplace le défaut
    documenté — c'est l'« identifier attendu » de RFC 9068 §4, configuré
    par le déploiement. Sinon la liste vaut :

    - l'issuer (aud pouvant valoir l'issuer, RFC 9068 §3) ;
    - le ``client_id`` du jeton lui-même (claim privé RFC 9068 §2.2 —
      l'audience « sans resource indicator », RFC 8707 §2) ;
    - les noms et indicators des ApiResources enregistrées (l'audience
      déduite des scopes, RFC 8707 §2).
    """
    if configured:
        return frozenset(configured)
    expected = {issuer} if issuer else set()
    if isinstance(client_id, str) and client_id:
        expected.add(client_id)
    if api_resources is not None:
        for resource in await api_resources.find_all():
            if resource.name:
                expected.add(resource.name)
            if resource.indicator:
                expected.add(resource.indicator)
    return frozenset(expected)


def audience_matches(aud: object, expected: Collection[str]) -> bool:
    """Vrai si ``aud`` contient au moins une audience attendue."""
    wanted = frozenset(expected)
    if not wanted:
        return False
    return any(value in wanted for value in aud_values(aud))
