"""Application des règles de mapping de claims par client (issue #425).

Une liste ordonnée de ``ClaimMapping`` projette les claims du profil
utilisateur vers la délivrance (``id_token`` / ``/userinfo``) pour le
client concerné. Le résultat est une **surcouche fusion** : les claims
mappés écrasent les claims rendus de même nom, les autres sont conservés.
Sans règle déclarée, l'appelant ne doit pas invoquer cette fonction :
le comportement historique est strictement préservé.
"""

from __future__ import annotations

from collections.abc import Mapping

from puridentityserver.domain.claim_mapping import ClaimMapping


def apply_claim_mappings(
    profile_claims: Mapping[str, object], mappings: tuple[ClaimMapping, ...]
) -> dict[str, object]:
    """Projette les claims du profil selon les règles ordonnées (dernière gagne).

    Les règles dont la source est absente sont ignorées. Les règles à
    constante injectent leur valeur telle quelle.
    """
    result: dict[str, object] = {}
    for mapping in mappings:
        if mapping.has_value:
            result[mapping.target] = mapping.value
            continue
        found, value = _lookup(profile_claims, mapping.source)
        if found:
            result[mapping.target] = _transform(value, mapping.transform)
    return result


def _lookup(profile_claims: Mapping[str, object], source: str) -> tuple[bool, object]:
    """Résout un chemin pointé dans des mappings imbriqués (``a.b.c``)."""
    current: object = profile_claims
    for segment in source.split("."):
        if not isinstance(current, Mapping) or segment not in current:
            return False, None
        current = current[segment]
    return True, current


def _transform(value: object, transform: str) -> object:
    """Applique une transformation texte (``lowercase``/``uppercase``/``trim``)."""
    if not isinstance(value, str) or not transform:
        return value
    if transform == "lowercase":
        return value.lower()
    if transform == "uppercase":
        return value.upper()
    return value.strip()
