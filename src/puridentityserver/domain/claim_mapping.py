"""Règles de mapping de claims vers la délivrance (issue #425).

Une règle ``{source, target, transform?, value?}`` projette un claim du
profil utilisateur (chemin pointé, ex. ``address.locality``) vers le nom
délivré au client. ``value`` présent = constante injectée (``source``
ignoré) ; ``transform`` ∈ ``lowercase``/``uppercase``/``trim`` (texte
uniquement). Le mapping est déclaré **par client** et appliqué à la
délivrance (``id_token`` / ``/userinfo``), jamais à l'écriture du profil.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Transformations texte supportées par une règle de mapping.
CLAIM_MAPPING_TRANSFORMS: frozenset[str] = frozenset({"lowercase", "uppercase", "trim"})


@dataclass(frozen=True, slots=True)
class ClaimMapping:
    """Règle ordonnée de projection d'un claim de profil vers la délivrance."""

    source: str = ""
    target: str = ""
    transform: str = ""
    has_value: bool = False
    value: object = None
