"""Bornes de pagination des listes administrées (issues #384 et #385).

Partagées par les listes paginées ``/clients`` et ``/users`` : le défaut
et le maximum sont imposés côté route (422 hors bornes), le découpage
lui-même est appliqué par le usecase.
"""

from __future__ import annotations

#: Taille de page par défaut des listes administrées.
DEFAULT_PAGE_SIZE = 50
#: Taille de page maximale des listes administrées (bornée en 422).
MAX_PAGE_SIZE = 100
