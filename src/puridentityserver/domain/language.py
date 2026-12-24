"""Entités des langues administrées (catalogues de traduction ajoutés à chaud).

Une ``LanguageCatalog`` est un catalogue gettext ``.po`` téléchargé par un
administrateur (issue #382), stocké tel quel (octets sources) avec une
``version`` monotone incrémentée à chaque remplacement — c'est elle qui
permet au cache de rendu d'invalider ses environnements compilés sans
redémarrage. Les langues livrées avec le code (`fr`, `en`, `es`) n'ont pas
d'entité domaine : elles restent des catalogues fichiers versionnés (#381).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Format d'un code de langue BCP 47 restreint (issue #382) : langue de
#: 2-3 lettres, subtags alphanumériques optionnels séparés par `-`.
LANGUAGE_CODE_PATTERN = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]+)*$")


def normalize_language_code(value: str) -> str | None:
    """Normalise un code de langue BCP 47 restreint, ou ``None`` si invalide.

    La forme canonique met la langue en minuscules et normalise les
    subtags suivants (région de 2 lettres en majuscules, écriture de
    4 lettres en titre, autre en minuscules) : ``PT-br`` -> ``pt-BR``.

    Args:
        value: code candidat (``de``, ``pt-BR``, ``zh-Hans-CN``…).

    Returns:
        Code canonique, ou ``None`` si le format est rejeté.
    """
    code = value.strip()
    if LANGUAGE_CODE_PATTERN.fullmatch(code) is None:
        return None
    parts = code.split("-")
    normalized = [parts[0].lower()]
    for part in parts[1:]:
        if len(part) == 2 and part.isalpha():
            normalized.append(part.upper())
        elif len(part) == 4 and part.isalpha():
            normalized.append(part.capitalize())
        else:
            normalized.append(part.lower())
    return "-".join(normalized)


@dataclass(frozen=True, slots=True)
class LanguageCatalog:
    """Catalogue ``.po`` administré pour une langue non livrée avec le code.

    ``po_content`` sont les octets sources téléchargés (source de vérité du
    store, compilés en mémoire au rendu). ``version`` démarre à 1 et
    croît à chaque remplacement ; ``created_at``/``updated_at`` sont des
    horodatages ISO 8601 UTC sérialisables tels quels dans l'API.
    """

    code: str
    po_content: bytes
    version: int = 1
    created_at: str = ""
    updated_at: str = ""
