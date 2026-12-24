"""Cas d'utilisation : gestion des langues administrées (issue #382).

Les langues livrées avec le code (`fr`, `en`, `es` — issue #381) sont
immuables depuis l'API ; une langue propre à un déploiement s'ajoute par
téléversement d'un catalogue gettext ``.po`` compilé à chaud en mémoire
par le renderer, chaîné sur le catalogue français livré pour les clés
absentes. Le catalogue de référence est celui du français livré : seuls
ses ``msgid`` sont reconnus, les clés inconnues/fuzzy/plurielles sont
écartées (rapportées en ``discarded_unknown``), un ``msgstr`` vide vaut
clé absente (repli `fr` au rendu).
"""

from __future__ import annotations

import io
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from babel.messages.catalog import Catalog, Message
from babel.messages.pofile import read_po

from puridentityserver.domain.language import LanguageCatalog, normalize_language_code
from puridentityserver.i18n import DEFAULT_LOCALE, SUPPORTED_LOCALES
from puridentityserver.interfaces.repositories.language_repository import LanguageRepository

#: Taille maximale d'un catalogue téléversé (le catalogue livré fait ~40 Ko).
_MAX_PO_BYTES = 1_000_000

_PLACEHOLDER_RE = re.compile(r"%\(([^)]+)\)s")
_STRAY_PERCENT_RE = re.compile(r"%(?!\([^)]+\)s|%)")

_LOCALE_DIR = Path(__file__).resolve().parent.parent / "locale"


@dataclass(frozen=True, slots=True)
class LanguageData:
    """Réponse de gestion : une langue normalisée et sa couverture."""

    code: str
    origin: str
    status: str = "active"
    version: int = 1
    reference_count: int = 0
    translated_count: int = 0
    missing_count: int = 0
    discarded_unknown: int = 0
    updated_at: str = ""


@dataclass(frozen=True, slots=True)
class LanguageError:
    """Rejet d'une demande de gestion (message + statut HTTP)."""

    error: str
    error_description: str = ""
    status_code: int = 400


@dataclass(frozen=True, slots=True)
class _ParsedPo:
    """Résultat du parsing d'un catalogue téléversé."""

    accepted: dict[str, str]
    discarded_unknown: int


@lru_cache(maxsize=1)
def _load_bundled_catalogs() -> dict[str, dict[str, str]]:
    """Charge les catalogues livrés ``.po`` (référence + couvertures livrées)."""
    catalogs: dict[str, dict[str, str]] = {}
    for locale in SUPPORTED_LOCALES:
        path = _LOCALE_DIR / locale / "LC_MESSAGES" / "puridentityserver.po"
        with path.open("rb") as stream:
            catalog = read_po(stream)
        catalogs[locale] = {
            message.id: message.string
            for message in catalog
            if isinstance(message.id, str) and message.id and isinstance(message.string, str)
        }
    return catalogs


class LanguageUseCase:
    """Crée, liste, lit, remplace et supprime les langues administrées."""

    def __init__(
        self,
        repository: LanguageRepository,
        *,
        bundled: Mapping[str, Mapping[str, str]] | None = None,
        reference: Mapping[str, str] | None = None,
    ) -> None:
        """Injection du repository et des catalogues livrés de référence.

        Args:
            repository: persistance des catalogues administrés.
            bundled: catalogues livrés par langue (défaut : fichiers du package).
            reference: catalogue de référence (`fr` livré par défaut) —
                seuls ses ``msgid`` sont reconnus à l'upload.
        """
        self._repository = repository
        self._bundled = bundled if bundled is not None else _load_bundled_catalogs()
        self._reference = reference if reference is not None else self._bundled[DEFAULT_LOCALE]

    async def list(self) -> list[LanguageData]:
        """Retourne les langues livrées puis les administrées (triées par code)."""
        customs = await self._repository.find_all()
        return [self._bundled_data(code) for code in SUPPORTED_LOCALES] + [
            self._custom_data(catalog) for catalog in sorted(customs, key=lambda c: c.code)
        ]

    async def create(self, code: str, po_content: bytes) -> LanguageData | LanguageError:
        """Ajoute une langue par upload de catalogue (409 si le code est pris)."""
        normalized = normalize_language_code(code)
        if normalized is None:
            return _invalid(f"Code de langue invalide : {code!r}")
        if normalized in SUPPORTED_LOCALES or await self._repository.find_by_code(normalized):
            return LanguageError("invalid_language", f"Langue déjà prise : {normalized}", 409)
        parsed = self._validate(normalized, po_content)
        if isinstance(parsed, LanguageError):
            return parsed
        now = _now_iso()
        catalog = LanguageCatalog(
            code=normalized,
            po_content=po_content,
            version=1,
            created_at=now,
            updated_at=now,
        )
        await self._repository.save(catalog)
        return self._data(normalized, origin="custom", catalog=catalog, parsed=parsed)

    async def read(self, code: str) -> LanguageData | LanguageError:
        """Lit une langue livrée ou administrée (404 si inconnue)."""
        normalized = normalize_language_code(code)
        if normalized is not None and normalized in SUPPORTED_LOCALES:
            return self._bundled_data(normalized)
        catalog = await self._repository.find_by_code(normalized) if normalized else None
        if catalog is None:
            return LanguageError("invalid_language", f"Langue inconnue : {code}", 404)
        return self._custom_data(catalog)

    async def update(self, code: str, po_content: bytes) -> LanguageData | LanguageError:
        """Remplace le catalogue d'une langue administrée (version incrémentée)."""
        normalized = normalize_language_code(code)
        if normalized is None:
            return _invalid(f"Code de langue invalide : {code!r}")
        if normalized in SUPPORTED_LOCALES:
            return LanguageError(
                "invalid_language", f"Langue livrée avec le code, immuable : {normalized}", 409
            )
        current = await self._repository.find_by_code(normalized)
        if current is None:
            return LanguageError("invalid_language", f"Langue inconnue : {normalized}", 404)
        parsed = self._validate(normalized, po_content)
        if isinstance(parsed, LanguageError):
            return parsed
        catalog = LanguageCatalog(
            code=normalized,
            po_content=po_content,
            version=current.version + 1,
            created_at=current.created_at,
            updated_at=_now_iso(),
        )
        await self._repository.save(catalog)
        return self._data(normalized, origin="custom", catalog=catalog, parsed=parsed)

    async def delete(self, code: str) -> LanguageError | None:
        """Supprime une langue administrée (409 pour une langue livrée)."""
        normalized = normalize_language_code(code)
        if normalized in SUPPORTED_LOCALES:
            return LanguageError(
                "invalid_language", f"Langue livrée avec le code, immuable : {normalized}", 409
            )
        if normalized is None or await self._repository.find_by_code(normalized) is None:
            return LanguageError("invalid_language", f"Langue inconnue : {code}", 404)
        await self._repository.delete(normalized)
        return None

    def _validate(self, code: str, po_content: bytes) -> _ParsedPo | LanguageError:
        """Valide un catalogue téléversé pour ``code`` (cause explicite sinon)."""
        if not po_content:
            return _invalid("Catalogue .po vide")
        if len(po_content) > _MAX_PO_BYTES:
            return _invalid(f"Catalogue .po trop volumineux ({_MAX_PO_BYTES} octets max)")
        try:
            catalog = read_po(io.BytesIO(po_content))
        except Exception as exc:
            return _invalid(f"Catalogue .po illisible : {exc}")
        # Babel est tolérant : un texte quelconque se parse en catalogue vide
        # (avertissements seulement) — aucun message exploitable = illisible.
        if not any(message.id for message in catalog):
            return _invalid("Catalogue .po illisible : aucun message parsé")
        header_error = _header_language_error(catalog, code)
        if header_error is not None:
            return _invalid(header_error)
        parsed = self._collect(catalog, strict=True)
        if isinstance(parsed, LanguageError):
            return parsed
        if not parsed.accepted:
            return _invalid("Aucune traduction reconnue dans le catalogue")
        return parsed

    def _collect(self, catalog: Catalog, *, strict: bool) -> _ParsedPo | LanguageError:
        """Collecte les entrées reconnues d'un catalogue parsé.

        Clés inconnues, plurielles ou ``fuzzy`` écartées (rapportées) ;
        ``msgstr`` vide = clé absente (repli `fr`, non rapportée). En mode
        strict, un placeholder incohérent rejette le catalogue entier.
        """
        accepted: dict[str, str] = {}
        discarded = 0
        for message in catalog:
            outcome = self._collect_one(message, strict=strict)
            if isinstance(outcome, LanguageError):
                return outcome
            kind, msgid, value = outcome
            if kind == "discarded":
                discarded += 1
            elif kind == "accepted":
                accepted[msgid] = value
        return _ParsedPo(accepted=accepted, discarded_unknown=discarded)

    def _collect_one(
        self, message: Message, *, strict: bool
    ) -> tuple[str, str, str] | LanguageError:
        """Classe un message : ``(genre, msgid, msgstr)`` ou erreur stricte.

        Genres : ``accepted`` (retenu), ``discarded`` (inconnu/pluriel/
        fuzzy, rapporté), ``skipped`` (en-tête ou clé absente, silencieux).
        """
        msgid = message.id
        if not msgid:
            return ("skipped", "", "")
        if (
            not isinstance(msgid, str)
            or msgid not in self._reference
            or "fuzzy" in message.flags
            or not isinstance(message.string, str)
        ):
            return ("discarded", msgid if isinstance(msgid, str) else "", "")
        if not message.string:
            return ("skipped", msgid, "")
        if strict:
            error = _placeholder_error(msgid, message.string)
            if error is not None:
                return _invalid(error)
        return ("accepted", msgid, message.string)

    def _coverage(self, entries: Mapping[str, str]) -> tuple[int, int]:
        """``(traduites, manquantes)`` d'un catalogue sur la référence."""
        translated = sum(1 for msgid in self._reference if entries.get(msgid))
        return translated, len(self._reference) - translated

    def _data(
        self,
        code: str,
        *,
        origin: str,
        catalog: LanguageCatalog | None,
        parsed: _ParsedPo | None = None,
    ) -> LanguageData:
        """Construit la réponse d'une langue administrée."""
        if parsed is not None:
            entries, discarded = parsed.accepted, parsed.discarded_unknown
        elif catalog is not None:
            reparsed = self._validate_lenient(catalog.po_content)
            entries, discarded = reparsed
        else:
            entries, discarded = {}, 0
        translated, missing = self._coverage(entries)
        return LanguageData(
            code=code,
            origin=origin,
            version=catalog.version if catalog else 1,
            reference_count=len(self._reference),
            translated_count=translated,
            missing_count=missing,
            discarded_unknown=discarded,
            updated_at=catalog.updated_at if catalog else "",
        )

    def _validate_lenient(self, po_content: bytes) -> tuple[dict[str, str], int]:
        """Reparse un catalogue stocké pour sa couverture (jamais d'erreur)."""
        try:
            catalog = read_po(io.BytesIO(po_content))
        except Exception:
            return {}, 0
        parsed = self._collect(catalog, strict=False)
        if isinstance(
            parsed, LanguageError
        ):  # pragma: no cover - strict=False ne produit pas d'erreur
            return {}, 0
        return parsed.accepted, parsed.discarded_unknown

    def _custom_data(self, catalog: LanguageCatalog) -> LanguageData:
        """Réponse d'un catalogue administré relu depuis le store."""
        return self._data(catalog.code, origin="custom", catalog=catalog)

    def _bundled_data(self, code: str) -> LanguageData:
        """Réponse d'une langue livrée (couverture de son catalogue versionné)."""
        entries = self._bundled.get(code, {})
        translated, missing = self._coverage(entries)
        return LanguageData(
            code=code,
            origin="bundled",
            version=1,
            reference_count=len(self._reference),
            translated_count=translated,
            missing_count=missing,
        )


def _invalid(description: str) -> LanguageError:
    """Erreur 400 de validation d'une langue administrée."""
    return LanguageError("invalid_language", description, 400)


def _now_iso() -> str:
    """Horodatage UTC courant au format ISO 8601."""
    return datetime.now(timezone.utc).isoformat()


def _header_language_error(catalog: Catalog, code: str) -> str | None:
    """Incohérence éventuelle entre l'en-tête ``Language`` du .po et ``code``.

    L'en-tête est lu dans le message d'en-tête (``msgid == ""``) du
    catalogue parsé. Absent ou vide : toléré. Présent : sa langue de base
    doit égaler celle du code demandé (``de_DE`` pour ``de`` passe).
    """
    header_language = ""
    for message in catalog:
        if message.id == "" and isinstance(message.string, str):
            for line in message.string.splitlines():
                key, separator, value = line.partition(":")
                if separator and key.strip().lower() == "language":
                    header_language = value.strip()
            break
    if not header_language:
        return None
    normalized_header = normalize_language_code(header_language)
    if normalized_header is None or (normalized_header.split("-", 1)[0] != code.split("-", 1)[0]):
        return f"En-tête Language ({header_language!r}) incompatible avec {code!r}"
    return None


def _placeholder_error(msgid: str, msgstr: str) -> str | None:
    """Contrôle la parité des placeholders nommés msgid -> msgstr.

    Un écart casserait le formatage `%` au rendu (``ValueError``/``TypeError``
    en pleine page) : rejeté à l'upload avec la clé fautive.
    """
    if _STRAY_PERCENT_RE.search(msgstr):
        return f"Pourcentage non échappé dans la traduction de {msgid!r}"
    expected = sorted(_PLACEHOLDER_RE.findall(msgid))
    actual = sorted(_PLACEHOLDER_RE.findall(msgstr))
    if actual != expected:
        return f"Placeholders incohérents pour {msgid!r} : attendu {expected}, reçu {actual}"
    return None
