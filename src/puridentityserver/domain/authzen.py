"""Modèle AuthZEN 1.0 : évaluation d'accès et règles de décision.

Une demande d'évaluation porte trois entités — sujet (§5.1), ressource
(§5.2) et action (§5.3) — plus un contexte optionnel (§5.4) ; la réponse
n'est qu'une décision booléenne, éventuellement accompagnée d'un
``context`` (§5.5). La politique elle-même est hors périmètre de la
spécification : elle est exprimée ici par un **ordre de règles** seedé en
configuration, dont la première applicable l'emporte, un refus par défaut
clos la liste (scénario de certification §4.4).

Validation (§10.1.1) : un champ requis absent ou de type invalide rend la
requête invalide (HTTP 400 côté routeur), les champs inconnus sont ignorés
et l'ordre des membres JSON n'a aucune signification.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field


class InvalidAccessEvaluationError(ValueError):
    """Demande d'évaluation refusée : le message sert de corps d'erreur (§10.1.2)."""


@dataclass(frozen=True, slots=True)
class Entity:
    """Entité Subject (§5.1) ou Resource (§5.2) : type, identifiant, propriétés.

    ``properties`` (§5.1.1) accepte toute valeur JSON — simples (chaîne,
    nombre, booléen, nul) comme complexes (tableau, objet) — sous un nom
    libre, et seules les propriétés citées par une règle participent à la
    décision.
    """

    entity_type: str
    entity_id: str
    properties: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Action:
    """Action (§5.3) : nom exigé, propriétés optionnelles de même nature."""

    name: str
    properties: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AccessEvaluation:
    """Demande d'évaluation validée (§6.1)."""

    subject: Entity
    action: Action
    resource: Entity
    context: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Decision:
    """Décision du moteur : ``permit`` ou ``deny``, contexte associé.

    ``context`` reprend le contexte de la règle applicable (obligations,
    raisons, indications d'assurance…) rendu dans la réponse (§5.5.1) ;
    il est vide pour un refus par défaut.
    """

    permit: bool
    context: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DecisionRule:
    """Règle de politique ordonnée : critères d'entité → décision.

    Chaque critère renseigné doit correspondre à la requête, un critère
    vide ne contraint rien. Les propriétés attendues sont comparées à
    l'identique, nom **et** valeur compris.
    """

    decision: bool
    subject_type: str = ""
    subject_id: str = ""
    action: str = ""
    resource_type: str = ""
    resource_id: str = ""
    subject_properties: Mapping[str, object] = field(default_factory=dict)
    action_properties: Mapping[str, object] = field(default_factory=dict)
    resource_properties: Mapping[str, object] = field(default_factory=dict)
    context: Mapping[str, object] = field(default_factory=dict)

    def matches(self, evaluation: AccessEvaluation) -> bool:
        """Indique si tous les critères de la règle correspondent à ``evaluation``."""
        if self.subject_type and self.subject_type != evaluation.subject.entity_type:
            return False
        if self.subject_id and self.subject_id != evaluation.subject.entity_id:
            return False
        if self.action and self.action != evaluation.action.name:
            return False
        if self.resource_type and self.resource_type != evaluation.resource.entity_type:
            return False
        if self.resource_id and self.resource_id != evaluation.resource.entity_id:
            return False
        return (
            _properties_match(self.subject_properties, evaluation.subject.properties)
            and _properties_match(self.action_properties, evaluation.action.properties)
            and _properties_match(self.resource_properties, evaluation.resource.properties)
        )


def _properties_match(expected: Mapping[str, object], actual: Mapping[str, object]) -> bool:
    """Vérifie que chaque propriété attendue est présente à l'identique."""
    return all(key in actual and actual[key] == value for key, value in expected.items())


def evaluate(rules: Sequence[DecisionRule], evaluation: AccessEvaluation) -> Decision:
    """Évalue ``evaluation`` contre ``rules`` dans l'ordre, refus par défaut.

    La première règle applicable l'emporte : c'est l'ordre du seed qui
    exprime la priorité (une exception avant la règle générale).
    """
    for rule in rules:
        if rule.matches(evaluation):
            return Decision(permit=rule.decision, context=rule.context)
    return Decision(permit=False)


def parse_access_evaluation(payload: object) -> AccessEvaluation:
    """Valide le corps JSON d'une demande d'évaluation (§6.1, §10.1.1).

    Lève :class:`InvalidAccessEvaluationError` dès qu'un champ requis est absent
    ou de type invalide — les champs inconnus sont ignorés et les
    propriétés d'entité de n'importe quel type JSON sont acceptées.
    """
    body = _object(payload, "le corps de la requête")
    return AccessEvaluation(
        subject=_entity(body, "subject"),
        action=_action(body),
        resource=_entity(body, "resource"),
        context=_properties(body, "context"),
    )


def _object(value: object, label: str) -> Mapping[str, object]:
    """Exige un objet JSON, sinon lève la requête invalide."""
    if not isinstance(value, dict):
        raise InvalidAccessEvaluationError(f"{label} doit être un objet JSON")
    return value


def _entity(body: Mapping[str, object], label: str) -> Entity:
    """Valide une entité Subject/Resource et ses champs ``type`` / ``id``."""
    raw = _required_object(body, label)
    return Entity(
        entity_type=_string(raw, "type", f"{label}.type"),
        entity_id=_string(raw, "id", f"{label}.id"),
        properties=_properties(raw, "properties"),
    )


def _action(body: Mapping[str, object]) -> Action:
    """Valide l'entité Action : ``name`` exigé, ``properties`` optionnel."""
    raw = _required_object(body, "action")
    return Action(
        name=_string(raw, "name", "action.name"),
        properties=_properties(raw, "properties"),
    )


def _required_object(body: Mapping[str, object], label: str) -> Mapping[str, object]:
    """Exige le champ ``label`` de ``body`` comme objet JSON."""
    if label not in body:
        raise InvalidAccessEvaluationError(f"champ requis « {label} » absent")
    return _object(body[label], f"le champ « {label} »")


def _string(container: Mapping[str, object], key: str, label: str) -> str:
    """Exige que ``key`` soit présent dans ``container`` comme chaîne."""
    if key not in container:
        raise InvalidAccessEvaluationError(f"champ requis « {label} » absent")
    value = container[key]
    if not isinstance(value, str):
        raise InvalidAccessEvaluationError(f"le champ « {label} » doit être une chaîne")
    return value


def _properties(container: Mapping[str, object], key: str) -> Mapping[str, object]:
    """Valide un objet de propriétés, ou rend ``{}`` quand il est absent."""
    if key not in container:
        return {}
    value = container[key]
    if not isinstance(value, dict):
        raise InvalidAccessEvaluationError(f"le champ « {key} » doit être un objet")
    return value


#: Clés de critères scalaires admises dans ``settings.authzen_rules``.
_RULE_STRING_FIELDS = ("subject_type", "subject_id", "action", "resource_type", "resource_id")

#: Clés de tables admises dans ``settings.authzen_rules``.
_RULE_TABLE_FIELDS = ("subject_properties", "action_properties", "resource_properties")


def rules_from_seed(seed: Sequence[Mapping[str, object]]) -> tuple[DecisionRule, ...]:
    """Construit l'ordre des règles depuis ``settings.authzen_rules``.

    Une configuration invalide lève ``ValueError`` au démarrage plutôt que
    de refuser des requêtes en production : toute clé inconnue, décision
    hors ``permit``/``deny`` ou critère de mauvais type est signalé avec
    son index.
    """
    return tuple(_rule_from_seed(dict(raw), index) for index, raw in enumerate(seed))


def _rule_from_seed(raw: dict[str, object], index: int) -> DecisionRule:
    """Valide la règle ``index`` du seed et la convertit en :class:`DecisionRule`."""
    label = f"authzen_rules[{index}]"
    _reject_unknown_keys(raw, label)
    decision = raw.get("decision")
    if decision not in ("permit", "deny"):
        raise ValueError(f"{label} : « decision » doit valoir « permit » ou « deny »")
    return DecisionRule(
        decision=decision == "permit",
        subject_type=_seed_string(raw, "subject_type", label),
        subject_id=_seed_string(raw, "subject_id", label),
        action=_seed_string(raw, "action", label),
        resource_type=_seed_string(raw, "resource_type", label),
        resource_id=_seed_string(raw, "resource_id", label),
        subject_properties=_seed_table(raw, "subject_properties", label),
        action_properties=_seed_table(raw, "action_properties", label),
        resource_properties=_seed_table(raw, "resource_properties", label),
        context=_seed_table(raw, "context", label),
    )


def _reject_unknown_keys(raw: Mapping[str, object], label: str) -> None:
    """Refuse toute clé hors du vocabulaire, pour trapper les fautes de frappe."""
    known = {"decision", "context", *_RULE_STRING_FIELDS, *_RULE_TABLE_FIELDS}
    unknown = sorted(set(raw) - known)
    if unknown:
        raise ValueError(f"{label} : clé(s) inconnue(s) {unknown!r}")


def _seed_string(raw: Mapping[str, object], name: str, label: str) -> str:
    """Lit un critère scalaire du seed ; absent = critère non contraint."""
    value = raw.get(name, "")
    if not isinstance(value, str):
        raise ValueError(f"{label} : « {name} » doit être une chaîne")
    return value


def _seed_table(raw: Mapping[str, object], name: str, label: str) -> Mapping[str, object]:
    """Lit une table du seed (propriétés ou contexte) ; absent = table vide."""
    value = raw.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"{label} : « {name} » doit être un objet")
    return value
