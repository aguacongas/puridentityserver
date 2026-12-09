"""Schémas Pydantic de l'API d'autorisation AuthZEN (Authorization API 1.0).

Ils décrivent les deux documents du PDP — le well-known de métadonnées
(§9.1.1) et la réponse d'évaluation (§5.5) — plus la forme de la demande
(§6.1) publiée dans ``/docs``. La validation du corps de requête reste
faite par le domaine (§10.1.1) : elle doit répondre HTTP 400 et non le
422 que FastAPI produirait.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class AuthzenEntity(BaseModel):
    """Entité Subject (§5.1) ou Resource (§5.2) d'une demande d'évaluation."""

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    entity_type: str = Field(alias="type", description="Type d'entité (§5.1)")
    entity_id: str = Field(alias="id", description="Identifiant d'entité (§5.2)")
    properties: dict[str, object] | None = Field(
        default=None, description="Propriétés arbitraires de toute valeur JSON (§5.1.1)"
    )


class AuthzenAction(BaseModel):
    """Action (§5.3) d'une demande d'évaluation."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(description="Nom de l'action (§5.3)")
    properties: dict[str, object] | None = Field(
        default=None, description="Propriétés arbitraires de toute valeur JSON (§5.3.1)"
    )


class AuthzenAccessEvaluation(BaseModel):
    """Corps d'une demande d'évaluation (§6.1) ; les champs inconnus sont ignorés (§10.1.1)."""

    model_config = ConfigDict(extra="allow")

    subject: AuthzenEntity = Field(description="Sujet évalué (§5.1)")
    action: AuthzenAction = Field(description="Action demandée (§5.3)")
    resource: AuthzenEntity = Field(description="Résultat visé (§5.2)")
    context: dict[str, object] | None = Field(default=None, description="Contexte optionnel (§5.4)")


class AuthzenDecision(BaseModel):
    """Réponse d'une évaluation : décision booléenne et contexte optionnel (§5.5)."""

    decision: bool = Field(description="Décision d'accès : true = permit, false = deny (§5.5)")
    context: dict[str, object] | None = Field(
        default=None, description="Contexte de décision : obligations, raisons… (§5.5.1)"
    )


class AuthzenPdpMetadata(BaseModel):
    """Document ``/.well-known/authzen-configuration`` (§9.1.1)."""

    policy_decision_point: str = Field(
        description="Identifiant du PDP, identique à celui dont la découverte part (§9.2.3)"
    )
    access_evaluation_endpoint: str = Field(
        description="URL de l'API d'évaluation d'accès (§9.1.1)"
    )
