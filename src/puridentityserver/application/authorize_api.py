"""Cas d'utilisation : point de décision d'autorisation AuthZEN (§6).

Le PDP répond au PEP par une seule décision booléenne (§5.5) obtenue en
évaluant la politique seedée contre la demande (§6.1). L'authentification
du PEP (§11.2) repose sur l'authentification client OAuth 2.0 : un appelant
doit présenter les identifiants d'un client confidentiel actif déclaré en
``client_secret_basic`` (RFC 6749 §2.3.1).

Le bien-fondé de la décision reste hors périmètre de la spécification
(scénario de certification §4) : seule sa structure, son déterminisme et
les décisions de la fixture de certification sont vérifiés.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from puridentityserver.application.client_auth import verify_client_secret
from puridentityserver.domain.authorization import TokenEndpointAuthMethod
from puridentityserver.domain.authzen import (
    DecisionRule,
    evaluate,
    parse_access_evaluation,
    rules_from_seed,
)
from puridentityserver.interfaces.repositories.readers import ClientReader

#: Chemin de l'API d'évaluation d'accès (§4 : les URIs SHOULD porter ``v1``).
AUTHZEN_EVALUATION_PATH = "/access/v1/evaluation"

#: Chemin du document de métadonnées PDP (§9.2.1, RFC 8414 §3).
AUTHZEN_METADATA_PATH = "/.well-known/authzen-configuration"

#: Méthode d'authentification exigée du client PEP (RFC 6749 §2.3.1).
_PEP_AUTH_METHOD = TokenEndpointAuthMethod.CLIENT_SECRET_BASIC


@dataclass(frozen=True, slots=True)
class PdpMetadata:
    """Métadonnées PDP publiées au well-known AuthZEN (§9.1.1).

    ``policy_decision_point`` reprend l'identifiant du PDP à l'identique —
    §9.2.3 impose qu'il soit rigoureusement égal à celui dont la
    découverte part — et ``access_evaluation_endpoint`` nomme l'API
    (exigé, URL https, §9.1.1).
    """

    policy_decision_point: str
    access_evaluation_endpoint: str


@dataclass(frozen=True, slots=True)
class AccessEvaluationResult:
    """Décision rendue à un PEP (HTTP 200, §5.5)."""

    decision: bool
    context: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AccessEvaluationFailure:
    """Demande refusée avant évaluation (HTTP 400, §10.1.2)."""

    error_description: str


class AuthorizeApiUseCase:
    """Authentifie le PEP et évalue sa demande contre la politique seedée."""

    def __init__(
        self,
        seed: Sequence[Mapping[str, object]],
        clients: ClientReader,
        *,
        base_url: str,
    ) -> None:
        """Charge les règles (échec au démarrage si le seed est invalide).

        ``base_url`` — ``base_url`` ou ``issuer`` de l'OP, sans antislash
        final — sert à dériver les deux URL publiées au well-known.
        """
        base = base_url.rstrip("/")
        self._rules: tuple[DecisionRule, ...] = rules_from_seed(seed)
        self._clients = clients
        self._metadata = PdpMetadata(
            policy_decision_point=base,
            access_evaluation_endpoint=f"{base}{AUTHZEN_EVALUATION_PATH}",
        )

    @property
    def metadata(self) -> PdpMetadata:
        """Métadonnées PDP publiées au well-known (§9.1.1)."""
        return self._metadata

    async def authenticate_pep(self, client_id: str, client_secret: str) -> bool:
        """Authentifie l'identifiant PEP contre le registre des clients (§11.2).

        Seul un client actif déclarant l'authentification par secret client
        en ``client_secret_basic`` est admis : un client public (méthode
        ``none``) ou une assertion JWT ne peut pas porter l'appel du PEP.
        """
        if not client_id or not client_secret:
            return False
        client = await self._clients.find_by_id(client_id)
        if client is None or not client.is_active:
            return False
        if client.effective_auth_method is not _PEP_AUTH_METHOD:
            return False
        return verify_client_secret(client, client_secret)

    def execute(self, payload: object) -> AccessEvaluationResult | AccessEvaluationFailure:
        """Évalue une demande déjà décodée en JSON (§6.1).

        Retourne :class:`AccessEvaluationFailure` pour une demande mal
        formée — champ requis absent ou de type invalide (§10.1.1) — sinon
        la décision de la première règle applicable, un refus par défaut
        s'aucune règle ne correspond.
        """
        try:
            evaluation = parse_access_evaluation(payload)
        except ValueError as error:
            return AccessEvaluationFailure(error_description=str(error))
        decision = evaluate(self._rules, evaluation)
        return AccessEvaluationResult(decision=decision.permit, context=dict(decision.context))
