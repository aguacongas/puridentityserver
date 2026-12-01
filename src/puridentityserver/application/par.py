"""Use case de Pushed Authorization Request (RFC 9126).

Le client pousse les paramètres d'autorisation au serveur via ``POST /par``
et reçoit un ``request_uri`` opaque à usage unique, qu'il transmet ensuite
à l'endpoint d'autorisation (/authorize?request_uri=...&client_id=...).

Les ditches de validation et de rejet sont réutilisées depuis
``application.authorize`` pour garantir une cohérence stricte avec le flow
standard, indépendamment de la couche HTTP.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from puridentityserver.application.authorize import (
    AuthorizeError,
    AuthorizeRequest,
    parse_max_age,
    validate_authorization_request,
)
from puridentityserver.application.client_auth import authenticate_client
from puridentityserver.application.request_object import (
    RequestObjectError,
    RequestObjectResolver,
)
from puridentityserver.application.scope_registry import ScopeRegistry
from puridentityserver.domain.authorization import (
    PUSHED_REQUEST_URI_PREFIX,
    Client,
    ClientCertificate,
    ClientType,
    PushedAuthorization,
    ResponseMode,
)
from puridentityserver.domain.dpop import DPoPProof
from puridentityserver.interfaces.domain.client_assertions import ClientAssertionVerifier
from puridentityserver.interfaces.domain.client_attestation import ClientAttestationVerifier
from puridentityserver.interfaces.domain.dpop import DpopProofValidator, DpopValidationError
from puridentityserver.interfaces.repositories.pushed_authorization_repository import (
    PushedAuthorizationRepository,
)
from puridentityserver.interfaces.repositories.readers import ClientReader


@dataclass(frozen=True, slots=True)
class PushedAuthorizationConfig:
    """Configuration des requêtes poussées (RFC 9126 §2).

    ``par_endpoint`` est l'URL du endpoint, employée comme ``htu`` de la
    preuve DPoP éventuellement présentée au push (RFC 9449 §10.1).
    ``issuer``, ``token_endpoint`` et ``par_endpoint`` sont les audiences
    admises pour la ``client_assertion`` du push : l'AS **doit** accepter
    son issuer, l'URL du token endpoint et l'URL du endpoint PAR (RFC 9126
    §2, exigence FAPI1 ``PAR-2``) — sauf pour un client FAPI2, où
    l'issuer seul est admis (FAPI2-SP-FINAL-5.3.2.1-8).
    """

    ttl_seconds: int = 90
    par_endpoint: str = ""
    issuer: str = ""
    token_endpoint: str = ""


@dataclass(frozen=True, slots=True)
class PushResult:
    """Réponse réussie de ``POST /par``."""

    request_uri: str
    expires_in: int


@dataclass(frozen=True, slots=True)
class PushError:
    """Erreur de ``POST /par`` (RFC 9126 §2.3) ou de résolution à ``/authorize``.

    ``redirect_uri``, ``state`` et ``response_mode`` portent — quand la
    demande poussée reste connue du store (référence expirée, déjà
    consommée ou présentée par un autre client) — le contexte de la
    redirection d'erreur vers le client poussé (RFC 6749 §4.1.2.1,
    issue #160) : cette ``redirect_uri`` a été validée à l'enregistrement
    puis au push, sa redirection est donc sûre. Vide quand aucun callback
    sûr n'est connu : la couche HTTP sert alors une page d'erreur.
    """

    error: str
    error_description: str = ""
    status_code: int = 400
    redirect_uri: str = ""
    state: str = ""
    response_mode: ResponseMode = ResponseMode.QUERY


def _fapi_pkce_error(params: dict[str, str], *, fapi2: bool = False) -> PushError | None:
    """Contrôle PKCE ``S256`` exigé d'un push FAPI (FAPI1-ADV-5.2.2-18, FAPI2-SP-5.3.2.2-5).

    ``code_challenge`` est requis dès qu'un client ``fapi_enabled`` ou
    ``fapi2_enabled`` pousse sa demande, et seule la méthode ``S256`` est
    admise (``plain`` est rejeté). Renvoie ``None`` quand la demande est
    conforme.
    """
    profile = "FAPI2" if fapi2 else "FAPI1"
    requirement = "FAPI2-SP-5.3.2.2-5" if fapi2 else "FAPI1-ADV-5.2.2-18"
    if not params.get("code_challenge"):
        return PushError(
            error="invalid_request",
            error_description=f"PKCE (code_challenge) requis pour un client {profile} "
            f"via PAR ({requirement})",
        )
    if params.get("code_challenge_method", "S256") != "S256":
        return PushError(
            error="invalid_request",
            error_description=f"code_challenge_method doit être 'S256' pour un client "
            f"{profile} ({requirement})",
        )
    return None


def _validated_push_error(validated: AuthorizeError) -> PushError:
    """Traduit l'erreur du validateur d'autorisation en erreur de push (RFC 9126 §2.3).

    Le push ne redirige jamais : une ``redirect_uri`` non enregistrée vaut
    ``invalid_request`` (suite de conformance PAR-2.3), le détail de
    ``error_description`` conservant l'explication ``invalid_redirect_uri``.
    """
    error = validated.error
    description = validated.error_description
    if error == "invalid_redirect_uri":
        error = "invalid_request"
        if not description:
            description = "redirect_uri non enregistrée pour ce client (RFC 6749 §4.1.2.1)"
    return PushError(
        error=error,
        error_description=description,
        status_code=401 if error == "invalid_client" else 400,
    )


def _invalid_pushed_error(
    pushed: PushedAuthorization, *, error: str, description: str
) -> PushError:
    """Erreur de résolution d'une référence encore connue du store (issue #160).

    La ``redirect_uri``, le ``state`` et le ``response_mode`` de la demande
    poussée accompagnent l'erreur : ``/authorize`` en fera une redirection
    vers le callback du client poussé quand ce callback est connu
    (RFC 6749 §4.1.2.1), une page d'erreur sinon — ou un ``POST``
    auto-soumis quand la demande poussée exige ``response_mode=form_post``
    (Form Post Response Mode 1.0 §4, issue #165).
    """
    requested_mode = pushed.params.get("response_mode", "")
    if requested_mode == ResponseMode.FRAGMENT.value:
        mode = ResponseMode.FRAGMENT
    elif requested_mode == ResponseMode.FORM_POST.value:
        mode = ResponseMode.FORM_POST
    else:
        mode = ResponseMode.QUERY
    return PushError(
        error=error,
        error_description=description,
        status_code=400,
        redirect_uri=pushed.params.get("redirect_uri", ""),
        state=pushed.params.get("state", ""),
        response_mode=mode,
    )


class PushedAuthorizationUseCase:
    """Gère le cycle de vie des requêtes d'autorisation poussées.

    ``push()`` valide les paramètres (réutilisant le validateur standard),
    ``resolve()`` reconstruit la demande à chaque visite de ``/authorize``
    et ``complete()`` consomme définitivement la référence à l'émission de
    la réponse (RFC 9126 §4).
    """

    def __init__(
        self,
        par_config: PushedAuthorizationConfig,
        client_repository: ClientReader,
        pushed_repository: PushedAuthorizationRepository,
        scope_registry: ScopeRegistry | None = None,
        *,
        dpop: DpopProofValidator | None = None,
        client_assertions: ClientAssertionVerifier | None = None,
        request_object_resolver: RequestObjectResolver | None = None,
        client_attestations: ClientAttestationVerifier | None = None,
    ) -> None:
        """Prépare le use case avec ses dépendances de configuration et stockage.

        ``dpop`` (RFC 9449 §10.1) vérifie la preuve présentée au push ;
        sans injection, une preuve fournie est refusée plutôt qu'acceptée
        sans vérification. ``client_assertions`` (RFC 7523 §2.2) authentifie
        le client par ``client_assertion`` au push ; sans injection, une
        assertion fournie est refusée. ``request_object_resolver``
        (RFC 9101 §5) incorpore un ``request`` fourni au push **avant**
        validation — indispensable pour les clients FAPI, dont le request
        object signé porte les vrais paramètres (FAPI1-ADV-5.2.3-8).
        ``client_attestations`` (draft-ietf-oauth-attestation-based-client-auth
        §6.2) authentifie un client ``attest_jwt_client_auth`` au push ;
        sans injection, ces clients sont refusés.
        """
        self._config = par_config
        self._clients = client_repository
        self._pushed = pushed_repository
        self._scope_registry = scope_registry
        self._dpop = dpop
        self._client_assertions = client_assertions
        self._request_object_resolver = request_object_resolver
        self._client_attestations = client_attestations

    def _assertion_audiences(self, client: Client) -> tuple[str, ...]:
        """Audiences admises de la ``client_assertion`` du push (RFC 9126 §2).

        Pour un client FAPI2, l'issuer seul : ni l'URL du token endpoint ni
        celle du ``/par`` ne sont admises (FAPI2-SP-FINAL-5.3.2.1-8, le plan
        Final signe avec ``CreateClientAuthenticationAssertionClaimsWithIss-
        Audience``). Sinon issuer, URL du token endpoint et URL du endpoint
        PAR (RFC 9126 §6.1), sans doublon ni barre finale.
        """
        if client.fapi2_enabled:
            issuer = self._config.issuer.rstrip("/")
            return (issuer,) if issuer else ()
        values = (
            self._config.issuer,
            self._config.token_endpoint,
            self._config.par_endpoint,
        )
        return tuple(dict.fromkeys(value.rstrip("/") for value in values if value))

    async def _authenticate_client(
        self,
        params: dict[str, str],
        *,
        tls_certificate: ClientCertificate | None = None,
        attestation: str = "",
        attestation_pop: str = "",
    ) -> Client | PushError:
        """Authentifie le client du push ; retourne ``PushError`` ``invalid_client`` sinon.

        Le client est identifié par ``client_id`` ou, à défaut, par le
        ``iss`` non vérifié de la ``client_assertion`` (formulaire
        ``private_key_jwt`` — la signature reste intégralement contrôlée).
        La ``client_assertion`` est vérifiée avec la même chaîne que le
        token endpoint (RFC 7523 §2.2) et les audiences de
        :meth:`_assertion_audiences` — l'issuer seul pour un client FAPI2
        (FAPI2-SP-FINAL-5.3.2.1-8), issuer, URL du token endpoint et URL
        du ``/par`` sinon (RFC 9126 §2, exigence FAPI1 ``PAR-2``) —,
        toute autre ``aud`` étant refusée. Un client confidentiel sans
        aucun secret ni assertion est refusé (RFC 6749 §2.3.1).

        ``attestation`` / ``attestation_pop`` portent les en-têtes
        d'attestation client (§6.1) ; seuls un client
        ``attest_jwt_client_auth`` les consomme — les deux sont exigés
        (§6.4 : le ``client_id`` du corps doit valoir le ``sub`` de
        l'attestation, contrôle rendu par le vérificateur).

        ``tls_certificate`` porte le certificat client présenté en mTLS
        (RFC 8705 §2.1, lu depuis le contexte TLS ou les en-têtes du
        proxy) : c'est lui qui authentifie un client ``tls_client_auth``
        ou ``self_signed_tls_client_auth`` au push.
        """
        client_id = params.get("client_id", "")
        assertion = params.get("client_assertion", "")
        if not client_id and assertion and self._client_assertions is not None:
            client_id = self._client_assertions.issuer_of(assertion)
        client = await self._clients.find_by_id(client_id) if client_id else None
        if client is None or not client.is_active:
            return PushError(
                error="invalid_client",
                error_description="Client inconnu ou désactivé",
                status_code=401,
            )
        client_secret = params.get("client_secret", "")
        if client_secret and client.client_type is not ClientType.CONFIDENTIAL:
            return PushError(
                error="invalid_client",
                error_description="client_secret fourni mais le client n'est pas confidentiel",
                status_code=401,
            )
        detail = await authenticate_client(
            client,
            client_secret=client_secret,
            assertions=self._client_assertions,
            assertion_type=params.get("client_assertion_type", ""),
            assertion=assertion,
            assertion_audience=self._assertion_audiences(client),
            tls_certificate=tls_certificate,
            attestation_verifier=self._client_attestations,
            attestation=attestation,
            attestation_pop=attestation_pop,
        )
        if detail is not None:
            return PushError(
                error="invalid_client",
                error_description=detail,
                status_code=401,
            )
        return client

    async def push(
        self,
        params: dict[str, str],
        *,
        dpop_proof: str = "",
        tls_certificate: ClientCertificate | None = None,
        client_attestation: str = "",
        client_attestation_pop: str = "",
    ) -> PushResult | PushError:
        """Authentifie le client et persiste la requête poussée.

        La méthode accepte les paramètres de la demande d'autorisation
        (``response_type``, ``redirect_uri``, ``scope``, etc.) ainsi que
        ``client_id`` et éventuellement ``client_secret``. Le paramètre
        ``request_uri``, s'il est fourni, est rejeté conformément à la
        RFC 9126 §2 (interdiction d'inclure ``request_uri`` dans le push).
        Un ``request`` (RFC 9101) est résolu avant validation : pour un
        client FAPI, sa signature est contrôlée et ses seuls claims sont
        retenus (FAPI1-ADV-5.2.3-8), puis PKCE ``S256`` devient exigé
        (FAPI1-ADV-5.2.2-18).

        ``dpop_proof`` porte la preuve DPoP de l'en-tête (RFC 9449 §10.1) :
        validée, elle fixe le ``dpop_jkt`` de la demande à défaut de celui
        déclaré — tout écart entre les deux vaut ``invalid_dpop_proof``.

        ``client_attestation`` / ``client_attestation_pop`` portent les
        en-têtes d'attestation client (§6.1) du push ; leur rejet
        invalide vaut ``invalid_client`` (§6.4).

        ``tls_certificate`` porte le certificat client mTLS présenté au
        push (RFC 8705 §2.1) — requis pour authentifier un client
        ``tls_client_auth``, absent pour les autres méthodes.

        Paramètres invalides → propagation de l'erreur du validateur
        standard (``invalid_request``, ``invalid_scope``…).
        """
        request_uri = params.get("request_uri", "")

        if request_uri:
            return PushError(
                error="invalid_request",
                error_description="request_uri ne doit pas être inclus dans la requête "
                "de push (RFC 9126 §2)",
                status_code=400,
            )

        if self._request_object_resolver is not None:
            resolved = await self._request_object_resolver.resolve(params)
            if isinstance(resolved, RequestObjectError):
                return PushError(
                    error=resolved.error,
                    error_description=resolved.error_description,
                    status_code=400,
                )
            params = resolved

        authenticated = await self._authenticate_client(
            params,
            tls_certificate=tls_certificate,
            attestation=client_attestation,
            attestation_pop=client_attestation_pop,
        )
        if isinstance(authenticated, PushError):
            return authenticated
        client_id = authenticated.client_id
        params = {**params, "client_id": client_id}

        if authenticated.fapi_enabled or authenticated.fapi2_enabled:
            pkce_error = _fapi_pkce_error(params, fapi2=authenticated.fapi2_enabled)
            if pkce_error is not None:
                return pkce_error

        proof = await self._check_dpop_proof(params, dpop_proof)
        if isinstance(proof, PushError):
            return proof
        if proof is not None and "dpop_jkt" not in params:
            params = {**params, "dpop_jkt": proof.jkt}

        authorize_request = AuthorizeRequest(
            response_type=params.get("response_type", ""),
            client_id=client_id,
            redirect_uri=params.get("redirect_uri", ""),
            scope=params.get("scope", ""),
            state=params.get("state", ""),
            nonce=params.get("nonce", ""),
            code_challenge=params.get("code_challenge", ""),
            code_challenge_method=params.get("code_challenge_method", "S256"),
            response_mode=params.get("response_mode", ""),
            prompt=params.get("prompt", ""),
            max_age=parse_max_age(params.get("max_age", "")),
            acr_values=params.get("acr_values", ""),
            claims=params.get("claims", ""),
            dpop_jkt=params.get("dpop_jkt", ""),
            resource=params.get("resource", ""),
            openid2_realm=params.get("openid2_realm", ""),
            authorization_details=params.get("authorization_details", ""),
        )

        validated = await validate_authorization_request(
            authorize_request, self._clients, self._scope_registry
        )
        if isinstance(validated, AuthorizeError):
            return _validated_push_error(validated)

        reference = secrets.token_urlsafe(32)
        request_uri = f"{PUSHED_REQUEST_URI_PREFIX}{reference}"
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=self._config.ttl_seconds)

        pushed = PushedAuthorization(
            request_uri=request_uri,
            client_id=client_id,
            params={k: v for k, v in params.items() if k not in {"client_secret"}},
            expires_at=expires_at,
        )
        await self._pushed.save(pushed)

        return PushResult(
            request_uri=request_uri,
            expires_in=self._config.ttl_seconds,
        )

    async def _check_dpop_proof(
        self, params: dict[str, str], dpop_proof: str
    ) -> DPoPProof | PushError | None:
        """Valide la preuve DPoP du push et sa cohérence avec ``dpop_jkt`` (§10.1).

        Sans preuve : ``None`` (aucune exigence DPoP au push — le lien
        s'appliquera au token endpoint). Preuve fournie : elle doit être
        valide pour l'URL de ``/par`` (``htu``/``htm``, ``ath`` absent)
        et son empreinte doit égaler un ``dpop_jkt`` déjà déclaré.
        """
        if not dpop_proof:
            return None
        if self._dpop is None:
            return PushError(
                error="invalid_dpop_proof",
                error_description="Validation DPoP indisponible : preuve refusée",
            )
        result = await self._dpop.validate(
            proof=dpop_proof,
            htu=self._config.par_endpoint,
            method="POST",
        )
        if isinstance(result, DpopValidationError):
            return PushError(error="invalid_dpop_proof", error_description=result.error_description)
        declared = params.get("dpop_jkt", "")
        if declared and declared != result.jkt:
            return PushError(
                error="invalid_dpop_proof",
                error_description="dpop_jkt ne correspond pas à la preuve DPoP (RFC 9449 §10.1)",
            )
        return result

    async def resolve(self, request_uri: str, client_id: str) -> AuthorizeRequest | PushError:
        """Résout le ``request_uri`` pour ``/authorize`` (sans le consommer).

        Retourne la requête d'autorisation reconstruite, ou ``PushError`` :
        ``invalid_request_uri`` pour une référence inconnue, expirée ou
        déjà consommée (RFC 9101 §6.3), ``invalid_request`` pour un
        ``client_id`` incohérent. Quand la référence reste connue du store
        (expirée, consommée, client incohérent), l'erreur porte le contexte
        de redirection vers le callback du client poussé — transport
        ``/authorize`` RFC 6749 §4.1.2.1 (issue #160) ; une référence
        totalement inconnue ne fournit rien et la couche HTTP répond en
        page d'erreur. La consommation unique est appliquée à
        l'achèvement du flux (:meth:`complete`) et non à la première
        visite : la suite de conformance exige que réutiliser la même
        référence reste possible tant que l'authentification n'est pas
        terminée (issue conformance-suite #1296, FAPI2 §5.3.2.2 note 3).
        """
        pushed = await self._pushed.find_by_request_uri(request_uri)
        if pushed is None:
            return PushError(
                error="invalid_request_uri",
                error_description="request_uri inconnu ou expiré",
                status_code=400,
            )

        now = datetime.now(timezone.utc)
        if pushed.expires_at <= now:
            await self._pushed.delete(request_uri)
            return _invalid_pushed_error(
                pushed, error="invalid_request_uri", description="request_uri expiré"
            )

        if pushed.is_consumed:
            await self._pushed.delete(request_uri)
            return _invalid_pushed_error(
                pushed, error="invalid_request_uri", description="request_uri déjà utilisé"
            )

        if pushed.client_id != client_id:
            return _invalid_pushed_error(
                pushed,
                error="invalid_request",
                description="client_id ne correspond pas à la requête poussée",
            )

        return AuthorizeRequest(
            response_type=pushed.params.get("response_type", ""),
            client_id=pushed.params.get("client_id", client_id),
            redirect_uri=pushed.params.get("redirect_uri", ""),
            scope=pushed.params.get("scope", ""),
            state=pushed.params.get("state", ""),
            nonce=pushed.params.get("nonce", ""),
            code_challenge=pushed.params.get("code_challenge", ""),
            code_challenge_method=pushed.params.get("code_challenge_method", "S256"),
            response_mode=pushed.params.get("response_mode", ""),
            prompt=pushed.params.get("prompt", ""),
            max_age=parse_max_age(pushed.params.get("max_age", "")),
            acr_values=pushed.params.get("acr_values", ""),
            claims=pushed.params.get("claims", ""),
            dpop_jkt=pushed.params.get("dpop_jkt", ""),
            resource=pushed.params.get("resource", ""),
            openid2_realm=pushed.params.get("openid2_realm", ""),
            authorization_details=pushed.params.get("authorization_details", ""),
        )

    async def complete(self, request_uri: str) -> None:
        """Consomme définitivement la demande poussée à l'achèvement du flux.

        Appelé par ``/authorize`` lors de l'émission réussie de la réponse
        (code ou jetons) : la référence devient inutilisable (RFC 9126 §4).
        L'entrée n'est pas supprimée sur place mais marquée ``is_consumed`` :
        une réutilisation doit pouvoir être rejetée avec le transport
        ``/authorize`` (RFC 6749 §4.1.2.1, issue #160), ce qui exige que la
        référence reste connue du store — la purge physique est faite par
        :meth:`resolve` à la visite suivante. Silencieux si la référence a
        disparu (expiration ou consommation concurrente).
        """
        pushed = await self._pushed.find_by_request_uri(request_uri)
        if pushed is None:
            return
        await self._pushed.consume(request_uri)
