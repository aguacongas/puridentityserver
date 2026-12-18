"""Initiation verifier et validation des présentations OpenID4VP (issue #224).

Implémente le profil de vérification OpenID4VP 1.0 Final en ``direct_post.jwt``
(HAIP) :

- ``create_presentation_request`` : construit le request object signé
  (``typ = oauth-authz-req+jwt``, ``aud = https://self-issued.me/v2``) avec un
  ``client_id`` ``x509_hash:`` issu de la PKI du verifier, une clé de
  chiffrement éphémère P-256 par requête (HAIP §5-6 interdit tout réemploi),
  le ``dcql_query`` et le ``client_metadata`` attendus ;
- ``get_request_object`` : sert le request object au ``request_uri`` (GET
  idempotent, ou re-signé avec le ``wallet_nonce`` en POST) ;
- ``validate_presentation_response`` : déchiffre le JWE ``ECDH-ES`` de la
  réponse, contrôle le SD-JWT présenté (signatures du credential et du
  ``kb+jwt``, ``nonce``, ``aud``, ``sd_hash``, ``iat``, ``vct`` demandé par la
  DCQL query et révocation via la status list référencée) et rend le verdict de
  la section 8.2 (200 ``{"redirect_uri": ...}`` ou 4xx motivé).

Les vérifications de signature du credential ne s'appliquent que si un JWKS
public de confiance est configuré (``oid4vp_credential_jwks``) : sans lui, la
présentation est acceptée sans contrôle de l'émetteur (mode witness). Un
credential portant le claim ``status`` est rejeté si sa status list n'est pas
lisible ou inaccessible (échec du fetch = rejet : un verifier qui ne peut pas
constater l'absence de révocation n'accepte pas le credential).
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import time
import uuid
import zlib
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import jwt as pyjwt
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from jwt.api_jwk import PyJWK

from puridentityserver.domain.jwe import ECDH_ES
from puridentityserver.infrastructure.jwe import (
    b64u,
    b64u_decode,
    decrypt_compact_ecdh_es,
    ec_jwk,
    ec_public_key,
    protected_header,
)
from puridentityserver.infrastructure.oid4vp_pki import (
    VerifierPKI,
    VerifierPKIRepository,
    generate_verifier_pki,
)
from puridentityserver.infrastructure.status_list import StatusListFetcher
from puridentityserver.templating import Renderer, default_renderer, safe_fragment

#: Media type du request object servi au ``request_uri`` (RFC 9101 §4.4).
REQUEST_OBJECT_MEDIA_TYPE = "application/oauth-authz-req+jwt"

#: ``response_type`` / ``response_mode`` du profil ``direct_post.jwt``.
RESPONSE_TYPE_VP = "vp_token"
RESPONSE_MODE_DIRECT_POST_JWT = "direct_post.jwt"

#: Valeur de ``typ`` exigée sur le request object (OID4VP 1.0 Final §5).
REQUEST_OBJECT_TYP = "oauth-authz-req+jwt"

#: Audience du request object, fixée par OID4VP §5.8 sur l'issuer SIOP v2.
SELF_ISSUED_AUDIENCE = "https://self-issued.me/v2"

#: Valeur de ``typ`` exigée sur le key binding JWT (SD-JWT §4.3).
KEY_BINDING_TYP = "kb+jwt"

#: Valeur de ``typ`` du credential SD-JWT émis par la suite (Appendix B.3.4).
SD_JWT_TYP = "dc+sd-jwt"

#: Méthodes de chiffrement annoncées : A128GCM en tête, le wallet prend la
#: première (HAIP §5 exige les deux valeurs).
SUPPORTED_ENC_VALUES = ("A128GCM", "A256GCM")

#: Format de credential unique exigé du wallet (``dc+sd-jwt`` = SD-JWT VC).
CREDENTIAL_FORMAT_DC_SD_JWT = "dc+sd-jwt"

#: ``vct`` du credential PID produit par la suite de conformance.
DEFAULT_VCT = "urn:eudi:pid:1"

#: Taille du nonce en octets (43 caractères base64url : borne haute des
#: exigences de la suite, 16 à 43 caractères et > 96 bits).
NONCE_SIZE_BYTES = 32

#: Tolérance horaire du ``iat`` du kb-jwt, en secondes (± 5 minutes ; les
#: modules ``KbJwtIatInPast`` / ``KbJwtIatInFuture`` décalent d'un an).
IAT_TOLERANCE_SECONDS = 300

#: Nombre maximal de demandes de présentation conservées en mémoire (FIFO).
MAX_PENDING_REQUESTS = 32

#: Claims autorisés du key binding JWT (SD-JWT §4.3, aucun autre).
KEY_BINDING_CLAIMS = frozenset({"iat", "aud", "nonce", "sd_hash"})

#: Algorithmes acceptés pour la signature du credential (EC par défaut de la
#: suite, RSA toléré si le seed de configuration change de type de clé).
CREDENTIAL_SIGNATURE_ALGORITHMS = ("ES256", "RS256")

#: Valeur de ``typ`` exigée sur le Status List Token (OTSL §5.1).
STATUS_LIST_TYP = "statuslist+jwt"

#: Taille maximale du bitstring décompressé (64 Ko = 524 288 entrées) : borne
#: anti-bombe de décompression, très au-dessus des status list réalistes.
_MAX_STATUS_LIST_BYTES = 64 * 1024


class PresentationRejectedError(ValueError):
    """Rejet d'une présentation au ``response_uri`` : motif affichable en 4xx."""


class SessionMismatchError(ValueError):
    """Page de résultat visitée dans une autre session que celle d'initiation.

    HAIP §5.1 : le verifier doit rejeter le retour de redirection quand le
    wallet (ou le navigateur) arrive avec une session différente de celle
    dans laquelle la demande a été initiée (protection anti-phishing).
    """


@dataclass(frozen=True)
class VerificationOutcome:
    """Verdict de la vérification d'une présentation, pour la page de résultat.

    Attributes:
        accepted: ``True`` si la présentation a été acceptée (200).
        reason: motif du rejet, chaîne vide si acceptée.
        claims: claims du payload issuer du credential accepté, rendus sur la
            page de résultat ; vides en cas de rejet (aucun payload n'est
            conservé, la page ne montre que le motif).
    """

    accepted: bool
    reason: str
    claims: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PresentationRequestCreated:
    """Demande de présentation créée, à transmettre au wallet.

    Attributes:
        request_id: identifiant de la demande (segment du ``response_uri``).
        client_id: ``client_id`` ``x509_hash:`` du verifier.
        request_uri: URL publique du request object signé.
        nonce: nonce de la requête, repris dans le ``kb+jwt``.
        request_object: request object JWT signé (repris tel quel en GET).
    """

    request_id: str
    client_id: str
    request_uri: str
    nonce: str
    request_object: str


@dataclass(frozen=True)
class PresentationResponseResult:
    """Issue du POST du wallet sur le ``response_uri``.

    Attributes:
        status_code: code HTTP de la réponse (200 accepté, 400 rejeté).
        body: corps JSON strict (``redirect_uri`` ou erreur OAuth).
        detail: motif du rejet, chaîne vide si acceptée.
    """

    status_code: int
    body: dict[str, Any]
    detail: str

    @property
    def accepted(self) -> bool:
        """Vrai quand la présentation a été acceptée (réponse 200)."""
        return self.status_code == 200


@dataclass
class _PendingRequest:
    """État d'une demande de présentation en attente de réponse wallet."""

    request_id: str
    client_id: str
    request_object: str
    signing_key: ec.EllipticCurvePrivateKey
    signing_header: dict[str, Any]
    nonce: str
    response_uri: str
    encryption_key: ec.EllipticCurvePrivateKey
    encryption_kid: str
    created_at: datetime
    vct_values: tuple[str, ...] = ()
    outcome: VerificationOutcome | None = None
    session_sid: str = ""


class OID4VPVerifierUseCase:
    """Initiation et validation des présentations OpenID4VP du verifier.

    Le registre des demandes en attente vit en mémoire (FIFO bornée) : une
    présentation n'est acceptée que si sa demande a été créée par ce
    processus, ce qui interdit tout rejeu de ``response_uri``.
    """

    def __init__(
        self,
        *,
        issuer: str,
        pki_repository: VerifierPKIRepository,
        credential_jwks: tuple[dict[str, Any], ...] = (),
        credential_trust_anchor_pem: str = "",
        status_list_fetcher: StatusListFetcher | None = None,
        renderer: Renderer | None = None,
    ) -> None:
        """Initialise le verifier.

        Args:
            issuer: URL de base de l'OP, servant de préfixe aux ``response_uri``.
            pki_repository: dépôt de la PKI (CA + leaf de signature).
            credential_jwks: JWKS public de confiance pour la signature des
                credentials ; vide = signature non contrôlée (mode witness),
                sauf ancre X.509 configurée.
            credential_trust_anchor_pem: PEM du certificat racine de confiance
                pour la résolution de la chaîne ``x5c`` du credential (HAIP
                §6.1.1) et publication des ``trusted_authorities`` (aki) de la
                DCQL query (HAIP §5) ; chaîne vide = résolution X.509 inactive.
            status_list_fetcher: fetcher de la status list référencée par un
                credential (OTSL) ; ``None`` = tout credential portant le claim
                ``status`` est rejeté (échec de contrôle de révocation).
            renderer: rendu des pages HTML (résultat de présentation) ;
                ``None`` = renderer par défaut (marque vide).

        Raises:
            ValueError: si l'ancre de confiance n'est pas un certificat PEM
                valide (erreur de configuration, détectée au démarrage).
        """
        self._issuer = issuer.rstrip("/")
        self._pki_repository = pki_repository
        self._credential_jwks = credential_jwks
        self._trust_anchor = _load_trust_anchor(credential_trust_anchor_pem)
        self._anchor_aki = _authority_key_identifier(self._trust_anchor)
        self._status_list_fetcher = status_list_fetcher
        self._renderer = renderer if renderer is not None else default_renderer()
        self._pki_cache: VerifierPKI | None = None
        self._pending: OrderedDict[str, _PendingRequest] = OrderedDict()

    def create_presentation_request(
        self, *, dcql_query: Mapping[str, Any] | None = None, session_sid: str = ""
    ) -> PresentationRequestCreated:
        """Crée une demande de présentation et signe son request object.

        Chaque appel génère un nonce et une clé de chiffrement éphémère
        distincts (HAIP §5-6, ``VP1FinalCheckEncryptionKeyNotReused``).

        Args:
            dcql_query: requête DCQL complète, défaut : credential PID
                ``dc+sd-jwt`` unique.
            session_sid: ``sid`` de la session navigateur dans laquelle la
                demande est initiée (HAIP §5.1), chaîne vide pour une
                initiation serveur sans session ; la page de résultat devra
                alors être visitée avec la même session.

        Returns:
            La demande créée, prête à être soumise au wallet.
        """
        pki = self._pki()
        request_id = uuid.uuid4().hex
        nonce = b64u(secrets.token_bytes(NONCE_SIZE_BYTES))
        response_uri = f"{self._issuer}/oid4vp/vp_response/{request_id}"
        encryption_key = ec.generate_private_key(ec.SECP256R1())
        encryption_public = encryption_key.public_key()
        kid = _jwk_thumbprint(ec_jwk(encryption_public))
        claims = self._request_object_claims(
            client_id=pki.client_id,
            response_uri=response_uri,
            nonce=nonce,
            kid=kid,
            encryption_public=encryption_public,
            dcql_query=dcql_query,
        )
        header = {"typ": REQUEST_OBJECT_TYP, "x5c": pki.x5c, "kid": pki.leaf_thumbprint}
        request_object = pyjwt.encode(
            claims,
            pki.leaf_private_key,
            algorithm="ES256",
            headers=header,
        )
        pending = _PendingRequest(
            request_id=request_id,
            client_id=pki.client_id,
            request_object=request_object,
            signing_key=pki.leaf_private_key,
            signing_header=header,
            nonce=nonce,
            response_uri=response_uri,
            encryption_key=encryption_key,
            encryption_kid=kid,
            created_at=datetime.now(timezone.utc),
            vct_values=_requested_vct_values(claims["dcql_query"]),
            session_sid=session_sid,
        )
        self._register(pending)
        return PresentationRequestCreated(
            request_id=request_id,
            client_id=pki.client_id,
            request_uri=f"{self._issuer}/oid4vp/request_uri/{request_id}",
            nonce=nonce,
            request_object=request_object,
        )

    def get_request_object(self, request_id: str, *, wallet_nonce: str | None = None) -> str | None:
        """Sert le request object d'une demande au ``request_uri``.

        En mode ``request_uri_method = post``, le wallet transmet un
        ``wallet_nonce`` de formulaire : le request object est alors re-signé
        avec ce claim supplémentaire (OID4VP 1.0 Final §5.10).

        Args:
            request_id: identifiant de la demande.
            wallet_nonce: ``wallet_nonce`` posté par le wallet, ou ``None``
                pour servir le request object d'origine (GET).

        Returns:
            Le JWT signé, ou ``None`` si la demande est inconnue.
        """
        pending = self._pending.get(request_id)
        if pending is None:
            return None
        if wallet_nonce is None:
            return pending.request_object
        claims = pyjwt.decode(pending.request_object, options={"verify_signature": False})
        claims["wallet_nonce"] = wallet_nonce
        return pyjwt.encode(
            claims,
            pending.signing_key,
            algorithm="ES256",
            headers=pending.signing_header,
        )

    def validate_presentation_response(
        self, request_id: str, *, response: str
    ) -> PresentationResponseResult:
        """Valide la présentation chiffrée postée par le wallet.

        Toute anomalie (JWE non déchiffrable, ``sd_hash``/``nonce``/``aud``
        erroné, ``iat`` hors tolérance, signature invalide) produit une
        réponse 400 motivée — comportement attendu des modules négatifs du
        plan de certification.

        Args:
            request_id: identifiant de la demande (segment du ``response_uri``).
            response: ``response`` du formulaire, JWE compact ECDH-ES.

        Returns:
            Le résultat à servir au wallet (200 avec ``redirect_uri``, 400
            avec l'erreur, ou 404 si la demande est inconnue).
        """
        pending = self._pending.get(request_id)
        if pending is None:
            return PresentationResponseResult(
                status_code=404,
                body={
                    "error": "invalid_request",
                    "error_description": "demande de presentation inconnue",
                },
                detail="demande de présentation inconnue",
            )
        try:
            credential = self._presented_credential(pending, response)
            claims = self._verify_credential(pending, credential)
        except PresentationRejectedError as rejected:
            reason = str(rejected)
            pending.outcome = VerificationOutcome(accepted=False, reason=reason)
            return PresentationResponseResult(
                status_code=400,
                body={"error": "invalid_request", "error_description": reason},
                detail=reason,
            )
        pending.outcome = VerificationOutcome(accepted=True, reason="", claims=claims)
        return PresentationResponseResult(
            status_code=200,
            body={"redirect_uri": f"{self._issuer}/oid4vp/result/{request_id}"},
            detail="",
        )

    def result_page(self, request_id: str, *, session_sid: str = "") -> str | None:
        """Construit la page HTML de résultat visitée via le ``redirect_uri``.

        La page acceptée liste les claims du credential présenté (payload
        issuer déjà vérifié) sous le titre ; la page refusée ne montre que
        le motif, sans aucun claim.

        HAIP §5.1 : quand la demande a été initiée dans une session
        navigateur, la visite doit porter la même session — sinon la page
        est refusée (``SessionMismatchError``). Une demande initiée sans
        session (initiation serveur) n'a aucune session de référence et
        reste consultable par son ``request_id``.

        Args:
            request_id: identifiant de la demande.
            session_sid: ``sid`` de la session visitant la page.

        Returns:
            La page HTML, ou ``None`` si la demande est inconnue.

        Raises:
            SessionMismatchError: si la session de visite diffère de celle
                d'initiation de la demande.
        """
        pending = self._pending.get(request_id)
        if pending is None:
            return None
        if pending.session_sid and pending.session_sid != session_sid:
            raise SessionMismatchError(
                "session differente de celle dans laquelle la demande a ete initiée"
            )
        if pending.outcome is None or not pending.outcome.accepted:
            reason = pending.outcome.reason if pending.outcome else "réponse non reçue"
            heading, detail = "Presentation refusee", reason
            claims_html = ""
        else:
            heading = "Presentation acceptee"
            detail = "La credential a ete verifiee avec succes."
            claims_html = _claims_html(pending.outcome.claims)
        # Les valeurs portent la requête (request_id), le wallet (motif de
        # rejet) ou l'émetteur (claims) : le template autoescape heading,
        # detail et request_id (règle Sonar S5131) ; le claims_html pré-construit
        # est injecté tel quel — il échappe déjà chaque clé et valeur via
        # html.escape.
        return self._renderer.render(
            "oid4vp_result.html",
            {
                "title_label": "résultat",
                "heading": heading,
                "detail": detail,
                "claims_html": safe_fragment(claims_html),
                "request_id": request_id,
            },
        )

    def _pki(self) -> VerifierPKI:
        """Charge la PKI du verifier, la générant et la persistant si absente."""
        if self._pki_cache is None:
            pki = self._pki_repository.load()
            if pki is None:
                pki = generate_verifier_pki()
                self._pki_repository.save(pki)
            self._pki_cache = pki
        return self._pki_cache

    def _register(self, pending: _PendingRequest) -> None:
        """Ajoute une demande au registre FIFO en bornant sa taille."""
        self._pending[pending.request_id] = pending
        while len(self._pending) > MAX_PENDING_REQUESTS:
            self._pending.popitem(last=False)

    def _default_dcql_query(self) -> dict[str, Any]:
        """Requête DCQL de défaut : credential PID ``dc+sd-jwt`` unique.

        Quand une ancre de confiance est configurée, la query porte aussi
        ``trusted_authorities`` (type ``aki``, HAIP §5 / OID4VP §6.1.1.1) :
        le wallet filtre les credentials dont la chaîne ``x5c`` ne monte
        pas jusqu'à cette ancre.
        """
        credential: dict[str, Any] = {
            "id": "pid",
            "format": CREDENTIAL_FORMAT_DC_SD_JWT,
            "meta": {"vct_values": [DEFAULT_VCT]},
        }
        authorities = self._trusted_authorities()
        if authorities:
            credential["trusted_authorities"] = authorities
        return {"credentials": [credential]}

    def _trusted_authorities(self) -> list[dict[str, Any]]:
        """Entrées ``trusted_authorities`` dérivées de l'ancre (aki).

        La valeur ``aki`` est le Subject Key Identifier de l'ancre encodé
        en base64url (OID4VP §6.1.1.1) : il doit correspondre à l'Authority
        Key Identifier des certificats de la chaîne ``x5c`` émise sous cette
        ancre. Sans ancre configurée, aucune entrée.
        """
        if self._anchor_aki is None:
            return []
        return [{"type": "aki", "values": [self._anchor_aki]}]

    def _request_object_claims(
        self,
        *,
        client_id: str,
        response_uri: str,
        nonce: str,
        kid: str,
        encryption_public: ec.EllipticCurvePublicKey,
        dcql_query: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """Construit les claims du request object (OID4VP 1.0 Final §5)."""
        query: dict[str, Any] = (
            dict(dcql_query) if dcql_query is not None else self._default_dcql_query()
        )
        return {
            "iss": client_id,
            "aud": SELF_ISSUED_AUDIENCE,
            "client_id": client_id,
            "response_type": RESPONSE_TYPE_VP,
            "response_mode": RESPONSE_MODE_DIRECT_POST_JWT,
            "response_uri": response_uri,
            "nonce": nonce,
            "iat": int(time.time()),
            "dcql_query": query,
            "client_metadata": _client_metadata(kid, encryption_public),
        }

    def _presented_credential(self, pending: _PendingRequest, response: str) -> str:
        """Déchiffre la réponse du wallet et en extrait le SD-JWT présenté.

        Args:
            pending: demande à laquelle la réponse se rattache.
            response: JWE compact posté par le wallet.

        Returns:
            La chaîne SD-JWT (credential + disclosures + kb-jwt).

        Raises:
            PresentationRejectedError: si le JWE ou le ``vp_token`` est invalide.
        """
        payload = self._decrypt_payload(pending, response)
        vp_token = payload.get("vp_token")
        if not isinstance(vp_token, dict) or len(vp_token) != 1:
            raise PresentationRejectedError("vp_token attendu comme objet d'un credential unique")
        credentials = next(iter(vp_token.values()))
        if not isinstance(credentials, list) or len(credentials) != 1:
            raise PresentationRejectedError(
                "vp_token doit contenir un tableau d'un seul credential"
            )
        credential = credentials[0]
        if not isinstance(credential, str) or not credential:
            raise PresentationRejectedError("credential sd-jwt absent du vp_token")
        return credential

    def _decrypt_payload(self, pending: _PendingRequest, response: str) -> dict[str, Any]:
        """Déchiffre le JWE ``ECDH-ES`` de la réponse avec la clé de la demande.

        Raises:
            PresentationRejectedError: si le document est illisible, le ``kid``
                inconnu ou le déchiffrement échoue.
        """
        try:
            header = protected_header(response)
        except ValueError as exc:
            raise PresentationRejectedError("response de presentation illisible") from exc
        if header.get("kid") != pending.encryption_kid:
            raise PresentationRejectedError("kid de chiffrement inconnu")
        try:
            plaintext = decrypt_compact_ecdh_es(response, private_key=pending.encryption_key)
            payload = json.loads(plaintext)
        except (ValueError, TypeError) as exc:
            raise PresentationRejectedError("response de presentation non dechiffrable") from exc
        if not isinstance(payload, dict):
            raise PresentationRejectedError("payload de response attendu comme objet JSON")
        return payload

    def _verify_credential(self, pending: _PendingRequest, credential: str) -> Mapping[str, Any]:
        """Contrôle le SD-JWT présenté : structure, kb-jwt et signatures.

        Args:
            pending: demande à laquelle la présentation se rattache.
            credential: chaîne SD-JWT présentée (credential + disclosures + kb-jwt).

        Returns:
            Le payload issuer du credential, une fois tous les contrôles
            passés : ses claims alimentent la page de résultat.

        Raises:
            PresentationRejectedError: dès la première anomalie détectée.
        """
        issuer_jwt, hashed_prefix, key_binding = _split_presented(credential)
        _verify_sd_jwt_header(issuer_jwt)
        kb_claims = _read_key_binding(key_binding)
        expected_hash = b64u(hashlib.sha256(hashed_prefix.encode("ascii")).digest())
        if kb_claims.get("nonce") != pending.nonce:
            raise PresentationRejectedError("nonce du kb-jwt invalide")
        if kb_claims.get("aud") != pending.client_id:
            raise PresentationRejectedError("audience du kb-jwt invalide")
        if kb_claims.get("sd_hash") != expected_hash:
            raise PresentationRejectedError("sd_hash du kb-jwt invalide")
        _verify_binding_iat(kb_claims["iat"])
        issuer_payload = _unverified_payload(issuer_jwt, label="credential")
        _verify_key_binding_signature(key_binding, issuer_payload)
        self._verify_issuer_signature(issuer_jwt, label="credential")
        _verify_vct(pending.vct_values, issuer_payload)
        self._verify_status(issuer_payload)
        return issuer_payload

    def _verify_issuer_signature(self, issuer_jwt: str, *, label: str) -> None:
        """Vérifie la signature d'un JWT signé par l'émetteur (credential, status list).

        Deux éléments de confiance sont consultés dans l'ordre (HAIP §4.1) :
        le JWKS ``oid4vp_credential_jwks``, puis la chaîne ``x5c`` de
        l'en-tête résolue jusqu'à l'ancre ``oid4vp_credential_trust_anchor_pem``.

        Sans aucun des deux, le contrôle est escamoté (le rejet des modules
        ``InvalidCredentialSignature`` repose sur ce réglage ; mode witness).

        Args:
            issuer_jwt: JWT compact à vérifier.
            label: nom du jeton, repris dans les motifs de rejet.

        Raises:
            PresentationRejectedError: si aucune clé de confiance ne valide
                la signature.
        """
        if self._credential_jwks:
            if self._matches_trusted_jwks(issuer_jwt, label=label):
                return
            if self._trust_anchor is None:
                raise PresentationRejectedError(
                    f"signature du {label} non appariee au JWKS de confiance"
                )
        elif self._trust_anchor is None:
            return
        self._verify_x5c_signature(issuer_jwt, label=label)

    def _matches_trusted_jwks(self, issuer_jwt: str, *, label: str) -> bool:
        """Cherche une clé du JWKS de confiance validant la signature.

        Args:
            issuer_jwt: JWT compact à vérifier.
            label: nom du jeton, repris dans les motifs de rejet.

        Returns:
            ``True`` dès qu'une clé valide le jeton.

        Raises:
            PresentationRejectedError: si une clé malformée empêche le
                contrôle et qu'aucune ancre X.509 ne peut servir de repli.
        """
        for raw_key in self._credential_jwks:
            try:
                key = PyJWK.from_dict(raw_key).key
                pyjwt.decode(
                    issuer_jwt,
                    key,
                    algorithms=list(CREDENTIAL_SIGNATURE_ALGORITHMS),
                    options={
                        "verify_aud": False,
                        "verify_exp": False,
                        "verify_nbf": False,
                        "verify_iat": False,
                    },
                )
            except pyjwt.InvalidSignatureError:
                continue
            except (pyjwt.PyJWTError, TypeError, ValueError) as exc:
                # Type de clé inattendu (RSA/oct contre un ES256) ou JWK malformée.
                if self._trust_anchor is None:
                    raise PresentationRejectedError(f"{label} illisible") from exc
                continue
            return True
        return False

    def _verify_x5c_signature(self, issuer_jwt: str, *, label: str) -> None:
        """Vérifie un JWT par la chaîne ``x5c`` de son en-tête (HAIP §4.1).

        La chaîne est validée jusqu'à l'ancre de confiance, puis le jeton
        est vérifié avec la clé publique du certificat leaf.

        Args:
            issuer_jwt: JWT compact à vérifier.
            label: nom du jeton, repris dans les motifs de rejet.

        Raises:
            PresentationRejectedError: si l'en-tête est illisible, sans
                ``x5c``, si le chemin n'atteint pas l'ancre, ou si la
                signature du jeton est invalide.
        """
        if self._trust_anchor is None:
            return
        try:
            header = pyjwt.get_unverified_header(issuer_jwt)  # NOSONAR(S5659) — en-tête lu pour x5c
        except pyjwt.PyJWTError as exc:
            raise PresentationRejectedError(f"{label} illisible") from exc
        leaf = _verify_x5c_path(_x5c_chain(header, label=label), self._trust_anchor)
        public_key = leaf.public_key()
        if not isinstance(public_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            raise PresentationRejectedError(f"cle x5c du {label} non supportee")
        try:
            pyjwt.decode(
                issuer_jwt,
                public_key,
                algorithms=list(CREDENTIAL_SIGNATURE_ALGORITHMS),
                options={
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except pyjwt.PyJWTError as exc:
            raise PresentationRejectedError(
                f"signature du {label} non validee par la chaine x5c"
            ) from exc

    def _verify_status(self, payload: Mapping[str, Any]) -> None:
        """Contrôle que le credential référencé n'est pas révoqué (OTSL §8.3).

        Un credential sans claim ``status`` n'est pas concerné. Tout autre
        écart — référence illisible, fetch impossible, token invalide, index
        hors bornes, bit ``INVALID`` — rejette la présentation : sans lecture
        du statut, le verifier ne peut pas constater l'absence de révocation.

        Raises:
            PresentationRejectedError: dès le premier écart détecté.
        """
        status = payload.get("status")
        if status is None:
            return
        uri, index = _status_list_reference(status)
        token = self._fetch_status_list(uri)
        bits = self._status_list_bits(token, uri)
        if _status_at(bits, index):
            raise PresentationRejectedError("credential revoque (status list)")

    def _fetch_status_list(self, uri: str) -> str:
        """Récupère le Status List Token publié à ``uri`` (OTSL §8.1).

        Raises:
            PresentationRejectedError: si le fetcher n'est pas configuré ou si
                le token est inaccessible (échec de fetch = rejet).
        """
        if self._status_list_fetcher is None:
            raise PresentationRejectedError("status list non configuree (fetch impossible)")
        token = self._status_list_fetcher.fetch(uri)
        if token is None:
            raise PresentationRejectedError("status list inaccessible (fetch impossible)")
        return token

    def _status_list_bits(self, token: str, uri: str) -> bytes:
        """Contrôle le Status List Token et en décompresse le bitstring ``lst``.

        Les contrôles reprennent ceux du credential : ``typ``, signature de
        l'émetteur (même JWKS de confiance), plus l'identité du token
        (``sub`` = ``uri`` demandée, OTSL §5.1).

        Raises:
            PresentationRejectedError: sur tout écart.
        """
        header = _status_list_header(token)
        if header.get("typ") != STATUS_LIST_TYP:
            raise PresentationRejectedError(f"typ du status list token attendu {STATUS_LIST_TYP}")
        payload = _unverified_payload(token, label="status list")
        if payload.get("sub") != uri:
            raise PresentationRejectedError("sub du status list token incoherent avec l'uri")
        self._verify_issuer_signature(token, label="status list")
        return _status_list_lst(payload)


def _claims_html(claims: Mapping[str, Any]) -> str:
    """Rend les claims du credential accepté en liste ``<dl>`` échappée HTML.

    Chaque clé et chaque valeur est échappée (règle Sonar S5131) : les
    claims proviennent de l'émetteur et la page de résultat est servie telle
    quelle par le navigateur. Les valeurs non chaînes (objets comme ``cnf``,
    nombres) sont sérialisées en JSON compact avant échappement.

    Args:
        claims: claims du payload issuer du credential accepté.

    Returns:
        Les balises ``<dl>`` avec une entrée par claim, chaîne vide s'il n'y
        a aucune claim à afficher.
    """
    if not claims:
        return ""
    entries = []
    for key, value in claims.items():
        if isinstance(value, str):
            text = value
        else:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        entries.append(f"<dt>{html.escape(str(key))}</dt><dd>{html.escape(text)}</dd>")
    return f"<dl>{''.join(entries)}</dl>"


def _requested_vct_values(dcql_query: object) -> tuple[str, ...]:
    """Union des ``vct_values`` de toutes les credentials de la DCQL query.

    Une query sans ``meta.vct_values`` ne contraint pas le type du credential
    présenté : la contrôle du ``vct`` est alors sans objet.
    """
    if not isinstance(dcql_query, dict):
        return ()
    credentials = dcql_query.get("credentials")
    if not isinstance(credentials, list):
        return ()
    values: list[str] = []
    for credential in credentials:
        if not isinstance(credential, dict):
            continue
        meta = credential.get("meta")
        if not isinstance(meta, dict):
            continue
        vct_values = meta.get("vct_values")
        if isinstance(vct_values, list):
            values.extend(vct for vct in vct_values if isinstance(vct, str))
    return tuple(values)


def _verify_vct(vct_values: tuple[str, ...], payload: Mapping[str, Any]) -> None:
    """Contrôle que le ``vct`` présenté appartient aux types demandés (DCQL).

    Raises:
        PresentationRejectedError: si le credential est d'un type non demandé
            ou ne revendique aucun ``vct``.
    """
    if not vct_values:
        return
    vct = payload.get("vct")
    if not isinstance(vct, str) or vct not in vct_values:
        raise PresentationRejectedError("vct du credential non demande par la DCQL query")


def _status_list_reference(status: object) -> tuple[str, int]:
    """Extrait ``uri`` et ``idx`` de la référence ``status.status_list`` (OTSL §6.2).

    Raises:
        PresentationRejectedError: si la référence est absente ou illisible.
    """
    if not isinstance(status, dict):
        raise PresentationRejectedError("claim status attendu comme objet JSON")
    reference = status.get("status_list")
    if not isinstance(reference, dict):
        raise PresentationRejectedError("status.status_list absent du credential")
    uri = reference.get("uri")
    index = reference.get("idx")
    if not isinstance(uri, str) or not uri:
        raise PresentationRejectedError("uri de la status list absente")
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        raise PresentationRejectedError("idx de la status list invalide")
    return uri, index


def _status_list_header(token: str) -> dict[str, Any]:
    """Lit l'en-tête unprotected du Status List Token (sans rien vérifier).

    Raises:
        PresentationRejectedError: si le jeton n'est pas un JWT lisible.
    """
    try:
        header = pyjwt.get_unverified_header(token)  # NOSONAR(S5659)
    except pyjwt.PyJWTError as exc:
        raise PresentationRejectedError("status list token illisible") from exc
    if not isinstance(header, dict):
        raise PresentationRejectedError("en-tête du status list token attendu comme objet JSON")
    return header


def _status_list_lst(payload: Mapping[str, Any]) -> bytes:
    """Décompresse le bitstring ``lst`` du Status List Token (OTSL §5.1).

    Seul ``bits = 1`` est géré : chaque entrée du status list correspond alors
    à un bit du ``lst`` décompressé.

    Raises:
        PresentationRejectedError: si le claim ``status_list`` est incomplet,
            si ``bits`` n'est pas géré ou si le bitstring est illisible.
    """
    status_list = payload.get("status_list")
    if not isinstance(status_list, dict):
        raise PresentationRejectedError("claim status_list absent du status list token")
    if status_list.get("bits") != 1:
        raise PresentationRejectedError("bits du status list token non géré (1 attendu)")
    encoded = status_list.get("lst")
    if not isinstance(encoded, str):
        raise PresentationRejectedError("lst du status list token absent")
    return _decompress_status_list(encoded)


def _decompress_status_list(encoded: str) -> bytes:
    """Décode le ``lst`` base64url puis le décompresse, sortie bornée.

    La borne de décompression protège contre un ``lst`` compressé qui se
    déplierait en mémoire sans fin (bombes de décompression).

    Raises:
        PresentationRejectedError: si le contenu est illisible ou dépasse la
            taille maximale.
    """
    try:
        compressed = b64u_decode(encoded)
        inflater = zlib.decompressobj()
        raw = inflater.decompress(compressed, _MAX_STATUS_LIST_BYTES + 1)
        complete = inflater.eof
    except (ValueError, zlib.error) as exc:
        raise PresentationRejectedError("lst du status list token illisible") from exc
    if not complete or len(raw) > _MAX_STATUS_LIST_BYTES:
        raise PresentationRejectedError("lst du status list token hors bornes")
    return raw


def _status_at(bits: bytes, index: int) -> int:
    """Retourne le statut de l'entrée ``index`` (1 = INVALID, OTSL §5.1).

    Le ``lst`` est un bitstring ordonné ``lsb-first`` : le bit de poids faible
    de chaque octet porte l'entrée la moins significative (OTSL §5.1).

    Raises:
        PresentationRejectedError: si ``index`` est hors bornes du bitstring.
    """
    if index >= len(bits) * 8:
        raise PresentationRejectedError("index hors bornes de la status list")
    return (bits[index // 8] >> (index % 8)) & 1


def _client_metadata(kid: str, encryption_public: ec.EllipticCurvePublicKey) -> dict[str, Any]:
    """Construit le ``client_metadata`` attendu (OID4VP Appendix B.2.2).

    Exactement trois paramètres autorisés par la suite : ``jwks`` (clé
    éphémère d'une seule requête), ``vp_formats_supported`` et
    ``encrypted_response_enc_values_supported``.
    """
    jwk = dict(ec_jwk(encryption_public))
    jwk.update({"kid": kid, "alg": ECDH_ES, "use": "enc"})
    return {
        "jwks": {"keys": [jwk]},
        "vp_formats_supported": {CREDENTIAL_FORMAT_DC_SD_JWT: {}},
        "encrypted_response_enc_values_supported": list(SUPPORTED_ENC_VALUES),
    }


def _jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """Empreinte base64url du JWK (RFC 7638), utilisée comme ``kid``."""
    material = json.dumps(
        {name: jwk[name] for name in ("crv", "kty", "x", "y")},
        separators=(",", ":"),
        sort_keys=True,
    )
    return b64u(hashlib.sha256(material.encode("ascii")).digest())


def _split_presented(credential: str) -> tuple[str, str, str]:
    """Découpe un SD-JWT présenté (RFC 9901 §3.2).

    Args:
        credential: chaîne ``credential~disclosure*~kb-jwt``.

    Returns:
        Le JWT signé par l'émetteur, le préfixe à hasher (jusqu'au dernier
        ``~`` inclus, kb-jwt exclu) et le key binding JWT.

    Raises:
        PresentationRejectedError: si la chaîne est malformée.
    """
    parts = credential.split("~")
    if len(parts) < 2 or not parts[0] or not parts[-1]:
        raise PresentationRejectedError("sd-jwt presente malforme (kb-jwt attendu)")
    return parts[0], "~".join(parts[:-1]) + "~", parts[-1]


def _verify_sd_jwt_header(issuer_jwt: str) -> None:
    """Vérifie que le credential porte le ``typ`` SD-JWT attendu.

    Raises:
        PresentationRejectedError: si l'en-tête est illisible ou inattendu.
    """
    try:
        header = pyjwt.get_unverified_header(issuer_jwt)
    except pyjwt.PyJWTError as exc:
        raise PresentationRejectedError("credential sd-jwt illisible") from exc
    if header.get("typ") != SD_JWT_TYP:
        raise PresentationRejectedError("typ du credential attendu dc+sd-jwt")


def _load_trust_anchor(pem: str) -> x509.Certificate | None:
    """Charge l'ancre de confiance (certificat racine X.509 PEM).

    Args:
        pem: contenu PEM du certificat, chaîne vide pour aucun ancrage.

    Returns:
        Le certificat d'ancre, ou ``None`` si aucun n'est configuré.

    Raises:
        ValueError: si le PEM n'est pas un certificat X.509 valide, ou si
            son ``BasicConstraints`` est présent sans ``CA`` — erreur de
            configuration signalée au démarrage.
    """
    if not pem.strip():
        return None
    try:
        certificate = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except ValueError as exc:
        raise ValueError(
            "oid4vp_credential_trust_anchor_pem n'est pas un certificat X.509 PEM valide"
        ) from exc
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return certificate
    if not constraints.value.ca:
        raise ValueError("oid4vp_credential_trust_anchor_pem : certificat sans BasicConstraints CA")
    return certificate


def _authority_key_identifier(certificate: x509.Certificate | None) -> str | None:
    """Déduit l'entrée ``aki`` de l'ancre (OID4VP §6.1.1.1, HAIP §5).

    La valeur attendue par le wallet est le ``keyIdentifier`` de
    l'extension ``AuthorityKeyIdentifier`` des certificats de la chaîne
    ``x5c`` présentée, encodé en base64url — il correspond au
    ``SubjectKeyIdentifier`` de l'émetteur, c'est-à-dire de l'ancre.

    Args:
        certificate: certificat d'ancre, ``None`` sans ancre.

    Returns:
        Le SKI de l'ancre en base64url sans padding, ou ``None`` (ancre
        absente ou sans extension SKI).
    """
    if certificate is None:
        return None
    try:
        identifier = certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
    except x509.ExtensionNotFound:
        return None
    return base64.urlsafe_b64encode(identifier).decode("ascii").rstrip("=")


def _x5c_chain(header: Mapping[str, Any], *, label: str) -> list[x509.Certificate]:
    """Décode l'en-tête ``x5c`` (base64 DER) d'un JWT.

    Args:
        header: en-tête JOSE non vérifié du jeton.
        label: nom du jeton, repris dans les motifs de rejet.

    Returns:
        La chaîne de certificats, leaf en premier.

    Raises:
        PresentationRejectedError: si ``x5c`` est absent ou illisible.
    """
    chain = header.get("x5c")
    if not isinstance(chain, list) or not chain:
        raise PresentationRejectedError(f"x5c absent du {label}")
    certificates: list[x509.Certificate] = []
    for encoded in chain:
        if not isinstance(encoded, str):
            raise PresentationRejectedError(f"x5c du {label} invalide")
        try:
            der = base64.b64decode(encoded, validate=True)
            certificates.append(x509.load_der_x509_certificate(der))
        except (ValueError, TypeError) as exc:
            raise PresentationRejectedError(f"x5c du {label} invalide") from exc
    return certificates


def _verify_x5c_path(chain: list[x509.Certificate], anchor: x509.Certificate) -> x509.Certificate:
    """Valide une chaîne ``x5c`` jusqu'à l'ancre de confiance (PKIX simplifié).

    Chaque maillon doit être signé par son émetteur suivant, l'ancre
    concluant ; l'ancre éventuellement présente en fin de chaîne est alors
    ignorée (HAIP §4.1 : ``x5c`` exclut l'ancre, jamais auto-signée). Les
    intermédiaires doivent être des CA et chaque certificat présenté doit
    être valide à la date courante.

    Args:
        chain: chaîne présentée, leaf en premier.
        anchor: ancre de confiance configurée.

    Returns:
        Le certificat leaf, signataire du jeton.

    Raises:
        PresentationRejectedError: à la première irrégularité du chemin.
    """
    path = [*chain]
    anchor_der = anchor.public_bytes(serialization.Encoding.DER)
    if path[-1].public_bytes(serialization.Encoding.DER) == anchor_der:
        path.pop()
    if not path:
        raise PresentationRejectedError("chaine x5c reduite a l'ancre")
    now = datetime.now(timezone.utc)
    for index, certificate in enumerate(path):
        issuer = path[index + 1] if index + 1 < len(path) else anchor
        if certificate.issuer != issuer.subject:
            raise PresentationRejectedError("emitter de la chaine x5c incoherent")
        if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
            raise PresentationRejectedError("certificat de la chaine x5c hors validite")
        _verify_certificate_signature(certificate, issuer)
        if issuer is not anchor:
            _require_ca(issuer)
    return path[0]


def _require_ca(certificate: x509.Certificate) -> None:
    """Exige qu'un intermédiaire de chaîne soit une autorité de certification.

    Raises:
        PresentationRejectedError: si ``BasicConstraints`` est absent ou
            sans ``CA`` — un certificat final ne peut pas émettre.
    """
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise PresentationRejectedError(
            "intermediaire de chaine x5c sans BasicConstraints"
        ) from exc
    if not constraints.value.ca:
        raise PresentationRejectedError("intermediaire de chaine x5c non CA")


def _verify_certificate_signature(certificate: x509.Certificate, issuer: x509.Certificate) -> None:
    """Vérifie la signature d'un certificat par la clé publique de son émetteur.

    Raises:
        PresentationRejectedError: si la signature est invalide ou si le
            type de clé d'émetteur n'est pas supporté (RSA ou EC).
    """
    public_key = issuer.public_key()
    algorithm = certificate.signature_hash_algorithm
    if algorithm is None:
        raise PresentationRejectedError("algorithme de hash de chaine x5c non supporte")
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                padding.PKCS1v15(),
                algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                ec.ECDSA(algorithm),
            )
        else:
            raise PresentationRejectedError("type de cle d'emetteur de chaine non supporte")
    except PresentationRejectedError:
        raise
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise PresentationRejectedError("signature de chaine x5c invalide") from exc


def _unverified_payload(jwt_value: str, *, label: str) -> dict[str, Any]:
    """Décode les claims d'un JWT sans en vérifier la signature.

    Raises:
        PresentationRejectedError: si le document n'est pas un objet JSON lisible.
    """
    try:
        payload = pyjwt.decode(
            jwt_value,
            options={"verify_signature": False},  # NOSONAR(S5659) — lecture seule
        )
    except pyjwt.PyJWTError as exc:
        raise PresentationRejectedError(f"{label} illisible") from exc
    if not isinstance(payload, dict):
        raise PresentationRejectedError(f"{label} attendu comme objet JSON")
    return payload


def _read_key_binding(key_binding: str) -> dict[str, Any]:
    """Valide l'en-tête et les claims du kb-jwt (SD-JWT §4.3).

    Les claims doivent être exactement ``iat``, ``aud``, ``nonce`` et
    ``sd_hash`` : ni claim inattendu, ni claim manquant.

    Raises:
        PresentationRejectedError: sur tout écart.
    """
    try:
        header = pyjwt.get_unverified_header(key_binding)
        claims = pyjwt.decode(
            key_binding,
            options={"verify_signature": False},  # NOSONAR(S5659) — lecture seule
        )
    except pyjwt.PyJWTError as exc:
        raise PresentationRejectedError("kb-jwt illisible") from exc
    if header.get("typ") != KEY_BINDING_TYP:
        raise PresentationRejectedError("typ du kb-jwt attendu kb+jwt")
    if not isinstance(claims, dict):
        raise PresentationRejectedError("kb-jwt attendu comme objet JSON")
    unexpected = set(claims) - KEY_BINDING_CLAIMS
    if unexpected:
        raise PresentationRejectedError(f"claims inattendus dans le kb-jwt : {sorted(unexpected)}")
    missing = KEY_BINDING_CLAIMS - set(claims)
    if missing:
        raise PresentationRejectedError(f"claims manquants dans le kb-jwt : {sorted(missing)}")
    return claims


def _verify_binding_iat(iat: object) -> None:
    """Contrôle la fraîcheur de l'``iat`` du kb-jwt (± ``IAT_TOLERANCE_SECONDS``).

    Raises:
        PresentationRejectedError: si ``iat`` n'est pas un entier ou sort de la
            fenêtre de tolérance.
    """
    if not isinstance(iat, int) or isinstance(iat, bool):
        raise PresentationRejectedError("iat du kb-jwt invalide")
    if abs(int(time.time()) - iat) > IAT_TOLERANCE_SECONDS:
        raise PresentationRejectedError("iat du kb-jwt hors fenetre de tolerance")


def _verify_key_binding_signature(key_binding: str, issuer_payload: Mapping[str, Any]) -> None:
    """Vérifie la signature du kb-jwt avec la clé de ``cnf.jwk`` du credential.

    Raises:
        PresentationRejectedError: si la clé de liaison est absente ou non EC, ou
            si la signature est invalide.
    """
    cnf = issuer_payload.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise PresentationRejectedError("cnf.jwk absent du credential")
    try:
        holder_key = ec_public_key(cnf["jwk"])
    except (ValueError, TypeError) as exc:
        raise PresentationRejectedError("cnf.jwk non exploitable (EC P-256 attendu)") from exc
    try:
        pyjwt.decode(
            key_binding,
            holder_key,
            algorithms=list(CREDENTIAL_SIGNATURE_ALGORITHMS),
            options={
                "verify_aud": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
            },
        )
    except pyjwt.PyJWTError as exc:
        raise PresentationRejectedError("signature du kb-jwt invalide") from exc
