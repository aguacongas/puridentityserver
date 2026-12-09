# Selecteurs des plans de certification OIDC — source unique de verite pour la
# CI (workflows herberge `certification.yml` et local `certification-local.yml`)
# et pour le lancement local (`certification/local/run-plan.sh`).
#
# Usage : source certification/selectors.sh puis selector_for <plan>.
# shellcheck shell=bash

# Les plans joues par defaut (filtre `all` des workflows) : les neuf plans du
# programme officiel de certification, plus `ekyc` (identite assurance),
# `federation` (OpenID Federation 1.1), `ssf-transmitter` (Shared Signals
# transmitter, profil CAEP Interop) et `authzen` (Authorization API 1.0,
# issue #174) - HORS programme officiel, mais joues dans les deux workflows a
# la demande du maintainer (les plans sont publies par la suite dans les deux cas).
CERTIFICATION_PLANS=(basic implicit hybrid formpost dynamic ciba ciba-ping fapi1 fapi2 fapi2-message-signing ekyc federation oid4vci oid4vci-mdoc oid4vci-issuer-initiated oid4vci-mdoc-issuer-initiated oid4vp ssf-transmitter authzen)

# Retourne le selecteur de variante d'un plan sur stdout ; code retour 1 si le
# plan est inconnu (appelant : message d'erreur + sortie securisee).
selector_for() {
  case "$1" in
    basic) echo 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]' ;;
    implicit) echo 'oidcc-implicit-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]' ;;
    hybrid) echo 'oidcc-hybrid-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]' ;;
    # Form Post (issue #165) : meme socle que basic (38 modules) avec la
    # variante ResponseMode forcee a form_post par la suite — reponses ET
    # erreurs d'autorisation livrees en POST auto-soumis vers la callback.
    formpost) echo 'oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]' ;;
    # Dynamic (issue #168) : plan OIDF dedie au Dynamic Client Registration —
    # meme socle que basic avec en plus les modules de registration (dont
    # oidcc-registration-sector-uri / oidcc-registration-sector-bad pour
    # subject_type=pairwise et sector_identifier_uri).
    dynamic) echo 'oidcc-dynamic-certification-test-plan[response_type=code]' ;;
    # CIBA : plan FAPI-CIBA-ID1 en mode witness (poll + Basic ne sont
    # pas des variants valides pour ce plan : private_key_jwt exigé,
    # JAR signé hors périmètre — issues dédiées).
    ciba) echo 'fapi-ciba-id1-test-plan[client_registration=dynamic_client][client_auth_type=private_key_jwt][ciba_mode=poll][fapi_ciba_profile=plain_fapi]' ;;
    # CIBA Ping (issue #293) : meme socle que ciba avec la variante
    # ciba_mode=ping — l'OP notifie le client au notification endpoint
    # (Bearer client_notification_token, corps {auth_req_id}) avant le
    # token endpoint. La suite joue en plus ses modules « Ping specific
    # » (notification 401/403/redirect/body, no-retry).
    ciba-ping) echo 'fapi-ciba-id1-test-plan[client_registration=dynamic_client][client_auth_type=private_key_jwt][ciba_mode=ping][fapi_ciba_profile=plain_fapi]' ;;
    # FAPI1 Advanced Final (issue #113) : plain_fapi + private_key_jwt,
    # request object by_value (défaut conseillé par la suite — l'OP
    # expose aussi PAR, à valider en certification) + réponse plain.
    fapi1) echo 'fapi1-advanced-final-test-plan[fapi_profile=plain_fapi][client_auth_type=private_key_jwt][fapi_auth_request_method=by_value][fapi_response_mode=plain_response]' ;;
    # FAPI2 Security Profile Final : client_auth_type=mtls (issue #318) -
    # variante sans defaut obligatoire (la creation du plan echoue sinon -
    # « requires a value for variant client_auth_type »). L'authentification
    # par certificat RFC 8705 s2 est celle qui permet au module
    # « ...-at-non-alias-token-endpoint » de tourner en conditions reelles :
    # en private_key_jwt + DPoP, le client ne presente aucun certificat et le
    # module se saute (« does not present a TLS certificate ... the profile
    # does not require MTLS on every endpoint »). L'OP supporte DPoP (RFC
    # 9449, sender_constrain=dpop) et n'a pas de grant management ;
    # notApplicableWhen n'exclut que client_attestation avec plain_fapi.
    fapi2) echo 'fapi2-security-profile-final-test-plan[fapi_profile=plain_fapi][client_auth_type=mtls][authorization_request_type=simple][openid=openid_connect][sender_constrain=dpop]' ;;
    # FAPI2 Message Signing Final (issue #164) : meme socle que fapi2 +
    # fapi_response_mode=jarm (response_mode=jwt sur /authorize, reponses
    # d'autorisation enveloppees en JWT signe — reussites ET erreurs).
    # fapi_request_method=unsigned est explicite : la variante n'a pas de
    # defaultValue dans la suite (release-v5.3.3) — la creation du plan
    # echoue sans valeur (« requires a value for variant fapi_request_method ») ;
    # le plan fapi2 ne l'expose que via la reutilisation d'un plan anterieur.
    # client_auth_type=mtls : meme motif que fapi2 (issue #318).
    fapi2-message-signing) echo 'fapi2-message-signing-final-test-plan[fapi_profile=plain_fapi][client_auth_type=mtls][fapi_request_method=unsigned][authorization_request_type=simple][openid=openid_connect][sender_constrain=dpop][fapi_response_mode=jarm]' ;;
    # eKYC (issue #171) : plan "OpenID Connect for Identity Assurance" - HORS
    # programme officiel de certification (a confirmer aupres de l'OIDF), mais
    # rejouable : 12 modules. Le claim `verified_claims` est demande via le
    # parametre `claims` ; `ekyc_verified_claims_response_support` fixe la
    # localisation attendue - la valeur `id_token_userinfo` (defaut de la
    # suite) est retenue : la valeur `id_token` fait SKIPPER les modules
    # userinfo, ce que le mode strict du driver refuse comme skip
    # inattendu. `ekyc_profile=plain_ekyc` = sous-profil simple (select_id
    # ajouterait un parametre `transaction_id` a la demande d'autorisation).
    ekyc) echo 'ekyc-test-plan-oidccore[security_profile=none][server_metadata=discovery][client_registration=dynamic_client][response_type=code][auth_request_method=http_query][auth_request_non_repudiation_method=unsigned][client_auth_type=client_secret_basic][ekyc_profile=plain_ekyc][ekyc_verified_claims_response_support=id_token_userinfo][fapi_response_mode=plain_response][response_mode=default][sender_constrain=none]' ;;
    # Federation (issue #170) : plan "entity joined to test federation OP" -
    # HORS programme officiel (plan ALPHA de la suite), 20 modules. L'OP est
    # le superieur de ses clients federes (enregistrement automatique + fetch
    # / list / resolve) ; la suite heberge l'ancre de confiance a laquelle le
    # RP test est rattache. Variante server_metadata=discovery par defaut du
    # plan ; client_registration=automatic impose (seule combinaison valide
    # avec la variante FederationEntityMetadata du plan).
    federation) echo 'openid-federation-entity-joined-to-test-federation-op-test-plan[server_metadata=discovery][client_registration=automatic]' ;;
    # OID4VCI (issues #172 / #304) : plan HAIP issuer — bascule depuis le plan
    # alpha (profil `vci` + `private_key_jwt`). Le profil HAIP impose
    # l'attestation client (variante `client_attestation` pinsee par le plan) :
    # cote OP, seeds oid4vci en `attest_jwt_client_auth` et settings
    # `client_attestation_*` (issuer + cle attester). Toutes les variantes
    # sans valeur par defaut doivent etre explicites, sinon la creation du
    # plan echoue. Variante wallet-initiated (authorization_code), SD-JWT VC.
    # `credential.trust_anchor_pem` / `status_list_trust_anchor_pem` du plan
    # portent le PEM de la racine de la PKI credential (certification/pki/
    # credential-root.pem, HAIP-6.1), regenere par certification/generate_pki.py.
    oid4vci) echo 'oid4vci-1_0-issuer-haip-test-plan[credential_format=sd_jwt_vc][grant_management=disabled][vci_authorization_code_flow_variant=wallet_initiated]' ;;
    # OID4VCI mdoc (issues #273 / #304) : meme plan HAIP avec la variante
    # credential_format=mdoc (mso_mdoc, ISO 18013-5) — HAIP 1.0 §5 : au moins
    # un des deux formats (SD-JWT VC ou ISO mdoc) doit etre supporte. Les deux
    # champs `credential.trust_anchor_pem` / `status_list_trust_anchor_pem`
    # portent le PEM IACA commis (certification/pki/mdoc-iaca.pem, HAIP-6.1) ;
    # la configuration `credential.vical` (checks VICAL mdoc) reste vide : la
    # suite saute ces controles via `skipIfStringsMissing`, ce ne sont pas des
    # skips de module.
    oid4vci-mdoc) echo 'oid4vci-1_0-issuer-haip-test-plan[credential_format=mdoc][grant_management=disabled][vci_authorization_code_flow_variant=wallet_initiated]' ;;
    # OID4VCI issuer-initiated (issues #172 / #306) : meme plan HAIP avec la
    # variante vci_authorization_code_flow_variant=issuer_initiated — les
    # modules issuer passent en WAITING et attendent la livraison de l'offre
    # (initiateur OID4VCI_INITIATOR, patch conformance-oid4vci-initiator) ;
    # les modules FAPI2SP du plan creent eux-memes l'offre (VCIClientProfileBehavior)
    # et exigent le champ vci.credential_offer_endpoint des fichiers de plan.
    oid4vci-issuer-initiated) echo 'oid4vci-1_0-issuer-haip-test-plan[credential_format=sd_jwt_vc][grant_management=disabled][vci_authorization_code_flow_variant=issuer_initiated]' ;;
    # OID4VCI mdoc issuer-initiated (issue #306) : meme plan avec
    # credential_format=mdoc (HAIP 1.0 s5 : les deux formats doivent etre
    # certifies dans les deux variantes de flux).
    oid4vci-mdoc-issuer-initiated) echo 'oid4vci-1_0-issuer-haip-test-plan[credential_format=mdoc][grant_management=disabled][vci_authorization_code_flow_variant=issuer_initiated]' ;;
    # OID4VP (issue #172 / #224) : plan HAIP verifier.
    oid4vp) echo 'oid4vp-1final-verifier-haip-test-plan[credential_format=sd_jwt_vc][response_mode=direct_post.jwt]' ;;
    # SSF transmitter (issue #328) : plan « OpenID Shared Signals Framework
    # CAEP Interop » - HORS programme officiel (plan ALPHA, certifiable =
    # false : « email certification@oidf.org »), 28 modules dont le module
    # interop qui exige la demonstration des evenements CAEP qualifies
    # annonces dans `events_delivered` (session-revoked + credential-change).
    # Toutes les variantes sans defaut doivent etre explicites (lecon fapi2)
    # ; ssf_profile est forcee par le plan (CAEP_INTEROP) et ne doit pas etre
    # choisie ici. poll : ni reseau OP -> suite ni push sur certificat TLS
    # auto-signe du proxy local ; dynamic : le token est obtenu au demarrage
    # de chaque module (le jeton statique expire a 3600 s) ; static_client et
    # client_secret_basic seules variantes client supportees par les modules
    # SSF (dynamic_client leve UnsupportedOperationException, private_key_jwt
    # exigerait une cle privee a commiter).
    ssf-transmitter) echo 'openid-ssf-transmitter-caep-test-plan[server_metadata=discovery][ssf_server_metadata=discovery][ssf_auth_mode=dynamic][ssf_delivery_mode=poll][client_registration=static_client][client_auth_type=client_secret_basic]' ;;
    # AuthZEN (issue #174) : plan "AuthZEN 1.0: PDP server test for
    # evaluation" - HORS programme officiel (spec Authorization API 1.0),
    # 42 modules dont les 4 modules de decisions a proprietes (variante
    # `authzen_support=properties`, fixture s4.4). PDP = POST
    # /access/v1/evaluation derriere la metadata discovery
    # (/.well-known/authzen-configuration) ; PEP authentifie en
    # `client_secret_basic` (variante pdp_auth_type, client seed
    # `certification-authzen-pep`). Toutes les variantes sans defaut doivent
    # etre explicites (lecon fapi2) : authzen_support a un defaut (core), pas
    # pdp_auth_type ni pdp_server_metadata.
    authzen) echo 'authzen-pdp-evaluation-test-plan[authzen_support=properties][pdp_auth_type=client_secret_basic][pdp_server_metadata=discovery]' ;;
    *) return 1 ;;
  esac
}
