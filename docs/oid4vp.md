# OpenID for Verifiable Presentations (OID4VP 1.0)

PurIdentityServer implémente le rôle **verifier** d'OpenID4VP 1.0 Final
(issue #224), en mode `direct_post.jwt` du profil HAIP — désactivé par défaut.

Le respect du profil [OpenID4VC High Assurance Interoperability Profile
1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
sur ce flux est trace exigence par exigence (statut + preuve, ecarts
documentes) dans [docs/haip.md](haip.md).

## Activation

```toml
oid4vp_enabled = true
```

ou `PURIDENTITYSERVER_OID4VP_ENABLED=true`. Sans ce réglage, les quatre
routes ci-dessous répondent `501`.

Réglages complémentaires (voir `src/puridentityserver/infrastructure/settings.py`) :

| Réglage | Rôle |
| --- | --- |
| `oid4vp_pki_path` | fichier JSON persistant de la PKI du verifier (CA + leaf). Absent = PKI éphémère générée en mémoire au premier usage. |
| `oid4vp_credential_jwks` | JWKS public de confiance pour la signature des credentials SD-JWT **et des Status List Tokens** qu'ils référencent. Vide = le contrôle de signature est **escamoté** (mode witness, seul cas où la suite peut rejeter `invalid-credential-signature`), sauf si une ancre X.509 est configurée. |
| `oid4vp_credential_trust_anchor_pem` | PEM du certificat racine de confiance (HAIP §4.1/§6.1.1, issue #324). Consulté en **repli** après le JWKS : la chaîne `x5c` du credential (base64 DER, ancre exclue) est validée maillon par maillon jusqu'à cette ancre (signatures, `BasicConstraints` CA, validité) puis le JWT est vérifié avec la clé de la leaf. Seul élément de confiance = résolution X.509 **exclusive** (un jeton sans `x5c` est rejeté). Vide = résolution X.509 inactive (mode witness si le JWKS l'est aussi). L'ancre sert aussi à publier `trusted_authorities` dans la DCQL query (voir plus bas) et invalide sa configuration si ce n'est pas un certificat `CA:TRUE` PEM. |
| `oid4vp_status_list_allow_local_targets` | ouvre le fetch de la status list (draft-ietf-oauth-status-list) aux destinations loopback/privées. `false` par défaut : un verifier déployé ne doit pas aller chercher un statut sur son propre réseau ; le harness de certification le passe à `true` (la suite publie la liste sur `localhost.emobix.co.uk`). |

## Routes (`/oid4vp/*`)

| Route | Rôle |
| --- | --- |
| `POST /oid4vp/presentation_requests` | crée et signe une demande : `201` `{request_id, client_id, request_uri, nonce, request_object}`. Corps JSON objet (vide accepté), `dcql_query` optionnel (défaut : credential PID `dc+sd-jwt`, enrichi de `trusted_authorities` `{"type": "aki", "values": [...]}` quand `oid4vp_credential_trust_anchor_pem` est réglé — SKI de l'ancre en base64url, HAIP §5 / OID4VP §6.1.1.1). Le `sid` de la session navigateur d'initiation est mémorisé avec la demande (voir plus bas). |
| `GET /oid4vp/request_uri/{request_id}` | sert le request object (`application/oauth-authz-req+jwt`), idempotent. |
| `POST /oid4vp/request_uri/{request_id}` | variante `request_uri_method=post` : re-signé avec le `wallet_nonce` reçu en formulaire (OID4VP §5.10). |
| `POST /oid4vp/vp_response/{request_id}` | reçoit le `response` (JWE compact) du wallet en `application/x-www-form-urlencoded` ; `200 {"redirect_uri": ...}` accepté, `400`/`404` motivé rejeté (RFC 6749 §5.2). |
| `GET /oid4vp/result/{request_id}` | page HTML du `redirect_uri` : « Presentation acceptee » + les claims du credential présenté (liste `<dl>` échappée HTML), ou « Presentation refusee » + motif. **403** si la visite n'a pas la session (`sid`) dans laquelle la demande a été initiée (HAIP §5.1), **404** demande inconnue. Une demande initiée sans session (initiation serveur : harness, samples, tests) n'a aucune session de référence et reste consultable. |

## Demandes et réponses

- **Request object** signé ES256, `typ = oauth-authz-req+jwt`,
  `aud = https://self-issued.me/v2` (OID4VP §5.8), en-tête `x5c` de la PKI du
  verifier, `client_id` au format `x509_hash:`, `response_type = vp_token`,
  `response_mode = direct_post.jwt`, `response_uri`, `nonce` (32 octets
  base64url), `dcql_query` et `client_metadata` (clé de chiffrement
  éphémère P-256 par demande, `kid` = empreinte RFC 7638, `alg = ECDH-ES` —
  HAIP §5-6 interdit tout réemploi de clé).
- **Réponse du wallet** : `vp_token` (objet d'un seul credential SD-JWT
  `credential~divulgations~kb+jwt`), chiffré en JWE compact
  `ECDH-ES`/`A128GCM` vers la clé du `client_metadata`.

## Contrôles appliqués au `vp_token`

Toute anomalie produit un `400 invalid_request` motivé :

1. JWE lisible, `kid` connu du déchiffrement de la demande ;
2. `vp_token` : objet d'un unique credential, chaîne SD-JWT présente ;
3. en-tête credential `typ = dc+sd-jwt` ;
4. `kb+jwt` : claims strictement `iat`, `aud`, `nonce`, `sd_hash` ;
5. `nonce` et `aud` (`client_id`) conformes à la demande ;
6. `sd_hash` = SHA-256 (base64url) du préfixe présenté jusqu'au dernier `~`
   (RFC 9901 §3.2) ;
7. `iat` du kb-jwt dans ± 5 minutes ;
8. signature du kb-jwt vérifiée contre `cnf.jwk` du credential ;
9. signature du credential vérifiée contre `oid4vp_credential_jwks` (si
   configuré), puis — en repli ou à sa place — résolution de la chaîne
   `x5c` de l'en-tête jusqu'à `oid4vp_credential_trust_anchor_pem` et
   vérification avec la clé de la leaf (HAIP §6.1.1) ; sans aucun des deux
   réglages, le contrôle reste escamoté (mode witness) ; avec l'ancre seule,
   l'absence de `x5c` **rejette** ;
10. `vct` du credential appartenant aux `vct_values` de la DCQL query (si la
   requête en porte — DCQL §6) ;
11. révocation (draft-ietf-oauth-status-list) : un credential portant le
   claim `status` déclenche le `GET` de `status.status_list.uri` (media type
   `application/statuslist+jwt`, sans redirection, délai et taille bornés),
   puis le contrôle du `typ`, du `sub`, de la signature (JWKS de confiance
   ou chaîne `x5c` selon les réglages ci-dessus), de `bits = 1` et du bit de l'`idx` — `INVALID` ou
   **échec de fetch = rejet** (le verifier n'accepte pas un credential dont
   il n'a pu constater l'absence de révocation). Un credential sans claim
   `status` n'est pas concerné.

**Liaison de session du retour de redirection (HAIP §5.1)** : le `sid` de la
session navigateur (cookie `fastapiusersauth`, `identity/config.py::
session_sid`) est capté à la création de la demande et exigé à l'ouverture
de la page de résultat : une visite depuis une autre session reçoit `403`.
L'acceptation ou le refus de la présentation reste décidé au `response_uri`,
après validation complète du `vp_token`.

Les demandes vivent en mémoire (FIFO bornée à 32) : un `response_uri` déjà
consommé ou inconnu répond `404`.

## Sample de démonstration

`samples/oid4vp-verifier-client/` rejoue le round-trip complet (création,
`request_uri` GET et POST `wallet_nonce`, réponse chiffrée, page de résultat,
contre-épreuve de signature) contre un OP dédié :

```bash
uv run python samples/oid4vp-verifier-client/smoke_test.py
```

Le wallet simulé est `tests/oid4vp_wallet.py` pour les tests unitaires
(également utilisé pour les modules négatifs de certification).

## Certification

Le plan `oid4vp-1final-verifier-haip-test-plan` (14 modules : 5 positifs en
relecture, 9 négatifs) se rejoue contre la suite OIDF :

```bash
bash certification/local/setup.sh
bash certification/local/run-plan.sh oid4vp
```

Matériel : `certification/plans/oid4vp.json` (alias `puridentityserver-oid4vp`,
clé `credential.signing_jwk`, ancre `client.request_object_trust_anchor_pem`),
`certification/oid4vp-pki.json` (PKI statique du verifier), activation dans
`certification/config.render.toml`. Le driver est patché par
`certification/conformance-oid4vp-initiator.patch` : à l'état `WAITING`, le
hook `certification/local/oid4vp_initiator.py` crée la demande côté OP puis
livre le `request_uri` sur l'`/authorize` émulé de la suite. Voir
`certification/README.md` (section « Plan `oid4vp` »).
