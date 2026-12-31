# Configuration du serveur

La configuration se fait par **variables d'environnement** (préfixe `PURIDENTITYSERVER_`), par
fichier **`.env`** placé à la racine du projet (chargé automatiquement au démarrage),
ou par le fichier **`config.toml`** du dépôt qui fournit des **défauts de démonstration**
(l'environnement reste prioritaire sur le fichier).
Elle est lue au démarrage par [pydantic-settings](https://docs.pydantic.dev/latest/concepts/pydantic_settings/)

## Paramètres actuels

| Variable | Défaut | Description |
| --- | --- | --- |
| `PURIDENTITYSERVER_ISSUER` | `http://127.0.0.1:8000` | Identifiant public de l'émetteur : l'URL où le serveur est joignable. Doit être stable et, en production, en **HTTPS**. Il est publié par le discovery (`issuer`) et le paramètre `iss` accompagne **toute** réponse de l'endpoint d'autorisation — succès comme erreur, dans les transports `query`, `fragment` et `form_post` (RFC 9207 §2, « including error responses ») ; la métadonnée `authorization_response_iss_parameter_supported` vaut `true`. |
| `PURIDENTITYSERVER_BASE_URL` | *(issuer)* | Base utilisée pour construire les URL des endpoints publiées dans le document de discovery (`/authorize`, `/token`, `/userinfo`, `/.well-known/jwks.json`, …). Par défaut : l'issuer. |
| `PURIDENTITYSERVER_HOST` | `127.0.0.1` | Interface réseau sur laquelle écoute le serveur Uvicorn. |
| `PURIDENTITYSERVER_PORT` | `8000` | Port d'écoute. |
| `PURIDENTITYSERVER_STORAGE_TYPE` | `memory` | Type de stockage de l'état persistant du serveur (clés de signature, clients, codes d'autorisation, utilisateurs). `memory` pour le développement local, `sql` pour la production. |
| `PURIDENTITYSERVER_STORAGE_DSN` | `sqlite:///puridentityserver.db` | Chaîne de connexion SQLAlchemy du stockage persistant — utilisée lorsque `STORAGE_TYPE=sql`. |
| `PURIDENTITYSERVER_STORAGE_LOCK_WAIT_TIMEOUT_MS` | `30000` | Attente maximale sur un verrou avant échec (ms), lorsque `STORAGE_TYPE=sql` : `PRAGMA busy_timeout` sur SQLite, `SET lock_timeout` sur PostgreSQL, `innodb_lock_wait_timeout` (secondes) sur MySQL. Évite les `database is locked` (HTTP 500) et les attentes infinies sous concurrence. |
| `PURIDENTITYSERVER_JWKS_KEY_SIZE` | `4096` | Taille des clés RSA générées (bits) pour la signature des jetons. |
| `PURIDENTITYSERVER_JWKS_ALGORITHMS` | *(tous)* | Liste (séparée par des virgules) des algorithmes de signature fournis. Supporte `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`. |
| `PURIDENTITYSERVER_JWKS_ROTATION_DAYS` | `90` | Âge à partir duquel une clé de signature est retirée du JWKS et remplacée. Régit aussi les clés tournées au démarrage : clés de scellement (`KeyUse.SECRET`) et clés de chiffrement OID4VCI (`KeyUse.CREDENTIAL`, issue #310). |
| `PURIDENTITYSERVER_JWKS_GRACE_PERIOD_DAYS` | `7` | Délai après la rotation avant suppression définitive de l'ancienne clé. |
| `PURIDENTITYSERVER_JWKS_ROTATION_SECONDS` | `0` | **Rotation proactive** des clés de signature (OIDC Core 1.0 §10.1) : au-delà de cet âge (en secondes), la clé de signature est remplacée à la **prochaine publication du JWKS** (rotation paresseuse : aucune clé n'est générée si le JWKS n'est pas consulté). `0` = désactivée, la rotation journalière (`JWKS_ROTATION_DAYS`) s'applique alors seule. Une période très courte (ex. `0.0001`) équivaut à une rotation à chaque publication du JWKS. |
| `PURIDENTITYSERVER_JWKS_ROTATION_ALGORITHMS` | *(vide)* | Algorithmes concernés par la rotation proactive (liste séparée par des virgules, ex. `RS256`) ; vide = tous les algorithmes configurés. |
| `PURIDENTITYSERVER_JWKS_RETAINED_KEYS` | `1` | Nombre de clés de signature **retirées** encore publiées au JWKS (OIDC Core 1.0 §10.1 : le JWK Set SHOULD conserver les clés récemment retirées pour une transition en douceur). Pendant cette rétention, un jeton signé par la clé retirée reste vérifiable ; au-delà, la clé est purgée et le magasin de clés reste borné. |
| `PURIDENTITYSERVER_JWKS_ENCRYPTION_ALGORITHMS` | *(tous)* | Algorithmes de gestion de clé JWE annoncés au discovery (`id_token_encryption_alg_values_supported`). Supporte `RSA-OAEP`, `RSA-OAEP-256`, `A128KW`, `A256KW`, `dir`. Les clients choisissent via `id_token_encrypted_response_alg` (voir `PURIDENTITYSERVER_CLIENTS_SEED` et `/register`). |
| `PURIDENTITYSERVER_JWKS_ENCRYPTION_METHODS` | *(tous)* | Méthodes de chiffrement du contenu JWE annoncées au discovery (`id_token_encryption_enc_values_supported`). Supporte `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM`. Les clients choisissent via `id_token_encrypted_response_enc` ; une méthode absente retombe sur `A128CBC-HS256`. |
| `PURIDENTITYSERVER_AUTHORIZATION_CODE_TTL_SECONDS` | `600` | Durée de vie du code d'autorisation (secondes) — défaut serveur, surchargée par client via `authorization_code_lifetime_seconds` (voir `PURIDENTITYSERVER_CLIENTS_SEED`). |
| `PURIDENTITYSERVER_ACCESS_TOKEN_TTL_SECONDS` | `3600` | Durée de vie de l'access token émis (secondes) — défaut serveur, surchargée par client via `access_token_lifetime_seconds` (voir `PURIDENTITYSERVER_CLIENTS_SEED`). L'`id_token` partage la même durée. |
| `PURIDENTITYSERVER_REFRESH_TOKEN_TTL_SECONDS` | `2592000` | Durée de vie du refresh token émis (30 jours, en secondes) — défaut serveur, surchargée par client via `refresh_token_lifetime_seconds` (voir `PURIDENTITYSERVER_CLIENTS_SEED`). Un refresh token n'est émis que si le scop `offline_access` a été accordé ; chaque usage le consomme (rotation). |
| `PURIDENTITYSERVER_DEVICE_CODE_TTL_SECONDS` | `900` | Durée de vie du device code (secondes) — la fenêtre pendant laquelle l'utilisateur peut autoriser l'appareil sur la page de vérification avant expiration. Défaut serveur, surchargée par client via `device_code_lifetime_seconds` (voir `PURIDENTITYSERVER_CLIENTS_SEED`). |
| `PURIDENTITYSERVER_DEVICE_CODE_INTERVAL_SECONDS` | `5` | Intervalle minimal conseillé (secondes) entre deux polls du client sur `/token` avec le grant `urn:ietf:params:oauth:grant-type:device_code`. Le serveur retourne `slow_down` si le client interroge plus vite, et augmente cet intervalle de 5 secondes à chaque fois. Défaut serveur, surchargée par client via `device_code_interval_seconds` (voir `PURIDENTITYSERVER_CLIENTS_SEED`). |
| `PURIDENTITYSERVER_PKCE_REQUIRED_FOR_PUBLIC_CLIENTS` | `true` | Exigence PKCE des clients **publics** (RFC 7636 §4.4, issue #349) : `/authorize` refuse un code flow sans `code_challenge` en `invalid_request` (redirigé vers la `redirect_uri`) et `/token` refuse l'échange d'un tel code en `invalid_grant`. Défaut strict ; un seed de `PURIDENTITYSERVER_CLIENTS_SEED` déroge **par client** avec la clé `pkce_required = false`. Les clients seed suivent ce réglage à leur insertion (seed insert-if-absent, issue #384) ; les clients créés dynamiquement (RFC 7591) ou via l'API admin gardent la valeur posée à leur création (redémarrage requis après changement). |
| `PURIDENTITYSERVER_SETTINGS_FILE` | `config.toml` | Chemin du fichier TOML des défauts du projet (table `[settings]`), notamment les clients seed et les profils utilisateurs. |
| `PURIDENTITYSERVER_CLIENTS_SEED` | *(config.toml)* | Liste JSON de clients seed au démarrage (format `[{"client_id":"...","client_secret":"...","redirect_uris":["..."],"post_logout_redirect_uris":["..."],"web_origins":["..."],"scopes":"openid offline_access","grant_types":["authorization_code"],"client_type":"public","subject_type":"public","sector_identifier_uri":"","session_lifetime_seconds":1800,"access_token_lifetime_seconds":120,"authorization_code_lifetime_seconds":30,"refresh_token_lifetime_seconds":3600,"device_code_lifetime_seconds":300,"device_code_interval_seconds":2,"password_policy":{"min_length":16},"par_required":true,"require_consent":true,"backchannel_token_delivery_mode":"poll","backchannel_authentication_request_signing_alg":"","userinfo_signed_response_alg":""}]`). Seed **insert-if-absent** (issue #384) : un client déjà présent dans le store — créé ou modifié via l'API d'administration `GET/POST /clients` + `GET/PUT/DELETE /clients/{client_id}` (rôles `admin`/`full`, même protection JWT que les autres CRUD) ou via le DCR `/register` — n'est jamais écrasé au redémarrage ; le store est la source de vérité à l'exécution, et `DELETE /clients/{client_id}` retire définitivement le client (ses codes et refresh tokens émis deviennent invalides à leur prochaine présentation). `post_logout_redirect_uris` limite les URI de retour acceptées sur `/end_session` (RP-Initiated Logout) — absent = aucune redirection de sortie possible. Notifications de déconnexion (OIDC Front/Back-Channel Logout) — facultatives : `frontchannel_logout_uri` (URI chargée en iframe invisible par la page `/end_session`), `frontchannel_logout_session_required` (`false` par défaut ; vrai ⇒ ajoute `?sid=` à cette URI), `backchannel_logout_uri` (URI qui reçoit en POST le `logout_token` signé serveur — `events`/`sub`/`sid`), `backchannel_logout_session_required` (`false` par défaut ; vrai ⇒ le client exige le `sid` au `logout_token` — l'op le fournit dès qu'elle connaît la session). `web_origins` déclare des origines supplémentaires autorisées en CORS au-delà de celles déduites des `redirect_uris` (OAuth 2.0 for Browser-Based Apps) — facultatif. Champ `grant_types` (facultatif, liste de chaînes) : grants enregistrés du client — le token endpoint refuse tout `grant_type` absent de cette liste en `unauthorized_client` (RFC 6749 §3.1.2, issue #344) ; absent = défaut RFC 7591 `["authorization_code"]`, liste vide = aucun grant accepté, valeur inconnue = erreur au démarrage. Champ `password_policy` (facultatif, table JSON) : surcharge **partielle** de la politique de mots de passe du client — seules les clés présentes écrasent le défaut serveur pour les flows de ce client (formulaire `/signup`, réinitialisation) ; voir `PURIDENTITYSERVER_PASSWORD_POLICY`. Champ CIBA facultatif `backchannel_authentication_request_signing_alg` (`PS256`/`ES256`/`RS256`, FAPI-CIBA-ID1) : le client enregistré avec cet alg exige un **request object signé** (JAR) sur `POST /bc-authorize` — demande sans `request` invalide → `invalid_request` (400), `iss` ≠ `client_id` authentifié → `invalid_client` (401), `jti` anti-replay (une seule utilisation) ; absent ou vide = demandes non signées acceptées. Champs de durée **facultatifs**, le défaut serveur s'applique si absents : `session_lifetime_seconds` (cookie de session, défaut `identity_jwt_lifetime_seconds`), `access_token_lifetime_seconds` (id_token + access_token, défaut `access_token_ttl_seconds`), `authorization_code_lifetime_seconds` (code d'autorisation, défaut `authorization_code_ttl_seconds`), `refresh_token_lifetime_seconds` (refresh token, défaut `refresh_token_ttl_seconds`), `device_code_lifetime_seconds` (device code, défaut `device_code_ttl_seconds`) et `device_code_interval_seconds` (intervalle de poll device, défaut `device_code_interval_seconds`). `par_required` (facultatif, `false` par défaut) force le client à utiliser la Pushed Authorization Request (RFC 9126 §6.1) : toute demande directe à `/authorize` sans `request_uri` est rejetée en `invalid_request`. `pkce_required` (facultatif, défaut = `PURIDENTITYSERVER_PKCE_REQUIRED_FOR_PUBLIC_CLIENTS`, issue #349) exige le PKCE pour ce client : un code flow sans `code_challenge` est rejeté `invalid_request` sur `/authorize` et l'échange du code est rejeté `invalid_grant` sur `/token` — `pkce_required = false` déroge au défaut strict pour un client public qui ne peut pas participer à PKCE (les clients confidentiels ne sont pas concernés, `client_type = confidential`). `require_consent` (facultatif, `false` par défaut) soumet chaque demande d'autorisation à la confirmation de l'utilisateur connecté sur la page `/consent` (OIDC Core 1.0 §3.1.2.2) avant d'émettre le moindre code ou jeton ; les scopes déjà consentis pour ce client sont ré-utilisés automatiquement (auto-approbation), un scope supplémentaire déclenche un nouvel écran ; `prompt=consent` (OIDC Core 1.0 §3.1.2.1) force un nouvel écran **même** pour les scopes déjà consentis. `require_mfa` (facultatif, `false` par défaut, issue #373) impose l'authentification forte (étape `/mfa`) à **chaque** demande d'autorisation de ce client, indépendamment de `acr_values` : sans effet si le réglage global `PURIDENTITYSERVER_MFA_ENABLED` est éteint (interrupteur maître) — voir la section « Authentification forte — MFA ». `default_acr_values` (facultatif, aucun défaut, issue #374) porte les valeurs ACR par défaut du client dans l'ordre de préférence (OIDC Dynamic Client Registration 1.0 §2) : une demande d'autorisation **sans** `acr_values` les prend pour niveau demandé — cible step-up `loa2` comprise — sur `/authorize` (GET, POST et PAR) comme sur `/bc-authorize` ; une `acr_values` explicite prime toujours, et une valeur hors `acr_values_supported` publiés suit le traitement commun (aucun `acr` inventé). Formes acceptées au seed : liste TOML `["urn:openid:eap:loa2"]` ou chaîne séparée par des espaces ; en registration dynamique (RFC 7591), uniquement le tableau de chaînes (sinon `invalid_client_metadata`), échoé à la création et à la mise à jour RFC 7592. `fapi_enabled` (facultatif, `false` par défaut, issue #110) active le profil **FAPI 1.0 Advanced Final** pour ce client : request object (JAR) **obligatoire** signé `PS256`/`ES256` (aucune requête sans JAR, `alg=none` refusé), flow hybride `code id_token` imposé (`code` seul → `unsupported_response_type`), réponse en fragment (jamais de `code` en query), défi PKCE `S256` exigé à la PAR — voir `samples/fapi1-client/` et le plan `certification/plans/fapi1.json`. Request objects standards signés (OIDC Core 1.0 §10.1/§10.3, issue #188) : tout client **non-FAPI** peut porter un request object sur `request`/`request_uri` signé `RS256` avec ses `jwks` enregistrés (liste embarquée) ou `jwks_uri` distante - signature vérifiée au JWKS du client, claims `iss` (= `client_id`) et `aud` (= issuer) exigés (`exp`/`nbf` contrôlés s'ils sont présents), échec → `invalid_request_object` ; `alg=none` reste admis sans clé, `PS256`/`ES256` restent le profil FAPI (un JAR RS256 présenté par un client `fapi_enabled` est refusé - FAPI1-ADV-5.2.2-1). Le support publie `RS256` dans `request_object_signing_alg_values_supported` du discovery - exercice pas-à-pas dans `samples/request-object-client/`. `fapi2_enabled` (facultatif, `false` par défaut, **exclusif** de `fapi_enabled`, issue #111) active le profil **FAPI 2.0 Security Profile** pour ce client : `response_type = code` seul, PAR **obligatoire** (demande directe sur `/authorize` rejetée), défi PKCE `S256` obligatoire au push **et** à l'échange (méthode `plain` refusée), `nonce` non requis (flux code seul), client soumis à une **preuve DPoP** de bout en bout (RFC 9449 : `dpop_jkt` poussé, `token_type = DPoP` + `cnf.jkt`, preuve exigée au token et au resource server) — voir `samples/fapi2-client/` et le plan `certification/plans/fapi2.json`. `require_dpop` (facultatif, `false` par défaut, issue #49) rend obligatoire une preuve DPoP (en-tête `DPoP`, RFC 9449 §5.2) à **chaque appel au token endpoint** pour ce client : sans preuve, l'échange est refusé `invalid_request`; le serveur accepte et lie par ailleurs une preuve présentée par n'importe quel client (jeton lié `cnf.jkt` + `token_type: DPoP`), le drapeau ne fait que forcer sa présentation — voir `samples/dpop-client/`. Authentification JWT / TLS (issues #46, RFC 7523 §2.2 / RFC 8705) : `token_endpoint_auth_method` (facultatif — `client_secret_basic` par défaut) choisit la méthode : `client_secret_basic`/`client_secret_post` (secret partagé), `client_secret_jwt` (secret HMAC prouvé par `client_assertion`, stocké **chiffré** au repos via `client_secret_encrypted` — cf. chiffrement automatique `KeyUse.SECRET`, § dédié), `private_key_jwt` (clé privée : `jwks` — liste de clés JWKS embarquée — ou `jwks_uri` distante), `tls_client_auth`/`self_signed_tls_client_auth` (mTLS : `tls_client_certificate_hash` — SHA-256 de la dérivation de la partie utilisateur du nom de sujet X.500 (RFC 4514) — et/ou `tls_client_auth_subject_dn`). Ces champs alimentent `token_endpoint_auth_methods_supported` du discovery ; un client seed peut se passer de `client_secret` (le secret JWT est chiffré au repos). Algorithmes d'`id_token` (issue #47, OIDC Core 1.0 §3.1.3.6) : `id_token_signed_response_alg` (facultatif — `RS256` par défaut) choisit la **signature** : les algorithmes serveur (`RS*`/`PS*`/`ES*`, clé publiée au JWKS) ou un **HS*** (`HS256`/`HS384`/`HS512`, signature du jeton avec le secret partagé du client, jamais publié au JWKS) ; `id_token_encrypted_response_alg` (facultatif — vide = pas de chiffrement) active le **chiffrement JWE** de l'`id_token` (`RSA-OAEP`/`RSA-OAEP-256` avec une clé publique RSA ≥ 2048 bits du `jwks` enregistré, `A128KW`/`A256KW`/`dir` avec la clé dérivée du secret partagé) ; `id_token_encrypted_response_enc` (facultatif — `A128CBC-HS256` si absente) choisit la méthode de chiffrement du contenu. Ces champs alimentent `id_token_signing_alg_values_supported`, `id_token_encryption_alg_values_supported` et ` id_token_encryption_enc_values_supported` du discovery et sont acceptés par `/register` (RFC 7591). JARM (JWT Secured Authorization Response Mode, Final 1.0, issue #164) : `authorization_signed_response_alg` (facultatif — vide par défaut) déclare l'algorithme de signature de la **réponse d'autorisation** pour ce client : `PS256`/`ES256`/`RS256` admissibles ; avec cet attribut, `response_mode=jwt` sur `/authorize` enveloppe succès (code) **et** erreurs redirigeables dans un JWT signé porté par le unique paramètre `response` de la query string (claims `iss`/`aud`/`exp` borné à 600 s, `kid` opposable au JWKS de l'OP) ; un client sans attribut (ou algorithme non signable) reçoit `unsupported_response_mode` en transport clair — le champ alimente `authorization_signing_alg_values_supported` du discovery ; voir `samples/jarm-client/` et le plan `certification/plans/fapi2-message-signing.json`. CIBA (OIDC CIBA 1.0, issue #50) : `backchannel_token_delivery_mode` (facultatif — vide = client sans CIBA, `poll` ou `ping` : mode de livraison de la backchannel authentication request, un autre mode est rejeté `unauthorized_client` au token endpoint) et `backchannel_client_notification_endpoint` (URI notifiée en POST JSON avec `Authorization: Bearer <client_notification_token>` — requis en mode `ping`, ex. `http://127.0.0.1:8118/notify` - voir `samples/ciba-client/`). Subject types (OIDC Core 1.0 §8.1, issue #168) : champ `subject_type` (facultatif, défaut `public`) parmi `public` (sujet réel inchangé), `pairwise` (sub dérivée par HMAC sector + sujet — non corrélable entre clients) ou `ephemeral` (sub constante par session d'authentification, jamais réutilisée) ; champ `sector_identifier_uri` (facultatif, `pairwise` uniquement) : URI `https` sans fragment servant de secteur de dérivation, vérifiée par fetch au boot et à la registration dynamique (document JSON liste hébergeant toutes les `redirect_uris`, sinon refus). Sans `sector_identifier_uri`, un client `pairwise` exige des `redirect_uris` d'hôte unique. Tout client non-`public` exige `subject_pairwise_seed` renseigné (fail-fast au démarrage, refus `invalid_client_metadata` en DCR). UserInfo signé (OIDC Core 1.0 §5.3.1/§5.3.2, issue #187) : champ `userinfo_signed_response_alg` (facultatif — vide par défaut) déclare l'algorithme exigé pour la réponse `/userinfo` de ce client : les valeurs `PS256`/`ES256` (exigées par les profils FAPI, cf. `FAPICheckDiscEndpointUserinfoSigningAlgValuesSupported`) et `RS256` sont admises, toute autre valeur — dont `none` et les HS\* — est refusée `invalid_client_metadata` à l'enregistrement dynamique. Un client portant cet attribut reçoit `GET|POST /userinfo` servi en `application/jwt` : le payload est signé en JWT RS256 avec la clé OP rotative (`kid` opposable au JWKS) et porte les claims standards `iss` (émetteur), `aud` (le `client_id` émetteur) et `iat` en plus des claims du profil, conformément à §5.3.2 ; sans attribut, la réponse reste le JSON non signé historique. Le champ alimente `userinfo_signing_alg_values_supported` du discovery ; exercice pas-à-pas dans le scénario « réponses userinfo signées » de `samples/registration-client/`. Le champ `client_secret` peut référencer un secret d'environnement (`"${NOM_VARIABLE}"`) : la valeur n'est alors **jamais committée**, elle est lue dans l'environnement du serveur au démarrage ; un placeholder non résolu donne un secret vide (le client est inutilisable, jamais deviné). |
| `PURIDENTITYSERVER_USERS_SEED` | *(config.toml)* | Seed du user store servi par `/userinfo` (déversé dans le store au démarrage, comme `clients_seed`) : objet JSON mappant un `subject` (`sub`) à ses claims (format `{"alice": {"name": "...", "email": "...", "roles": ["admin"]}}`). Les clés `alice` / `bob` sont des sujets utilisateurs que le pont identité recopie sous l'UUID FastAPI Users correspondant (même email que `PURIDENTITYSERVER_IDENTITY_SEED_USERS`). Par défaut, `config.toml` fournit les profils démo `alice` (admin) et `bob` (user). Un profil peut porter un membre `verified_claims` (identité assurance, OpenID Identity Assurance 1.0) : le membre n'est rendu que **sur demande** (paramètre `claims` de `/authorize`, §5.5) et que dans la localisation demandée (`id_token` ou `userinfo`) ; la metadata eKYC du discovery en est dérivée. Voir `docs/identity-assurance.md`. |
| `PURIDENTITYSERVER_SUBJECT_PAIRWISE_SEED` | *(config.toml)* | Seed serveur de dérivation des `sub` `pairwise` et `ephemeral` (OIDC Core 1.0 §8.1, ESID 1.0 §4 ; issue #168) : clé HMAC partagée (≥ 32 caractères recommandés) utilisée pour dériver la `sub` émise dans l'id_token et `/userinfo` — l'access token conserve le sujet réel. Requis (non vide) dès qu'un client seedé ou enregistré dynamiquement déclare `subject_type = pairwise`/`ephemeral` : fail-fast au démarrage sinon, et refus `invalid_client_metadata` côté DCR. Les clients `public` (défaut) ne l'utilisent pas — rétrocompatible. La valeur de `config.toml` (`change-me-subject-seed-dev-only`) est un seed de développement : le régénérer en production invalide les `sub` pairwise existantes. |
| `PURIDENTITYSERVER_IDENTITY_RESOURCES_SEED` | *(config.toml)* | IdentityResources supplémentaires (scopes identité, OIDC Core 1.0 §5.4) : liste JSON (format `[{"name":"custom","display_name":"Claims métier","user_claims":["employee_id"],"show_in_discovery_document":true}]`). **Dérogation** : les resources standard (openid, profile, email, address, phone, offline_access) sont seedées **quoi qu'il arrive**, même sans configuration ; cette liste **ajoute** des resources en plus (un nom égal à un standard le surcharge — configurer `profile` remplace ses claims). Chaque resource déclare un scope et les claims exposés quand ce scope est accordé au jeton ; `show_in_discovery_document` (facultatif, défaut `true`) contrôle sa présence dans `scopes_supported`. Elles alimentent `scopes_supported` / `claims_supported` du discovery et le filtrage des claims de `/userinfo` par scope accordé. Gestion en cours de vie via l'API CRUD `GET/POST /identity-resources` et `GET/PUT/DELETE /identity-resources/{name}`. |
| `PURIDENTITYSERVER_API_RESOURCES_SEED` | *(config.toml)* | ApiResources (ressources protégées) : registre des audiences API et de leurs scopes d'API, liste JSON (format `[{"name":"sample-api","display_name":"API de démonstration","scopes":["api.read","api.write"],"allowed_access_token_signing_algos":["ES256"]}]`). Champs d'une entrée : `name` (nom court de la resource, c'est l'`aud` de l'access token quand des scopes lui sont accordés), `display_name` (libellé humain, facultatif), `scopes` (liste des scopes d'API exposés, caractères alphanumériques + `.`/`-`/`_`), `allowed_access_token_signing_algos` (facultatif : restriction des algorithmes de signature acceptables pour cette resource ; vide = algorithmes configurés du serveur), `indicator` (facultatif : resource indicator RFC 8707 — URI absolue sans fragment acceptée en paramètre `resource` de `/authorize`, `/par`, `/bc-authorize` et `/token`, enregistrée auprès de la resource ; toute valeur hors registre ou malformée vaut `invalid_target`). Les scopes d'API complètent `scopes_supported` du discovery ; tout scope non enregistré (standard ou API) est refusé en `invalid_scope` à l'émission (`/authorize`, `/par`, `/token`, `/device_authorization`) et à la registration dynamique (`scope` de RFC 7591). L'`aud` d'un access token porte le nom unique ou la liste triée des resources dont des scopes ont été accordés, sinon le `client_id` émetteur. Gestion en cours de vie via l'API CRUD `GET/POST /api-resources` et `GET/PUT/DELETE /api-resources/{name}`. |
| `PURIDENTITYSERVER_IDENTITY_SEED_USERS` | *(config.toml)* | Comptes de connexion du login navigateur (FastAPI Users) : objet JSON mappant un `subject` à ses identifiants (format `{"alice": {"email": "alice@example.com", "password": "..."}}`). Le serveur les crée (mot de passe haché) au démarrage via `seed_users`. Par défaut `config.toml` fournit `alice` et `bob`. |
| `PURIDENTITYSERVER_PASSWORD_POLICY` | *(config.toml)* | Politique de mots de passe des comptes de connexion (formulaire `/signup` de `prompt=create`, inscription `POST /auth/register`, réinitialisation `forgot_password`/`reset_password`) : objet JSON aux mêmes clés que la table `[settings.password_policy]` de `config.toml` (format `{"min_length": 12, "max_length": 128, "min_uppercase": 1, "min_lowercase": 1, "min_digits": 1, "min_special": 1, "deny_common_passwords": true, "forbid_email_containment": true, "forbid_sequences": true, "history_depth": 5}`). Contrôles : longueur min/max, classes exigées, denylist de mots courants, interdiction de contenir l'adresse email, détection de suites (`123456`, `azerty`) ; `history_depth` = nombre de mots de passe récents (empreintes) dont la réutilisation est refusée à la réinitialisation (`0` désactive). Un client seed peut écraser des clés **individuelles** via une table partielle `password_policy = { … }` dans `PURIDENTITYSERVER_CLIENTS_SEED` ou `clients_seed` de `config.toml` (clés inconnues ou types erronés → erreur au démarrage). Toute création refusée est rendue en erreur inline sur le formulaire. |
| `PURIDENTITYSERVER_IDENTITY_JWT_LIFETIME_SECONDS` | `3600` | Durée de vie par défaut du cookie de session (surchargée par `session_lifetime_seconds` du client du flow, voir `PURIDENTITYSERVER_CLIENTS_SEED`). |
| `PURIDENTITYSERVER_COOKIE_SECURE` | `true` | Drapeau `Secure` du cookie de session de l'identité (RFC 6265 §5.3) : défaut `true` — le cookie ne quitte jamais une connexion non TLS. À passer à `false` **uniquement** pour un service délibérément servi en HTTP clair (dev local, harness de tests sans TLS) ; jamais derrière un reverse proxy qui termine le TLS (le cookie traverse l'origine publique en HTTPS). Les trois émissions du cookie (routes fastapi-users, `POST /login`, `POST /signup`) partagent ce réglage. |
| `PURIDENTITYSERVER_IDENTITY_STORAGE_TYPE` | `memory` | Backend des comptes de connexion (FastAPI Users) : `memory` (défaut — dict éphémère en mémoire, **aucun driver SQL** : `uv sync` seul suffit à démarrer) ou `sql` (table `user` en SQLite mémoire via `aiosqlite`, extra `sql` requis). Distinct de `PURIDENTITYSERVER_STORAGE_TYPE`, qui porte les stores OIDC (clients, codes, JWKS…) : les deux réglages sont indépendants. Dans les deux cas la base identité reste éphémère (perdue au redémarrage). Réglié aussi dans `config.toml` ; l'environnement l'emporte sur le fichier. |
| `PURIDENTITYSERVER_REGISTRATION_ENABLED` | `false` | Active la Dynamic Client Registration (RFC 7591 + 7592) : endpoint `POST /register` (création de client) et `GET/PUT/DELETE /register/{client_id}` (gestion via le registration access token, RFC 7592). Active aussi la publication de `registration_endpoint` dans le document de discovery. |
| `PURIDENTITYSERVER_REGISTRATION_REQUIRES_INITIAL_ACCESS_TOKEN` | `true` | Quand vrai, la création d'un client (`POST /register`) exige un initial access token dans l'en-tête `Authorization: Bearer <token>` ; le jeton doit figurer dans `PURIDENTITYSERVER_REGISTRATION_INITIAL_ACCESS_TOKENS` (comparaison par hash SHA-256, jamais en clair). Mettre à `false` pour un mode ouvert — réservé au développement. |
| `PURIDENTITYSERVER_REGISTRATION_INITIAL_ACCESS_TOKENS` | *(config.toml)* | Liste (séparée par des virgules en environnement) des initial access tokens autorisés à créer des clients. Chaque jeton est stocké uniquement sous forme d'empreinte SHA-256. Exemple : `PURIDENTITYSERVER_REGISTRATION_INITIAL_ACCESS_TOKENS="dev-registrar-token,staging-registrar"`. |
| `PURIDENTITYSERVER_CLIENT_ATTESTATION_ISSUER` | *(vide)* | Issuer (`iss`) de l'attester de confiance de l'authentification client par attestation (draft-ietf-oauth-attestation-based-client-auth, issues #304 / #172) : le tiers habilité à émettre les attestations `oauth-client-attestation+jwt` présentées dans l'en-tête `OAuth-Client-Attestation`. Vide (défaut) = aucun attester : la méthode `attest_jwt_client_auth` n'est ni publiée au discovery (ni `token_endpoint_auth_methods_supported` ni les deux listes `client_attestation_*_signing_alg_values_supported`) ni acceptée à `POST /register` (`400 invalid_client_metadata`). Comparée en **égalité stricte** à l'`iss` de chaque attestation (barre finale comprise). À définir **avec** `CLIENT_ATTESTATION_JWKS`. |
| `PURIDENTITYSERVER_CLIENT_ATTESTATION_JWKS` | *(vide)* | JWKS public des clés de l'attester de confiance : en environnement, l'objet complet `{"keys": [...]}` (les clés en sont extraites) ; en TOML, le tableau `[[client_attestation_jwks]]` (une table par JWK). Chaque attestation et chaque preuve PoP (`OAuth-Client-Attestation-PoP`) est signée par une de ces clés, choisie par `kid`. Vide = pas d'attester (voir ci-dessus). |
| `PURIDENTITYSERVER_PAR_ENABLED` | `true` | Active la Pushed Authorization Request (RFC 9126) : endpoint `POST /par` et publication de `pushed_authorization_request_endpoint` dans le document de discovery. |
| `PURIDENTITYSERVER_PAR_TTL_SECONDS` | `90` | Durée de vie du `request_uri` retourné par `/par` (secondes, entre 5 et 600). Le `request_uri` est à usage unique : il expire après ce délai et est détruit dès son utilisation à l'endpoint d'autorisation. |
| `PURIDENTITYSERVER_CIBA_ENABLED` | `false` | Active le **CIBA** (Client-Initiated Backchannel Authentication, OIDC CIBA 1.0) : endpoint `POST /bc-authorize`, grant `urn:openid:params:grant-type:ciba` au token endpoint et métadonnées discovery associées (`backchannel_authentication_endpoint`, `backchannel_token_delivery_modes_supported`, `backchannel_user_code_parameter_supported`, `backchannel_authentication_request_signing_alg_values_supported`). Sans le flag, `/bc-authorize` répond `404` et les métadonnées sont absentes/vides. |
| `PURIDENTITYSERVER_CIBA_APPROVAL_ENABLED` | `false` | Active l'endpoint de démonstration `POST /ciba/approve?token=<auth_req_id>&type=allow|deny` qui prend la décision sur une demande CIBA côté utilisateur (réponse `200` vide, idempotente ; le mode `ping` notifie le client après la décision). Sans le flag, la route répond `404`. |
| `PURIDENTITYSERVER_CIBA_TTL_SECONDS` | `600` | Durée de vie de l'`auth_req_id` CIBA (secondes) — bornée par le `requested_expiry` de la demande (§7.1.1), expirée ⇒ `expired_token` au poll. |
| `PURIDENTITYSERVER_CIBA_INTERVAL_SECONDS` | `5` | Intervalle minimal conseillé (secondes) entre deux polls du client sur `/token` avec le grant CIBA. Le serveur retourne `slow_down` (+ 5 secondes) si le client interroge plus vite. |
| `PURIDENTITYSERVER_SSF_ENABLED` | `false` | Active le **transmitter Shared Signals Framework** (OpenID SSF 1.0) : metadata `/.well-known/ssf-configuration`, contrôle des streams (`POST/GET/DELETE /sse`, `/sse/status`, `/sse/verification`), poll des SET (`POST /sse/{stream_id}/events`, RFC 8936) et émission des événements CAEP `session-revoked` / `credential-change`. Sans le flag, tous ces endpoints répondent `404`. Voir [`docs/ssf.md`](ssf.md). |
| `PURIDENTITYSERVER_AUTHZEN_ENABLED` | `false` | Monte l'**API d'autorisation AuthZEN 1.0** (OpenID Foundation) : `POST /access/v1/evaluation` (décision `permit`/`deny` d'une demande sujet × action × ressource, PEP authentifié en `Basic` RFC 7617) et métadonnées `GET /.well-known/authzen-configuration`. Sans le flag, ces deux chemins répondent `404`. La politique se déclare en `[[settings.authzen_rules]]` (règles ordonnées, première applicable gagne, refus par défaut — un seed invalide refuse le démarrage). Voir [`docs/authzen.md`](authzen.md) et l'échantillon `samples/authzen-pep/`. |
| `PURIDENTITYSERVER_MFA_ENABLED` | `false` | Active l'**authentification forte (MFA)** : montage des routes `/mfa` (enrollment TOTP RFC 6238 + codes de secours, vérification, régénération), ouverture du store `mfa_credential` et publication du niveau `urn:openid:eap:loa2` en discovery. Sans le flag, `/mfa` répond `404`, aucune table n'est créée (zéro empreinte par défaut) et aucun contrôle step-up n'est appliqué (comportement strictement inchangé, issue #373). Échantillon `samples/mfa-client/`. |
| `PURIDENTITYSERVER_MFA_FACTORS` | `totp` | Facteurs d'authentification forte admis (liste séparée par des virgules) : `totp` (TOTP RFC 6238 — seul supporté à ce stade). Une liste vide ou un facteur inconnu rend la page `/mfa` indisponible (message explicite, aucune erreur serveur). |
| `PURIDENTITYSERVER_OPENID20_MIGRATION_ENABLED` | `false` | Active le support de la spec **« OpenID 2.0 to OpenID Connect Migration 1.0 »** (OIDF, version finale) : le scope `openid2` est alors accepté à `/authorize` (et à `/par`), le claim `openid2_id` est porté par l'`id_token` quand un identifiant OpenID 2.0 est associé au compte, le paramètre `openid2_realm` est vérifié contre les URI de redirection enregistrées du client (spec §3, OpenID 2.0 §9.2), et l'OP expose son rôle OpenID 2.0 (`/openid20/checkid_setup`, `/openid20/check_authentication`, `/openid20/id/{id}`). **Désactivé par défaut** : sans le flag, le scope `openid2` est refusé en `invalid_scope`, aucune route OpenID 2.0 n'est montée (`404`) et le claim `openid2_id` n'est jamais émis — aucun chemin actif en configuration standard. L'API d'administration (`GET/POST /openid20-identifiers`) n'est montée que si le flag est actif. Parcours RP détaillé dans `docs/openid20-migration.md` ; échantillon `samples/openid20-migration-client/`. |
| `PURIDENTITYSERVER_OID4VCI_ENABLED` | `false` | Monte l’endpoint minimal OpenID4VCI (`/.well-known/openid-credential-issuer`, `/credential`) stratégie de slice #172 ; sans lui aucune route n’est exposée. |
| `PURIDENTITYSERVER_OID4VCI_ENCRYPTION_ENABLED` | `false` | Active le chiffrement ECDH-ES des credential requests/réponses OID4VCI (§8.2, issues #304/#310) : publication des blocs `credential_request_encryption` / `credential_response_encryption` dans les métadonnées d'émetteur et acceptation des corps `/credential` en `application/jwt`. Les clés EC P-256 de la famille dédiée `KeyUse.CREDENTIAL` sont provisionnées à la première usage dans le store `key_pair` partagé (`STORAGE_TYPE` `memory`/`sql`) et **mises en rotation au démarrage** selon `JWKS_ROTATION_DAYS` : les clés antérieures restent publiées dans le `jwks` (la plus récente en tête) et déchiffrables — drain, jamais purgé. Sans le flag, aucune capability n'est annoncée ni acceptée (une demande de chiffrement est refusée en `invalid_encryption_parameters`). Voir `docs/oid4vci.md`. |
| `PURIDENTITYSERVER_OID4VCI_ENCRYPTION_KEY_PEM` | *(vide)* | **Seed facultatif** de la clé de chiffrement des credential requests/réponses (issue #310) : clé privée EC P-256 PEM enregistrée dans le store `key_pair` (`KeyUse.CREDENTIAL`) au démarrage si la famille est encore vide — miroir de `CLIENT_SECRET_SEAL_KEY_PEM`, pour les mondes **déterministes** (serveurs en mémoire) : le `kid` dérive de la clé publique, le seed est stable d'un redémarrage à l'autre. Un PEM qui n'est pas une clé EC P-256 fait échouer le démarrage. En production, **aucune clé n'est à fournir** : la famille est provisionnée puis tourne suivant `jwks_rotation_days`. S'applique seulement si `OID4VCI_ENCRYPTION_ENABLED` est actif. |
| `PURIDENTITYSERVER_CREDENTIAL_PKI_PATH` | *(vide)* | Chemin du fichier JSON de la PKI d'émission du credential SD-JWT (CA racine + leaf, issue #304). Quand il est renseigné, chaque credential SD-JWT emporte la chaîne `x5c` (leaf seule, base64 standard), signée en RS256 avec `kid` = b64u(SKI de la leaf) ; vide (défaut) = credential sans `x5c`. Chemin relatif à la racine de travail (`certification/pki/credential-pki.json` pour la certification — voir `certification/generate_pki.py`). |
| `PURIDENTITYSERVER_MDOC_PKI_PATH` | *(vide)* | Chemin du fichier JSON de la PKI mdoc : IACA (clé + certificat auto-signés, profil IACA Table B.1) et leaf du document signer. Le document signer est minté au démarrage avec l'issuer runtime de l'OP (CDP `{issuer}/crl/mdoc.crl`), la chaîne `x5chain` ne porte que le document signer (ancre hors chaîne, §7.1). Vide = mdoc émis sans `x5chain` exploitable. Exemple : `certification/pki/mdoc-iaca.json`. |
| `PURIDENTITYSERVER_OID4VP_ENABLED` | `false` | Monte les endpoints OpenID4VP de présentation (`/presentation_requests`, `/vp_response`) ; désactivés sans ce flag. | | `false` | Monte le **resource server intégré** (RFC 8707, FAPI-R-6.2.1) : endpoint `GET /protected-resource` qui valide l'access token présenté en `Authorization: Bearer <token>` (signature, `iss`, expiration, denylist de révocation) avant de servir un corps JSON minimal (`message`, `sub`, `scope`). Le transport en query string est refusé (RFC 6750 §2.3) et tout jeton absent/invalide/révoqué reçoit `401` + challenge `WWW-Authenticate` (RFC 6750 §3). Chaque réponse porte `x-fapi-interaction-id` (valeur échoyée, ou `uuid4` générée quand le client n'en envoie pas). Sans le flag, la route répond `404` ; l'URL déclarée en `resource.resourceUrl` des plans de certification y pointe. Échantillon `samples/resource-indicators-client/`. |
| `PURIDENTITYSERVER_CLIENT_CERTIFICATE_HEADER` | `X-SSL-Client-Cert` | Nom de l'en-tête HTTP posé par le proxy de terminaison TLS et portant le **PEM du certificat client mTLS** (RFC 8705) — lu sur `/par`, `/token`, `/bc-authorize`, `/userinfo` et `/protected-resource` en l'absence de contexte TLS direct (`ssl_object` d'uvicorn). Configurable pour s'adapter à n'importe quelle plateforme : Cloudflare Transform Rules RFC 9440 (`cf.tls_client_auth.cert`), nginx (`$ssl_client_cert`), Envoy, HAProxy… La valeur est dé-URL encodée (`%0A`) puis les sauts de ligne `\n` littéraux sont rétablis. Les clients avec `tls_client_certificate_bound_access_tokens` (ou `tls_client_certificate_hash`) ne peuvent pas s'en passer. |
| `PURIDENTITYSERVER_CLIENT_CERTIFICATE_DN_HEADER` | `X-SSL-Client-S-DN` | Nom de l'en-tête HTTP portant le **sujet RFC 4514** du certificat client (repli quand le proxy ne transmet pas le PEM, ex. `tls_client_auth` par sujet). Dé-URL encodé comme le PEM. |
| `PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET` | *(vide)* | Secret partagé proxy ↔ OP (CWE-290, issue #320) : les deux en-têtes ci-dessus ne sont crus qu'en présence de l'en-tête `X-Proxy-Secret` portant cette valeur (comparaison à temps constant, `hmac.compare_digest`). **Fail-closed** : sans secret configuré, les en-têtes sont **ignorés** — un appel direct à l'origin, qui contourne le proxy de terminaison TLS, ne peut pas se faire passer pour un client `tls_client_auth`. **Obligatoire pour tout déploiement derrière un proxy de terminaison TLS** : sans lui, l'authentification mTLS par proxy est refusée partout. Le contexte TLS terminé par le serveur lui-même (`ssl_object` d'uvicorn) reste accepté sans secret. Jamais de valeur en clair committée (aucun défaut dans `config.toml`) : l'environnement l'emporte sur le TOML, et le proxy doit envoyer la même valeur (`proxy_set_header X-Proxy-Secret …`) — voir `certification/local/setup.sh` (génération + substitution) et `samples/mtls-holder-of-key-client/`. |
| `PURIDENTITYSERVER_TRUST_PROXY_HEADERS` | `false` | Reconstruction de l'URL publique requêtée derrière un reverse proxy : `GET /protected-resource` et `GET /userinfo` prennent le scheme (`X-Forwarded-Proto`) et l'autorité (`X-Forwarded-Host`, repli sur `Host`, puis `X-Forwarded-Port`) depuis ces en-têtes pour le claim `htu` des preuves DPoP (RFC 9449 §4.3). Sans ce réglage, un OP terminant le TLS derrière un proxy compare `htu` à l'URL interne du backend (ex. `http://backend:8000/…`) et rejette toute preuve générée pour l'URL publique (`invalid_dpop_proof`). `X-Forwarded-*` est forgeable : activer **uniquement** derrière un proxy de confiance (Render, nginx du harness de certification, toute terminaison TLS) — jamais en exposition directe ; défaut `false` inchangé. |
| `PURIDENTITYSERVER_ROLE` | `full` | Rôle de déploiement : `full` expose protocole OIDC/OAuth **et** administration ; `protocol` n'expose que le protocole (aucun CRUD) ; `admin` n'expose que la gestion des resources, des clients, des comptes et du déclenchement d'événements SSF (`/identity-resources`, `/api-resources`, `/clients`, `/users`, `/admin/ssf/events` si `ssf_enabled`), **sans** générer de clés de signature ni seeder clients/utilisateurs. Deux processus séparés partagent le même état via `STORAGE_TYPE=sql` ; un serveur `admin` peut valider les jetons émis par le serveur `protocol` via `MANAGEMENT_JWT_ISSUER` / `MANAGEMENT_JWT_JWKS_URL`. |
| `PURIDENTITYSERVER_DOCS_ENABLED` | `true` | Exposition de la documentation OpenAPI : Swagger UI (`/docs`), ReDoc (`/redoc`) et schéma JSON (`/openapi.json`). `false` retire les trois routes **et** empêche la génération du schéma : ces URL répondent `404` et le serveur ne publie plus le détail de ses endpoints. Recommandé pour un serveur `admin` déployé séparément, qui ne doit pas exposer en clair le schéma de ses CRUD ; applicable aux trois rôles (`full`, `protocol`, `admin`). Défaut inchangé : `true` (les trois routes restent exposées). Réglage présent dans la table `[settings]` de `config.toml` ; comme pour toutes les variables, l'environnement l'emporte sur le fichier. |
| `PURIDENTITYSERVER_SWAGGER_UI_OAUTH2_ENABLED` | `false` | Authentification OIDC de Swagger UI : déclare le schéma OAuth2 `oidc` (authorization code + PKCE) sur les routes protégées — `components.securitySchemes` de `/openapi.json` et `security` des opérations CRUD (`/identity-resources`, `/api-resources`, `/clients`, `/users`, rôles `admin` et `full`) — ce qui fait apparaître le bouton **Authorize** de `/docs` et déclenche un vrai flow OIDC contre ce serveur. Le rôle `protocol` n'expose aucun CRUD : le schéma n'y est jamais déclaré, mais les autres réglages Swagger s'y appliquent. Défaut de code `false` (aucun bouton, document inchangé) ; **activé dans `config.toml` de démonstration** avec le client public `sample-swagger-client` ; `false` le retire. S'utilise avec `SWAGGER_UI_INIT_OAUTH` et dépend de `DOCS_ENABLED`. |
| `PURIDENTITYSERVER_SWAGGER_UI_OAUTH2_REDIRECT_URL` | `/docs/oauth2-redirect` | URL de la page de retour OAuth2 de Swagger UI (route servie par FastAPI, annoncée à Swagger via `oauth2RedirectUrl`). Elle doit figurer dans les `redirect_uris` du client utilisé ; `DOCS_ENABLED=false` retire aussi cette route (`404`). |
| `PURIDENTITYSERVER_SWAGGER_UI_INIT_OAUTH` | *(config.toml)* | Objet JSON passé tel quel à `ui.initOAuth(...)` de Swagger UI, uniquement quand `SWAGGER_UI_OAUTH2_ENABLED` est vrai : `clientId` (identifiant du client), `scopes` (scopes pré-cochés), `usePkceWithAuthorizationCodeGrant` (`true` : PKCE S256, obligatoire pour un client public), `clientSecret` (client confidentiel), etc. Exemple : `PURIDENTITYSERVER_SWAGGER_UI_INIT_OAUTH='{"clientId": "sample-swagger-client", "scopes": ["openid", "admin"], "usePkceWithAuthorizationCodeGrant": true}'`. Réglage présent dans la table `[settings]` de `config.toml` ; échantillon `samples/swagger-docs-client/`. |
| `PURIDENTITYSERVER_MANAGEMENT_JWT_ISSUER` | *(issuer)* | Issuer de confiance des jetons protégeant les CRUD d'administration. Vide = l'`issuer` du serveur (validation locale, sans réseau). Une valeur différente active la validation **distante** : la signature est vérifiée via le JWKS publié par cet issuer (déploiement séparé). |
| `PURIDENTITYSERVER_MANAGEMENT_JWT_JWKS_URL` | *(découverte)* | URL explicite du JWKS de l'issuer de gestion (sinon découverte via `<issuer>/.well-known/openid-configuration`). Utile quand le serveur d'administration n'a pas accès au discovery. |
| `PURIDENTITYSERVER_MANAGEMENT_JWT_AUDIENCE` | *(aucune)* | Audience exigée dans les jetons de gestion (vide = non contrôlée). |
| `PURIDENTITYSERVER_ADMIN_REQUIRED_CLAIM` | `scope` | Nom du claim exigé sur les CRUD d'administration **et sur `POST /signing-keys/rotate`** (rotation à la demande des clés de signature, OIDC Core 1.0 §10.1). Le claim `scope` (chaîne séparée par des espaces) est interprété comme une **appartenance** ; les autres claims sont comparés par **égalité** (valeur unique ou liste). |
| `PURIDENTITYSERVER_ADMIN_REQUIRED_CLAIM_VALUES` | `admin` | Liste (séparée par des virgules) des valeurs autorisées du claim d'administration. **Une liste vide désactive la protection** des CRUD (dérogation à réserver aux tests / usages mono-utilisateur). |
| `PURIDENTITYSERVER_REGISTRATION_INITIAL_ACCESS_TOKEN_MODE` | `static` | Mode d'autorisation de `POST /register` : `static` (initial access tokens hachés de `REGISTRATION_INITIAL_ACCESS_TOKENS`), `jwt` (Bearer JWT validé contre l'issuer de gestion + `REGISTRATION_REQUIRED_CLAIM` / `REGISTRATION_REQUIRED_CLAIM_VALUES`) ou `disabled` (aucune autorisation — déconseillé hors développement). |
| `PURIDENTITYSERVER_REGISTRATION_REQUIRED_CLAIM` | `scope` | Claim exigé en mode `jwt` (mêmes règles que `ADMIN_REQUIRED_CLAIM`). |
| `PURIDENTITYSERVER_REGISTRATION_REQUIRED_CLAIM_VALUES` | `register` | Valeurs autorisées du claim de registration en mode `jwt` (liste séparée par des virgules). |
| `PURIDENTITYSERVER_CLIENT_SECRET_SEAL_KEY_PEM` | *(config.toml)* | **Seed facultatif** de la clé de scellement au repos des secrets clients (issue #46) : clé privée RSA PEM enregistrée dans le store `key_pair` (`KeyUse.SECRET`) au démarrage si aucune clé de scellement n'existe encore. Sert aux mondes **déterministes** (serveurs en mémoire) : le `kid` dérive de la clé publique, le seed est stable d'un redémarrage à l'autre. En production, **aucune clé n'est à fournir** : la clé de scellement est générée automatiquement puis tourne suivant `jwks_rotation_days`. |

**Chiffrement au repos des secrets clients** (méthodes HMAC `client_secret_jwt` et grant `jwt-bearer` signé) : RSA-OAEP (SHA-256) avec la clé publique **la plus récente** de la famille `KeyUse.SECRET`, clé privée détenue uniquement par le serveur (store `key_pair`). Chaque jeton chiffré est préfixé du `kid` de sa clé (SHA-256 de la clé publique tronqué 9 octets, base64url) : le déchiffrement résout la source immédiatement, sans table de correspondance, et replie sur toutes les clés encore présentes (y compris jetons sans préfixe). Les clés de scellement sont mises en rotation **automatiquement** comme les clés de signature mais ne sont **jamais purgées** par la rotation : un secret est chiffré à vie dans le registre.

**Rotation de la clé de scellement** (transparente pour le client : le secret en clair n'est émis qu'une fois, à `POST /register` puis à chaque `PUT` avec un nouveau `client_secret`) :

1. La rotation ajoute une clé quand la plus récente dépasse `jwks_rotation_days` ; tout ciphertext existant reste déchiffrable (l'ancienne clé est toujours présente) et les nouveaux secrets sont scellés sous la clé récente.
2. **Drainer** : `PUT /register/{client_id}` — un `PUT` sans secret sur un client à jour **re-scellé** le ciphertext existant sous la clé récente, sans ré-émettre le secret. Idem pour les clients en mémoire au prochain démarrage.
3. Retirer **manuellement** l'ancienne clé une fois le drain terminé (table `key_pairs`) : un ciphertext orphelin devient illisible et l'authentification est rejetée (`invalid_client`).

**Rotation des clés de chiffrement OID4VCI** (famille `KeyUse.CREDENTIAL`,
EC P-256, issue #310) : même mécanisme au démarrage du serveur — une clé est
ajoutée quand la plus récente dépasse `jwks_rotation_days` (seulement si
`OID4VCI_ENCRYPTION_ENABLED` est actif). Les clés antérieures ne sont jamais
purgées : elles restent publiées dans le `jwks` de
`credential_request_encryption` (la plus récente en tête) et déchiffrables,
si bien qu'un credential request chiffré sous une clé précédente reste
accepté pendant tout le drain (résolution par le `kid` de l'en-tête JWE,
repli sur l'ensemble du trousseau). Retrait manuel des clés obsolètes une
fois les wallets revenus sur la clé récente. La clé courante de la famille
est l'unique ligne de `key_pairs` portant le couple `(use, slot)`
(contrainte d'unicité, `slot` NULL distincts pour le drain) : deux instances
qui démarrent en même temps convergent vers une seule clé, l'instance
perdante adoptant celle du store. Voir `PURIDENTITYSERVER_OID4VCI_ENCRYPTION_KEY_PEM`
ci-dessus et `docs/oid4vci.md`.

Cookie de session : signé RS256 avec une clé dédiée (`KeyUse.SESSION`,
stockée au même endroit que les clés de signature, mais **jamais publiée**
dans le JWKS). Sa rotation est calée sur `PURIDENTITYSERVER_JWKS_ROTATION_DAYS` et
`PURIDENTITYSERVER_JWKS_GRACE_PERIOD_DAYS` : une session reste valide tant que sa
clé n'a pas dépassé la période de grâce, puis force un nouveau login.

Tokens de gestion de compte (réinitialisation de mot de passe, vérification
de compte) : signés RS256 de la même façon par une clé dédiée et rotative
(`KeyUse.RESET` / `KeyUse.VERIFY`), jamais publiée dans le JWKS et sans
aucun secret statique en configuration.

Aucun secret statique n'est requis pour signer le cookie ni les jetons de
gestion de compte : plus de `identity_jwt_secret`, de
`identity_reset_password_secret` ou de `identity_verification_secret`.

### `issuer` vs `base_url`

- **`issuer`** est l'identifiant porté par les jetons émis (claim `iss`) et publié dans le
  document de discovery. C'est une valeur qui doit rester **stable dans le temps**.
- **`base_url`** est uniquement la racine de construction des URL des endpoints exposées
  dans `/.well-known/openid-configuration`. Par défaut les deux sont identiques.

### Stockage et multi-instance

La variable `STORAGE_TYPE` définit comment l'état persistant du serveur est stocké :
clés de signature, clients, codes d'autorisation, device codes, requêtes PAR
poussées, refresh tokens, jetons révoqués et profils utilisateurs (user store
servis par `/userinfo`). C'est le paramètre qui permet de **loadbalancer**
plusieurs instances du serveur et de reprendre après un redémarrage.

| `STORAGE_TYPE` | Comportement | Usage |
| --- | --- | --- |
| `memory` | Stockage en mémoire (Process-local, sans persistance) | Développement local, tests unitaires |
| `sql` | Stockage SQL via SQLAlchemy (SQLite, PostgreSQL, MySQL) | Production, load balancing multi-instance |

**Comptes de connexion** : la couche identité (FastAPI Users — comptes de
login, hachages de mots de passe) suit son propre réglage
`PURIDENTITYSERVER_IDENTITY_STORAGE_TYPE` (`memory` par défaut, `sql`
optionnel), **indépendant** de `STORAGE_TYPE` — voir le tableau des variables
ci-dessus. Un déploiement peut donc persister l'état OIDC en SQL tout en
gardant l'identité en mémoire, ou l'inverse.

**CORS (SPA)** : un client public JavaScript (Authorization Code + PKCE,
ex. `samples/spa-client`) peut appeler `/token`, `/par`,
`/device_authorization`, `/introspect`, `/revoke` et `/userinfo` depuis le
navigateur dès lors que son **origine est déduite de ses URIs enregistrées** :
toute origine d'une `redirect_uri` d'un client actif, complétée par ses
`web_origins` (OAuth 2.0 for Browser-Based Apps), est autorisée en CORS — y
compris pour un client créé dynamiquement via `/register` (RFC 7591), sans
reconfiguration ni redémarrage. Aucune liste statique n'est à maintenir. Les
cookies de session navigateur ne sont **pas** partagés (cross-origin,
`allow_credentials=false`), conformément au modèle public sans secret.

**Chargement de la DSN** : quand le type est `sql`, le DSN `STORAGE_DSN` est
réécrit automatiquement vers le dialecte asynchrone
(`sqlite:///puridentityserver.db` → `sqlite+aiosqlite:///puridentityserver.db`,
`postgresql://…` → `postgresql+asyncpg://…`, `mysql://…` → `mysql+aiomysql://…`) ;
le driver correspondant doit être installé (`uv sync --extra sql` fournit
`aiosqlite` et `asyncpg`). Chaque connexion applique ensuite le réglage
d'attente sur verrou `STORAGE_LOCK_WAIT_TIMEOUT_MS` (voir tableau ci-dessus) ;
pour un DSN SQLite, elle pose aussi le mode WAL (`journal_mode=WAL`), qui
autorise les lectures pendant une écriture — des fichiers `…-wal` et
`…-shm` apparaissent alors à côté de la base. Le schéma est créé automatiquement
au démarrage
(`create_all`, 13 tables : `key_pairs`, `clients`, `authorization_codes`,
`device_authorizations`, `backchannel_authentications`,
`pushed_authorizations`, `refresh_tokens`, `revoked_tokens`, `consents`,
`dpop_jtis`, `api_resources`, `identity_resources`, `users`) et les colonnes ajoutées par une version plus
récente du serveur sont migrées en place (`ALTER TABLE ADD COLUMN`, sans perte
de données).

### Persistance SQL — exemple de démarrage

```sh
uv sync --extra sql
PURIDENTITYSERVER_STORAGE_TYPE=sql \
PURIDENTITYSERVER_STORAGE_DSN=postgresql://puridentityserver:secret@db-host/puridentityserver \
uv run uvicorn puridentityserver.server:app --host 127.0.0.1 --port 8000
```

### Clés RSA et ECDSA (JWKS)

- Au démarrage, une clé est générée **par algorithme configuré** et exposée sur
  `/.well-known/jwks.json` (format JWK, champs `kty`, `kid`, `use`, `alg`, plus `n`/`e`
  pour RSA, `crv`/`x`/`y` pour EC).
- `PURIDENTITYSERVER_JWKS_ALGORITHMS` permet de choisir les algorithmes fournis.
- La rotation est déclenchée à chaque lecture du JWKS : les clés plus vieilles que
  `rotation_days` sont retirées, les clés hors `grace_period_days` sont supprimées,
  et une nouvelle clé est générée si nécessaire.

## Fichier de configuration par défaut (`config.toml`)

Le dépôt embarque un `config.toml` (racine du projet) qui déclare les **défauts
de démonstration**. Sa table `[settings]` est chargée automatiquement sous les
défauts, avec la hiérarchie de priorité suivante :

```text
arguments d'init > variables d'environnement (PURIDENTITYSERVER_*) > config.toml > défauts du code
```

Le fichier contient actuellement :

- le **backend de stockage** (`storage_type` / `storage_dsn`) et le **backend
  des comptes de connexion** (`identity_storage_type`) ainsi que les
  réglages serveur (`issuer`, `host`, `port`) et JWKS (`jwks_key_size`,
  `jwks_algorithms` — y compris HS* —, `jwks_rotation_days`,
  `jwks_grace_period_days`) et le **chiffrement JWE des id_token**
  (`jwks_encryption_algorithms`, `jwks_encryption_methods`) ;
- les **durées de vie par défaut** des codes d'autorisation et des jetons émis
  (`authorization_code_ttl_seconds`, `access_token_ttl_seconds`,
  `refresh_token_ttl_seconds`) et du **device flow** (`device_code_ttl_seconds`,
  `device_code_interval_seconds`) ;
- la **Dynamic Client Registration** (`registration_enabled`,
  `registration_requires_initial_access_token`,
  `registration_initial_access_tokens`, `registration_initial_access_token_mode`,
  `registration_required_claim`, `registration_required_claim_values` — RFC 7591
  + 7592, endpoint `/register`) ;
- la **séparation administration / protocole** (`role`) et la **protection des
  CRUD** (`management_jwt_issuer`, `management_jwt_jwks_url`,
  `management_jwt_audience`, `admin_required_claim`,
  `admin_required_claim_values`) — les CRUD sont protégés par défaut ; ils couvrent les IdentityResources,
   les ApiResources, **les clients** (`GET/POST /clients`,
   `GET/PUT/DELETE /clients/{client_id}` — liste paginée `offset`/`limit`,
   issue #384 : même validation que le DCR, secret renvoyé une seule fois)
   **et les comptes utilisateurs** (`GET /users` liste paginée fusionnant
   compte, profil (`roles` et `claims` complet en lecture seule — dont
   `address` quand il est renseigné, issue #423) et état MFA,
   `GET/PUT/DELETE /users/{subject}`,
   `POST .../password` (reset par l'opérateur — le projet n'envoie **aucun
   email** : pas de lien de réinitialisation, le mot de passe est fourni
   directement et n'est jamais renvoyé), `POST .../mfa/reset`,
   `GET/DELETE .../consents` avec filtre optionnel `?client_id=` — issue
   #385 : `DELETE` supprime le compte avec
   cascade profil/consentements/MFA/refresh tokens, `PUT {"is_active": false}`
   le désactive sans le supprimer et **révoque ses sessions** : denylist du
   sujet pour `access_token_ttl_seconds` (les access tokens déjà émis sont
   refusés à l'introspection et à la ressource) et purge de ses refresh
   tokens — l'ancien refresh refuse donc aussi, « login ni token ») ;
   le client
  de démo `sample-admin-client` (scope `admin`) permet d'obtenir un jeton.
  Un jeton émis à un **utilisateur** exige en plus le rôle `admin` de son
  profil (`users_seed`) : sans lui les CRUD répondent `403`
  (`error=insufficient_scope`), le scope du client ne suffisant plus
  (issue #345) ; un jeton `client_credentials` (machine) n'est jugé que sur
  le claim.
  `role` sélectionne le serveur monté : `protocol` →
  `puridentityprotocol.server:app` (OIDC/OAuth, lecture seule des resources),
  `admin` → `puridentityadmin.server:app` (CRUD seuls), `full` →
  `puridentityfull.server:app` (les deux par-dessus les mêmes stores) ; la
  façade historique `puridentityserver.server:app` dispatche sur `role`.
- le **serveur MCP d'administration** (mcp_transport, mcp_api_url,
  mcp_admin_token, mcp_admin_client_id, mcp_admin_client_secret,
  mcp_admin_user_client_id, mcp_admin_user_redirect_uri,
  mcp_admin_user_token_file, mcp_admin_user_callback_timeout_seconds,
  mcp_token_refresh_skew_seconds, mcp_http_host, mcp_http_port,
  mcp_http_token) — adaptateur en langage naturel sur les routes ci-dessus
  (37 outils en miroir), **jamais renseigné en dur** : mcp_api_url et
  soit mcp_admin_token (mode statique) soit la paire
  mcp_admin_client_id + mcp_admin_client_secret (mode proactif — le MCP
  obtient et renouvelle lui-même son jeton, issue #434) soit la paire
  mcp_admin_user_client_id + mcp_admin_user_redirect_uri (mode utilisateur —
  grant authorization_code + PKCE, issue #436) sont exigés au démarrage du
  MCP (fail-fast nommant la variable manquante), mcp_http_token s'ajoute sur
  le transport streamable-http. Aucune valeur par défaut n'est opérationnelle :
  le MCP ne démarre pas « à moitié configuré ». Voir [docs/mcp.md](mcp.md).
- l'**exposition de la documentation OpenAPI** (`docs_enabled`) : Swagger UI
  (`/docs`), ReDoc (`/redoc`) et schéma JSON (`/openapi.json`) ; `false` retire
  les trois routes **et** la génération du schéma (voir
  `PURIDENTITYSERVER_DOCS_ENABLED`) ;
- l'**authentification OIDC de Swagger UI** (`swagger_ui_oauth2_enabled`,
  `swagger_ui_oauth2_redirect_url`, `swagger_ui_init_oauth`) : le bouton
  **Authorize** de `/docs` déclenche un flow authorization code + PKCE contre
  ce serveur, puis les CRUD s'appellent avec le jeton obtenu (claim
  `admin_required_claim` **et** rôle `admin` du compte connecté — un compte
  sans ce rôle reçoit un `403`, issue #345) — activé ici avec le client
  public de démo
  `sample-swagger-client` (voir `PURIDENTITYSERVER_SWAGGER_UI_*` et
  `samples/swagger-docs-client/`) ;
- la **Pushed Authorization Request** (`par_enabled`, `par_ttl_seconds`,
  `par_required` — RFC 9126, endpoint `/par` ; `par_required = true` rend le
  push obligatoire pour **tous** les clients et le discovery publie
  `require_pushed_authorization_requests = true`) ;
- l'**exigence PKCE des clients publics**
  (`pkce_required_for_public_clients` — RFC 7636 §4.4, issue #349, défaut
  `true` : `/authorize` refuse un code flow sans `code_challenge` en
  `invalid_request`, `/token` refuse l'échange en `invalid_grant` ; un
  seed client déroge avec `pkce_required = false`, voir
  `PURIDENTITYSERVER_PKCE_REQUIRED_FOR_PUBLIC_CLIENTS`) ;
- le **CIBA** (`ciba_enabled`, `ciba_approval_enabled`, `ciba_ttl_seconds`,
  `ciba_interval_seconds` — OIDC CIBA 1.0 : endpoint `/bc-authorize` +
  approbation démo `/ciba/approve`, voir les variables
  `PURIDENTITYSERVER_CIBA_*`) ;
- le **Shared Signals Framework** (`ssf_enabled` — OpenID SSF 1.0 :
  transmitter d'événements CAEP, metadata `/.well-known/ssf-configuration`,
  streams `/sse`, poll RFC 8936, **receiver** de SET poussés RFC 8935
  (`POST /sse/events`, monté si au moins un client seed déclare un
  `sse_transmitter`), voir `PURIDENTITYSERVER_SSF_ENABLED` et
  [`docs/ssf.md`](ssf.md)) avec les clients
  `sample-ssf-transmitter-client` (`ssf.read ssf.manage admin`, voir
  `samples/ssf-transmitter-client/`) et
  `sample-ssf-receiver-client` (`sse_transmitter` → issuer
  `http://127.0.0.1:8011`, voir `samples/ssf-receiver-client/`) ;
- le **resource server intégré** (`protected_resource_enabled` — RFC 8707 /
  FAPI-R-6.2.1 : endpoint `GET /protected-resource` validant le Bearer
  présenté, voir `PURIDENTITYSERVER_PROTECTED_RESOURCE_ENABLED`) et le
  **resource indicator** de l'ApiResource `sample-api`
  (`indicator = "http://127.0.0.1:8000/protected-resource"` — URI acceptée en
  paramètre `resource`, hors registre ⇒ `invalid_target`) ;
- l'**API d'autorisation AuthZEN 1.0** (`authzen_enabled` — PDP :
  `POST /access/v1/evaluation` + métadonnées
  `/.well-known/authzen-configuration`, voir `PURIDENTITYSERVER_AUTHZEN_ENABLED`
  et [`docs/authzen.md`](authzen.md)) avec le client PEP
  `sample-authzen-pep` (`client_secret_basic`, voir `samples/authzen-pep/`)
  et les 9 règles de la politique de démonstration ;
- le **client de démo du flow Authorization Code + PKCE** (`sample-pkce-client`, client
  *public*, callback `http://127.0.0.1:5173/callback`, scopes `openid profile email`) ;
- le **client de démo de la SPA statique** (`sample-spa-client`, client
  *public*, callback `http://127.0.0.1:5177/`, scopes `openid profile email
  offline_access` — voir `samples/spa-client/`) ;
- le **client de démo DPoP** (`sample-dpop-client`, client *public*,
  callback `http://127.0.0.1:8110/callback`, scopes `openid profile email
  offline_access`, `require_dpop = true` — RFC 9449, voir
  `samples/dpop-client/`) ;
- les **clients de démo CIBA** (`sample-ciba-client` en mode *poll* et
  `sample-ciba-ping-client` en mode *ping*, clients *confidentiels* —
  notification ping sur `http://127.0.0.1:8118/notify`, voir
  `samples/ciba-client/`) ;
- le **seed utilisateurs de démonstration** servi par `/userinfo` (clés
  `sample-pkce-client` et `web-app`, claims `name`, `email`, `address`, … filtrés selon les
  scopes accordés au token, voir OIDC Core 1.0 §5.4).

- Pour personnaliser ou ajouter des clients sans toucher au code, deux options :

  - surcharger le chemin via `PURIDENTITYSERVER_SETTINGS_FILE` (ex. copier
    `config.toml` vers `config.local.toml`, l'éditer, puis
    `PURIDENTITYSERVER_SETTINGS_FILE=config.local.toml uv run python -m puridentityserver`) ;
  - passer la liste complète par l'environnement :
    `PURIDENTITYSERVER_CLIENTS_SEED='[{"client_id": "my-app", ...}]'` (remplace `config.toml`).

> Note : `PURIDENTITYSERVER_CLIENTS_SEED` et `PURIDENTITYSERVER_USERS_SEED` **remplacent**
> les valeurs par défaut, ils ne les fusionnent pas. Déclarez l'ensemble complet.

### En-têtes de sécurité (issues #332/#396/#403)

Les trois serveurs (protocol, admin, full) posent un middleware
d'en-têtes de sécurité sur **toutes** les réponses, sans réglage :

- `Content-Security-Policy` stricte (`default-src 'self'`,
  `frame-ancestors 'none'`, `form-action 'self'`, `script-src 'self'`,
  `style-src 'self'`) — ni script ni style inline (styles externalisés :
  `base.css` versionnée et `/branding.css` dynamique ; alerte ZAP 10055
  `style-src`, issues #332/#334) ; `form-action` est **toujours** émis (sans lui,
  la directive ne se replie pas sur `default-src` : ZAP 10055) et le
  middleware y ajoute l'origine du RP sur les **pages formulaire de
  l'OP** (`/login`, `/signup`, `/mfa`) quand la requête porte un
  paramètre `next` contenant un `redirect_uri` : Chromium applique
  cette directive à **toute la chaîne de redirection** d'une
  soumission, en intersection avec la politique du document de départ —
  sans cette origine, la finale cross-origin serait annulée
  (`net::ERR_ABORTED`, issues #396/#400) ;
- `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Permissions-Policy` (caméra, micro, géolocalisation, … désactivés),
  `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Embedder-Policy: credentialless`,
  `Cross-Origin-Resource-Policy: same-origin`.

Exceptions **automatiques** (jamais à configurer) :

- `form_post`, `/consent` et `/session_state` portent **leur propre
  CSP** ; la page `form_post` et la page `consent` limitent
  `form-action` à l'origine du RP (la décision de consentement — et la
  soumission `form_post` — redirige le navigateur vers le RP,
  cross-origin par nature), `form_post` et `/session_state` ajoutant un
  nonce unique à la réponse pour leur script inline, et l'iframe
  `/session_state` restant embarquable (`frame-ancestors *`, pas de
  `X-Frame-Options`) ;
- les pages formulaire sans `next` exploitable (accès direct à
  `/login`) gardent `form-action 'self'` : aucune chaîne vers un RP
  n'est alors en cours ;
- les chemins Swagger (`/docs`, `/redoc`, `/oauth2-redirect`) reçoivent
  une politique compatible CDN uniquement si `docs_enabled = true` —
  **en production : `docs_enabled = false`** (voir plus haut).

Vérification : `curl -sI https://<host>/ | grep -iE 'content-security|x-frame|permissions-policy|cross-origin'`.

## Exemples

### Lancement local simple (en mémoire)

```sh
PURIDENTITYSERVER_ISSUER=http://127.0.0.1:8000 uv run python -m puridentityserver
```

### Stockage SQL pour la production

```sh
PURIDENTITYSERVER_ISSUER=https://id.example.com
PURIDENTITYSERVER_STORAGE_TYPE=sql
PURIDENTITYSERVER_STORAGE_DSN=postgresql+asyncpg://puridentityserver:secret@db-host/puridentityserver
```

### Derrière un reverse proxy TLS

```sh
PURIDENTITYSERVER_ISSUER=https://id.example.com uv run uvicorn puridentityserver.server:app --host 127.0.0.1 --port 8000
```

Le proxy de terminaison TLS doit transmettre l'autorité publique — c'est elle
qui sert à comparer le claim `htu` des preuves DPoP (RFC 9449 §4.3) :

```nginx
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $http_host;   # inclut le port ($host l'omet)
```

et le serveur doit être autorisé à lire ces en-têtes :
`PURIDENTITYSERVER_TRUST_PROXY_HEADERS=true` (voir le tableau des variables —
`false` par défaut, jamais à activer en exposition directe).

### Séparer protocole et administration (déploiement multi-processus)

Chaque rôle expose son propre point d'entrée ; les deux processus partagent le
même état via `storage_type = "sql"`, mais l'administration peut valider les
jetons de gestion contre l'issuer **distant** du protocole
(`management_jwt_issuer`/`management_jwt_jwks_url`) :

```sh
# serveur protocole (endpoints OIDC/OAuth) — port 8001
PURIDENTITYSERVER_ROLE=protocol \
PURIDENTITYSERVER_ISSUER=https://id.example.com \
PURIDENTITYSERVER_STORAGE_TYPE=sql \
uv run uvicorn puridentityprotocol.server:app --host 127.0.0.1 --port 8001

# serveur administration (CRUD des resources et des clients) — port 8002
PURIDENTITYSERVER_ROLE=admin \
PURIDENTITYSERVER_MANAGEMENT_JWT_ISSUER=https://id.example.com \
PURIDENTITYSERVER_STORAGE_TYPE=sql \
uv run uvicorn puridentityadmin.server:app --host 127.0.0.1 --port 8002
```

Le mode **mémoire seule / mono-processus** correspond à `role = "full"`
(comportement par défaut) : `puridentityfull.server:app` compose le protocole
et l'administration par-dessus les mêmes stores.

## Notes d'implémentation

- Les clés privées sont stockées en texte PEM ; le repository SQL utilise une table
  `key_pairs` avec une colonne `kid` (identifiant unique, clé primaire) et une colonne
  `is_active` (booléen) pour gérer la rotation.
- Les contrats (ports) de gestion des clés (`KeyManager`), de persistance
  (`KeyPairRepository`, `ClientRepository`, `AuthorizationCodeRepository`,
  `UserRepository`) sont des Protocol vivant dans `puridentityserver/interfaces/` ; chaque
  store est décliné en deux implémentations — `memory` (dictionnaire process-local)
  et `sql` (SQLAlchemy 2.0 asynchrone) — choisies via `STORAGE_TYPE`.
  Des implémentations Redis et MongoDB peuvent être ajoutées comme extras optionnels.
- Les endpoints `/authorize` et `/token` supportent le flux Authorization Code
  avec PKCE (S256), conformes aux RFC 6749 et 7636. Les clients publics
  doivent utiliser PKCE. Le grand `client_credentials` (RFC 6749 §4.4) est
  supporté par `/token` pour les clients **confidentiels** : le client
  s'authentifie avec son `client_secret`, l'access token est émis au nom du
  client (le `sub` du jeton est son `client_id` — pas d'utilisateur final,
  donc aucun `id_token` ni `refresh_token`), et son scope est limité aux
  scopes enregistrés pour ce client. Les secrets sont hashés SHA-256 (jamais
  stockés en clair).
- L'**authentification client JWT** (RFC 7523 §2.2) est dispatchée selon la
  `token_endpoint_auth_method` du client : `client_secret_jwt` (secret HMAC
  prouvé par une `client_assertion`, chiffré au repos par la clé de
  scellement RSA-OAEP automatique — `KeyUse.SECRET`, cf. § dédié), `private_key_jwt`
  (clé privée via JWKS embarqué — `kid` obligatoire — ou `jwks_uri`), et les
  méthodes mTLS `tls_client_auth` / `self_signed_tls_client_auth` (RFC 8705,
  `extract_client_certificate`). Le grand **jwt-bearer** (RFC 7523 §2.1,
  `urn:ietf:params:oauth:grant-type:jwt-bearer`) échange une assertion
  (`iss` = client, `sub` = utilisateur délégué, `aud` = token endpoint, `exp`)
  contre un access token émis au nom du `sub`. Le grant et les méthodes
  disponibles sont annoncés au discovery (`grant_types_supported`,
  `token_endpoint_auth_methods_supported`) — la clé de scellement étant
  générée automatiquement, `client_secret_jwt` est toujours disponible.
- Le **CIBA** (Client-Initiated Backchannel Authentication, OIDC CIBA 1.0,
  issue #50) est exposé par `POST /bc-authorize` quand `ciba_enabled` est
  vrai : le client s'authentifie (Basic, POST, JWT ou mTLS) et adresse un
  hint — `login_hint` (résolu contre le user store : subject puis
  `email`/`preferred_username`/`phone_number`), `login_hint_token` ou
  `id_token_hint` (un seul hint exigé) — et reçoit un `auth_req_id`
  (`token_urlsafe(32)`, ≥ 128 bits de hasard) avec `expires_in` +
  `interval`. Après décision (`POST /ciba/approve` si
  `ciba_approval_enabled`, ou approbation hors périmètre), le client
  échange l'`auth_req_id` au token endpoint via le grant
  `urn:openid:params:grant-type:ciba` (`authorization_pending`,
  `slow_down` + 5 s, `expired_token`, `access_denied` — §11). Mode `ping` :
  le serveur notifie **une seule fois** (sans suivre les redirections ni
  réessayer) l'URI `backchannel_client_notification_endpoint` avec
  `Authorization: Bearer <client_notification_token>`. Un client enregistré
  avec `backchannel_authentication_request_signing_alg` (PS256/ES256/RS256,
  FAPI-CIBA-ID1, issue #100) exige un **request object signé** : le `request`
  JWT porte `iss` = `client_id`, `aud` = issuer, `exp − nbf` ≤ 60 min et un
  `jti` anti-replay ; ses claims (`scope`, `login_hint`, `login_hint_token`,
  `id_token_hint`, `binding_message`, `acr_values`,
  `client_notification_token`, `requested_expiry`) fusionnent dans la
  demande. Le client est déduit de l'`iss` de sa `client_assertion` (corps
  sans `client_id`), l'ordre de validation est authentification → signature →
  concordance `iss`/`client_id` ; toute défaillance du JAR → `invalid_request`
  (400), client déduit ≠ client authentifié → `invalid_client` (401). Les
  algos admis sont publiés dans
  `backchannel_authentication_request_signing_alg_values_supported`
  (≥ PS256 ou ES256 exigé par FAPI-CIBA-ID1). Métadonnées
  discovery et champs DCR associés ; sample `samples/ciba-client/`.
- Les **Resource Indicators** (RFC 8707, issue #101) acceptent le paramètre
  `resource` (URI absolue sans fragment, répétable — occurrences repliées en
  tableau JSON compact par les couches HTTP) sur `/authorize` (GET et POST),
  `/par`, `/bc-authorize` et `/token`. Chaque URI est contrôlée contre
  l'`indicator` des `ApiResource` seedées : malformée ou hors registre →
  `invalid_target` (redirectable sur `/authorize` une fois la
  `redirect_uri` validée). Les resources valides sont **liées au support** :
  persistées avec le code d'autorisation, le refresh token et le ticket CIBA
  (colonnes `resource_uris`), le `/token` n'acceptant sur ce support qu'un
  **sous-ensemble** du périmètre (réutilisation du support sans `resource` →
  périmètre d'origine). L'`aud` de l'access token porte alors l'URI ciblée
  (chaîne) ou la liste des URI (ordre du client), prioritairement au calcul
  par scopes. À la réception, le claim `aud` est validé contre les
  audiences attendues (RFC 9068 §4, issue #342) sur `/userinfo`, le
  transmitter SSF et le **resource server intégré** : à défaut de liste
  explicite, la liste par défaut vaut l'issuer, le `client_id` émettant
  dans le jeton (RFC 9068 §2.2) et les noms/indicators des ApiResources
  enregistrées — un `aud` sans intersection est rejeté `401 invalid_token`
  (RFC 6750 §3.1). Pour le resource server intégré uniquement, la liste
  explicite `protected_resource_expected_audiences`
  (`PURIDENTITYSERVER_PROTECTED_RESOURCE_EXPECTED_AUDIENCES`, liste
  séparée par des virgules, défaut vide) prime et remplace la liste par
  défaut. Le **resource server intégré** `GET /protected-resource`
  (flag `protected_resource_enabled`, FAPI-R-6.2.1) valide le Bearer présenté
  (signature, `iss`, expiration, `aud`, denylist) et répond `401` + challenge
  `WWW-Authenticate` en cas d'absence, de jeton invalide ou de transport en
  query string (RFC 6750 §2.3) ; chaque réponse porte
  `x-fapi-interaction-id` (écho ou `uuid4` généré) — sample
  `samples/resource-indicators-client/`.
- L'`id_token` est **signé** par l'algorithme du client (OIDC Core 1.0
  §3.1.3.1) : `RS*`/`PS*`/`ES*` (clé serveur publiée au JWKS) ou **HS*** —
  `HS256`/`HS384`/`HS512` — qui signe avec le secret partagé du client (jamais
  publié au JWKS). Sur demande (`id_token_encrypted_response_alg`), il est
  ensuite **chiffré en JWE compact** (RFC 7516, `cty: JWT`) pour le client
  destinataire : `RSA-OAEP`/`RSA-OAEP-256` (première clé publique RSA ≥ 2048
  bits du `jwks` enregistré, RFC 7518 §4.3), `A128KW`/`A256KW` (RFC 3394) ou
  `dir` (clé dérivée utilisée directement), méthode de contenu
  `A128CBC-HS256` par défaut. Les clés symétriques sont dérivées par
  HKDF-SHA256 du secret partagé du client — **déterministe** : le client
  connaît son secret, rejoue la dérivation et déchiffre (OIDC symétrique).
  Les clés JWKS embarquées sont **validées** à la registration (kty RSA/EC
  uniquement, membres `n`/`e` ou `crv`/`x`/`y` intacts en base64url, module
  RSA ≥ 2048 bits, `use`/`alg` cohérents) puis **re-vérifiées à l'émission**
  (défense en profondeur) ; une réponse de registration (RFC 7591 / RFC 7592)
  reflète aussi les choix d'`id_token` du client
  (`id_token_signed_response_alg`/`id_token_encrypted_response_alg`/
  `id_token_encrypted_response_enc`) ; un matérial de chiffrement indisponible
  ou non conforme est rejeté en `invalid_client`/`invalid_client_metadata`.
- L'endpoint `/userinfo` valide l'access token Bearer (signature JWKS, `iss`,
  `exp`) puis renvoie les claims filtrés par les scopes accordés au jeton
  (OIDC Core 1.0 §5.4). Les claims sont résolus par un `ClaimsProvider`
  (`interfaces/domain/userinfo.py`) dont l'implémentation livrée
  (`infrastructure/claims.py`) délègue au **user store** (`UserRepository`),
  alimenté au démarrage depuis le seed déclaré dans la configuration
  (`PURIDENTITYSERVER_USERS_SEED`).
- Toutes les opérations sont asynchrones (`async/await`), compatibles avec l'event loop
  de FastAPI.


## ACR values supportes

- cr_values_supported: valeurs publiees dans /.well-known/openid-configuration.
  Public: PURIDENTITYSERVER_ACR_VALUES_SUPPORTED (csv).


### Semantique ACR
- Choix de la premiere valeur ACR satisfiable parmi les valeurs
  publiees `acr_values_supported` : on ignore les valeurs non publiees
  pour ne pas emettre un `acr` trompeur. Le niveau EAP `loa1`
  (mechanisme password) est publie par defaut ; `loa2` n'est publie que
  si `mfa_enabled` actif (issue #373), `loa3` n'a aucun mecanisme
  d'authentification correspondant et n'est jamais publie (EAP ACR
  Values 1.0).
- Le claim `acr` emis n'est **jamais superieur a la preuve obtenue**
  (`effective_acr`) : la valeur demandee dont le niveau depasse celui de
  la session (`identity.config.session_acr`, `loa1` par defaut) est
  remplacee par le canonique du niveau atteint ; sans `acr_values`,
  aucun claim n'est emis (comportement historique) — sauf si le client
  porte des `default_acr_values` (issue #374) : ceux-ci sont injectes
  dans la demande quand elle n'en porte aucun, et la semantique
  ci-dessus s'applique alors au defaut du client.


### Defauts ACR du client (`default_acr_values`, issue #374)

- **Seed** (`[[settings.clients_seed]]`) : liste TOML
  `default_acr_values = ["urn:openid:eap:loa2"]` ou chaîne séparée par
  des espaces ; clé absente → aucun défaut.
- **Registration dynamique** (RFC 7591 §2) : tableau de chaînes strict
  (ordre de préférence conservé), échoé à la création **et** à la mise
  à jour RFC 7592 ; toute autre forme est refusée
  `invalid_client_metadata`.
- **Application** : une demande `GET`/`POST /authorize`, une demande
  poussée (PAR) ou une demande CIBA **sans** `acr_values` reçoit le
  défaut du client comme niveau demandé — la gate step-up `loa2`, le
  contrôle des valeurs publiées et l'émission du claim `acr` voient la
  valeur effective ; une `acr_values` explicite prime toujours.
  Sans effet sur les demandes qui portent déjà leurs propres
  `acr_values`.


## Authentification forte — MFA (issue #286)

Variables : `PURIDENTITYSERVER_MFA_ENABLED` (`false` par défaut) et
`PURIDENTITYSERVER_MFA_FACTORS` (`totp`).

Le drapeau `mfa_enabled` active les routes `/mfa` de la page
d'authentification forte ; il est **éteint par défaut**, ce qui garantit
un comportement strictement inchangé (aucune route, aucune table, aucun
`loa2` publié tant qu'il n'est pas activé).

Cycle de vie proposé par la page `/mfa` (session obligatoire, sinon
retour par `/login?next=…`) :

1. **enrollment** — QR code `otpauth://totp/` (SVG en data URI, clé
   manuelle base32 en secours) à scanner avec l'application de
   l'utilisateur (Aegis, Google Authenticator, 1Password…) ;
2. **confirmation** — le premier code TOTP prouve la maîtrise du secret
   (secret « en attente » promu secret actif) ;
3. **codes de secours** — 10 codes à usage unique affichés **une seule
   fois** (empreintes SHA-256 au repos, alphabet sans caractères
   ambigus) ; le bouton « Régénérer » les remplace après preuve d'un
   code valide ;
4. **vérification** — code TOTP (fenêtre ±1 pas de 30 s, anti-rejeu par
   le pas consommé) ou code de secours (consommé définitivement) ;
5. **annulation** — le lien « Annuler » part avec le marqueur OP
   `mfa=cancelled` : `/authorize` le commente en `access_denied`
   **uniquement** si l'exigence `loa2` est encore non satisfaite
   (anti-boucle, issue #373) ; sans exigence en cours, le marqueur est
   ignoré et le flow se poursuit normalement.

### Step-up ACR `loa1` → `loa2` (issue #373)

Avec `mfa_enabled` actif, `/authorize` applique un contrôle de niveau
avant émission (point d'application unique `_authentication_gate`,
placé après `prompt=login` / `max_age` pour n'imposer qu'une seule
passe de vérification) :

- **exigence `loa2`** : la demande porte `urn:openid:eap:loa2` dans
  `acr_values`, ou le client résolu est seedé `require_mfa = true`
  (réglage par client : seed `[[settings.clients_seed]]` ou registration
  dynamique ; ignoré silencieusement si `mfa_enabled` est éteint), ou
  bien la demande nue reçoit les `default_acr_values` du client
  (issue #374) qui portent `loa2` ;
- **session encore `loa1`** → redirection `/mfa?next=<URL complète
  d'autorisation>` ; après vérification d'un code (TOTP ou secours), le
  cookie est réécrit `acr=urn:openid:eap:loa2`, `amr=[pwd, otp]` (`sid`
  et `reauth` conservés) et le retour se fait directement sur
  `/authorize`, qui émet le code — l'`id_token` échangé porte alors
  `acr = urn:openid:eap:loa2` (niveau atteint, jamais supérieur à la
  preuve) ;
- **`prompt=none`** avec exigence non satisfaite →
  `error=unmet_authentication_requirements` renvoyé au client (RFC 9470
  §2) ; demande anonyme (aucune session) → `error=login_required`
  (RFC 9470 §3 : le code RFC 9470 n'est jamais émis sans session
  authentifiée) ;
- **marqueur `mfa=cancelled`** avec exigence non satisfaite →
  `error=access_denied` (annulation = refus explicite de l'utilisateur,
  quel que soit `prompt`) — jamais une re-redirection `/mfa` ;
- **`prompt=login` / `max_age`** passent avant : la reconnexion remet la
  session au niveau `loa1`, l'étape MFA n'a donc lieu qu'une seule fois
  ensuite.

Sécurité : le secret TOTP est **chiffré au repos** (`SecretCipher`,
même mécanisme que les autres secrets), les tentatives de vérification
sont soumises au **throttle anti force brute** de `/login` (5 échecs →
verrouillage temporaire) et le store MFA n'est ouvert que si `mfa_enabled`
est actif. Exercice pas-à-pas : échantillon
`samples/mfa-client/smoke_test.py` (smoke 12/12, parcours step-up inclus).


## DCR — grants étendus et profils FAPI (#176)

Variable d'environnement : `PURIDENTITYSERVER_DCR_ALLOW_FULL_GRANTS` (`false` par
défaut).

- Par défaut, `/register` reste strict : seuls les grants historiques
  (`authorization_code`, `refresh_token`, `implicit`,
  `urn:openid:params:grant-type:ciba`) sont acceptés.
- Avec `PURIDENTITYSERVER_DCR_ALLOW_FULL_GRANTS=true`, les grants
  `client_credentials`, `urn:ietf:params:oauth:grant-type:device_code` et
  `urn:ietf:params:oauth:grant-type:jwt-bearer` sont autorisés, à condition
  d'une authentification client forte (`private_key_jwt`, `tls_client_auth`,
  `client_secret_basic`, `client_secret_jwt` ou `attest_jwt_client_auth` —
  `client_secret_post` et `none` restent refusés).
- Champs DCR supplémentaires acceptés pour les profils FAPI :
  `fapi_enabled` et `fapi2_enabled` (booléens, mutuellement exclusifs), qui ne
  sont admis qu'avec `private_key_jwt` ou `tls_client_auth`. Les profils FAPI
  1/2 activent ensuite les mêmes exigences que pour les clients seedés
  (JAR, PKCE `S256`, PAR obligatoire selon le profil).


## Authentification client par attestation (issue #304)

L'OP supporte la méthode `attest_jwt_client_auth`
(draft-ietf-oauth-attestation-based-client-auth) sur `/token` et `/par` :

- **Transport** : deux en-têtes par requête — `OAuth-Client-Attestation`
  (attestation signée par l'attester de confiance : `iss`/`sub`/`exp`/`cnf`,
  typ `oauth-client-attestation+jwt`) et `OAuth-Client-Attestation-PoP`
  (preuve de possession signée par la clé `cnf.jwk` de l'attestation :
  `iss`/`aud`/`iat`/`jti`, typ `oauth-client-attestation-pop+jwt`). Le
  validateur impose `iss` en égalité stricte avec `CLIENT_ATTESTATION_ISSUER`,
  l'`aud` du PoP à l'issuer de l'OP, une fenêtre d'horloge tolérée et un `jti`
  non rejoué (anti-replay, partagé avec les preuves DPoP).
- **Publication discovery** (§10.1) : `attest_jwt_client_auth` rejoint
  `token_endpoint_auth_methods_supported` et les listes
  `client_attestation_proof_signing_alg_values_supported` /
  `client_attestation_signing_alg_values_supported` sont renseignées —
  **uniquement** si `CLIENT_ATTESTATION_ISSUER` + `CLIENT_ATTESTATION_JWKS`
  sont configurés (sinon la méthode reste inconnue de l'OP).
- **DCR** : `POST /register` accepte
  `token_endpoint_auth_method = attest_jwt_client_auth` (client confidentiel
  sans secret) **uniquement** avec un attester configuré, sinon
  `400 invalid_client_metadata`. La méthode compte parmi les authentifications
  fortes des grants étendus (voir ci-dessus).
- **Client seedé** : `token_endpoint_auth_method = "attest_jwt_client_auth"`
  dans `PURIDENTITYSERVER_CLIENTS_SEED` — même exigence d'attester au
  démarrage.

Échantillon de bout en bout (DCR + `/par` + `/token` avec les deux en-têtes) :
`samples/oid4vci-authcode-client/` en mode `CLIENT_AUTH=attest_jwt_client_auth`.


## CIBA — mode push et user_code (issue #175)

La metadata `backchannel_user_code_parameter_supported` et le traitement
complet du `user_code` restent pour les tranches suivantes. À ce stade, le
serveur tolère l'enregistrement d'un client en mode **push** et publie les
modes `poll`, `ping` et `push` dans
`backchannel_token_delivery_modes_supported`. Les clients enregistrés en
`push` ne peuvent pas retirer de jetons sur `/token`
(`unauthorized_client`) : le résultat est délivré directement à leur
`backchannel_client_notification_endpoint` (notification à implémenter dans
la tranche push complète).


## CIBA — mode push (notification, issue #175, tranche C)

La notification en mode push est déléguée à `HTTPCibaPushNotifier` côté
composition root (`puridentityprotocol/server.py`). Lors de l'approbation d'une
demande d'un client enregistré en mode `push`, l'OP tente un POST
best-effort vers `backchannel_client_notification_endpoint` avec
`Authorization: Bearer <client_notification_token>` et le payload JSON
`{"auth_req_id": ...}`. Un échec réseau ou HTTP n'annule jamais la
décision ; le client peut toujours récupérer le résultat selon sa stratégie.


## CIBA — mode push : délivrance directe des jetons (#175)

En mode `push`, l'OP émet désormais les jetons à l'approbation et les pousse au
`backchannel_client_notification_endpoint` (en plus de l'acquittement JSON), avec
la contrainte habituelle d'authentification client forte. Le polling sur
`/token` reste refusé pour ces clients (`unauthorized_client`).


Note CIBA (issue #175) : en mode push, la notification envoyee au client_notification_endpoint est desormais un JWT signe par l OP (CIBA 1.0 §7.1.1), portant auth_req_id et les jetons emis.
## Marque blanche et robots.txt (issue #368)

Les pages HTML de l'OP (landing, login, signup, consentement, device, logout,
session management, OID4VP, authentification forte et erreurs) sont servies
via des gabarits Jinja2
versionnés (`src/puridentityserver/templates/`), avec autoescape activé et
`StrictUndefined`. Le CSS vit exclusivement dans deux feuilles — aucun inline
style ni balise `<style>` n'est servi :

- `/static/css/base.css` — feuille statique (layout, typographie, composants) ;
- `/branding.css` — feuille dynamique générée par l'OP : couleur primaire
  (`:root { --primary-color: <hex>; }`) et CSS personnalisé.

### Réglages

| Clé | Défaut | Description |
| --- | --- | --- |
| `branding_service_name` | `PurIdentityServer` | Nom affiché sur les pages (landing, titres, pied de page) |
| `branding_page_title` | `""` (vide) | Titre complet de la page ; vide = `<service_name> - <page>` |
| `branding_primary_color` | `#1d4ed8` | Couleur primaire (hex `#rrggbb`), servie via `/branding.css` |
| `branding_custom_css` | `""` (vide) | CSS additionnel servi via `/branding.css` |
| `branding_logo_svg` | `""` (vide) | SVG inline affiché dans le header de la page |
| `branding_footer` | `""` (vide) | Texte de pied de page ; vide = aucun |
| `robots_user_agent` | `*` | User-agent du bloc robots.txt |
| `robots_allow` | `()` (vide) | Chemins absolus autorisés, séparés par des virgules |
| `robots_disallow` | `("/",)` | Chemins absolus interdits ; défaut : deny-by-default |
| `robots_include_sitemap` | `true` | Insère la ligne `Sitemap:` dans robots.txt |

Les réglages sont surchargeables via `PURIDENTITYSERVER_BRANDING_*` et
`PURIDENTITYSERVER_ROBOTS_*` (liste séparée par des virgules, ex.
`PURIDENTITYSERVER_ROBOTS_ALLOW="/public,/blog"`).

### Validation fail-fast

Un gabarit introuvable ou un réglage invalide (couleur malformée, CSS invalide,
SVG non-SVG, chemins robots non absolus, …) lève une `ValueError` claire au
démarrage — jamais une 500 à l'exécution.

### Comportement par défaut

Identique à l'existant, sauf `/robots.txt` qui passe en deny-by-default :
`Disallow: /` servi sans `Allow:` (avant, `Allow: /` était servi). Le sitemap
reste inséré par défaut.

## Internationalisation des pages HTML (issue #381)

Les pages HTML publiques (landing, login, signup, consentement, device,
logout, session management, OID4VP, authentification forte et pages
d'erreur) sont traduites en trois langues via Jinja2 + Babel/gettext :
`fr` (défaut), `en`, `es`. La langue rendue suit, par ordre de priorité :

1. le cookie `puridentityserver_locale` posé par le sélecteur **FR | EN | ES**
   affiché sur chaque page (`GET /lang/<code>?next=<page courante>` :
   `SameSite=Lax`, `Path=/`, `Secure` selon `cookie_secure`, redirection
   vers `next` assaini anti open-redirect) ;
2. l'en-tête `Accept-Language` du navigateur (q-values respectées, codes
   régionaux réduits à leur base, ex. `fr-CA` → `fr`) ;
3. le réglage `default_locale` (défaut `fr`, surchargeable via
   `PURIDENTITYSERVER_DEFAULT_LOCALE`).

Une langue non supportée retombe sur `default_locale` (jamais de 500) ;
une valeur de `default_locale` hors `fr`/`en`/`es` est refusée au démarrage.
L'attribut `<html lang="…">` reflète la langue rendue.

Ne sont **jamais traduits** : les erreurs OAuth/OIDC renvoyées aux clients
(JSON, redirections, transport `form_post` — anglais des specs), les
réponses API, les logs, les messages de certification, les paramètres de
redirection OAuth, et les chaînes dynamiques interpolées dans les pages
(exigences de politique de mot de passe, bloc d'erreur des formulaires,
descriptions d'erreur) affichées telles quelles.

### Catalogues et extraction

Source de vérité : les `.po` versionnés
(`src/puridentityserver/locale/<lang>/LC_MESSAGES/puridentityserver.po`),
le catalogue français étant l'identité (`msgid == msgstr`) — le rendu par
défaut est donc strictement identique à l'existant. Les `.mo` compilés sont
versionnés avec eux ; la CI recompile (`pybabel compile --domain
puridentityserver`) et refuse tout diff (gate de fraîcheur).

Pour extraire/traduire après modification d'un gabarit :

```bash
pybabel extract -F babel.toml -o src/puridentityserver/locale/puridentityserver.pot src/puridentityserver/templates
pybabel update -i src/puridentityserver/locale/puridentityserver.pot -d src/puridentityserver/locale -D puridentityserver
# traduire les msgstr dans les trois .po (fr = identité), puis :
pybabel compile -d src/puridentityserver/locale --domain puridentityserver
```

Les chaînes fixes construites côté Python et affichées sur les pages
(`title_label`, libellés de scopes du consentement, titres de résultat)
suivent le même catalogue : elles sont traduites via
`Renderer.gettext(...)` et doivent être ajoutées aux trois `.po`.

### Langues administrées à chaud (issue #382)

Un administrateur (même authorizer Bearer claim que les autres routes du
serveur d'administration) peut ajouter une langue propre à un déploiement
sans modification de code ni redémarrage, par téléversement d'un catalogue
gettext `.po` :

| Route | Effet |
| --- | --- |
| `GET /languages` | Langues livrées et administrées (origine, statut, version, couverture) |
| `POST /languages` | Ajout (`code` + fichier `.po`, multipart) — 201 ; code pris → 409 ; invalide → 400 |
| `GET /languages/{code}` | Métadonnées et couverture d'une langue |
| `PUT /languages/{code}` | Remplacement du catalogue (version incrémentée) |
| `DELETE /languages/{code}` | Suppression à chaud — langue livrée → 409 |

Format attendu du `.po` : mêmes `msgid` que le catalogue français livré
(source de vérité ci-dessus), en-tête `Language` cohérent avec le code
(forme BCP 47 restreinte : `^[a-z]{2,3}(-[A-Za-z0-9]+)*$`, canonique
`pt-BR`), placeholders `%(name)s` identiques au `msgid`. Les clés
inconnues, plurielles ou marquées `fuzzy` sont écartées et rapportées
(`discarded_unknown`) ; un `msgstr` vide vaut clé absente. Le catalogue
est stocké tel quel dans le store SQL dédié (`language_catalogs`) et
compilé en mémoire au rendu : une clé absente retombe sur le texte
français livré (jamais la clé brute).

L'activation est immédiate : le middleware de langue rafraîchit le
registre depuis le store à chaque requête, le renderer recompile les
environnements dont la version a bougé, et la langue rejoint le sélecteur
et la résolution (cookie > `Accept-Language` > `default_locale`) — y
compris en déploiement séparé (admin + protocole sur magasin SQL commun).
`default_locale` reste une langue livrée (validée au démarrage, avant
toute langue administrée).

## Providers d'identité externes — login délégué (issue #391)

Un administrateur peut déclarer des providers d'identité externes
(Google, Microsoft, Keycloak, Auth0…) dont les boutons s'affichent sur
`/login` et délèguent l'authentification au provider : OIDC (type
`"oidc"`, issue #391), OAuth2 userinfo (type `"oauth2"`, issue #392,
pour les providers sans `id_token` signé) ou SAML 2.0 (type `"saml"`,
issue #393, monde entreprise : ADFS, Okta SAML, Shibboleth…). Aucune
configuration fichier : tout vit dans le store SQL partagé
`identity_providers`, administrable à chaud.

| Route | Effet |
| --- | --- |
| `GET /identity-providers` | Liste des providers (secret jamais renvoyé : seul `client_secret_configured`) |
| `POST /identity-providers` | Création (`name`, `type: "oidc"`/`"oauth2"`/`"saml"`, `issuer` en OIDC, endpoints explicites en OAuth2, `saml_entity_id`/`saml_sso_url`/`saml_certificate_pem` ou `metadata_url` en SAML, `client_id`, `client_secret`, `scopes`, `button_label`…) — 201 ; doublon → 409 |
| `GET /identity-providers/{name}` | Lecture d'un provider |
| `PUT /identity-providers/{name}` | Remplacement complet (`client_secret` vide = secret conservé) |
| `DELETE /identity-providers/{name}` | Suppression (+ liens d'identités purgés) — bouton et flux retirés immédiatement |

Le secret client est scellé au repos par le `SecretCipher` existant (RSA-OAEP
sur la clé `KeyUse.SECRET` du store) et n'est déchiffré qu'au moment de
l'échange de code. Un provider désactivé (`enabled: false`) disparaît de
`/login` et ses callbacks sont refusés. L'`issuer` (et l'URL de discovery
éventuelle) doit être en HTTPS, sauf boucle locale (`localhost`/`127.0.0.1`)
pour la démo et les tests ; enregistrez comme `redirect_uri` côté provider :
`https://<votre-op>/auth/external/{name}/callback`.

**Flux.** `GET /auth/external/{name}/login` démarre un authorization code +
PKCE + `state`/`nonce` (transaction serveur à usage unique, TTL 10 min,
`state` lié au cookie du navigateur). Le callback vérifie l'`id_token`
(signature JWKS du provider, `iss`, `aud`, `exp`, `nonce`) et fusionne
l'`userinfo` si l'email n'y figure pas. La session locale ouverte est en
`loa1` ; le step-up MFA `loa2` s'applique ensuite sans changement.

**OAuth2 userinfo (#392).** Un provider `type: "oauth2"` n'a ni discovery
ni `id_token` : `authorization_endpoint`, `token_endpoint` et
`userinfo_endpoint` sont configurés explicitement (HTTPS exigé hors boucle
locale, comme l'`issuer` OIDC ; `issuer` lui-même est facultatif), les
scopes par défaut sont `profile`/`email` et le scope `openid` est retiré
(sans signification sans `id_token`). Le départ n'envoie ni `nonce` ni
paramètre `claims` OIDC — le `state` lié à la transaction serveur reste la
protection anti-CSRF. Après l'échange du code, les claims (`sub`
**obligatoire**, `email`, `email_verified`, `name`) viennent uniquement de
la réponse `userinfo` obtenue avec le jeton d'accès du provider : la
garantie est donc plus faible qu'en OIDC (pas de signature vérifiable —
la confiance repose sur le transport HTTPS vers les endpoints configurés
et authentifiés), ce qui est documenté ici plutôt que masqué. Le modèle
de compte est inchangé : email vérifié exigé, linking/auto-provisioning,
session `loa1`, et les boutons OAuth2 rejoignent ceux des providers OIDC
sur `/login` (filtrage par client inclus).

**SAML (#393).** Un provider `type: "saml"` ne demande ni `client_id` ni
`client_secret` : l'IdP est décrit soit par le triplet explicite
`saml_entity_id` + `saml_sso_url` + `saml_certificate_pem` (PEM ou base64
DER, normalisé et parsé à l'enregistrement), soit par `metadata_url`
(document de métadonnées relu à **chaque** flux — un renouvellement de
certificat côté IdP ne casse pas le login, même régime que la découverte
OIDC). Le départ envoie un `AuthnRequest` en HTTP-Redirect (DEFLATE) vers
le service SSO de l'IdP, avec `RelayState` = `state` de transaction (#391)
et l'identifiant de requête mémorisé côté serveur ; la réponse revient en
POST sur `https://<votre-op>/auth/external/{name}/acs`. La signature
XMLDSig est vérifiée par la bibliothèque spécialisée **`signxml`**
(pure Python sur `lxml` — décision #393 : aucun natif type `xmlsec1`, la
vérification ne s'écrit pas à la main) contre le seul certificat
configuré/récupéré, sur toute signature présente (assertion et/ou
réponse, au moins une exigée). Sont ensuite exigés strictement : statut
`Success`, `InResponseTo` égal à la requête, `Issuer` égal à l'entityID
de l'IdP, `Audience` égale à l'entityID du SP (la base publique de l'OP),
confirmation bearer (`Recipient` = ACS, échéance), et durée de vie de
l'assertion en cours — tout écart refuse la connexion. Le `NameID` devient
le `sub` ; l'email présent dans l'assertion **signée et vérifiée** vaut
confirmation par l'IdP (équivalent `email_verified`, un attribut explicite
`email_verified` prime s'il est émis). XML parsé en mode durci (entités,
DTD et réseau désactivés, `DOCTYPE` rejeté). Enregistrez l'ACS ci-dessus
comme `AssertionConsumerService` côté IdP.

**Comptes.** `(provider, sub)` déjà lié → ce compte. Sinon, un email
**vérifié** par le provider est exigé : compte existant de cet email lié,
ou compte créé d'office (auto-provisioning) avec un mot de passe local
aléatoire inutilisable — la connexion par mot de passe reste fermée à un
compte créé par provider. Email non vérifié → refus explicite, aucun lien
ni compte. En déploiement séparé (admin + protocole sur magasin SQL
commun), un provider ajouté est visible du protocole dès la requête
suivante, sans redémarrage.

**Filtrage par client.** Chaque client peut restreindre les providers
proposés à ses utilisateurs et désactiver le login local
(`external_providers` : absent/`null` = tous les providers actifs, `[]` =
aucun, liste = seuls ces noms ; `local_login_enabled: false` = formulaire
local masqué et `POST /login` refusé pour ce client — réglages seed,
registration DCR ou CRUD admin des clients). Sur `/login`, seuls les
boutons autorisés pour le client du flow (`next`) s'affichent ; si le
login local est désactivé et qu'un seul provider est autorisé, la page
n'est pas affichée : redirection directe vers le départ de ce provider.
Le départ et le callback externes revérifient l'autorisation du provider
pour le client du flow.

**Mapping de claims par client (#425).** Un client peut déclarer
`claim_mappings` : une liste ordonnée de règles `{source, target,
transform?, value?}` appliquée **à la délivrance** (`id_token` de
`/authorize` et du token endpoint, réponses `/userinfo`) — jamais à
l'écriture du profil. `source` est un chemin pointé dans le profil
(`address.locality`) ; `transform` vaut `lowercase`, `uppercase` ou
`trim` (valeurs texte) ; une règle avec `value` injecte une constante.
Les règles sont une surcouche fusion : les claims mappés écrasent les
claims rendus de même nom, les autres claims sont conservés (indépendamment
des scopes). Sans règle déclarée, la délivrance est inchangée. Déclaration
via la registration DCR ou le CRUD admin des clients (`POST`/`PUT
/clients`), relue dans la réponse.
