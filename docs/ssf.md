# Shared Signals Framework — transmitter + receiver (SSF / CAEP / RISC)

Implémentation de l'[OpenID Shared Signals Framework
1.0](https://openid.net/specs/openid-shared-signals-framework-1_0.html)
dans les deux rôles :

- **transmitter** : émission d'événements **CAEP**
  ([Continuous Assurance Evaluation
  Profile](https://openid.net/specs/openid-continuous-assurance-profile-1_0.html))
  vers des receivers via des **streams** de signaux partagés, avec les
  transports **push** (RFC 8935) et **poll** (RFC 8936) ;
- **receiver** (issue #327) : réception de **SET poussés** (RFC 8935)
  par un transmitter tiers configuré et **révocation locale** des jetons
  du sujet concerné (événements **RISC**
  [sessions-revoked / tokens-revoked / session-revoked]).

La feature est **désactivée par défaut** (`ssf_enabled = false`) : tous
les endpoints SSF répondent `404` tant que le flag n'est pas activé.

## Activer la feature

```toml
# config.toml (démo : déjà actif) ou variable d'environnement
ssf_enabled = true
```

```bash
export PURIDENTITYSERVER_SSF_ENABLED=true
```

## Endpoints

| Endpoint | Méthodes | Rôle |
| --- | --- | --- |
| `/.well-known/ssf-configuration` | GET | Metadata transmitter publiée (issuer, `jwks_uri`, `configuration_endpoint`, `status_endpoint`, `verification_endpoint`, `delivery_methods_supported`, `events_supported`) |
| `/sse` | POST | Création de stream → **201** + `stream_id` opaque (défaut : poll RFC 8936) |
| `/sse` | GET | `?stream_id=` : lecture d'une configuration (**404** si absente ou hors présentateur) ; sans paramètre : liste JSON des configurations **du présentateur** |
| `/sse` | DELETE | `?stream_id=` : suppression → **204** (**404** si absent ou hors présentateur) |
| `/sse/status` | GET | `?stream_id=` : document de statut du stream |
| `/sse/verification` | POST | Rejeu du SET de vérification (SSF §8.1.4.2) → **204** |
| `/sse/{stream_id}/events` | POST | Poll des SET en attente (RFC 8936 §2.2) — URL unique par stream |
| `/admin/ssf/events` | POST | Déclenchement d'un événement de gestion (voir plus bas) — **serveur administration** (issue #386) |
| `/sse/events` | POST | **Receiver** : SET poussés par un transmitter tiers (RFC 8935 §2.2) → **200 `{}`** (montage conditionnel, voir « Receiver ») |

Toutes les routes SSF exigent un `Authorization: Bearer <access_token>`
valide portant les scopes `ssf.read` (lecture/poll/vérification) ou
`ssf.manage` (création/suppression). Le corps de `POST /sse` est validé
**avant** l'authentification (RFC 8935 §2.1 : un corps malformé renvoie
`400` **sans** en-tête `WWW-Authenticate`).

### Cloisonnement des streams (issue #346)

Chaque stream porte une `audience` égale au `sub` du jeton qui l'a créé.
La lecture, le statut, la suppression, la vérification et le poll
**n'agissent que sur les streams dont l'audience est le présentateur du
jeton présenté** : un stream d'un autre client répond **404**, identique
à celui d'un stream inconnu — l'existence d'un stream tiers n'est jamais
révélée — et `GET /sse` (liste) ne retourne que les streams du
présentateur. L'endpoint d'administration `/admin/ssf/events` (claim
`admin`) est exempt : il déclenche des événements sans opération de
gestion sur les streams. Il vit sur le **serveur administration**
(`role = "admin"` ou `full`, issue #386) : en déploiement séparé, c'est
le port du serveur admin qu'il faut appeler.

### Création d'un stream

```bash
curl -s -X POST http://127.0.0.1:8000/sse \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "description": "receiver de démonstration",
    "aud": "mon-receiver",
    "events_requested": [
      "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
      "https://schemas.openid.net/secevent/caep/event-type/credential-change"
    ],
    "delivery": {"method": "urn:ietf:rfc:8936"}
  }'
```

- `delivery.method` : `urn:ietf:rfc:8936` (poll, défaut) ou
  `urn:ietf:rfc:8935` (push). En push, `endpoint_url` est **requis** et
  `authorization_header` transporte le secret d'appel du receiver.
  L'URL est validée à la création (400 sinon) : schéma `http`/`https`
  sans identifiants et hôte **public** uniquement — voir « Push ».
- `events_requested` : seuls les événements listés dans
  `events_supported` sont acceptés ; la livraison n'a lieu que pour le
  croisement `events_delivered` du stream (contrat CAEPIOP-3).

### Réception des SET (poll, RFC 8936)

```bash
curl -s -X POST http://127.0.0.1:8000/sse/<STREAM_ID>/events \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"maxEvents": 10, "returnImmediately": true}'
```

```json
{
  "sets": {"<jti>": "<SET JWT>"},
  "moreAvailable": false
}
```

Les SET rendus sont **retirés de la file** ; le champ `ack` (liste de
`jti`) acquitte définitivement des SET déjà livrés. Avec
`returnImmediately: false`, la requête est retenue jusqu'à l'arrivée d'un
SET ou l'expiration du délai.

### Push (RFC 8935)

Pour un stream créé avec `delivery.method = urn:ietf:rfc:8935`, chaque
SET est POSTé en `application/secevent+jwt` vers `endpoint_url` (10 s de
délai, sans redirection). Un échec de livraison **conserve** le SET dans
la file (le poll reste possible en secours).

**Destination (anti-SSRF, issue #347)** : `endpoint_url` doit être en
`http`/`https` sans identifiants, dont **toutes** les adresses résolues
sont publiques — loopback, réseaux privés (RFC 1918), link-local
(métadonnées cloud `169.254.169.254`) et leurs équivalents IPv6
(`::1`, `fe80::/10`, ULA) sont refusés. Le contrôle s'applique à la
création du stream (**400** sans stream créé) **et à chaque envoi**
(l'adresse résolue peut changer entre-temps) : une destination refusée
n'émet aucune requête. Seules les instances qui écoutent elles-mêmes
en loopback (dev, tests) ou qui posent
`ssf_push_allow_local_targets = true` acceptent une destination
locale — mécanique commune aux fetchers `request_uri`, status list et
fédération, désormais centralisée dans `infrastructure/url_guard.py`.

## Événements supportés

| Événement | URI | Déclenchement |
| --- | --- | --- |
| `session-revoked` | `https://schemas.openid.net/secevent/caep/event-type/session-revoked` | `POST /revoke` d'un jeton (hook sur la révocation), révocation massive (`sessions-revoked`) ou `POST /admin/ssf/events` |
| `session(s)-revoked` sur replay | même URI | échange d'un code d'autorisation déjà utilisé (`_revoke_issued_tokens`) |
| `credential-change` | `https://schemas.openid.net/secevent/caep/event-type/credential-change` | `POST /admin/ssf/events` ou rotation réelle des clés |

`device-compliance-change` n'est **pas** publié dans `events_supported`
(déclencheur non implémenté — sinon refusé par le test CAEPIOP-3).

### Déclenchement manuel (`/admin/ssf/events`)

Route montée sur le **serveur administration** (issue #386) : en
déploiement `full` (défaut) elle reste sur le même port que le
protocole ; avec `role = "protocol"` elle n'existe **plus** sur
l'OP — seul le serveur `admin` la sert.

```bash
curl -s -X POST http://127.0.0.1:8000/admin/ssf/events \
  -H "Authorization: Bearer <ACCESS_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" \
  -d '{"event": "credential-change", "sub": "alice", "reason": "rotation planifiée"}'

curl -s -X POST http://127.0.0.1:8000/admin/ssf/events \
  -H "Authorization: Bearer <ACCESS_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" \
  -d '{"event": "session-revoked", "sub": "alice", "reason": "révocation administrative"}'
```

- Protégé par le claim d'administration configuré
  (`admin_required_claim`, défaut : `scope` contenant `admin`) — le
  route n'est **monté que** si l'auteur est fourni, sinon `404`. Un jeton
  émis à un **utilisateur** doit en plus porter le rôle `admin` de son
  profil (issue #345) : sans lui la route répond `403`
  (`error=insufficient_scope`) ; un jeton machine (`client_credentials`)
  n'est jugé que sur le claim.
- `credential-change` exécute une **vraie rotation des clés de
  signature** (OIDC Core 1.0 §10.1) puis émet l'événement : le signal
  décrit un changement survenu, pas une notification vide.
- `session-revoked` n'exécute aucune action concrète : le SET porte
  `initiating_entity: admin` et le `reason_admin` fourni (CAEPIOP-3.1,
  `reason_admin` non vide obligatoire).
- Les deux événements sont exigés par le module
  `openid-ssf-transmitter-stream-caep-interop` de la suite de
  certification (profil CAEP Interop) : c'est le harnais
  `certification/local/ssf_event_trigger.py` qui les déclenche pendant
  le run (plan `ssf-transmitter`).
- L'événement n'est éligible qu'à partir du `iat` du SET (fenêtre de
  60 s côté suite de certification) : déclenchez **après** la création
  du stream et interrogez le poll juste après.

## Format des SET

- Signature **RS256** (clé JWKS publiée, `kid` présent), en-tête
  `typ: secevent+jwt` ;
- `iss` = l'issuer, `aud` = le `client_id` du stream, `iat` présent ;
- **jamais** de claim `sub` ni `exp` en clair (SSF §8.1.4) : l'identité
  est portée par `sub_id`, au format `iss_sub` (`{iss, sub}`) ou
  `opaque` (`{format: "opaque", sub}`) ;
- corps : `events` (map URI d'événement → corps) et
  `event_timestamp`.

## Émission côté serveur

Deux hooks branchés sur le noyau émettent les événements quand
`ssf_enabled` est actif :

- `RevocationUseCase` : `POST /revoke` → `session-revoked` (sub du jeton
  révoqué) ou `sessions-revoked` (révocation par client/utilisateur) ;
- `TokenUseCase._revoke_issued_tokens` : code d'autorisation rejoué →
  révocation des jetons délivrés puis `session-revoked`.

Chaque SET est ensuite distribué **uniquement** aux streams `enabled`
dont `events_delivered` contient le type d'événement — les streams sont
la source de vérité des abonnements (modèle SSF §8.1).

## Receiver : SET poussés (RFC 8935)

L'OP peut consommer les signaux d'un **transmitter tiers** : il expose
`POST /sse/events`, accepte les SET signés qu'on lui pousse et
**révoque localement** les jetons des sujets concernés (RISC).

### Monter le receiver

Le receiver n'est monté que si **les deux** conditions sont réunies :

1. `ssf_enabled = true` ;
2. au moins un client seed déclare un champ `sse_transmitter`
   (`config.toml`, surchargeable par
   `PURIDENTITYSERVER_CLIENTS_SEED` en JSON).

Sans cela, `POST /sse/events` répond `404` (aucun coût ni surface
inutile).

```toml
[[settings.clients_seed]]
client_id = "sample-ssf-receiver-client"
scopes = "openid profile"
client_type = "confidential"
client_secret = "sample-ssf-receiver-secret"
redirect_uris = ["http://127.0.0.1:8000/callback"]
sse_transmitter = { issuer = "http://127.0.0.1:8011" }
```

- **clé** : `client_id` du client seed (le champ n'est lisible qu'au
  démarrage, dans la configuration seed — voir plus bas) ;
- **valeur** : l'issuer du transmitter (résolution de sa metadata
  `/.well-known/ssf-configuration` → `jwks_uri` → vérification de la
  signature des SET), **ou** l'URL directe de ce document ; ou une
  table `{issuer = ..., events = [...]}` pour borner la souscription
  (défaut : tous les événements recevables). Via DCR, le champ accepte
  la même forme en `sse_transmitter` de `client_metadata`
  (`invalid_client_metadata` si valeur invalide).

### Traitement d'un SET reçu

Ordre strict (le `jti` n'est mémorisé **qu'après** validation
sémantique, jamais en cas d'échec) :

1. corps présent et typé `application/secevent+jwt` → sinon **400**
   `invalid_request` (jamais de 500) ;
2. décodage du `iss` **non vérifié** pour résoudre le transmitter
   déclaré (fetch de sa metadata, cache) → `iss` inconnu : **400** ;
3. vérification de la **signature** (JWKS du transmitter) → **400** si
   erronée ;
4. **fraîcheur** `iat` (horloge ±60 s) → **400** si expiré/futur ;
5. **anti-replay** : lecture du `jti` (fenêtre 600 s, namespace
   `ssf-set:`) → si déjà vu, **200 `{}`** acquitté sans re-traitement ;
6. **événement souscrit** : présent dans `RECEIVABLE_EVENTS` (RISC
   sessions-revoked / tokens-revoked / session-revoked) **et** dans la
   souscription `sse_transmitter` → sinon **200 ack silencieux** (jamais
   d'erreur : l'événement est hors périmètre) ;
7. **sujet résolvable** : `sub_id` au format `iss_sub` dont `iss` vaut
   l'issuer local ou l'issuer du transmitter déclaré, et `sub` trouvé
   dans le user store → sinon **400** (format `opaque` rejeté) ;
8. mémorisation du `jti` puis **révocation locale** du sujet : jetons
   révoqués (`revoked_subjects` + purge des refresh tokens du sujet) et
   jetons dont le `sub` correspond invalidés via l'introspection
   (`/introspect` → `active: false`, `/userinfo` → `401`).

Aucun SET n'est **réémis** à la réception (l'OP n'est pas un relais) ;
l'effet observable est la révocation locale.

### Souscription par client

```toml
sse_transmitter = { issuer = "https://transmitter.example", events = [
  "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked",
] }
```

Un événement connu mais non souscrit → `200` ack silencieux (SSF : le
receiver ignore ce qu'il n'a pas demandé, sans erreur).

## Échantillon pas-à-pas

- [`samples/ssf-transmitter-client/`](../samples/ssf-transmitter-client/README.md)
  : scénario transmitter de bout en bout automatisé ;
- [`samples/ssf-receiver-client/`](../samples/ssf-receiver-client/README.md)
  : scénario receiver (SET poussés → révocation locale du sujet,
  anti-replay, rejets 400) + transmitter statif local (`transmitter.py`,
  port `8011`) ;

et la configuration de démonstration [`config.toml`](../config.toml)
(`ssf_enabled = true`, clients seed des deux samples).

## Certification

Le plan de certification `openid-ssf-transmitter-caep-test-plan` de la
suite de conformance OIDF exerce ces endpoints ; la procédure de rejeu
est décrite dans [`certification/README.md`](../certification/README.md)
et [`docs/roadmap-certification.md`](roadmap-certification.md).
