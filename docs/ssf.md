# Shared Signals Framework — transmitter (SSF / CAEP)

Implémentation du **transmitter** de l'[OpenID Shared Signals Framework
1.0](https://openid.net/specs/openid-shared-signals-framework-1_0.html) :
émission d'événements **CAEP** ([Continuous Assurance Evaluation
Profile](https://openid.net/specs/openid-continuous-assurance-profile-1_0.html))
vers des receivers via des **streams** de signaux partagés, avec les
transports **push** (RFC 8935) et **poll** (RFC 8936).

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
| `/sse` | GET | `?stream_id=` : lecture d'une configuration (**404** si absent) ; sans paramètre : liste JSON de toutes les configurations |
| `/sse` | DELETE | `?stream_id=` : suppression → **204** (**404** si absent) |
| `/sse/status` | GET | `?stream_id=` : document de statut du stream |
| `/sse/verification` | POST | Rejeu du SET de vérification (SSF §8.1.4.2) → **204** |
| `/sse/{stream_id}/events` | POST | Poll des SET en attente (RFC 8936 §2.2) — URL unique par stream |
| `/admin/ssf/events` | POST | Déclenchement d'un événement de gestion (voir plus bas) |

Toutes les routes SSF exigent un `Authorization: Bearer <access_token>`
valide portant les scopes `ssf.read` (lecture/poll/vérification) ou
`ssf.manage` (création/suppression). Le corps de `POST /sse` est validé
**avant** l'authentification (RFC 8935 §2.1 : un corps malformé renvoie
`400` **sans** en-tête `WWW-Authenticate`).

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

## Événements supportés

| Événement | URI | Déclenchement |
| --- | --- | --- |
| `session-revoked` | `https://schemas.openid.net/secevent/caep/event-type/session-revoked` | `POST /revoke` d'un jeton (hook sur la révocation), ou révocation massive (`sessions-revoked`) |
| `session(s)-revoked` sur replay | même URI | échange d'un code d'autorisation déjà utilisé (`_revoke_issued_tokens`) |
| `credential-change` | `https://schemas.openid.net/secevent/caep/event-type/credential-change` | `POST /admin/ssf/events` ou rotation réelle des clés |

`device-compliance-change` n'est **pas** publié dans `events_supported`
(déclencheur non implémenté — sinon refusé par le test CAEPIOP-3).

### Déclenchement manuel (`/admin/ssf/events`)

```bash
curl -s -X POST http://127.0.0.1:8000/admin/ssf/events \
  -H "Authorization: Bearer <ACCESS_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" \
  -d '{"event": "credential-change", "sub": "alice", "reason": "rotation planifiée"}'
```

- Protégé par le claim d'administration configuré
  (`admin_required_claim`, défaut : `scope` contenant `admin`) — le
  route n'est **monté que** si l'auteur est fourni, sinon `404`.
- `credential-change` exécute une **vraie rotation des clés de
  signature** (OIDC Core 1.0 §10.1) puis émet l'événement : le signal
  décrit un changement survenu, pas une notification vide.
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

## Échantillon pas-à-pas

Voir [`samples/ssf-transmitter-client/`](../samples/ssf-transmitter-client/README.md)
(scénario de bout en bout automatisé, port dédié) et la configuration de
démonstration [`config.toml`](../config.toml) (`ssf_enabled = true`).

## Certification

Le plan de certification `openid-ssf-transmitter-caep-test-plan` de la
suite de conformance OIDF exerce ces endpoints ; la procédure de rejeu
est décrite dans [`certification/README.md`](../certification/README.md)
et [`docs/roadmap-certification.md`](roadmap-certification.md).
