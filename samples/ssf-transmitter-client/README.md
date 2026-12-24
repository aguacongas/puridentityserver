# Test manuel : transmitter Shared Signals (SSF / CAEP, issue #326)

Script de démonstration/test manuel du **transmitter OpenID Shared Signals
Framework** de PurIdentityServer (émission d'événements CAEP dans des
streams, transport RFC 8936). Il lance un serveur en sous-processus avec
une configuration **spécifique à ce test** (générée par
[`smoke_common.py`](../smoke_common.py) : port `8127`, flag
`ssf_enabled`, client confidentiel `sample-ssf-transmitter-client`) puis
joue le scénario complet.

Le scénario vérifie :

1. `/.well-known/ssf-configuration` annonce `events_supported`,
   `delivery_methods_supported` (RFC 8935 **et** RFC 8936) et les
   endpoints `/sse`, `/sse/status`, `/sse/verification` ;
2. `/token` (client credentials) émet un access_token avec les scopes
   `ssf.read` et `ssf.manage` ;
3. `POST /sse` (stream de poll) répond **201** avec un `stream_id`
   opaque, puis `GET /sse` le répertorie ;
4. `POST /sse` avec `Content-Type: application/json` mais un corps
   malformé répond **400 sans `WWW-Authenticate`** (le corps est validé
   avant l'authentification, RFC 8935 §2.1) ;
5. `POST /sse/verification` (rejeu du SET de vérification) répond
   **204**, et le SET signé RS256 (`typ: secevent+jwt`) vérifie contre
   le JWKS du serveur ;
6. `POST /sse/{stream_id}/events` rend le SET de vérification **une
   seule fois** (format `sets` = map `jti -> SET JWT`, `moreAvailable`
   booléen, RFC 8936 §2.3), puis la file est vide ;
7. `POST /admin/ssf/events` (`session-revoked`) émet le SET CAEP
   correspondant **sans aucune action concrète** : le corps porte
   `initiating_entity: admin` et le `reason_admin` fourni
   (CAEPIOP-3.1) ;
8. `POST /admin/ssf/events` (`credential-change`) exécute une **rotation
   réelle des clés de signature** : l'événement devient éligible
   (fenêtre de 60 s) et le poll suivant livre le SET CAEP, dont le corps
   porte l'URI `credential-change` et une `sub_id` au format `iss_sub` ou
   `opaque` — jamais de `sub` ni `exp` en clair ;
9. un **second client** (`sample-ssf-transmitter-other`, scopes
   `ssf.read` / `ssf.manage`) est **cloisonné** du stream du premier
   (issue #346) : sa liste est vide et lecture, statut, suppression,
   vérification et poll du stream tier répondent tous **404** — sans
   révéler son existence — tandis que le stream du premier reste intact ;
10. une création de stream **push** vers une destination dangereuse
    (`file:///etc/passwd`, URL avec identifiants) répond **400** sans
    stream créé (anti-SSRF, issue #347) — le contrôle d'adresse
    (loopback/privé/link-local) n'est pas démontré ici puisque l'OP
    local écoute en loopback, ce qui ouvre les destinations locales ;
    il est couvert par les tests sur une instance en `0.0.0.0` ;
11. `DELETE /sse?stream_id=…` répond **204**, puis `GET`/`DELETE` du
    stream supprimé répondent **404**.

## Lancement

```bash
uv run python samples/ssf-transmitter-client/smoke_test.py
```

Sortie attendue :

```text
smoke SSF transmitter (port 8127)...
Démarrage du serveur puridentityserver (config générée par le test)...
  [ok] /.well-known/ssf-configuration
  [ok] access_token client_credentials avec ssf.read / ssf.manage
  [ok] POST /sse -> 201 (stream_id=...)
  [ok] GET /sse répertorie le stream créé
  [ok] POST /sse corps malformé -> 400 sans WWW-Authenticate
  [ok] POST /sse/verification -> 204
  [ok] SET de vérification signé RS256 + rendu unique au poll
  [ok] POST /admin/ssf/events -> session-revoked émis
  [ok] SET CAEP session-revoked (initiating_entity=admin, reason_admin)
  [ok] POST /admin/ssf/events -> rotation de clés exécutée
  [ok] SET CAEP credential-change (sub_id sans sub/exp en clair)
  [ok] 2e client : GET /sse -> liste vide (cloisonné)
  [ok] 2e client : lecture / statut / suppression / vérification / poll -> 404
  [ok] le stream du 1er client est intact
  [ok] POST /sse push (file://, identifiants) -> 400, stream intact
  [ok] DELETE /sse?stream_id= -> 204, puis 404 après suppression
smoke SSF transmitter OK
```

## Lien avec la certification OIDC

Ces deux événements — `session-revoked` et `credential-change` — sont
exactement les **événements CAEP qualifiés** exigés par le module
`openid-ssf-transmitter-stream-caep-interop` de la suite officielle
(profil CAEP Interop, CAEPIOP-3.1 / 3.2). Le smoke test ci-dessus prouve
en local que l'OP sait les émettre ; pendant le run de certification
(plan `ssf-transmitter`), c'est le harnais
`certification/local/ssf_event_trigger.py` qui les déclenche depuis
l'extérieur, sur commande du driver — voir `certification/README.md`
(section « Plan `ssf-transmitter` »).

## Configuration

Le smoke test génère sa configuration (port dédié `8127`, client
confidentiel unique, flag `ssf_enabled`, ApiResource seed déclarant le
scope `admin`) via [`smoke_common.py`](../smoke_common.py). Aucun fichier
de configuration n'est committé par sample — le client
`sample-ssf-transmitter-client` est **déjà enregistré dans la
configuration par défaut du serveur** ([`config.toml`](../../config.toml)
à la racine, avec `ssf_enabled = true`).

| Clé             | Valeur                              |
| --------------- | ----------------------------------- |
| `client_id`     | `sample-ssf-transmitter-client`     |
| `client_secret` | `sample-ssf-secret`                 |
| `client_type`   | `confidential`                      |
| `scope`         | `ssf.read ssf.manage admin`          |

Le test de cloisonnement (issue #346) utilise en plus un second client
généré par le test — `sample-ssf-transmitter-other`
(`sample-ssf-other-secret`, scopes `ssf.read ssf.manage`) — qui ne voit
ni ne touche les streams du premier.

Pour tester manuellement sur le serveur par défaut (port `8000`) :

```bash
# terminal 1 — serveur de démonstration (ssf_enabled = true dans config.toml)
uv run python -m puridentityserver

# terminal 2 — access_token SSF
curl -s -d "grant_type=client_credentials" \
  -d "client_id=sample-ssf-transmitter-client" \
  -d "client_secret=sample-ssf-secret" \
  -d "scope=ssf.read ssf.manage admin" \
  http://127.0.0.1:8000/token

# metadata transmitter publiée
curl -s http://127.0.0.1:8000/.well-known/ssf-configuration

# création d'un stream de poll (201 + stream_id)
curl -s -X POST http://127.0.0.1:8000/sse \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"events_requested": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}'

# déclenchement d'un credential-change (rotation de clés réelle)
# (route portée par le serveur administration — issue #386 ; sur le
# serveur `full` par défaut, même port 8000)
curl -s -X POST http://127.0.0.1:8000/admin/ssf/events \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"event": "credential-change", "sub": "alice", "reason": "test manuel"}'

# récupération des SET en attente (RFC 8936)
curl -s -X POST http://127.0.0.1:8000/sse/<STREAM_ID>/events \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"maxEvents": 10, "returnImmediately": true}'

# suppression du stream (204)
curl -s -o /dev/null -w "%{http_code}\n" -X DELETE \
  "http://127.0.0.1:8000/sse?stream_id=<STREAM_ID>" \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

La révocation d'un jeton (`POST /revoke`, voir sample
`introspect-client`) émet également `session-revoked` vers les streams
éligibles.

Documentation détaillée : [`docs/ssf.md`](../../docs/ssf.md).
