# Test manuel : API d'autorisation AuthZEN 1.0 (PDP)

Script de démonstration/test manuel de l'endpoint **PDP**
**`POST /access/v1/evaluation`** et des métadonnées
**`GET /.well-known/authzen-configuration`** de PurIdentityServer (spec
[Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html),
issues #173/#174). Il lance un serveur en sous-processus avec une configuration
**spécifique à ce test** (générée par `smoke_common.py` : port `8130`, client
confidentiel `sample-authzen-pep` authentifié en `Basic`, feature
`authzen_enabled` activée) puis joue le scénario complet du PEP.

Voir aussi [`../../docs/authzen.md`](../../docs/authzen.md) (spécification des
endpoints, format de la politique, codes de réponse).

## Lancer le test

```bash
uv run python samples/authzen-pep/smoke_test.py
```

Résultat attendu : 12 étapes OK puis `=== SCÉNARIO OK ===`.

| # | Étape | Attendu |
|---|---|---|
| 1 | Métadonnées du PDP | `200`, exactement `policy_decision_point` + `access_evaluation_endpoint` |
| 2 | `alice` lit `record-1` | `{"decision": true}` (règle 1) |
| 3 | `bob` écrit `record-1` | `{"decision": false}` (règle 4) |
| 4 | `alice` écrit une ressource `status=archived` | `{"decision": false}` (propriétés, règle 5) |
| 5 | sujet `role=admin` écrit une ressource `archived` | `{"decision": true}` (exception, règle 6) |
| 6 | aucune règle applicable | `{"decision": false}` (refus par défaut) |
| 7 | action `logout` | `{"decision": false, "context": {"obligations": ["logout"]}}` (§5.5.1) |
| 8 | sans en-tête `Authorization` | `401` + `WWW-Authenticate: Basic ...` (§11.3) |
| 9 | secret PEP erroné | `401` |
| 10 | `Content-Type: text/plain` puis corps malformé | `415` puis `400` (§10.1) |
| 11 | méthode `GET` | `405` + `Allow: POST` |
| 12 | en-tête `X-Request-ID` | réfléchi sur les réponses (§10.1.3) |

## Test manuel (serveur de démonstration)

Avec le `config.toml` du dépôt (feature déjà activée, client
`sample-authzen-pep`, politique des 9 règles du scénario de certification
§4.4) :

```bash
uv run python -m puridentityserver     # port 8000
```

```bash
# 1. métadonnées du PDP
curl -s http://127.0.0.1:8000/.well-known/authzen-configuration | python -m json.tool
# -> { "policy_decision_point": "http://127.0.0.1:8000",
#      "access_evaluation_endpoint": "http://127.0.0.1:8000/access/v1/evaluation" }

# 2. décision permit
curl -s -u sample-authzen-pep:authzen-pep-demo-secret \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"user","id":"alice"},
       "action":{"name":"read"},
       "resource":{"type":"record","id":"record-1"}}' \
  http://127.0.0.1:8000/access/v1/evaluation
# -> {"decision":true}

# 3. décision deny (bob écrit record-1)
curl -s -u sample-authzen-pep:authzen-pep-demo-secret \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"user","id":"bob"},
       "action":{"name":"write"},
       "resource":{"type":"record","id":"record-1"}}' \
  http://127.0.0.1:8000/access/v1/evaluation
# -> {"decision":false}

# 4. refus par défaut (aucune règle ne couvre carol)
curl -s -u sample-authzen-pep:authzen-pep-demo-secret \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"user","id":"carol"},
       "action":{"name":"read"},
       "resource":{"type":"record","id":"record-1"}}' \
  http://127.0.0.1:8000/access/v1/evaluation
# -> {"decision":false}

# 5. PEP non authentifié -> 401 + challenge
curl -si -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"user","id":"alice"},
       "action":{"name":"read"},
       "resource":{"type":"record","id":"record-1"}}' \
  http://127.0.0.1:8000/access/v1/evaluation | head -n 1
# -> HTTP/1.1 401 Unauthorized  (+ WWW-Authenticate: Basic realm=...)
```

Le sample utilise une **dixième règle** (absente du `config.toml`, qui reprend
tel quel les 9 décisions validées par la certification) pour démontrer une
obligation rendue dans `context` — étape 7 du smoke test.

## Ce que prouve ce sample (DoD)

- la feature est **désactivée par défaut** : sans `authzen_enabled`, les deux
  chemins répondent `404` (couvert par les tests unitaires) ;
- les décisions `permit`/`deny` suivent l'ordre des règles et le refus par
  défaut ;
- les propriétés sujet/ressource participent à la décision (variante
  `properties` de la certification) ;
- le PEP doit s'authentifier en `client_secret_basic` (§11.2) ;
- les codes d'erreur de §10.1 (`400`/`405`/`415`) et l'écho `X-Request-ID`
  (§10.1.3) sont respectés ;
- la politique est **purement déclarative** : elle se change dans la
  configuration (`[[settings.authzen_rules]]`), sans redéveloppement.
