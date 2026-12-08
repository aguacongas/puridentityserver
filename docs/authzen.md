# API d'autorisation (AuthZEN 1.0) — point de décision (PDP)

Implémentation de la spécification **Authorization API 1.0** de l'OpenID
Foundation (<https://openid.net/specs/authorization-api-1_0.html>) dans le rôle de
**PDP** (*Policy Decision Point*) : l'OP expose un point unique qui répond à la
question « ce sujet peut-il faire cette action sur cette ressource ? » par une
décision `permit` / `deny`.

Un **PEP** (*Policy Enforcement Point*) — service applicatif qui intercepte les
actions des utilisateurs — s'authentifie, soumet une demande d'évaluation et
applique la décision rendue. L'endpoint est **hors flux OAuth** : aucun code
d'autorisation, aucun jeton n'est émis ; le client seed ne sert que d'identité
d'appelant.

La feature est **désactivée par défaut** (`authzen_enabled = false`) : les deux
chemins répondent `404` tant que le flag n'est pas activé.

## Activer la feature

```toml
# config.toml (démo : déjà actif) ou table [settings] de votre configuration
authzen_enabled = true
```

```bash
export PURIDENTITYSERVER_AUTHZEN_ENABLED=true
```

La politique de décision est déclarée dans la même configuration (voir
[Politique](#politique)) ; un seed invalide **refuse le démarrage** plutôt que
de rendre des décisions erratées en production.

## Endpoints

| Endpoint | Méthodes | Rôle |
| --- | --- | --- |
| `/.well-known/authzen-configuration` | GET | Métadonnées du PDP (§9.1.1) |
| `/access/v1/evaluation` | POST | Évaluation d'une demande (§6) |

### Métadonnées (§9.1.1)

L'identifiant du PDP est l'URL de base de l'OP (ou `base_url` s'il est renseigné)
; le well-known est donc `<identifiant>/.well-known/authzen-configuration`
(§9.2.1 : l'identifiant est un URI **sans chemin**, le well-known s'y substitue).

```json
{
  "policy_decision_point": "https://op.example",
  "access_evaluation_endpoint": "https://op.example/access/v1/evaluation"
}
```

Ces deux membres sont les seuls publiés ; `policy_decision_point` doit être
identique à la valeur annoncée au PEP (c'est ce que vérifie le plan de
certification `authzen`).

### Évaluation (§6.1)

```http
POST /access/v1/evaluation HTTP/1.1
Host: op.example
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/json
X-Request-ID: conformance-9f1c

{
  "subject": {"type": "user", "id": "alice", "properties": {"role": "admin"}},
  "action": {"name": "write"},
  "resource": {"type": "record", "id": "record-1", "properties": {"status": "archived"}},
  "context": {"ip": "192.168.1.1"}
}
```

- `subject`, `action` et `resource` sont **exigés** et doivent être des objets
  (`subject.id`, `subject.type`, `resource.id`, `resource.type`, `action.name`
  sont des chaînes exigées) ;
- `properties` (sujet, action, ressource) et `context` sont optionnels et
  acceptent toute valeur JSON — seules les propriétés citées par une règle
  participent à la décision ;
- un champ requis absent ou de type invalide rend la requête invalide (§10.1.1)
  ; les champs **inconnus sont ignorés** et l'ordre des membres n'a aucune
  signification.

Réponse (§5.5) :

```json
{"decision": true}
```

Quand la règle applicable porte un `context` (obligations, raisons — §5.5.1),
il accompagne la décision :

```json
{"decision": false, "context": {"obligations": ["logout"]}}
```

## Politique

La politique n'est pas normalisée par la spec : ici, c'est un **ordre de
règles** seedé en configuration. La **première règle applicable gagne**, et un
**refus par défaut** clôt la liste (aucune règle applicable → `deny`).

```toml
[[settings.authzen_rules]]
decision = "permit"
subject_id = "alice"
action = "read"
resource_id = "record-1"

[[settings.authzen_rules]]
decision = "deny"
subject_id = "alice"
action = "write"
resource_properties = { status = "archived" }
```

Clés admises par règle — toute autre clé fait échouer le démarrage :

| Clé | Type | Signification |
| --- | --- | --- |
| `decision` | `permit` \| `deny` | **exigée** : décision de la règle |
| `subject_type`, `subject_id` | chaîne | contraint le type / l'identifiant du sujet |
| `action` | chaîne | contraint le nom de l'action |
| `resource_type`, `resource_id` | chaîne | contraint le type / l'identifiant de la ressource |
| `subject_properties`, `action_properties`, `resource_properties` | table | chaque propriété attendue doit être **présente à l'identique** dans la requête |
| `context` | table | contexte rendu avec la décision (§5.5.1) |

Critères de même nature que ceux de la requête (§5.1.1/§5.3.1) ; une valeur
vide ou une table vide **ne contraint rien**. L'ordre du seed exprime la
priorité : une exception se déclare **avant** la règle générale.

## Authentification du PEP (§11.2/§11.3)

Le client doit être confidentiel et déclarer
`token_endpoint_auth_method = "client_secret_basic"` ; l'en-tête
`Authorization: Basic base64(client_id:client_secret)` est vérifié (RFC 7617)
contre le registre de clients. Toute requête non authentifiée reçoit `401`
avec `WWW-Authenticate: Basic ...` (§11.3). La méthode `none` (client public)
ne peut pas porter un appel du PEP.

```toml
[[settings.clients_seed]]
client_id = "sample-authzen-pep"
client_secret = "authzen-pep-demo-secret"
scopes = ""
client_type = "confidential"
token_endpoint_auth_method = "client_secret_basic"
```

## Codes de réponse

| Code | Condition | Référence |
| --- | --- | --- |
| `200` | Décision rendue (permit ou deny) | §5.5 |
| `400` | Content-Type absent, corps vide, JSON invalide ou non-objet, champ requis invalide | §10.1.1 |
| `401` | PEP non authentifié ou identifiants invalides (`WWW-Authenticate` exigé) | §11.3 |
| `405` | Méthode autre que POST (`Allow: POST`) | §10.1, RFC 9110 §15.5.6 |
| `415` | Content-Type autre qu'`application/json` | §10.1 |
| `404` | Feature désactivée (`authzen_enabled = false`) | — |

Les deux premiers membres sont les seuls de la réponse de succès :
`{"decision": bool}` et, si la règle en définit un, `context`.

### En-tête `X-Request-ID` (§10.1.3)

Toute réponse — succès **ou** refus — répercute l'en-tête `X-Request-ID` reçu
du PEP, dès lors qu'il est encodable en ASCII imprimable ; la plupart des
modules de la suite en exigent l'écho sur les réponses d'erreur.

## Certification

Le plan `authzen` (19ᵉ plan du dépôt, hors programme officiel) joue la suite
`authzen-pdp-evaluation-test-plan` avec la variante `authzen_support=properties`
(fixture de politique du scénario §4.4, 9 règles) : voir
[`../certification/README.md`](../certification/README.md) (section
« Plan `authzen` »).

## Échantillon

`samples/authzen-pep/` (README pas-à-pas) lance un serveur avec la feature
activée et un client PEP, puis joue un PEP complet : décisions de la fixture
(permit / deny / propriétés / défaut deny), obligations dans `context`,
authentification refusée, métadonnées du PDP et codes d'erreur.

```bash
uv run python samples/authzen-pep/smoke_test.py
```
