# Sample — CRUD des clients depuis l'administration

Ce sample montre comment **créer, lister, modifier et supprimer des clients
OAuth/OIDC à l'exécution**, via les routes du serveur d'administration
(`GET/POST /clients`, `GET/PUT/DELETE /clients/{client_id}`), sans jamais
redémarrer le serveur (issue #384).

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique de bout en bout sur un serveur dédié
  (port 8134) :
  1. obtention d'un jeton admin (`client_credentials`, scope `admin`) ;
  2. `GET /clients` sans jeton -> `401` ;
  3. `GET /clients` avec le jeton -> `200`, page paginée
     `items`/`total`/`offset`/`limit` ;
  4. création d'un **client public** -> `201` + `Location`, sans `client_secret` ;
  5. création d'un **client confidentiel** -> `201` avec `client_secret` +
     `registration_access_token` émis **une seule fois** ;
  6. doublon du même `client_id` -> `409` ; relecture -> `200` sans secret ;
  7. `PUT /clients/{id}` -> `200` : le secret n'est renvoyé que s'il est fourni
     (rotation) ;
  8. le client créé est **immédiatement utilisable** : `client_credentials`
     avec le secret -> `200` (aucun redémarrage) ;
  9. authorization code + **PKCE** avec le client public créé : `/authorize` ->
     login Alice -> code -> `/token` -> `id_token` ;
  10. `DELETE /clients/{id}` -> `204`, relecture -> `404`, jeton du client
      supprimé refusé.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Démo manuelle (un seul serveur)

Depuis la **racine du dépôt**, lancez le serveur par défaut (port 8000) :

```sh
uv run python -m puridentityserver
```

Dans un second terminal, obtenez un jeton admin puis créez un client :

```sh
# jeton admin (le client sample-admin-client porte le scope admin)
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/token \
  -d grant_type=client_credentials \
  -d client_id=sample-admin-client \
  -d client_secret=admin-demo-secret \
  -d scope=admin | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# liste paginée des clients
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/clients?limit=5"

# création d'un client confidentiel (identifiant choisi)
curl -s -i -X POST http://127.0.0.1:8000/clients \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"client_id":"demo-app",
       "redirect_uris":["https://demo.example/callback"],
       "grant_types":["authorization_code"],
       "token_endpoint_auth_method":"client_secret_basic",
       "scope":"openid"}'

# relecture : le secret n'apparaît plus (haché côté serveur)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/clients/demo-app

# mapping de claims (#425) : déclaré par client, appliqué à la délivrance
# (id_token / /userinfo) — `mail` devient `email` en minuscules, `city`
# est projeté depuis le sous-champ `address.locality`, `source` est une
# constante. Les autres claims du profil sont conservés tels quels.
curl -s -X PUT http://127.0.0.1:8000/clients/demo-app \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"client_id":"demo-app",
       "redirect_uris":["https://demo.example/callback"],
       "grant_types":["authorization_code"],
       "token_endpoint_auth_method":"client_secret_basic",
       "scope":"openid",
       "claim_mappings":[{"source":"mail","target":"email","transform":"lowercase"},
                         {"source":"address.locality","target":"city"},
                         {"target":"source","value":"external"}]}'
```

Résultat attendu :

```text
GET  /clients            -> 200 {"items":[...],"total":N,"offset":0,"limit":5}
POST /clients            -> 201 + en-tête Location: /clients/demo-app
                            + client_secret et registration_access_token
GET  /clients/demo-app   -> 200 (sans client_secret ni registration_access_token)
```

Le client `demo-app` est utilisable **immédiatement** (par exemple dans un
flow authorization code + PKCE) : aucune redémarrage n'est nécessaire.

## 2. Scénario automatique

```sh
uv run python samples/clients-admin-client/smoke_test.py
```

Le test démarre le serveur et vérifie les 10 étapes :

```text
  [1/10] jeton admin obtenu (scope=admin)
  [2/10] GET /clients sans jeton -> 401 (WWW-Authenticate: Bearer)
  [3/10] GET /clients avec jeton -> 200 (total=1, offset=0, limit=50)
  [4/10] POST /clients (public sample-public-app) -> 201 + Location, sans secret
  [5/10] POST /clients (confidentiel sample-confidential-app) -> 201 avec client_secret + registration_access_token (émis une fois)
  [6/10] doublon -> 409 ; GET /clients/{id} -> 200 sans secret
  [7/10] PUT /clients/{id} -> 200 (secret renvoyé seulement si fourni)
  [8/10] client créé utilisable sans redémarrage : client_credentials -> 200
  [9/10] authorization code + PKCE avec le client créé -> id_token
  [10/10] DELETE -> 204, relecture -> 404, jeton du client supprimé refusé (400)
=== SCÉNARIO OK en ...s ===
```

## 3. Ce qu'il faut retenir

- **Même validation que le DCR** (RFC 7591) : `redirect_uris`, scopes,
  `web_origins`, PKCE, grants étendus (`dcr_allow_full_grants`) — un client
  créé par l'opérateur obéit aux mêmes contraintes qu'un client
  auto-enregistré.
- **Secret émis une fois** : `client_secret` et `registration_access_token`
  ne sont renvoyés qu'à la création (ou à une rotation explicite du secret) ;
  le serveur ne conserve que le hachage.
- **Erreurs** : `404 invalid_client` pour un identifiant inconnu,
  `409 invalid_client` pour un identifiant déjà pris,
  `400 invalid_client_metadata` pour des métadonnées invalides.
- **Mapping de claims (#425)** : `claim_mappings` projette le profil vers
  la délivrance (`id_token`, `/userinfo`) pour ce seul client — renommage,
  sous-champs pointés, constantes et transformations `lowercase`/`uppercase`/
  `trim`. Sans règle, la délivrance est inchangée.
- **Seed non écrasant** : `clients_seed` est *insert-if-absent* — un client
  créé ou modifié via l'API (ou le DCR) n'est jamais réécrit au
  redémarrage.
- **Suppression définitive** : `DELETE /clients/{client_id}` retire le client
  du store ; ses codes d'autorisation et refresh tokens émis deviennent
  invalides à leur prochaine présentation.
- **Protection** : toutes ces routes exigent un JWT portant le claim
  administrateur (`admin_required_claim`, défaut `scope=admin`), comme les
  autres CRUD — voir
  [admin-api-client](../admin-api-client/README.md) pour la séparation
  administration/protocole.

## Références

- Routes et seed : [docs/configuration.md](../../docs/configuration.md)
  (`PURIDENTITYSERVER_CLIENTS_SEED`, section administration).
- Dynamic Client Registration : RFC 7591 (création) et RFC 7592 (gestion).
- Issue : [#384](https://github.com/aguacongas/puridentityserver/issues/384).
