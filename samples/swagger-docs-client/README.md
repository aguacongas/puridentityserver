# Sample — authentification OIDC dans Swagger UI (bouton Authorize)

Ce sample montre l'**authentification OIDC de Swagger UI** : le bouton
**Authorize** de `/docs` déclenche un vrai flow *authorization code + PKCE*
contre PurIdentityServer, puis les CRUD d'administration s'appellent avec le
jeton obtenu (claim `scope=admin` exigé par les CRUD **et** rôle `admin` du
compte connecté — un compte sans ce rôle reçoit un `403`, issue #345).

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- **Démo navigateur** : le serveur par défaut expose `/docs` avec le bouton
  Authorize déjà configuré (client public `sample-swagger-client`, PKCE —
  voir `config.toml`).
- `smoke_test.py` : scénario automatique qui rejoue à la main le flow du
  bouton : schéma dans `openapi.json` → page `/docs` → page de retour OAuth2 →
  `POST /login` → `/authorize` (PKCE S256) → `/token` → CRUD 401 puis 200
  pour `alice` (rôle `admin`), **403** pour `bob` (rôle `member`).

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Démo manuelle (navigateur)

Depuis la **racine du dépôt**, lancez le serveur par défaut (port 8000) :

```sh
uv run python -m puridentityserver
```

1. connectez-vous d'abord à <http://127.0.0.1:8000/login> avec
   `alice@example.com` / `password` (comptes de démo de `config.toml`,
   `alice` porte le rôle `admin`) ;
2. ouvrez <http://127.0.0.1:8000/docs> : le bouton **Authorize** apparaît en
   haut à droite — les CRUD portent le schéma OAuth2 `oidc` (vérifiable dans
   `GET /openapi.json` → `components.securitySchemes.oidc`) ;
3. cliquez **Authorize** : la fenêtre pré-remplit
   `Client ID = sample-swagger-client` avec les scopes `openid` et `admin` —
   validez (**Authorize**) ;
4. le navigateur passe par `/docs/oauth2-redirect` puis revient sur `/docs` :
   le jeton est mémorisé (séries de points en haut de la fenêtre) ;
5. dépliez `GET /identity-resources` → **Try it out** → **Execute** :

```text
GET /identity-resources sans jeton -> HTTP 401
GET /identity-resources avec le jeton OIDC -> HTTP 200
```

(« Logout » en haut de `/docs` efface le jeton mémorisé pour revoir le 401.)

### Variante `bob` : le scope ne suffit pas (issue #345)

Dans une fenêtre de navigation **privée**, connectez-vous à `/login` avec
`bob@example.com` / `password` (rôle `member`), puis refaites le flow
**Authorize** → **Execute** :

```text
GET /identity-resources avec le jeton OIDC -> HTTP 403 (error=insufficient_scope)
```

Le client porte bien le scope `admin`, mais le jeton est émis à un compte
sans le rôle `admin` : les CRUD refusent. Un jeton machine
(`client_credentials`, ex. [admin-api-client](../admin-api-client/README.md))
n'a pas de rôle et reste admis sur le seul claim.

### Sans exigence de session

Par défaut `require_login = false` : `/authorize` ne redirige pas vers
`/login` et le flow émet un jeton **sans sujet** — les CRUD répondent donc
`403` (aucun profil à comparer). Pour forcer la page de connexion au sein du
flow :

```sh
PURIDENTITYSERVER_REQUIRE_LOGIN=true uv run python -m puridentityserver
```

La page `/login` s'affiche alors pendant le flow : connectez-vous avec
`alice@example.com` / `password`.

### Désactiver la fonctionnalité

```sh
PURIDENTITYSERVER_SWAGGER_UI_OAUTH2_ENABLED=false uv run python -m puridentityserver
```

Le schéma OAuth2 n'est plus déclaré : aucun bouton Authorize OIDC.

## 2. Scénario automatique

```sh
uv run python samples/swagger-docs-client/smoke_test.py
```

Le test démarre un serveur dédié (port 8109, configuration générée) et
vérifie :

```text
  [1/8] /openapi.json : schéma oauth2 « oidc » déclaré sur les CRUD
  [2/8] /docs : initOAuth(clientId=sample-swagger-client) + oauth2RedirectUrl
  [3/8] /docs/oauth2-redirect : page de retour OAuth2 servie (200)
  [4/8] /login : session ouverte pour alice (rôle admin)
  [5/8] /authorize : 302 vers /docs/oauth2-redirect avec code + state
  [6/8] /token : authorization_code + PKCE échangé contre l'access token
  [7/8] /api-resources : 401 sans jeton puis 200 avec alice (['management'])
  [8/8] /api-resources : 403 pour bob (rôle member) malgré scope=admin
=== SCÉNARIO OK en ...s ===
```

## 3. Configuration équivalente

Extrait de la configuration de démonstration (`config.toml`) :

```toml
[settings]
swagger_ui_oauth2_enabled = true
swagger_ui_oauth2_redirect_url = "/docs/oauth2-redirect"
swagger_ui_init_oauth = { clientId = "sample-swagger-client", scopes = ["openid", "admin"], usePkceWithAuthorizationCodeGrant = true }
require_login = true            # le flow exige une session (jeton à un sujet)

[[settings.clients_seed]]
client_id = "sample-swagger-client"
redirect_uris = ["http://127.0.0.1:8000/docs/oauth2-redirect"]
scopes = "openid admin"
client_type = "public"

[settings.users_seed.alice]
roles = ["admin", "member"]

[settings.users_seed.bob]
roles = ["member"]
```

Quatre points importants :

- l'**ApiResource `management`** (scope `admin`) doit être déclarée : c'est
  elle qui rend le scope `admin` émissible, donc présent dans le claim
  `scope` exigé par les CRUD (`admin_required_claim_values`) ;
- le client est **public** : le PKCE est obligatoire côté serveur, d'où
  `usePkceWithAuthorizationCodeGrant = true` côté Swagger ;
- `swagger_ui_oauth2_redirect_url` doit figurer dans les `redirect_uris` du
  client (le navigateur l'utilise comme `window.location.origin` + chemin) ;
- le **rôle `admin` du compte** (`users_seed`) est exigé en plus du claim
  pour un jeton émis à un utilisateur (issue #345) : `alice` passe, `bob` et
  un sujet sans profil reçoivent `403`.

## Références

- `swagger_ui_oauth2_enabled`, `swagger_ui_oauth2_redirect_url`,
  `swagger_ui_init_oauth`, `docs_enabled` :
  [docs/configuration.md](../../docs/configuration.md).
- Protection des CRUD : `admin_required_claim` / `admin_required_claim_values`
  et rôle utilisateur `admin` (issue #345), échantillon
  [admin-api-client](../admin-api-client/README.md).
