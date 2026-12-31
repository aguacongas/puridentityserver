# Serveur MCP d'administration (issue #387)

`puridentitymcp` est un **serveur [MCP](https://modelcontextprotocol.io/)**
(Model Context Protocol) qui expose l'API d'administration de
PurIdentityServer à un agent conversationnel : l'agent (OpenCode, Claude,
tout client MCP) appelle des outils en langage naturel, le MCP les traduit
en appels HTTP sur les routes d'administration existantes.

```text
agent (OpenCode, …)                 serveur MCP puridentitymcp           API d'administration
┌────────────────────┐   stdio/HTTP  ┌──────────────────────────┐  HTTP + Bearer  ┌─────────────────────┐
│ list_clients       │──────────────▶│ AdminTools (37 outils)   │────────────────▶│ GET /clients        │
│ create_client      │  tools/call   │   └─ AdminApiClient      │  jeton admin    │ POST /clients       │
│ reset_user_mfa     │◀──────────────│      (httpx, statut +    │◀────────────────│ …                   │
└────────────────────┘  {status,body}│      corps restitués)    │  {200,201,409…} └─────────────────────┘
                                     └──────────────────────────┘
```

**Le MCP ne contient aucune logique métier** : chaque outil fait un appel et
restitue le **statut HTTP et le corps tels quels**. Un `401` signale un jeton
invalide, un `409` un doublon, un `404` une ressource absente, un `422` un
corps invalide — l'agent distingue ces cas sans interprétation ambiguë, et
les règles (validation, pagination, rotation de secret) restent centralisées
côté API.

## Réglages

Tous passent par `Settings` (env vars `PURIDENTITYSERVER_*`, aucun n'est en
durable dans le code) :

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `PURIDENTITYSERVER_MCP_TRANSPORT` | `stdio` | `stdio` (agent local) ou `streamable-http` (port dédié) |
| `PURIDENTITYSERVER_MCP_API_URL` | *(vide, **obligatoire**)* | URL de base de l'API d'administration à appeler |
| `PURIDENTITYSERVER_MCP_ADMIN_TOKEN` | *(vide, **obligatoire** en mode statique)* | Jeton Bearer claim admin transmis sur **chaque** appel d'outil ; **optionnel** en mode credentials (jeton initial réutilisé s'il est encore frais) |
| `PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID` | *(vide)* | Identifiant du client admin (grant `client_credentials`) — **pair** de `..._CLIENT_SECRET` |
| `PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET` | *(vide)* | Secret du client admin (grant `client_credentials`) — **pair** de `..._CLIENT_ID` |
| `PURIDENTITYSERVER_MCP_ADMIN_USER_CLIENT_ID` | *(vide)* | Identifiant du client public enregistré (grant `authorization_code` + PKCE) — **pair** de `..._USER_REDIRECT_URI` |
| `PURIDENTITYSERVER_MCP_ADMIN_USER_REDIRECT_URI` | *(vide)* | URI loopback de redirection du client (ex. `http://127.0.0.1:8766/callback`) — **pair** de `..._USER_CLIENT_ID` |
| `PURIDENTITYSERVER_MCP_ADMIN_USER_TOKEN_FILE` | `~/.puridentitymcp/tokens.json` | Fichier de persistance JSON du jeton utilisateur (access + refresh) |
| `PURIDENTITYSERVER_MCP_ADMIN_USER_CALLBACK_TIMEOUT_SECONDS` | `600` | Délai d'attente du callback de redirection (s) |
| `PURIDENTITYSERVER_MCP_TOKEN_REFRESH_SKEW_SECONDS` | `60` | Marge (secondes) avant l'expiration à laquelle le jeton est renouvelé proactivement |
| `PURIDENTITYSERVER_MCP_HTTP_HOST` | `127.0.0.1` | Adresse de liaison du transport HTTP (loopback par défaut) |
| `PURIDENTITYSERVER_MCP_HTTP_PORT` | `8765` | Port du transport HTTP |
| `PURIDENTITYSERVER_MCP_HTTP_TOKEN` | *(vide, **obligatoire en HTTP**)* | Bearer exigé sur l'endpoint `/mcp` lui-même |

**Trois modes de jeton** :

- **credentials** (`mcp_admin_client_id` + `mcp_admin_client_secret`) : le MCP
  obtient lui-même son jeton (`POST /token`, grant `client_credentials`) et le
  **renouvelle proactivement** avant expiration — aucun jeton figé, aucune
  intervention de l'opérateur ; `mcp_admin_token` devient optionnel (jeton
  initial réutilisé s'il est encore frais) ;
- **utilisateur** (`mcp_admin_user_client_id` + `mcp_admin_user_redirect_uri`) :
  le MCP obtient lui-même son jeton via le grant `authorization_code` + PKCE —
  l'utilisateur se connecte dans son navigateur avec un compte admin
  (scope `admin` + rôle `admin` du profil, issue #345). Le jeton est persisté
  (access + refresh) et renouvelé proactivement via le grant `refresh_token` ;
  aucun jeton ni secret n'est fourni en clair ;
- **statique** (sans credentials ni utilisateur) : `mcp_admin_token` est
  **obligatoire** et figé — comportement d'origine, `401` à l'expiration.

**Fail-fast** : sans `mcp_api_url`, sans mode de jeton (aucun pair de
credentials, aucun pair utilisateur, aucun jeton statique), ou sans
`mcp_http_token` en transport HTTP, le serveur refuse de démarrer et nomme la
variable manquante. La paire credentials (ou utilisateur) doit être fournie
complète ; credentials et utilisateur sont exclusifs ; le jeton statique est
interdit en mode utilisateur. Il n'existe pas de MCP « à moitié configuré »
qui rejetterait chaque appel a posteriori.

## Les deux transports

### `stdio` (défaut)

Le processus agent pilote le MCP par ses pipes : **aucune surface réseau
n'est ouverte**. C'est la configuration recommandée pour un agent local.

### `streamable-http`

Le MCP écoute sur `mcp_http_host:mcp_http_port` (endpoint `/mcp`) :

- **deux secrets distincts** : `mcp_http_token` protège le transport (le
  handshake et la liste des outils), le jeton admin porte les appels
  d'outils. Une rotation de l'un ne casse pas l'autre ;
- comparaison du bearer en **temps constant** ;
- protection DNS rebinding du SDK (hôtes/origines loopback autorisés) ;
- **TLS délégué au reverse proxy** (pattern nginx mTLS du dépôt) : n'exposez
  jamais ce port tel quel à l'extérieur.

Le transport HTTP distant (SSE) n'est pas livré : à trancher dans une issue
dédiée si un besoin de déploiement distant se manifeste.

## Les 37 outils

Miroir 1:1 des routes montées par `puridentityadmin` :

| Groupe | Outils | Routes |
| --- | --- | --- |
| IdentityResources | `list/create/get/update/delete_identity_resource` | `/identity-resources` |
| ApiResources | `list/create/get/update/delete_api_resource` | `/api-resources` |
| Langues | `list/create/get/update/delete_language` | `/languages` (multipart : le `.po` est fourni **en ligne**) |
| Clients | `list/create/get/update/delete_client` | `/clients` (liste paginée `offset`/`limit`) |
| Comptes | `list/get/update/delete_user`, `reset_user_password`, `reset_user_mfa`, `list/delete_user_consents` | `/users` |
| Providers d'identité | `list/create/get/update/delete_identity_provider` | `/identity-providers` |
| Migration OpenID 2.0 | `list_openid20_identifiers`, `create_openid20_identifier` | `/openid20-identifiers` (404 si feature désactivée) |
| Clés de signature | `rotate_signing_keys` | `POST /signing-keys/rotate` |
| Shared Signals | `trigger_ssf_event` | `POST /admin/ssf/events` (404 si `ssf_enabled` faux) |

Les outils **destructeurs sont nommés explicitement** (`delete_client`,
`delete_user`, `reset_user_mfa`, `delete_user_consents`,
`rotate_signing_keys`) : restreignez-les avec les permissions de votre agent
si votre usage est en lecture seule.

Les routes **conditionnelles** (migration OpenID 2.0, SSF) peuvent être
absentes : leur outil restitue le `404` du serveur, ce n'est pas une panne
du MCP.

## Brancher un agent

Le pas-à-pas complet (config OpenCode V2 stdio et HTTP,
renouvellement proactif) se trouve dans
[samples/mcp-admin-client/README.md](../samples/mcp-admin-client/README.md) :

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "puridentity-admin": {
        "type": "local",
        "command": ["uv", "run", "--directory", "/chemin/du/depot", "python", "-m", "puridentitymcp"],
        "environment": {
          "PURIDENTITYSERVER_MCP_API_URL": "http://127.0.0.1:8000",
          "PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID": "{env:PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID}",
          "PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET": "{env:PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET}"
        }
      }
    }
  }
}
```

Le mode statique (sans credentials ni utilisateur) n'exige que
`PURIDENTITYSERVER_MCP_ADMIN_TOKEN`. Le mode utilisateur (grant
`authorization_code` + PKCE, issue #436) demande au contraire un client
public enregistré et un redirect loopback — voir la section « Rotation »
ci-dessous pour le détail.

## Rotation du jeton admin (renouvellement proactif)

En mode credentials, `mcp_admin_token` n'est plus figé : le MCP obtient lui-même
un jeton `client_credentials` (scope `admin`) via `POST /token` et le
**renouvelle proactivement** à l'approche de l'expiration (marge
`mcp_token_refresh_skew_seconds`, 60 s par défaut). Le claim `exp` du jeton est
décodé (non vérifié — scheduling uniquement) pour ordonnancer le renouvellement ;
en l'absence de claim `exp`, l'`expires_in` de la réponse est utilisé comme
repli. Chaque appel d'outil garantit un jeton frais : aucun `401` lié à
l'expiration, aucun `/reload` requis pour ça.

Le renouvellement est paresseux (à l'appel d'outil qui en a besoin), protégé
par un verrou asynchrone (pas de renouvellement concurrent), et retenté espacé
sur 5xx/réseau (6 tentatives × 10 s, cold start Render). Un 4xx est remonté
immédiatement (identification rejetée — vérifiez client id/secret). En cas de
`401` persistant après rafraîchissement forcé, le `401` est restitué tel quel.

### Mode utilisateur (grant `authorization_code` + PKCE)

En mode utilisateur, le MCP obtient le jeton admin via le grant
`authorization_code` + PKCE :

1. l'utilisateur se connecte **une fois** dans son navigateur (compte admin —
   scope `admin` + rôle `admin` du profil, issue #345) ; le flow passe par le
   redirect loopback (`mcp_admin_user_redirect_uri`), où le MCP écoute le
   callback sur le loopback (anti-CSRF : `state` aléatoire vérifié, PKCE :
   `code_challenge`/`code_verifier`) ;
2. le jeton (access + refresh) est **persisté** dans
   `mcp_admin_user_token_file` (mode 600) et **réutilisé** tant qu'il est frais
   (marge `mcp_token_refresh_skew_seconds`) ;
3. à l'approche de l'expiration, le MCP renouvelle via le grant
   `refresh_token` (scope `offline_access`, émission du refresh token) —
   **sans repasser par le navigateur** ;
4. si le refresh est rejeté (4xx), le MCP retombe sur le flow navigateur complet.

Le fichier de persistance porte le jeton — jamais le secret ni le
`code_verifier`. Le jeton est lié à l'URL de l'OP et au client : un fichier
invalidé (OP différent, client différent) est ignoré. Aucun jeton ni secret
n'est journalisé (log = `exp` formaté).

En mode statique (jeton fourni), le comportement est inchangé : jeton figé,
`401` à l'expiration, rotation manuelle (émettre un nouveau jeton, remplacer
`PURIDENTITYSERVER_MCP_ADMIN_TOKEN`, `/reload`).

Le jeton de transport `mcp_http_token` est statique et ne suit pas cette
rotation.

## Garanties de sécurité

- **aucun secret journalisé** : le MCP trace `tool`, méthode, chemin et
  statut HTTP seulement ;
- le MCP est un **simple client** de l'API : il ne dispose que des droits du
  jeton confié (claim `admin` + rôle `admin` exigés par l'API elle-même) ;
- pas de logique de contournement : le MCP ne parle qu'aux routes
  d'administration, jamais au protocole OIDC.

## Échantillon et tests

- **Sample DoD** : [samples/mcp-admin-client](../samples/mcp-admin-client/README.md)
  — démo pas-à-pas + `smoke_test.py` (stdio complet et transport HTTP) ;
- tests dédiés : `tests/test_mcp_server.py` (registre des 37 outils,
  mapping outil ↔ route via enregistreur HTTP, fail-fast, bearer de
  transport, absence du jeton dans les journaux),
  `tests/test_mcp_refresh.py` (décodage de `exp`, renouvellement proactif,
  retries 5xx/réseau, échec net sur 4xx, retry unique sur 401, mode
  credentials accepté/refusé) et `tests/test_mcp_user_auth.py` (persistance
  du jeton, refresh proactif, repli flow navigateur, retries 5xx/réseau,
  échec net sur 4xx, fail-fast du mode utilisateur).
