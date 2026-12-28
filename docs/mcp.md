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
| `PURIDENTITYSERVER_MCP_ADMIN_TOKEN` | *(vide, **obligatoire**)* | Jeton Bearer claim admin transmis sur **chaque** appel d'outil |
| `PURIDENTITYSERVER_MCP_HTTP_HOST` | `127.0.0.1` | Adresse de liaison du transport HTTP (loopback par défaut) |
| `PURIDENTITYSERVER_MCP_HTTP_PORT` | `8765` | Port du transport HTTP |
| `PURIDENTITYSERVER_MCP_HTTP_TOKEN` | *(vide, **obligatoire en HTTP**)* | Bearer exigé sur l'endpoint `/mcp` lui-même |

**Fail-fast** : sans `mcp_api_url` ni `mcp_admin_token` (ni sans
`mcp_http_token` en transport HTTP), le serveur refuse de démarrer et nomme
la variable manquante — il n'existe pas de MCP « à moitié configuré » qui
rejetterait chaque appel a posteriori.

## Les deux transports

### `stdio` (défaut)

Le processus agent pilote le MCP par ses pipes : **aucune surface réseau
n'est ouverte**. C'est la configuration recommandée pour un agent local.

### `streamable-http`

Le MCP écoute sur `mcp_http_host:mcp_http_port` (endpoint `/mcp`) :

- **deux secrets distincts** : `mcp_http_token` protège le transport (le
  handshake et la liste des outils), `mcp_admin_token` porte les appels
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

Le pas-à-pas complet (obtention du jeton, config OpenCode V2 stdio et HTTP,
rotation) se trouve dans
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
          "PURIDENTITYSERVER_MCP_ADMIN_TOKEN": "{env:PURIDENTITYSERVER_MCP_ADMIN_TOKEN}"
        }
      }
    }
  }
}
```

## Rotation du jeton admin

`mcp_admin_token` est un access token `client_credentials` (scope `admin`)
émis par l'OP : il expire. À l'expiration, chaque outil restitue `401` —
l'agent le voit immédiatement. La rotation est donc :

1. émettre un nouveau jeton (`client_credentials`, scope `admin`) ;
2. remplacer `PURIDENTITYSERVER_MCP_ADMIN_TOKEN` ;
3. recharger la config de l'agent (`/reload` dans OpenCode).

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
  transport, absence du jeton dans les journaux).
