# Sample — Serveur MCP d'administration

Ce sample montre comment **administrer PurIdentityServer depuis un agent
(OpenCode, Claude, tout client MCP)** grâce au serveur MCP
`puridentitymcp` (issue #387) : 37 outils en miroir des routes
d'administration, parlé sur le transport `stdio` (agent local) ou
`streamable-http` (port dédié, bearer exigé).

Le MCP ne fait qu'une chose : traduire chaque commande en appel HTTP sur
l'API d'administration existante, avec le jeton Bearer claim admin qu'il
obtient lui-même. **Aucune logique métier n'est dupliquée** — validations,
`409` doublons et `404` restent côté serveur.

Trois modes de jeton admin :

- **credentials** (`client_credentials`) : le MCP obtient lui-même son jeton
  et le renouvelle proactivement (issue #434) ;
- **utilisateur** (`authorization_code` + PKCE) : le MCP obtient le jeton via
  le compte admin de l'utilisateur, qui se connecte dans son navigateur
  (issue #436) — voir la section « Mode utilisateur » ;
- **statique** : jeton figé fourni par l'opérateur (comportement d'origine).

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique de bout en bout sur un serveur dédié
  (port 8141) :
  1. démarrage du MCP en transport **stdio** : handshake `initialize`,
     **37 outils** exposés ; le MCP obtient lui-même son jeton admin
     (`client_credentials`) et le renouvelle proactivement avant expiration
     (issue #434) ;
  2. `create_client` -> `201` (le `client_secret` n'est émis qu'à cette
     étape), puis `get_client` -> `200` ;
  3. `list_users` -> `200` puis `reset_user_mfa` sur un compte réel -> `204` ;
  4. transport **streamable-http** (port 8142) : sans bearer de transport ->
     `401`, avec le bearer -> handshake et les 37 outils ; `delete_client`
     -> `204` (nettoyage).

## Prérequis

- Python 3.11+ et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev --extra sql` (à la racine du dépôt).

## 1. Démo manuelle — transport stdio

Depuis la **racine du dépôt**, lancez le serveur par défaut (port 8000) :

```sh
uv run python -m puridentityserver
```

Le MCP gère lui-même son jeton admin : il suffit de lui confier le
**client admin** (id + secret, `client_credentials`) — plus besoin de copier
un jeton. Le client `sample-admin-client` porte le scope `admin`
(`config.toml` du dépôt) :

```sh
# PowerShell
$env:PURIDENTITYSERVER_MCP_API_URL = "http://127.0.0.1:8000"
$env:PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID = "sample-admin-client"
$env:PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET = "admin-demo-secret"
uv run python -m puridentitymcp
```

```sh
# bash / git-bash
export PURIDENTITYSERVER_MCP_API_URL="http://127.0.0.1:8000"
export PURIDENTITYSERVER_MCP_ADMIN_CLIENT_ID="sample-admin-client"
export PURIDENTITYSERVER_MCP_ADMIN_CLIENT_SECRET="admin-demo-secret"
uv run python -m puridentitymcp
```

Le MCP obtient lui-même son jeton (`POST /token`) et le renouvelle
proactivement avant expiration — aucune variable `PURIDENTITYSERVER_MCP_ADMIN_TOKEN`
n'est nécessaire (elle reste disponible en mode statique, voir la section
« Rotation »).

**Mode statique** (jeton figé, sans renouvellement) : fournissez
`PURIDENTITYSERVER_MCP_ADMIN_TOKEN` à la place des credentials :

```sh
# PowerShell
$env:PURIDENTITYSERVER_MCP_ADMIN_TOKEN = "<jeton client_credentials, scope admin>"
uv run python -m puridentitymcp
```

Dans tous les cas, **fail-fast** : sans `mcp_api_url`, sans jeton statique
(mode statique) ou sans `mcp_http_token` en transport HTTP, le serveur
refuse de démarrer et nomme la variable manquante.

Le serveur reste en écoute sur stdin/stdout (le transport stdio du protocole
MCP) : c'est un client MCP qui le pilote, pas un navigateur. Passez à
l'étape 2 pour le brancher à un agent, ou vérifiez-le avec le smoke test
(étape 3).

## 2. Mode utilisateur — grant authorization_code + PKCE

Pour administrer l'instance avec **le compte d'un utilisateur admin** (au
lieu d'un client machine), configurez le MCP en mode utilisateur :

```sh
# PowerShell
$env:PURIDENTITYSERVER_MCP_API_URL = "http://127.0.0.1:8000"
$env:PURIDENTITYSERVER_MCP_ADMIN_USER_CLIENT_ID = "mcp-admin-user"
$env:PURIDENTITYSERVER_MCP_ADMIN_USER_REDIRECT_URI = "http://127.0.0.1:8766/callback"
uv run python -m puridentitymcp
```

**Prérequis** — enregistrez un client public côté OP (`config.toml` ou
`/register`) :

```toml
[[clients]]
client_id = "mcp-admin-user"
client_type = "public"
grant_types = ["authorization_code", "refresh_token"]
redirect_uris = ["http://127.0.0.1:8766/callback"]
scope = ["admin", "offline_access"]
```

Le scope `admin` porte le claim admin exigé par l'API ; le rôle `admin` du
profil de l'utilisateur est exigé en plus (issue #345) — un compte sans rôle
admin sera rejeté par l'API elle-même.

**Premier appel** — le MCP ouvre votre navigateur sur la page de consentement
(scope `admin offline_access`, PKCE, anti-CSRF `state`) ; vous vous connectez
avec votre compte admin ; le MCP écoute le callback sur le loopback et échange
le code contre access + refresh tokens. Le jeton est **persisté** dans
`~/.puridentitymcp/tokens.json` (mode 600) et **réutilisé** tant qu'il est
frais (marge 60 s).

**Renouvellement** — à l'approche de l'expiration, le MCP renouvelle via le
grant `refresh_token` (aucun re-login). Si le refresh est rejeté, il retombe
sur le flow navigateur complet.

**En mode utilisateur**, `PURIDENTITYSERVER_MCP_ADMIN_TOKEN` est **interdit**
(le jeton est géré par le fichier de persistance), et la paire credentials
est **exclue** — choisissez l'un ou l'autre.

## 3. Brancher l'agent OpenCode

Ajoutez ce bloc à votre `opencode.json(c)` (projet ou
`~/.config/opencode/opencode.json(c)`) — config V2 :

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "puridentity-admin": {
        "type": "local",
        "command": [
          "uv", "run", "--directory", "C:/Projects/Perso/PurIdentityServer",
          "python", "-m", "puridentitymcp"
        ],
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

Points d'attention :

- `{env:...}` réalise la substitution depuis l'environnement : **ne placez
  jamais le secret ni le jeton en clair dans le fichier de config** ;
- `uv run --directory` pointe vers la racine du dépôt (dépendances du projet) ;
- OpenCode nomme les outils `<serveur>_<outil>` : `puridentity-admin_list_clients`,
  `puridentity-admin_create_client`, `puridentity-admin_reset_user_mfa`… ;
- recharger avec `/reload` (ou à l'enregistrement du fichier), puis
  `opencode mcp list` confirme `✓ puridentity-admin connected`.

L'agent dispose alors des 37 outils : listes et lectures
(`list_clients`, `get_user`, `list_user_consents`…), écritures
(`create_client`, `update_user`, `create_language`…), destructeurs nommés
explicitement (`delete_client`, `delete_user`, `reset_user_mfa`,
`delete_user_consents`), rotation des clés (`rotate_signing_keys`) et
événements Shared Signals (`trigger_ssf_event`).

### Variante transport HTTP (agent distant)

Le même serveur peut exposer un port dédié — loopback par défaut, à couvrir
d'un reverse proxy TLS en production :

```sh
$env:PURIDENTITYSERVER_MCP_TRANSPORT = "streamable-http"
$env:PURIDENTITYSERVER_MCP_HTTP_PORT = "8765"
$env:PURIDENTITYSERVER_MCP_HTTP_TOKEN = "<jeton de transport distinct>"
uv run python -m puridentitymcp
```

`PURIDENTITYSERVER_MCP_HTTP_TOKEN` est alors **aussi obligatoire** : c'est le
bearer exigé sur l'endpoint `/mcp` lui-même (le jeton admin, lui, ne porte
que les appels d'outils). Côté OpenCode :

```jsonc
{
  "mcp": {
    "servers": {
      "puridentity-admin": {
        "type": "remote",
        "url": "http://127.0.0.1:8765/mcp",
        "oauth": false,
        "headers": { "Authorization": "Bearer {env:PURIDENTITYSERVER_MCP_HTTP_TOKEN}" }
      }
    }
  }
}
```

## 4. Smoke test (preuve de bout en bout)

Le smoke test exerce le mode **credentials** (pas de flow navigateur — celui-ci nécessite un vrai navigateur) :

```sh
uv run python samples/mcp-admin-client/smoke_test.py
```

Résultat attendu (≈ 8 s) :

```text
  [1/5] MCP en mode credentials (jeton géré par le MCP)
  [2/5] transport stdio : handshake OK, 37 outils exposés
  [3/5] create_client -> 201 (secret émis : True)
  [4/5] get_client -> 200, list_users -> 200, reset_user_mfa -> 204
  [5/5] transport HTTP : sans bearer -> 401, avec bearer -> 37 outils ; delete_client -> 204

=== SCÉNARIO OK en 8.0s ===
```

## Rotation du jeton admin (renouvellement proactif)

En mode credentials, le jeton n'est **pas** figé : le MCP obtient lui-même un
jeton `client_credentials` (scope `admin`) via `POST /token` et le
**renouvelle proactivement** à l'approche de l'expiration (marge
`PURIDENTITYSERVER_MCP_TOKEN_REFRESH_SKEW_SECONDS`, 60 s par défaut). Le claim
`exp` du jeton est décodé (non vérifié — scheduling uniquement) pour ordonnancer
le renouvellement ; en l'absence de `exp`, l'`expires_in` de la réponse sert de
repli. Le renouvellement est paresseux (à l'appel d'outil qui en a besoin),
protégé par un verrou asynchrone, et retenté espacé sur 5xx/réseau (6 tentatives
× 10 s, cold start Render). Un `401` persistant après rafraîchissement forcé est
restitué tel quel.

**Mode utilisateur** : le jeton est persisté dans
`PURIDENTITYSERVER_MCP_ADMIN_USER_TOKEN_FILE` (défaut
`~/.puridentitymcp/tokens.json`) et renouvelé proactivement via
`refresh_token` — aucun re-login, aucune action de l'opérateur ; à la
première utilisation (ou après rejet du refresh), le MCP retombe sur le
flow navigateur complet.

**Mode statique** (jeton fourni via `PURIDENTITYSERVER_MCP_ADMIN_TOKEN`) :
comportement inchangé — jeton figé, `401` à l'expiration, rotation manuelle
(émettre un nouveau jeton, remplacer la variable, `/reload`).

Le jeton de transport HTTP (`PURIDENTITYSERVER_MCP_HTTP_TOKEN`) est statique
et distinct : il ne suit pas la rotation du jeton admin, et inversement.

## Notes de sécurité

- **Deux secrets distincts** : le jeton admin (porté par les appels d'outils)
  et le jeton de transport HTTP (bearer sur `/mcp`) ; ni l'un ni l'autre
  n'est journalisé (le MCP trace `tool, méthode, chemin, statut` seulement) ;
- le transport `stdio` n'ouvre **aucune** surface réseau : c'est le processus
  agent qui pilote le MCP par ses pipes ;
- le transport `streamable-http` lie `127.0.0.1` par défaut et rejette les
  hôtes/origines non autorisés (protection DNS rebinding du SDK) ; exposez-le
  à l'extérieur uniquement derrière un reverse proxy TLS ;
- les outils destructeurs sont nommés explicitement (`delete_*`, `reset_*`) :
  restreignez-les avec les permissions de votre agent si besoin.
