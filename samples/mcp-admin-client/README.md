# Sample — Serveur MCP d'administration

Ce sample montre comment **administrer PurIdentityServer depuis un agent
(OpenCode, Claude, tout client MCP)** grâce au serveur MCP
`puridentitymcp` (issue #387) : 37 outils en miroir des routes
d'administration, parlé sur le transport `stdio` (agent local) ou
`streamable-http` (port dédié, bearer exigé).

Le MCP ne fait qu'une chose : traduire chaque commande en appel HTTP sur
l'API d'administration existante, avec le jeton Bearer claim admin que
vous lui confiez. **Aucune logique métier n'est dupliquée** — validations,
`409` doublons et `404` restent côté serveur.

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique de bout en bout sur un serveur dédié
  (port 8141) :
  1. obtention d'un jeton admin (`client_credentials`, scope `admin`) ;
  2. démarrage du MCP en transport **stdio** : handshake `initialize`,
     **37 outils** exposés ;
  3. `create_client` -> `201` (le `client_secret` n'est émis qu'à cette
     étape), puis `get_client` -> `200` ;
  4. `list_users` -> `200` puis `reset_user_mfa` sur un compte réel -> `204` ;
  5. transport **streamable-http** (port 8142) : sans bearer de transport ->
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

Dans un second terminal, obtenez le jeton admin à confier au MCP :

```sh
# le client sample-admin-client porte le scope admin (config.toml du dépôt)
curl -s -X POST http://127.0.0.1:8000/token \
  -d grant_type=client_credentials \
  -d client_id=sample-admin-client \
  -d client_secret=admin-demo-secret \
  -d scope=admin | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])"
```

Copiez la valeur du jeton, puis lancez le serveur MCP en définissant les
deux variables obligatoires (**fail-fast** : sans elles, il refuse de
démarrer et nomme la variable manquante) :

```sh
# PowerShell
$env:PURIDENTITYSERVER_MCP_API_URL = "http://127.0.0.1:8000"
$env:PURIDENTITYSERVER_MCP_ADMIN_TOKEN = "<jeton obtenu ci-dessus>"
uv run python -m puridentitymcp
```

```sh
# bash / git-bash
export PURIDENTITYSERVER_MCP_API_URL="http://127.0.0.1:8000"
export PURIDENTITYSERVER_MCP_ADMIN_TOKEN="<jeton obtenu ci-dessus>"
uv run python -m puridentitymcp
```

Le serveur reste en écoute sur stdin/stdout (le transport stdio du protocole
MCP) : c'est un client MCP qui le pilote, pas un navigateur. Passez à
l'étape 2 pour le brancher à un agent, ou vérifiez-le avec le smoke test
(étape 3).

## 2. Brancher l'agent OpenCode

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
          "PURIDENTITYSERVER_MCP_ADMIN_TOKEN": "{env:PURIDENTITYSERVER_MCP_ADMIN_TOKEN}"
        }
      }
    }
  }
}
```

Points d'attention :

- `{env:...}` réalise la substitution depuis l'environnement : **ne placez
  jamais le jeton en clair dans le fichier de config** ;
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

## 3. Smoke test (preuve de bout en bout)

```sh
uv run python samples/mcp-admin-client/smoke_test.py
```

Résultat attendu (≈ 8 s) :

```text
  [1/5] jeton admin obtenu (… caractères)
  [2/5] transport stdio : handshake OK, 37 outils exposés
  [3/5] create_client -> 201 (secret émis : True)
  [4/5] get_client -> 200, list_users -> 200, reset_user_mfa -> 204
  [5/5] transport HTTP : sans bearer -> 401, avec bearer -> 37 outils ; delete_client -> 204

=== SCÉNARIO OK en 8.0s ===
```

## Rotation du jeton admin

Le jeton confié au MCP est un access token `client_credentials` : il expire
(horodaté `exp`). Quand il expire, chaque appel outil restitue `401` — le
message de l'agent le signale sans ambiguïté.

1. émettez un nouveau jeton (étape 1) ;
2. remplacez `PURIDENTITYSERVER_MCP_ADMIN_TOKEN` (variable d'environnement
   ou config OpenCode) ;
3. `/reload` dans OpenCode (le MCP local redémarre avec la nouvelle valeur).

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
