# Client démo : Authorization Code + PKCE

Application FastAPI de démonstration : une *relying party* qui se connecte à
un serveur PurIdentityServer via le flow **Authorization Code** (RFC 6749) avec
**PKCE** (RFC 7636).

Le client effectue :

1. une **redirection du navigateur** vers la page de login du serveur
   (`/login?next=<authorize>`), en ayant préparé un `code_challenge` S256
   (et un `state` + `nonce`) ;
2. l'**authentification sur le serveur** : l'utilisateur saisit ses
   identifiants sur la page de login PurIdentityServer et obtient un cookie de
   session ;
3. la **redirection vers `/authorize`** (émis avec le cookie de session) ;
   le serveur délivre le `code` d'autorisation au `sub` de l'utilisateur
   connecté, reçu sur `http://127.0.0.1:5173/callback` ;
4. l'**échange du code** au `/token` en présentant le `code_verifier` PKCE ;
5. la **vérification de l'`id_token`** : signature via les JWKS du serveur,
   `aud` = notre `client_id`, `iss` du discovery et `nonce` correspondant ;
6. l'**appel à `/userinfo`** avec l'access token Bearer (RFC 6750) et
   l'affichage des claims de l'utilisateur renvoyés par le serveur
   (filtrés selon les scopes `openid profile email` accordés au token) ;
7. la **déconnexion RP-Initiated Logout** (`/logout`, OIDC Core 1.0 §5) :
   redirection vers `end_session_endpoint` avec `id_token_hint`, l'URI de
   sortie enregistrée et un `state` ; le serveur efface le cookie de session
   puis renvoie le navigateur vers `/post-logout` (state rejoué) où la
   session locale du client est purgée.

Comptes de démonstration fournis par le serveur (créés automatiquement au
démarrage) :

- `alice@example.com` / `password` — rôle `admin`
- `bob@example.com` / `password` — rôle `user`

Les rôles sont portés par le claim `roles` du profil seed (scope `profile`)
et restitués dans la réponse de `/userinfo`.

## Lancement

Prérequis : `uv` et une version récente de Python.

1. Démarrer le serveur PurIdentityServer (depuis la racine du dépôt) :

   ```bash
   uv run python -m puridentityserver
   ```

   Le serveur enregistre par défaut le client de démo
   `sample-pkce-client` (URL de callback `http://127.0.0.1:5173/callback`),
   déclaré dans [`config.toml`](../../config.toml).

2. Démarrer le client de démonstration :

   ```bash
   uv sync --extra dev
   uv run python samples/pkce-client/app.py
   ```

3. Ouvrir <http://127.0.0.1:5173> et cliquer sur **Se connecter**.

## Smoke test

Un test de bout en bout lance le serveur + ce client, joue le flow complet
et vérifie chaque étape (**refus `invalid_request` d'un `/authorize` sans
`code_challenge`**, redirection, émission du code, échange, vérification
de l'`id_token`, rejet du rejeu) **puis le RP-Initiated Logout** (session du
serveur effacée, redirection vers `/post-logout`, `state` rejoué, session
locale purgée). Les sous-processus sont nettoyés à la fin, avec un garde-fou
temporel de 30 s.

```bash
uv run python samples/pkce-client/smoke_test.py
```

## Sécurité du login (issue #343)

Le serveur durcit l'authentification que ce parcours utilise :

- **Anti open-redirect** : le paramètre `next` du formulaire de login
  n'accepte que les chemins relatifs ou une URL absolue sur l'origine
  du serveur ; toute autre valeur (ex.
  `next=https://evil.example/phish`) est remplacée par `/` — le smoke
  test enchaîne sur le retour légitime vers `/authorize` ;
- **Verrouillage anti force-brute** : 5 échecs consécutifs pour une
  même clé (adresse + identifiant) verrouillent la connexion pendant
  5 minutes — la réponse différencie « identifiants invalides » de
  « trop de tentatives », et le verrou s'applique même avec les bons
  identifiants. Une connexion réussie remet le compteur à zéro ;
- **Cookie de session `Secure`** : le drapeau `Secure` du cookie est
  piloté par `cookie_secure` (défaut `true` ; ce sample et les autres
  samples locaux tournent en HTTP, `samples/smoke_common.py` force
  donc `cookie_secure = false`) ;
- **Politique de mots de passe** : `POST /auth/register` applique la
  même `PasswordPolicy` que le parcours `prompt=create`.

## PKCE exigé des clients publics (issue #349)

`sample-pkce-client` est un client **public** : l'OP exige son
`code_challenge` (RFC 7636 §4.4) sur tout code flow. C'est le défaut
strict, réglable globalement par `pkce_required_for_public_clients`
(défaut `true`) et par client avec la clé `pkce_required = false` du seed
(voir [`docs/configuration.md`](../../docs/configuration.md)).

**Exercice du refus** (aucune configuration requise) :

1. Démarrer le serveur depuis la racine du dépôt ;
2. ouvrir dans le navigateur une demande `response_type=code` **sans**
   `code_challenge` :

   ```text
   http://127.0.0.1:8000/authorize?client_id=sample-pkce-client&response_type=code&scope=openid&redirect_uri=http://127.0.0.1:5173/callback&state=demo
   ```

3. constater la redirection vers la callback enregistrée avec
   `error=invalid_request` et
   `error_description=code_challenge requis pour les clients publics
   (RFC 7636 §4.4)` : aucun code n'est émis. Le même refus vaut à
   l'échange — un code élu sans challenge (client `pkce_required = false`)
   repris sur un client exigeant le PKCE est rejeté `invalid_grant` sur
   `/token`.

Le smoke test (`smoke_test.py`) exerce le parcours conforme : ajouter un
`code_challenge` S256 (comme fait `app.py`) lève le refus.

## Configuration

Le client se configure de trois façons complémentaires (du plus prioritaire
au moins prioritaire) :

1. **Arguments** passés à `Settings(...)` dans le code ;
2. **Variables d'environnement** `OIDC_*` ;
3. **Fichier [`config.toml`](config.toml)** du sample (table `[settings]`),
   chargé automatiquement depuis le répertoire du script ;
4. **Défauts** déclarés dans le code.

Fichier surchargeable via `OIDC_SETTINGS_FILE=config.local.toml`.

| Clé (env `OIDC_*` si précisée) | Défaut                           | Rôle                           |
| ------------------------------ | -------------------------------- | ------------------------------ |
| `OIDC_ISSUER`                  | `http://127.0.0.1:8000`          | Emetteur (issuer) côté serveur |
| `OIDC_CLIENT_ID`               | `sample-pkce-client`             | Identifiant du client          |
| `OIDC_REDIRECT_URI`            | `http://127.0.0.1:5173/callback` | URI de callback enregistrée    |
| `OIDC_HOST` / `OIDC_PORT`      | `127.0.0.1` / `5173`             | Hôte / port d'écoute du client |

Le client lit le document de discovery `/.well-known/openid-configuration`
du serveur pour résoudre les endpoints (`authorization_endpoint`,
`token_endpoint`, `jwks_uri`, `issuer`).
