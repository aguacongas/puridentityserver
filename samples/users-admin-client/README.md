# Sample — Administration des comptes utilisateurs

Ce sample montre comment **lister, lire, modifier, réinitialiser le mot de
passe, révoquer la MFA et les consentements, désactiver et supprimer des
comptes utilisateurs** via les routes du serveur d'administration
(`GET/PUT/DELETE /users/{subject}`, `POST .../password`, `POST .../mfa/reset`,
`GET/DELETE .../consents` avec filtre `?client_id=`), sans jamais redémarrer
le serveur (issue #385).

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique de bout en bout sur un serveur dédié
  (port 8135) :
  1. obtention d'un jeton admin (`client_credentials`, scope `admin`) ;
  2. `GET /users` sans jeton -> `401` ;
  3. `GET /users` avec le jeton -> `200`, page paginée fusionnant **compte et
     profil** (email, statuts, rôles, état MFA), sans aucun secret de
     connexion ;
  4. `GET /users/{subject}` -> `200`, subject inconnu -> `404 unknown_user` ;
  5. `PUT /users/{subject}` -> `200` (email + rôles) ; email déjà pris ->
     `409 email_exists` ; champ inconnu -> `400 invalid_request` ;
  6. accord d'un **consentement réel** (login -> `/authorize` -> `/consent`)
     puis `GET .../consents` -> `200` avec l'entrée, y compris filtré par
     `?client_id=` (autre client -> liste vide) ;
  7. `DELETE .../consents` -> `204` (filtre sur un client sans accord ->
     idempotent), listing ensuite vide ;
  8. `POST .../password` -> `400 invalid_password` (mot de passe faible) puis
     `204` ; l'ancien mot de passe est refusé au login, le nouveau accepté ;
  9. `POST .../mfa/reset` -> `204` (idempotent) ;
  10. `PUT {"is_active": false}` -> `200` puis login **refusé** (les sessions
      sont révoquées à la désactivation) et `{"is_active": true}` restaure
      l'accès au login ;
  11. `DELETE /users/{subject}` -> `204`, relecture -> `404`, compte absent de
      la liste.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Démo manuelle (un seul serveur)

Depuis la **racine du dépôt**, lancez le serveur par défaut (port 8000) :

```sh
uv run python -m puridentityserver
```

Dans un second terminal, obtenez un jeton admin puis interrogez les comptes :

```sh
# jeton admin (le client sample-admin-client porte le scope admin)
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/token \
  -d grant_type=client_credentials \
  -d client_id=sample-admin-client \
  -d client_secret=admin-demo-secret \
  -d scope=admin | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# liste paginée des comptes (compte + profil + état MFA)
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/users?limit=5"

# relecture d'un compte (le subject est un UUID, repris de la liste)
SUBJECT=$(curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/users \
  | python -c "import sys,json;print(json.load(sys.stdin)['items'][0]['subject'])")
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/users/$SUBJECT"

# réinitialisation du mot de passe (fourni par l'opérateur)
curl -i -X POST "http://127.0.0.1:8000/users/$SUBJECT/password" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password":"MotDePasseChange789!"}'

# révocation des consentements accordés par l'utilisateur
curl -i -X DELETE "http://127.0.0.1:8000/users/$SUBJECT/consents" \
  -H "Authorization: Bearer $TOKEN"

# même chose, filtrée sur une seule application (idempotent si sans accord)
curl -i -X DELETE "http://127.0.0.1:8000/users/$SUBJECT/consents?client_id=mon-app" \
  -H "Authorization: Bearer $TOKEN"

# désactivation (révoque aussi les sessions : « login ni token »)
curl -i -X PUT "http://127.0.0.1:8000/users/$SUBJECT" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"is_active":false}'
```

Résultat attendu :

```text
GET    /users                 -> 200 {"items":[{subject,email,is_active,
                                              is_verified,roles,mfa_enabled,
                                              claims},...],
                                      "total":N,"offset":0,"limit":5}
GET    /users/{subject}       -> 200 (même format, un seul compte)
POST   /users/{subject}/password -> 204 (mot de passe appliqué, jamais renvoyé)
DELETE /users/{subject}/consents -> 204 (avec ou sans ?client_id=)
PUT    /users/{subject}       -> 200 (is_active=false, sessions révoquées)
```

## 2. Scénario automatique

```sh
uv run python samples/users-admin-client/smoke_test.py
```

Le test démarre le serveur et vérifie les 11 étapes :

```text
  [1/11] jeton admin obtenu (scope=admin)
  [2/11] GET /users sans jeton -> 401 (WWW-Authenticate: Bearer)
  [3/11] GET /users -> 200 (total=2, rôles du profil fusionnés, aucun secret)
  [4/11] GET /users/{subject} -> 200 ; subject inconnu -> 404
  [5/11] PUT -> 200 (email + rôles) ; email pris -> 409 ; champ inconnu -> 400
  [6/11] consentement accordé (login -> /authorize -> /consent), listé, filtré par client_id (autre client -> vide)
  [7/11] DELETE .../consents filtré -> 204 (inchangé) ; tout révoqué -> 204, listing vide
  [8/11] reset mot de passe -> 204 (politique appliquée) ; ancien refusé, nouveau accepté
  [9/11] POST .../mfa/reset -> 204 (idempotent)
  [10/11] PUT {'is_active': false} -> 200, login bloqué (« login ni token ») ; réactivation -> login restauré
  [11/11] DELETE -> 204, relecture -> 404, compte absent de la liste
=== SCÉNARIO OK en ...s ===
```

## 3. Ce qu'il faut retenir

- **Compte et profil fusionnés** : `GET /users` rapproche le compte de
  connexion (`email`, `is_active`, `is_verified`) du profil de claims
  (`roles`, et le mapping complet `claims` — dont `address` quand il est
  renseigné — en lecture seule) et de l'état MFA (`mfa_enabled`), trié par
  email, paginé (`limit` ≤ 100, `offset`) — jamais de mot de passe ni de
  hachage.
- **Deux façons de changer un mot de passe** : `PUT /users/{subject}` avec un
  champ `password`, ou `POST .../password` dédié ; dans les deux cas le mot de
  passe est fourni par l'opérateur, validé par la politique (longueur,
  classes, historique) et haché côté serveur — il n'est **jamais renvoyé**.
- **Désactivation plutôt que suppression** : `PUT {"is_active": false}`
  empêche la connexion (le login refuse les identifiants) **et révoque les
  sessions** : denylist du sujet pendant `access_token_ttl_seconds` (les
  access tokens déjà émis sont refusés à l'introspection et à la ressource)
  et purge des refresh tokens — « login ni token ». Le compte, son
  historique et ses consentements sont conservés ; `DELETE` supprime
  **définitivement** le compte avec cascade (profil, consentements, MFA,
  refresh tokens).
- **MFA** : `POST .../mfa/reset` révoque l'enrollment TOTP du compte
  (`204`, idempotent) ; sans la fonction MFA activée (`mfa_enabled`), la
  route répond `400 mfa_disabled`.
- **Consentements** : `GET .../consents` détaille les applications accordées
  (client, scopes, date), filtrables par `?client_id=` (liste vide si sans
  accord ou client inconnu) ; `DELETE .../consents` les révoque tous d'un
  coup, ou un seul avec `?client_id=` — l'équivalent de « oublier ce site »
  à distance.
- **Erreurs** : `404 unknown_user` (subject inconnu ou invalide),
  `409 email_exists` (email porté par un autre compte),
  `400 invalid_request` (corps malformé ou champ inconnu),
  `400 invalid_password` (politique de mots de passe).
- **Seed non écrasant** : `identity_seed_users` et `users_seed` sont
  *insert-if-absent* — un compte créé ou modifié via l'API n'est jamais
  réécrit au redémarrage.
- **Protection** : toutes ces routes exigent un JWT portant le claim
  administrateur (`admin_required_claim`, défaut `scope=admin`), comme les
  autres CRUD — voir
  [admin-api-client](../admin-api-client/README.md) pour la séparation
  administration/protocole.

## Références

- Routes et seeds : [docs/configuration.md](../../docs/configuration.md)
  (section administration).
- Suppression de compte et cascade : issue [#385](https://github.com/aguacongas/puridentityserver/issues/385).
- CRUD clients associé : [clients-admin-client](../clients-admin-client/README.md) (issue #384).
