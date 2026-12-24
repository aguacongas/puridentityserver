# Sample - login provider externe OIDC (mini-IdP de démonstration)

Ce sample prouve le login social des issues #391 (OIDC), #392 (OAuth2
userinfo) et #393 (SAML 2.0) : un administrateur ajoute un provider par
l'API d'administration, son bouton apparaît immédiatement sur la page de
login, et un utilisateur qui s'authentifie chez le provider obtient une
session locale (compte provisionné à la première connexion, lié ensuite
par `(provider, sub)`). Le provider `oauth2` n'émet **aucun** `id_token` :
l'identité vient des claims de son endpoint `userinfo` appelé avec le
jeton d'accès. Le provider `saml` répond par une assertion signée XMLDSig
(vérifiée par `signxml`) dont le `NameID`/les attributs font l'identité.

Le mini-IdP est un serveur OIDC minimal **regénéré dans le smoke test**
(thread uvicorn du processus sample, port 8138) : découverte, authorize
auto-approuvé, token RS256 avec `id_token` signé, JWKS et `userinfo`.

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique qui lance le mini-IdP puis un
  serveur PurIdentityServer complet (port 8137) et vérifie :
  - `GET /identity-providers` sans jeton -> `401` (authorizer admin) ;
  - la création du provider `mini` -> `201`, secret jamais renvoyé en clair ;
  - le bouton « Mini IdP » visible immédiatement sur `/login` (hot reload) ;
  - le flux OIDC complet (découverte, PKCE, `id_token` vérifié par JWKS,
    `nonce`/`state`) -> session locale `loa1` (preuve : `/mfa` accessible) ;
  - la reconnexion avec le même `sub` mais un email différent côté provider
    -> même compte lié ;
  - la suppression du provider -> bouton disparu, nouveau flux refusé ;
  - la création d'un provider `oauth2` (endpoints explicites, scopes
    `profile`/`email` par défaut) -> bouton immédiat, puis flux complet
    sans `id_token` (identité depuis `userinfo`) -> session locale ;
  - la création d'un provider `saml` contre un mini-IdP SAML (port 8139,
    assertion signée par `signxml`) -> bouton immédiat, `AuthnRequest`,
    réponse vérifiée à l'ACS -> session locale.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Scénario automatique

```bash
uv run python samples/external-oidc-client/smoke_test.py
```

Sortie attendue :

```text
Démarrage du serveur puridentityserver (config générée par le test)...

Scénario provider externe OIDC (OP 8137, mini-IdP 8138)...
  [1/13] GET /identity-providers sans jeton -> 401 (authorizer admin)
  [2/13] POST /identity-providers (mini) -> 201, secret jamais renvoyé
  [3/13] /login : bouton Mini IdP visible immédiatement (hot reload)
  [4/13] flux OIDC complet -> session locale (compte provisionné, /mfa OK)
  [5/13] reconnexion (même sub, autre email) -> compte lié, session retrouvée
  [6/13] DELETE /identity-providers/mini -> 204, bouton disparu
  [7/13] flux vers un provider retiré -> refusé (retour /login en erreur)
  [8/13] POST /identity-providers (oauth-mini, type oauth2) -> 201
  [9/13] /login : bouton OAuth Mini visible immédiatement
  [10/13] flux OAuth2 userinfo (sans id_token) -> session locale
  [11/13] POST /identity-providers (saml-mini, type saml) -> 201
  [12/13] /login : bouton SAML Mini visible immédiatement
  [13/13] flux SAML (assertion signée vérifiée) -> session locale

=== SCÉNARIO OK en X.Xs ===
```

## 2. Refaire à la main

Avec un vrai provider (Google, Microsoft, Keycloak…), après obtention d'un
jeton portant le claim administrateur (voir
[`samples/admin-api-client/`](../admin-api-client/)) :

```bash
curl -X POST http://127.0.0.1:8000/identity-providers \
  -H "Authorization: Bearer <jeton-admin>" -H 'Content-Type: application/json' \
  -d '{"name":"google","type":"oidc","issuer":"https://accounts.google.com",
       "client_id":"<client_id>","client_secret":"<client_secret>",
       "button_label":"Google"}'
```

Enregistrez comme `redirect_uri` côté provider :
`https://<votre-op>/auth/external/google/callback`.
Le bouton **Google** apparaît alors sur `/login` sans redémarrage ;
`DELETE /identity-providers/google` le retire immédiatement.

Provider sans OIDC complet (issue #392, type `oauth2`) : les trois
endpoints sont configurés explicitement (HTTPS exigé hors boucle locale),
l'`issuer` est facultatif et il n'y a ni discovery ni `id_token` — les
claims (`sub`, `email`, `email_verified`, `name`) viennent uniquement de
l'appel `userinfo` authentifié par le jeton d'accès :

```bash
curl -X POST http://127.0.0.1:8000/identity-providers \
  -H "Authorization: Bearer <jeton-admin>" -H 'Content-Type: application/json' \
  -d '{"name":"github","type":"oauth2",
       "authorization_endpoint":"https://example.com/oauth/authorize",
       "token_endpoint":"https://example.com/oauth/token",
       "userinfo_endpoint":"https://example.com/userinfo",
       "client_id":"<client_id>","client_secret":"<client_secret>",
       "button_label":"GitHub"}'
```

Provider SAML 2.0 (issue #393) : pas de `client_id`/`client_secret` —
soit le triplet explicite (`saml_entity_id`, `saml_sso_url`,
`saml_certificate_pem`), soit `metadata_url` relue à chaque flux.
Enregistrez `https://<votre-op>/auth/external/<nom>/acs` comme
`AssertionConsumerService` côté IdP :

```bash
curl -X POST http://127.0.0.1:8000/identity-providers \
  -H "Authorization: Bearer <jeton-admin>" -H 'Content-Type: application/json' \
  -d '{"name":"okta-saml","type":"saml",
       "metadata_url":"https://example.okta.com/app/sso/saml/metadata",
       "button_label":"Okta"}'
```

## Règles de compte (rappel)

- `(provider, sub)` déjà lié -> ce compte, sans condition d'email ;
- sinon, email **vérifié** par le provider exigé : compte existant lié, ou
  compte créé (mot de passe local aléatoire, inutilisable — la connexion
  par mot de passe lui reste fermée) ;
- email non vérifié -> refus explicite, aucun lien ni compte.

Détail complet : section « Providers d'identité externes » de
[`docs/configuration.md`](../../docs/configuration.md).
