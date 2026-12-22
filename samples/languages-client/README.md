# Sample - langues administrées à chaud (catalogue `.po` via l'API admin)

Ce sample prouve qu'un administrateur peut ajouter une langue au serveur
**à l'exécution** (sans modification de code ni redémarrage) en téléversant
un catalogue gettext `.po` par l'API d'administration, et que les pages
publiques sont alors servies immédiatement dans cette langue — les clés
absentes retombant sur le français livré.

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `de.po` : un petit catalogue allemand (4 traductions : titre et libellés
  de la page de connexion) — les `msgid` sont ceux du catalogue français
  livré, seul format attendu par l'upload ;
- `smoke_test.py` : scénario automatique qui lance un serveur dédié
  (port `8136`) et vérifie :
  - `GET /languages` sans jeton -> `401` (même authorizer Bearer claim que
    les autres routes d'administration) ;
  - l'ajout de l'allemand par `POST /languages` (201, couverture rapportée) ;
  - le rendu immédiat : `/login` en allemand, sélecteur `DE` actif ;
  - le repli français des clés absentes du catalogue (`Adresse email`) ;
  - les garde-fous : doublon -> 409, suppression d'une langue livrée -> 409,
    catalogue illisible -> 400 ;
  - le remplacement à chaud (`PUT`, version 2) et la suppression (`DELETE`)
    avec retour au repli français.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Scénario automatique

```bash
uv run python samples/languages-client/smoke_test.py
```

Sortie attendue :

```text
Démarrage du serveur puridentityserver (config générée par le test)...

Scénario langues administrées (port 8136)...
  [1/8] GET /languages sans jeton -> 401 (authorizer admin)
  [2/8] GET /languages : langues livrées seules (fr, en, es)
  [3/8] POST /languages (code=de, de.po) -> 201, couverture 4 traduits
  [4/8] /login (Accept-Language: de) : allemand servi à chaud, DE actif
  [5/8] /signup (de) : clé absente -> repli français (« Adresse email »)
  [6/8] doublon -> 409 ; DELETE livrée -> 409 ; catalogue illisible -> 400
  [7/8] PUT /languages/de -> version 2, nouvelle traduction servie à chaud
  [8/8] DELETE /languages/de -> 204, retour au repli français à chaud

=== SCÉNARIO OK en X.Xs ===
```

## 2. Refaire à la main

Lance le serveur par défaut (port `8000`), puis, avec un jeton portant le
claim administrateur (client `client_credentials` de scope `admin`, voir
[`samples/admin-api-client/`](../admin-api-client/)) :

```bash
# Ajouter l'allemand
curl -F code=de -F file=@samples/languages-client/de.po \
  -H "Authorization: Bearer <jeton-admin>" \
  http://127.0.0.1:8000/languages

# Vérifier : la page de connexion en allemand, sélecteur DE actif
curl -H "Accept-Language: de" http://127.0.0.1:8000/login

# Retirer la langue
curl -X DELETE -H "Authorization: Bearer <jeton-admin>" \
  http://127.0.0.1:8000/languages/de
```

Dans un navigateur, la page sert alors l'allemand dès le clic sur le
nouveau lien **DE** du sélecteur — sans aucun redémarrage.

## Format du catalogue attendu

- Code BCP 47 restreint (`de`, `pt-BR`…) : `^[a-z]{2,3}(-[A-Za-z0-9]+)*$` ;
- en-tête `Language` cohérent avec le code ;
- `msgid` repris du catalogue français livré (`src/puridentityserver/locale/fr/…`),
  placeholders `%(name)s` inchangés ;
- clés inconnues/fuzzy/plurielles écartées et rapportées
  (`discarded_unknown`) ; `msgstr` vide = clé absente (repli français).

Détail complet : section « Langues administrées à chaud (issue #382) » de
[`docs/configuration.md`](../../docs/configuration.md).
