# Sample - pages publiques (landing, robots.txt, sitemap.xml, favicon)

Ce sample prouve que l'OP sert de véritables pages publiques — la page
d'accueil, `robots.txt`, `sitemap.xml` et l'icône SVG — au lieu de ne servir
que des 404. Les pages sont servies par l'application FastAPI elle-même
(servies derrière le proxy nginx mTLS) : c'est elles que le spider OWASP ZAP
rencontre à la racine `/`.

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scenario automatique qui lance un serveur dédié (port
  `8131`) et vérifie chacune des pages publiques, ainsi que le déplacement du
  paragraphe de comptes de démonstration (retiré de la page de connexion,
  rendu sur la page d'accueil).

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Scenario automatique

```bash
uv run python samples/landing-client/smoke_test.py
```

Sortie attendue :

```text
Démarrage du serveur puridentityserver (config générée par le test)...
Scénario Pages publiques (deadline=60s)...
  [1/7] / : page d'accueil HTML 200 (surface + comptes démo)
  [2/7] /robots.txt : User-agent/Allow/Sitemap OK
  [3/7] /sitemap.xml : XML valide listant la racine
  [4/7] /favicon.svg : 200 image/svg+xml, /favicon.ico : 204
  [5/7] /.well-known/openid-configuration : 200 (lien de la landing)
  [6/7] /login : 200 sans comptes démo (déplacés sur /)
  [7/7] /openapi.json : pages publiques exclues de la surface API

=== SCÉNARIO OK en X.Xs ===
```

## 2. Vérifier l'affichage dans le navigateur

Lance le serveur par défaut (port `8000`, tous les clients des samples
enregistrés) puis pointe un navigateur sur la racine :

```bash
uv run python -m puridentityserver
```

- `http://127.0.0.1:8000/` → page d'accueil : titre « PurIdentityServer »,
  liens vers Discovery / JWKS / Sitemap, paragraphe de comptes démo.
- `http://127.0.0.1:8000/robots.txt` → `User-agent: *` + `Sitemap: .../sitemap.xml`.
- `http://127.0.0.1:8000/sitemap.xml` → XML listant la racine.
- `http://127.0.0.1:8000/favicon.svg` → l'icône SVG de l'OP.
- `http://127.0.0.1:8000/favicon.ico` → 204 (pas d'icône ICO ; l'icône est le SVG).

## Configuration

Le smoke test génère sa configuration (port `8131`, aucun client seed) via
[`smoke_common.py`](../smoke_common.py). Aucun fichier de configuration n'est
committé par sample. La page d'accueil ne dépend d'aucune configuration
(liens relatifs, comptes démo en dur dans le template — ils reflètent les
comptes seed de la configuration par défaut du serveur, `alice@example.com`
and `bob@example.com` / `password`).

## Contenu des pages publiques

| Route             | Type                    | Contenu                                                        |
| ---------------- | ----------------------- | -------------------------------------------------------------- |
| `/`              | `text/html`             | Page d'accueil : surface publique + paragraphes de comptes démo |
| `/robots.txt`    | `text/plain`            | `User-agent: *`, `Allow: /`, `Sitemap: <base_url>/sitemap.xml` |
| `/sitemap.xml`   | `application/xml`       | `<urlset>` listant `<loc><base_url>/</loc>`                    |
| `/favicon.svg`   | `image/svg+xml`         | Icône SVG de l'OP (quelques octets, inline)                    |
| `/favicon.ico`   | —                       | 204 (pas d'icône ICO)                                          |

Toutes ces réponses portent `Cache-Control: public, max-age=60`. Elles ne
sont pas exposées dans `/openapi.json` (`include_in_schema=False`).
