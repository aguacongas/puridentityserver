# Sample - pages publiques (landing, robots.txt, sitemap.xml, favicon) + marque blanche

Ce sample prouve que l'OP sert de véritables pages publiques — la page
d'accueil, `robots.txt`, `sitemap.xml` et l'icône SVG — au lieu de ne servir
que des 404. Les pages sont servies par l'application FastAPI elle-même
(servies derrière le proxy nginx mTLS) : c'est elles que le spider OWASP ZAP
rencontre à la racine `/`.

Ce sample couvre en plus la **marque blanche** (issue #368) et la **politique
robots configurée** : deux serveurs sont démarrés — l'un par défaut, l'autre
avec des réglages de marque personnalisés.

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénarios automatiques qui lancent deux serveurs dédiés
  (ports `8131` et `8132`) et vérifient :
  - les pages publiques du serveur par défaut (landing, robots deny-by-default,
    sitemap, favicon), ainsi que le déplacement du paragraphe de comptes de
    démonstration (retiré de la page de connexion, rendu sur la page d'accueil) ;
  - le serveur à marque blanche configurée (nom de service, couleur primaire,
    logo SVG, pied de page, CSS personnalisé) avec une politique robots
    personnalisée (`User-agent`, `Allow`/`Disallow`) ;
  - le fail-fast : un réglage de marque invalide lève une `ValueError` claire.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Scénario automatique

```bash
uv run python samples/landing-client/smoke_test.py
```

Sortie attendue :

```text
Démarrage du serveur puridentityserver (config générée par le test)...
Démarrage du serveur puridentityserver (config générée par le test)...

Scénario défaut (port 8131)...
  [1/7] / : page d'accueil HTML 200 (surface + comptes démo)
  [2/7] /robots.txt : deny-by-default (Disallow: /, Sitemap)
  [3/7] /sitemap.xml : XML valide listant la racine
  [4/7] /favicon.svg : 200 image/svg+xml, /favicon.ico : 204
  [5/7] /.well-known/openid-configuration : 200 (lien de la landing)
  [6/7] /login : 200 sans comptes démo (déplacés sur /)
  [7/7] /openapi.json : pages publiques exclues de la surface API

Scénario marque blanche configurée (port 8132)...
  [1/4] / : marque blanche affichée (nom, footer, logo, servie)
  [2/4] /branding.css : couleur primaire + CSS personnalisé
  [3/4] /robots.txt : politique configurée (AcmeBot, Allow/Disallow)
  [4/4] /static/css/base.css : feuille statique servie

Scénario fail-fast (in-process)...
  [fail-fast] réglages de marque invalides -> ValueError claire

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
- `http://127.0.0.1:8000/robots.txt` → `User-agent: *` + `Disallow: /` + `Sitemap: .../sitemap.xml`.
- `http://127.0.0.1:8000/sitemap.xml` → XML listant la racine.
- `http://127.0.0.1:8000/favicon.svg` → l'icône SVG de l'OP.
- `http://127.0.0.1:8000/favicon.ico` → 204 (pas d'icône ICO ; l'icône est le SVG).
- `http://127.0.0.1:8000/branding.css` → feuille dynamique : `:root { --primary-color: #1d4ed8; }`.

### Marque blanche personnalisée (exemple)

Un serveur lancé avec un `config.toml` (ou `PURIDENTITYSERVER_BRANDING_*` /
`PURIDENTITYSERVER_ROBOTS_*`) peut tout changer :

```toml
[settings]
branding_service_name = "Acme Identity"
branding_page_title = ""          # titre complet ; vide = "<service> - <page>"
branding_primary_color = "#0ea5e9"
branding_custom_css = "body { font-family: Georgia, serif; }"
branding_logo_svg = "<svg viewBox='0 0 10 10'><circle cx='5' cy='5' r='4'/></svg>"
branding_footer = "© 2026 Acme Identity"

robots_user_agent = "AcmeBot"
robots_allow = "/public,/blog"
robots_disallow = "/internal"
robots_include_sitemap = true
```

- `/` affiche le nom (« Acme Identity »), le logo SVG, le pied de page et les deux feuilles de style (`/static/css/base.css` + `/branding.css`).
- `/branding.css` rend `:root { --primary-color: #0ea5e9; }` puis le CSS personnalisé.
- `/robots.txt` rend `User-agent: AcmeBot` + `Disallow: /internal` + `Allow: /public` + `Allow: /blog` + `Sitemap:`.

Un réglage invalide (couleur malformée, CSS contenant `</style>`, logo non-SVG,
chemin robots non absolu…) lève une `ValueError` claire **au démarrage** — jamais une 500 à l'exécution.

## Configuration

Le smoke test génère sa configuration (ports `8131` et `8132`, aucun client seed)
via [`smoke_common.py`](../smoke_common.py). Aucun fichier de configuration n'est
committé par sample. La page d'accueil ne dépend d'aucune configuration
(liens relatifs, comptes démo en dur dans le template — ils reflètent les
comptes seed de la configuration par défaut du serveur, `alice@example.com`
and `bob@example.com` / `password`).

## Contenu des pages publiques

| Route                  | Type                | Contenu                                                                      |
| ---------------------- | ------------------- | ---------------------------------------------------------------------------- |
| `/`                    | `text/html`         | Page d'accueil : surface publique + paragraphes de comptes démo + marque blanche |
| `/robots.txt`          | `text/plain`        | Politique configurée (`User-agent`, `Disallow`, `Allow`, `Sitemap:`)          |
| `/sitemap.xml`         | `application/xml`   | `<urlset>` listant `<loc><base_url>/</loc>`                                   |
| `/favicon.svg`         | `image/svg+xml`     | Icône SVG de l'OP (quelques octets, inline)                                 |
| `/favicon.ico`         | —                   | 204 (pas d'icône ICO)                                                        |
| `/static/css/base.css` | `text/css`          | Feuille statique de layout (servie en lecture seule)                          |
| `/branding.css`        | `text/css`          | Feuille dynamique : couleur primaire + CSS personnalisé                     |

Toutes ces réponses portent `Cache-Control: public, max-age=60`. Elles ne
sont pas exposées dans `/openapi.json` (`include_in_schema=False`).
