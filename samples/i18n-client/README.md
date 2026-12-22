# Sample - pages HTML multilingues (fr / en / es)

Ce sample prouve que les pages HTML publiques de l'OP (landing, login,
signup, consentement, device, logout, erreurs…) sont servies en français,
anglais et espagnol, avec un sélecteur de langue **FR | EN | ES** visible
sur chaque page. La langue rendue se résout dans cet ordre :

1. le cookie `puridentityserver_locale`, posé quand l'utilisateur clique
   sur le sélecteur (`/lang/<code>`) ;
2. l'en-tête `Accept-Language` du navigateur ;
3. le réglage `default_locale` du serveur (défaut : `fr`).

Aucune connaissance préalable du projet n'est nécessaire : suivez les étapes.

## Ce que fait le sample

- `smoke_test.py` : scénario automatique qui lance deux serveurs dédiés
  (ports `8134` et `8135`) et vérifie :
  - le rendu par défaut en français (`<html lang="fr">`, catalogue français
    = identité : rendu strictement identique à l'existant) ;
  - le rendu en anglais via `Accept-Language` ;
  - la bascule **fr → en → es** par le sélecteur `/lang/<code>` : cookie
    `puridentityserver_locale` (`SameSite=Lax`, `Path=/`) posé, redirection
    vers la page courante, cookie prioritaire sur `Accept-Language` ;
  - une page traduite hors landing/login (page `/device` en espagnol) ;
  - la protection anti open-redirect du paramètre `next` et le repli sur
    la langue par défaut pour un code non supporté ;
  - un second serveur réglé sur `default_locale = "en"`, qui sert l'anglais
    sans aucun en-tête ;
  - le fail-fast : `default_locale = "de"` est refusé au démarrage.

## Prérequis

- Python 3.13 et [uv](https://docs.astral.sh/uv/) installés ;
- les dépendances : `uv sync --extra dev` (à la racine du dépôt).

## 1. Scénario automatique

```bash
uv run python samples/i18n-client/smoke_test.py
```

Sortie attendue :

```text
Démarrage du serveur puridentityserver (config générée par le test)...
Démarrage du serveur puridentityserver (config générée par le test)...

Scénario défaut — fr puis sélecteur fr->en->es (port 8134)...
  [1/6] / sans en-tête : français par défaut (<html lang="fr">, FR actif)
  [2/6] /login + Accept-Language: en : anglais (<html lang="en">)
  [3/6] /lang/es?next=/login : cookie posé (SameSite=Lax), 302 vers /login
  [4/6] /login avec cookie es : espagnol, prioritaire sur Accept-Language: en
  [5/6] /device (cookie es) : page appareil en espagnol
  [6/6] next externe refusé (302 vers /) ; code non supporté : défaut fr

Scénario default_locale=en (port 8135)...
  [1/1] / sans en-tête : anglais par défaut (default_locale=en)

Scénario fail-fast (in-process)...
  [fail-fast] default_locale non supporté -> erreur claire au démarrage

=== SCÉNARIO OK en X.Xs ===
```

## 2. Vérifier l'affichage dans le navigateur

Lance le serveur par défaut (port `8000`) puis ouvre un navigateur :

```bash
uv run python -m puridentityserver
```

- `http://127.0.0.1:8000/` → page d'accueil en français, sélecteur
  `FR | EN | ES` en haut à droite, **FR** en gras (langue active) ;
- clique sur **ES** → retour à la page courante, entièrement en espagnol
  (`<html lang="es">`, libellés traduits) ;
- clique sur **EN**, puis **FR** → la page se re-rend dans la langue
  choisie, sans rechargement d'autres pages : le cookie
  `puridentityserver_locale` fait foi ensuite sur toutes les pages ;
- `http://127.0.0.1:8000/login` → formulaire dans la langue du cookie
  (sinon celle du navigateur, sinon le français).

Pour changer la langue par défaut du serveur, dans `config.toml` :

```toml
[settings]
default_locale = "en"   # fr (défaut) | en | es — surchargeable via PURIDENTITYSERVER_DEFAULT_LOCALE=en
```

## Configuration

Le smoke test génère sa configuration (ports `8134` et `8135`, aucun client
seed) via [`smoke_common.py`](../smoke_common.py). Aucun fichier de
configuration n'est committé par sample.

## Ce qui n'est jamais traduit

- les erreurs OAuth/OIDC renvoyées aux clients (JSON, redirections) —
  anglais des spécifications ;
- les réponses API et les logs ;
- les paramètres de redirection OAuth (`redirect_uri`, `state`…) ;
- les chaînes dynamiques interpolées dans les pages (exigences de la
  politique de mot de passe, bloc d'erreur des formulaires, descriptions
  d'erreur), affichées telles quelles.

Les catalogues vivent dans `src/puridentityserver/locale/<lang>/` (`.po`
source de vérité + `.mo` compilés, versionnés) ; voir la section
« Internationalisation des pages HTML » de
[`docs/configuration.md`](../../docs/configuration.md) pour la procédure
d'extraction/traduction.
