# Certification OIDC (suite officielle OpenID Foundation)

Ce dossier contient tout ce qu'il faut pour faire tourner la suite de
certification OIDC officielle (<https://gitlab.com/openid/conformance-suite>)
contre une instance **publique** de PurIdentityServer, en CI ou en local.

L'OP étant testé **à distance** par la suite (l'OP doit recevoir des
redirections, des posts form_post et des appels du navigateur Selenium de la
suite), il faut que le serveur soit joint de l'extérieur. L'architecture
retenue :

1. l'OP est déployé sur **Render** (service gratuit, `storage_type = "sql"` /
   SQLite) — configuration committée dans `render.yaml` + `Dockerfile` +
   `certification/config.render.toml` ;
2. la suite de certification tourne dans le **runner GitHub** (docker) et est
   pilotée par deux workflows partageant les mêmes plans :
   `.github/workflows/certification.yml` (**Certification OIDC**, instance
   hébergée de la Fondation, à la demande) et
   `.github/workflows/certification-local.yml` (**Certification OIDC
   (Local)**, harness auto-hébergé) — via le script officiel
   `scripts/run-test-plan.py` de la suite ;
3. chaque run du workflow **local** produit un rapport brut (artefact) et
   publie une page **GitHub Pages** publique consolidée — sauf sur les PR,
   qui ne publient qu'en artefact. Le workflow hébergé ne publie plus sur
   Pages : ses résultats seront soumis directement à l'OpenID Foundation
   (à venir, issue #150).

> Sortie **stricte** (workflow local, issue #130) : chaque job plan échoue
> dès qu'un module est FAILED ou INTERRUPTED (ou que le driver remonte un
> warning inattendu) — le run `Certification OIDC (Local)` est alors rouge,
> même si le rapport GitHub Pages reste publié. Les modules REVIEW (relecture
> humaine, captures d'écran) restent tolérés. Le workflow hébergé est lui aussi
> en mode strict et ne s'exécute plus qu'à la demande.

## Résultat attendu

- Le workflow `Certification OIDC (Local)` se termine avec, pour chaque plan
  (`oidcc-basic-`, `oidcc-implicit-`, `oidcc-hybrid-`, `oidcc-formpost-basic-`,
  `oidcc-dynamic-certification-test-plan`, `fapi-ciba-id1-test-plan`
  (poll **et** ping, plans `ciba` / `ciba-ping`),
  `fapi1-advanced-final-test-plan`, `fapi2-security-profile-final-test-plan`,
  `fapi2-message-signing-final-test-plan`, `ekyc-test-plan-oidccore`,
  `openid-federation-entity-joined-to-test-federation-op-test-plan`,
  `oid4vci-1_0-issuer-haip-test-plan` (plans `oid4vci`, format SD-JWT VC, et
  `oid4vci-mdoc`, variante mdoc `credential_format=mdoc`, en variante de flux
  `wallet_initiated` ; plans `oid4vci-issuer-initiated` et
  `oid4vci-mdoc-issuer-initiated`, même plan en variante
  `issuer_initiated` — offre de credential livrée par l'initiateur
  `local/oid4vci_initiator.py`, issue #306),
  `oid4vp-1final-verifier-haip-test-plan` (plan `oid4vp`, verifier HAIP)),
  le détail des modules testés et leur verdict (PASSED / FAILED / WARNING /
  REVIEW / SKIPPED) dans le résumé du run ;
- les artefacts `certification-local-results-<plan>` (un par plan) contiennent
  les exports bruts ; le job final les fusionne dans l'artefact
  `certification-local-report` ;
- une page `https://<owner>.github.io/puridentityserver/certification/`
  consolide les derniers résultats (publish réservé aux runs sur `main` ou
  lancés à la main) ; les **captures d'écran réelles** des modules de
  relecture sont produites par le workflow local lui-même (artefact
  `certification-local-screenshots`, issue #158) et affichées dans la page
  (`<page>/screenshots/<testName>.png`) ; le run hébergé les publie aussi
  dans son artefact `certification-screenshots` ;
- le workflow hébergé `Certification OIDC` téléverse ses exports
  (`certification-results-<plan>` puis `certification-results`) et l'artefact
  `certification-screenshots` (captures réelles des modules de relecture,
  voir « Captures d'écran des modules de relecture ») — sans publication
  Pages (issue #150).

## Mise en place (une fois)

1. **Créer le service Render** : sur <https://dashboard.render.com>,
   *New → Blueprint*, sélectionner ce dépôt (le `render.yaml` à la racine est
   lu automatiquement), ajouter le service `puridentityserver-certification`
   (plan free). L'instance est jointe sur
   `https://puridentityserver-certification.onrender.com`.
2. **Récupérer le Deploy Hook** : dans le service Render, *Settings → Deploy
   Hook*, copier l'URL.
3. **Ajouter les secrets/variables GitHub** :
   - secret `RENDER_DEPLOY_HOOK_URL` = URL du deploy hook (déclenche un
     redéploiement propre à chaque run) ;
   - variable `CERTIFICATION_OP_URL` =
     `https://puridentityserver-certification.onrender.com` (par défaut si
     absente).
4. **Activer GitHub Pages** : *Settings → Pages → Source: GitHub Actions*.

## Lancer un run

- **En CI — local (courant)** : automatique à **chaque merge sur `main`**
  (sans filtre de chemins) et sur chaque PR touchant `certification/**` ;
  manuellement : *Actions → Certification OIDC (Local) → Run workflow* avec
  le plan souhaité (défaut : `all`, les 19 plans). Seuls les runs sur `main` ou lancés à
  la main publient sur GitHub Pages.
- **En CI — hébergé (à la demande)** : *Actions → Certification OIDC → Run
  workflow* (plus de cron ni de déclenchement au merge pour l'instant — le
  déclenchement automatique reviendra à la publication d'une release,
  issue #150). Le workflow : attend que
  `/.well-known/openid-configuration` réponde (réveil de l'instance),
  photographie les `kid` du JWKS, déclenche le deploy hook puis patiente
  (15 min max) jusqu'à ce que les `kid` changent — preuve que le build est
  terminé **et** que le disque éphémère (donc l'état) a été recréé avant le
  premier enregistrement de client ; joue ensuite les **dix-neuf plans** en
  **trois vagues** : `dynamic` seul d'abord (vague 1, isolée car c'est le seul
  plan qui déclenche la rotation des clés de signature de l'OP partagé — une
  rotation pendant un module des autres plans ferait échouer leurs
  validations), puis `ssf-transmitter` seul (vague 2, issue #328 : son module
  interop CAEP déclenche aussi un `credential-change` qui fait pivoter les
  clés de l'OP partagé — même raison d'isolement), puis les **dix-sept autres en
  parallèle** (vague 3 : 17 jobs
  matrix, `fail-fast: false` — ~40 min au lieu de ~3 h
  séquentielles, issue #122, isolation de la rotation en issue #219 ; les plans FAPI1 Advanced, FAPI2 Security
  Profile, FAPI2 Message Signing (JARM, issue #164), Form Post
  (issue #165), Dynamic (issue #168), Federation (issue #170), CIBA Ping
  (issue #293), OID4VCI issuer-initiated (issue #306), SSF transmitter
  (issue #328) et AuthZEN PDP (issue #174) ont été
  ajoutés par les issues #113, #164, #165, #168, #170, #293, #306, #328 et #174), chaque
  plan exportant son propre
  artefact, puis un job final fusionne les exports et téléverse le rapport
  consolidé en artefact.
- **En local** : (optionnel) pour reproduire le même principe contre un
  serveur local :

  ```bash
  # 1. configurer un mini-serveur public atteignable par la suite (ici Render)
  # 2. cloner et démarrer la suite, comme le workflow (release-vX.Y.Z = dernière
  #    release publiée : les workflows la résolvent à l'exécution via
  #    git ls-remote, cf. issue #150 ; l'exemple ci-dessous la pinne) :
  git clone --depth 1 --branch release-v5.3.5 https://gitlab.com/openid/conformance-suite.git
  cd conformance-suite && docker compose -f docker-compose-prebuilt.yml up -d
  # 3. substituer {OPURL} et {SUITEURL} dans les plans puis jouer un plan :
  export CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/
  export CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/
  sed -i "s#{OPURL}#https://mon-op.example#g; s#{SUITEURL}#$CONFORMANCE_SERVER#g" \
    ../certification/plans/*.json
  python3 scripts/run-test-plan.py \
    "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=dynamic_client]" \
    ../certification/plans/basic.json
  ```

## Rejeu local auto-hébergé (harness sans Render ni Fondation)

Le mode ci-dessus pilote un OP **public** (Render) avec la suite hébergée de la
Fondation. Le harness `certification/local/` fait mieux : il monte **toute** la
topologie en docker sur la machine (ou le runner CI), sans dépendre ni de
Render ni de l'infra de la Fondation — assurance conformité **courante et
déterministe**, en complément du run hébergé officiel.

Topologie (voir `certification/local/setup.sh`) :

```
driver (hôte) --API--> suite docker nginx :8443 (alias localhost.emobix.co.uk)
                              |
                     navigateur HtmlUnit (conteneur)
                              |
                     OP nginx mTLS :9443 (conteneur, alias réseau `op`)
                              |
                     OP uvicorn (hôte :8000)
```

- la **suite** (dernière release publiée, ex. `release-v5.3.5`) tourne en docker (mongodb + server + nginx) ;
- l'**OP local** tourne sur l'hôte (uvicorn), avec une config générée à partir de
  `config.render.toml` (issuer `https://op:9443`, `redirect_uris` = callbacks de
  la **suite locale**, SQLite éphémère) ;
- un **nginx mTLS** (conteneur `op-mtls`, alias réseau `op` sur le réseau de la
  suite) termine le mTLS devant l'OP : certificat serveur auto-signé généré à la
  volée, certificat client **optionnel** (`optional_no_ca` — les plans FAPI1
  mélangent modules mTLS et `private_key_jwt`), cert extrait transmis via
  `X-SSL-Client-Cert` **URL-encodé** (`$ssl_client_escaped_cert`, dé-encodé par
  l'OP) — et le **secret partagé** `X-Proxy-Secret` (généré idempotemment par
  `setup.sh`, substitué dans la copie du nginx montée en volume et passé à l'OP
  via `PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET`) : sans lui l'OP
  ignore tout en-tête de certificat (fail-closed, CWE-290 / issue #320) ;
- l'OP local est lancé avec `PURIDENTITYSERVER_REQUEST_URI_ALLOW_LOCAL_TARGETS=true`
  et `SSL_CERT_FILE` pointant sur un certificat **SAN** (`localhost.emobix.co.uk`,
  `localhost`, `127.0.0.1`) que `setup.sh` substitue dans le nginx de la suite
  (concaténé au bundle système) : les modules `oidcc-request-uri-*` font fetcher
  par l'OP le document servi par la suite sur `localhost.emobix.co.uk:8443`
  (alias → 127.0.0.1). Deux blocages levés (issue #152) : la destination loopback
  serait sinon **refusée par la garde anti-SSRF** du fetcher `request_uri` (l'OP
  bind `0.0.0.0`), et le cert cuit dans l'image de la suite (`CN=localhost`
  **sans SAN**) **échoue au hostname matching** OpenSSL/Python pour
  `localhost.emobix.co.uk` même en trusté — le module basculait alors en WAITING
  puis INTERRUPTED. Jamais à activer sur un déploiement exposé.

### Démarrage rapide (Linux, macOS, Windows)

Prérequis par environnement :

| Environnement | Prérequis |
| --- | --- |
| Linux | `docker` (+ plugin compose), `uv`, `openssl`, `curl`, `git` |
| macOS | Docker Desktop, `uv`, `openssl`, `curl`, `git` |
| Windows | Docker Desktop (backend WSL2), Git for Windows (fournit **git-bash**), `uv` |

Sur **Windows**, lancer tous les scripts avec **git-bash** (pas PowerShell) :
le harness est écrit en bash et gère lui-même les chemins et arguments MSYS.
`setup.sh` vérifie les prérequis, pose (ou signale) l'entrée hosts
`127.0.0.1 localhost.emobix.co.uk` — indispensable aux callbacks de la suite —
et est **idempotent** (relançable : l'OP résiduel est arrêté avant
redémarrage, les conteneurs sont réutilisés).

```bash
# 1. monter le harness (suite docker + OP uvicorn + nginx mTLS), idempotent
bash certification/local/setup.sh

# 2. rejouer un plan en une commande (même séquence stricte que la CI)
bash certification/local/run-plan.sh fapi2   # basic | implicit | hybrid | formpost | dynamic | ciba | ciba-ping | fapi1 | fapi2 | fapi2-message-signing | ekyc | federation | oid4vci | oid4vci-mdoc | oid4vci-issuer-initiated | oid4vci-mdoc-issuer-initiated | oid4vp | ssf-transmitter | authzen

# 3. arrêter / nettoyer
bash certification/local/down.sh             # OP + op-mtls + conteneurs de la suite
bash certification/local/down.sh --purge     # + suppression de .harness-local/
```

`run-plan.sh` reproduit le job plan du workflow CI : readiness (bootstrap via
`setup.sh` si besoin), application idempotente des 7 patches du driver
(`prepare-suite.sh`), obtention du jeton d'administration
(`admin-token.sh`), substitution `{OPURL}`/`{SUITEURL}` dans une copie
générée du clone (`conformance-suite/plans/<plan>.json` — gitignore, le
working tree git reste propre), lancement du driver officiel en **sortie
stricte** (code retour non nul dès
qu'un module est FAILED/INTERRUPTED ou qu'un warning inattendu survient), puis
bilan `PASSED/FAILED/REVIEW` lu dans l'export, avec les chemins du log
(`.harness-local/last-<plan>.log`) et des exports
(`.harness-local/results/<plan>/`). Le dossier d'export local **accumule les
sessions précédentes** (le nom de l'archive porte un id aléatoire et la
date) : le bilan ne compte donc que les archives **produites par le run
courant** (instantané des archives présentes avant le lancement du driver),
les archives anciennes étant conservées pour le diagnostic. Le nombre
d'archives du run est affiché avant le bilan. La CI n'est pas concernée :
chaque job part d'un dossier d'export neuf. Les sélecteurs de plans viennent de
`certification/selectors.sh`, la **source unique** partagée avec les deux
workflows CI ; `prepare-suite.sh` est le helper de patches partagé avec le
workflow local.

### Rotation des clés de signature (module `oidcc-server-rotate-keys`)

Ce module compare le JWKS **avant et après** le démarrage du test : la
rotation des clés de signature de l'OP doit avoir lieu **entre** les deux
relevés. Le driver démarre le module sans délai après sa configuration (les
deux relevés sont séparés de quelques dizaines de millisecondes) : l'opérateur
ne peut donc pas agir à ce moment-là — c'est l'OP qui doit le faire.

Le patch `conformance-key-rotation` du driver appelle l'endpoint
d'administration `POST /signing-keys/rotate` juste avant de démarrer le
module (l'appel est conditionné par les variables d'environnement
`KEY_ROTATION_ENDPOINT` et `KEY_ROTATION_TOKEN`, absentes ⇒ aucune rotation
et le module reproduit son écart attendu). Le jeton est un access token
d'administration obtenu par le grant `client_credentials` sur le client seed
`certification-admin` avec le scope `admin`
(`certification/local/admin-token.sh`) ; l'autorisation de l'API
d'administration exige ce scope (`admin_required_claim` /
`admin_required_claim_values` de `certification/config.render.toml`, resource
`management`). Le même scope ouvre l'administration aux jetons utilisateur du
MCP (client public `mcp-admin-user`, issue #439), avec le rôle `admin` du
profil : le compte dédié `mcp_admin` (`mcp-admin@example.com` / `password`) le
porte — `alice` reste sans rôle pour que `/userinfo` ne renvoie pas de claim
`roles` inattendu aux plans `fapi2` / `fapi2-message-signing`.

Le **secret** du client `certification-admin` n'est **jamais committé** : le
seed le référence par `${CERTIFICATION_ADMIN_CLIENT_SECRET}` (résolu dans
l'environnement du serveur par les settings) et le job CI lit la même
variable. Deux valeurs sont donc à aligner manuellement :

| Où | Variable | Valeur |
|---|---|---|
| Instance hébergée (tableau de bord Render) | `CERTIFICATION_ADMIN_CLIENT_SECRET` | secret de l'opérateur |
| Secret GitHub du dépôt | `CERTIFICATION_ADMIN_CLIENT_SECRET` | **la même** valeur |
| Harnais local / job CI local | `CERTIFICATION_ADMIN_CLIENT_SECRET` | valeur locale par défaut (`local-certification-admin-secret`), l'instance tournant sur `localhost` |

Si le secret GitHub manque, le job hébergé ne peut pas appeler l'endpoint :
le module `oidcc-server-rotate-keys` reproduit alors son écart attendu
(l'auto-attestation OIDF reste alors possible).

Ainsi, **aucune rotation permanente** n'est configurée sur l'instance de
certification : les plans locaux (19) et hébergés (19) partagent le même
mécanisme, sans churn du JWKS sur les plans qui ne portent pas le module.

### Plan `ssf-transmitter` (Shared Signals / CAEP, issue #328)

Le plan `ssf-transmitter` joue la suite `openid-ssf-transmitter-*` contre le
transmitter SSF de l'OP (issue #326) : découverte
`/.well-known/ssf-configuration`, flux de `verification key change`,
événements `session-revoked` et `credential-change` (CAEP) livrés par
transport RFC 8936 (POLL), profil CAEP Interop (CAEPIOP-3.1 / 3.2).

Trois pièces spécifiques, toutes inertes pour les autres plans :

- **client seed `certification-ssf-transmitter`**
  (`certification/config.render.toml`, scopes `ssf.read` / `ssf.manage`,
  `token_endpoint_auth_method=client_secret_basic`) : la variante
  `client_secret_basic` du plan s'authentifie avec lui. Son secret suit le
  même principe que celui de `certification-admin` (jamais committé) :

  | Où | Variable | Valeur |
  |---|---|---|
  | Instance hébergée (tableau de bord Render) | `CERTIFICATION_SSF_CLIENT_SECRET` | secret de l'opérateur |
  | Secret GitHub du dépôt | `CERTIFICATION_SSF_CLIENT_SECRET` | **la même** valeur |
  | Harnais local / job CI local | `CERTIFICATION_SSF_CLIENT_SECRET` | valeur locale par défaut (`local-certification-ssf-transmitter-secret`) |

- **7ᵉ patch du driver** (`conformance-ssf-trigger.patch`) : juste avant la
  création du module `openid-ssf-transmitter-stream-caep-interop`, il lance
  `certification/local/ssf_event_trigger.py` et **attend sa première ligne
  stdout** (`BASELINE_OK <n>`, inventaire des streams existants) avant de
  créer le module — ce qui élimine toute course entre l'inventaire et la
  création du stream. En fin de module, il récupère le code retour du
  déclencheur. Sans `SSF_EVENT_TRIGGER`, le hook est inerte.

- **déclencheur `ssf_event_trigger.py`** : prend l'inventaire des streams,
  attend la création du stream par la suite (relances), puis déclenche
  `session-revoked` puis `credential-change` (POST `/admin/ssf/events`, jeton
  client `certification-admin`) — exactement les deux événements CAEP
  qualifiés exigés par le module interop. Tout le flux passe par stderr,
  seule l'ack est écrite sur stdout. Pour reproduire la rotation de clés en
  local sans y penser : `bash certification/local/run-plan.sh ssf-transmitter`.

Le smoke test `samples/ssf-transmitter-client/` prouve les mêmes événements
en local, sans harnais de certification.

### Plan `authzen` (Authorization API 1.0 - PDP, issue #174)

Le plan `authzen` joue la suite `authzen-pdp-evaluation-test-plan` (hors
programme officiel, spec Authorization API 1.0) contre le PDP de l'OP :
métadonnées `/.well-known/authzen-configuration` (§9.1.1), évaluation
`POST /access/v1/evaluation` (§5.5), variante `authzen_support=properties`
(fixture de politique §4.4), décisions attendues et codes d'erreur
(§10.1), écho `X-Request-ID` (§10.1.3).

- **sélecteur** : `authzen-pdp-evaluation-test-plan[authzen_support=properties][pdp_auth_type=client_secret_basic][pdp_server_metadata=discovery]`
  (`certification/selectors.sh`) - `pdp_auth_type` et `pdp_server_metadata`
  n'ont pas de défaut et doivent être explicites ;
- **plan** : `certification/plans/authzen.json` - `pdp.policy_decision_point`
  doit être **identique** à la `policy_decision_point` publiée par l'OP
  (substitution `{OPURL}`), et le `client` porte l'identité du PEP ;
- **client seed `certification-authzen-pep`**
  (`certification/config.render.toml`, `token_endpoint_auth_method =
  client_secret_basic`) : seule identité acceptée sur l'endpoint (AuthZEN
  §11.2). Son secret suit le même principe que ceux de `certification-admin`
  et `certification-ssf-transmitter` (jamais committé) :

  | Où | Variable | Valeur |
  |---|---|---|
  | Instance hébergée (tableau de bord Render) | `CERTIFICATION_AUTHZEN_PEP_CLIENT_SECRET` | secret de l'opérateur |
  | Secret GitHub du dépôt | `CERTIFICATION_AUTHZEN_PEP_CLIENT_SECRET` | **la même** valeur |
  | Harnais local / job CI local | `CERTIFICATION_AUTHZEN_PEP_CLIENT_SECRET` | valeur locale par défaut (`local-certification-authzen-pep-secret`) |

  Si le secret GitHub manque, le job hébergé substitue une chaîne vide dans
  le plan : le driver interrompt **tous** les modules dès le premier
  (`'client_secret' field in the 'Client' section of the test
  configuration is empty`).

  La même valeur doit servir au seed de l'OP **et** à la substitution
  `{AUTHZEN_PEP_CLIENT_SECRET}` du plan (`setup.sh` / `run-plan.sh` /
  workflows) ;
- **politique** : les 9 règles ordonnées de la fixture §4.4 sont déclarées en
  fin de `certification/config.render.toml` (`[[settings.authzen_rules]]`),
  refus par défaut ; aucune règle ne porte de `context`, la réponse reste le
  seul `{"decision": bool}` que la suite compare strictement.

### Écarts de modules attendus (mode witness)

`certification/expected-failures/<plan>.json` déclare, au format du driver
(`--expected-failures-file`, cf. `conformance-suite/scripts/run-test-plan.py`),
les conditions de modules connues et non résolues. Son pendant
`certification/expected-failures/<plan>-skips.json` (`--expected-skips-file`,
même format) déclare les modules que l'OP **saute** faute de capacité. Aucun
`expected-failures` n'est actuellement déclaré : les dix-neuf plans locaux sont
sans écart de condition (la rotation des clés de signature de l'OP est livrée —
issue #189, le module `oidcc-server-rotate-keys` passe ; le chiffrement des
request objects est livré — issue #204, le module
`openid-federation-automatic-client-registration-with-jar-and-encrypted-request-object`
du plan `federation` y est joué en conditions réelles).

L'OP publie désormais `mtls_endpoint_aliases.token_endpoint` (RFC 8705 §5,
chemin dédié `/mtls/token` servi en plus de `/token`, issue #318) : les cinq
fichiers `-skips.json` qui déclaraient le module « …-at-non-alias-token-endpoint »
(`ciba`, `ciba-ping`, `fapi1`, `fapi2`, `fapi2-message-signing`, apparu en
`release-v5.3.5`) ont été **purgés**. Ils ne doivent pas revenir : le driver
ferait échec en `EXPECTED_SKIPS_NOT_HAPPEN` si un saut déclaré ne se produit
plus, et en `UNEXPECTED_SKIPS` si l'OP recommençait à sauter ce module.

Le driver classe ces conditions en « expected failure » : le plan ne sort en
code non nul que pour les écarts **inattendus** — la strictude #130 est
préservée et les gaps documentés ne bloquent pas (mode witness). Chaque entrée
non consommée (condition résolue entre-temps, ex. capacité implémentée) fait
échec `EXPECTED_*_NOT_HAPPEN` : le fichier doit être purgé dès qu'une
capacité est livrée. `run-plan.sh` et le job plan de
`certification-local.yml` appliquent les deux fichiers quand ils existent
(chemin et comportement identiques) ; le workflow hébergé, lui, est passé en
sortie stricte (issue #218) : `continue-on-error` retiré du lancement, tout
module hors SUCCESS/REVIEW y fait échouer le job.

En CI : le workflow `Certification OIDC (Local)`
(`.github/workflows/certification-local.yml`) exécute exactement cette
séquence en **sortie stricte** (issue #130) : le code retour non nul du
driver fait échouer le job plan (modules FAILED, INTERRUPTED ou warnings
inattendus — hors écarts déclarés witness, voir ci-dessus ; seule l'absence
totale d'export signale un crash du harness) et
téléverse les exports + le rapport en artefacts ; le rapport est **publié sur
GitHub Pages** pour les runs sur `main` ou lancés à la main (pas pour les
PR). Les modules REVIEW restent tolérés (verdicts de relecture), leur preuve
étant fournie par les captures réelles obligatoires (issue #161). Les
lacunes d'enforcement mTLS CIBA sont corrigées (#147, #149) : le plan ciba
est à 35/35 PASSED (run 38575847610).

### Plan `oid4vci-mdoc` : format `mso_mdoc` (issues #273 / #304)

Plan dédié au format mdoc ISO 18013-5 de l'émetteur : même plan OIDF que
`oid4vci` (`oid4vci-1_0-issuer-haip-test-plan`, bascule depuis le plan alpha
`oid4vci-1_0-issuer-test-plan` en issue #304) avec la variante
`credential_format=mdoc`, et une configuration pointant sur la configuration
mdoc de l'OP (`vci.credential_configuration_id =
puridentityserver-mso-mdoc`). Fichiers : `certification/plans/oid4vci-mdoc.json`,
sélecteur `oid4vci-mdoc` (`certification/selectors.sh`), écarts
`certification/expected-failures/oid4vci-mdoc.json` (et `-skips.json`).

La bascule HAIP s'accompagne de l'authentification client par attestation
(issues #304 / #172) : les seeds `puridentityserver-oid4vci-client{,2}` de
`certification/config.render.toml` sont en `attest_jwt_client_auth` et les
settings `client_attestation_issuer` / `client_attestation_jwks` configurent
l'attester de confiance attendu par la variante `client_attestation` du plan
(mêmes valeurs que `client_attestation.issuer` / `attester_jwks` des configs
de plan).

Le réglage `oid4vci_encryption_enabled = true` de `config.render.toml`
(issues #304 / #172) active le chiffrement ECDH-ES des credential
requests / responses (OID4VCI §8.2) : publication des blocs
`credential_request_encryption` / `credential_response_encryption` dans les
métadonnées d'émetteur, corps `/credential` acceptés en `application/jwt`
et réponses scellées en JWE quand le wallet le demande. La clé EC P-256 est
provisionnée à la première usage dans le store de cléf partagé.

PKI de credential (issue #304) : `credential_pki_path` et `mdoc_pki_path` de
`config.render.toml` pointent sur `certification/pki/credential-pki.json`
(racine RSA + leaf x5c du credential SD-JWT, `x5c=[leaf]` à l'émission) et
`certification/pki/mdoc-iaca.json` (IACA mdoc, profil IACA Table B.1 ; le
document signer est minté au démarrage avec l'issuer runtime). Les PEM ancre
des plans (`credential.trust_anchor_pem` +
`credential.status_list_trust_anchor_pem`, HAIP-6.1) sont
`pki/credential-root.pem` (plan `oid4vci`) et `pki/mdoc-iaca.pem` (plan
`oid4vci-mdoc`). Les deux fichiers sont régénérés de façon idempotente par
`uv run python certification/generate_pki.py` (`--force` pour tout
re-minter) ; si un PEM change, réinjecter le PEM correspondant dans les deux
plans.

Les champs de configuration VICAL (`credential.vical`, `credential.vical_url`),
affichés par la suite quand
`credential_format=mdoc`, restent vides : les contrôles d'ancre de confiance
qui les consomment sont court-circuités par `skipIfStringsMissing` (contrôle
interne de séquence, pas un saut de module — aucun module n'est ignoré).
`credential.trust_anchor_pem` / `credential.status_list_trust_anchor_pem`,
eux, sont renseignés (voir ci-dessus) : ce sont les ancre x5c du credential
et de la status list exigées par HAIP-6.1.

Rejeu : `bash certification/local/run-plan.sh oid4vci-mdoc`, ou
`workflow_dispatch` avec le filtre de plan `oid4vci-mdoc`.

### Plans `oid4vci-issuer-initiated` et `oid4vci-mdoc-issuer-initiated` : variante issuer-initiated (issue #306)

Même plan `oid4vci-1_0-issuer-haip-test-plan` que `oid4vci` /
`oid4vci-mdoc`, avec la variante
`vci_authorization_code_flow_variant=issuer_initiated` (sélecteurs dans
`certification/selectors.sh`, fichiers de plan
`plans/oid4vci-issuer-initiated.json` et
`plans/oid4vci-mdoc-issuer-initiated.json`, alias distincts). Deux
mécanismes coexistent dans ces plans :

- **modules `vci10issuer`** : au démarrage, le module expose son endpoint
  émulé `/test/a/{alias}/credential_offer` et passe en état `WAITING`,
  attendant la livraison de l'offre. Le hook `WAITING` du driver (6e patch
  `conformance-oid4vci-initiator.patch`, appliqué **en dernier** par
  `prepare-suite.sh`) appelle `OID4VCI_INITIATOR` →
  `local/oid4vci_initiator.py`, qui obtient un jeton `client_credentials`
  (client `certification-admin`, scope `openid4vci` ajouté à ses scopes
  dans `config.render.toml`), crée l'offre auprès de l'OP
  (`POST /credential-offer`, `subject=alice@example.com`, configuration de
  credential lue dans le fichier de plan) puis la livre par valeur
  (`GET .../credential_offer?credential_offer=<json>`) — 404 = échec
  (code non nul), autres 4xx/5xx = avertissement. L'initiateur ne livre
  que si le module attend réellement une offre (état `WAITING` via
  `GET /api/info/{id}`, `credential_offer_endpoint` exposé via
  `GET /api/runner/{id}`, entrée « Waiting for call to credential offer
  endpoint » en tête du journal via `GET /api/log/{id}`) : les modules
  sans attente (`issuer-metadata-test`, qui valide les métadonnées puis se
  termine) et l'attente transitoire de finalisation de `fireTestFinished()`
  (le module passe par `WAITING` avant `FINISHED`, endpoint encore exposé)
  sont écartés sans livraison — livrer dans ces cas produirait un
  changement d'état illégal et ferait échouer le module. Après chaque
  livraison, l'initiateur reste attaché au module et relivre une nouvelle
  offre à chaque nouvel état d'attente (second client de
  `happy-flow-multiple-clients`, que le driver n'invoque qu'une seule fois)
  jusqu'au terme du module ou d'un délai total de 1200 s. Sans la variable
  d'environnement, le hook est inerte ;
- **modules FAPI2SP du plan** : ils créent eux-mêmes l'offre
  (`VCIClientProfileBehavior.onStart()`) et l'ouvrent dans leur browser
  via le champ `vci.credential_offer_endpoint` des fichiers de plan
  (endpoint émulated du plan, valeur `by_value` par défaut), puis exigent
  l'écho de l'`issuer_state` dans la demande d'autorisation — d'où les
  `redirect_uris` des seeds `puridentityserver-oid4vci-client{,2}`
  étendus aux deux nouveaux alias dans `config.render.toml`.

Rejeu : `bash certification/local/run-plan.sh oid4vci-issuer-initiated`
(ou `oid4vci-mdoc-issuer-initiated`), ou `workflow_dispatch` avec le
filtre de plan correspondant.

Fichiers spécifiques :

| Fichier | Rôle |
| --- | --- |
| `plans/oid4vci-issuer-initiated.json` / `plans/oid4vci-mdoc-issuer-initiated.json` | configs des plans (alias dédiés, mêmes sections que `oid4vci` / `oid4vci-mdoc` + `vci.credential_offer_endpoint` : endpoint émulated du plan, ouvert par les modules FAPI2SP en `by_value`) |
| `conformance-oid4vci-initiator.patch` | patch du driver (appliqué **en dernier** par `prepare-suite.sh`) : dans `run-test-plan.py`, à l'état `WAITING`, appelle `OID4VCI_INITIATOR` (script Python) qui crée l'offre côté OP (`POST /credential-offer`, jeton `client_credentials` scope `openid4vci`) puis la livre sur le `credential_offer` émulé de la suite — sans la variable d'environnement, le hook est inerte |
| `local/oid4vci_initiator.py` | l'initiateur : jeton `certification-admin`, création de l'offre (`subject`, `credential_configuration_id` du plan), livraison par valeur (query `credential_offer`) après contrôle `WAITING` + `credential_offer_endpoint` exposé + marqueur d'attente en tête du journal (porte d'entrée), boucle de relivraison à chaque nouvel état d'attente jusqu'à `FINISHED`/`INTERRUPTED` (délai total 1200 s), 404 = échec (code non nul), autres 4xx/5xx = avertissement |

### Plan `oid4vp` : verifier OpenID4VP 1.0 Final / HAIP (issue #224)

Plan `oid4vp-1final-verifier-haip-test-plan` (alias `puridentityserver-oid4vp`),
**hors programme officiel** de certification, 14 modules joués — 5 positifs
(`happy-flow`, `minimal-cnf-jwk`, `present-credential-without-status`,
`request-uri-method-post`, `request-uri-fetched-twice`) laissés en **REVIEW**
par la suite (placeholder « capture d'écran » : page « Presentation acceptee »
du verifier) et 9 négatifs (`invalid-credential-signature`,
`invalid-kb-jwt-{nonce,aud,signature}`, `invalid-sd-hash`,
`kb-jwt-iat-{in-past,in-future}`, `wrong-vct`, `present-revoked-credential`)
terminant **PASSED** sur le 4xx immédiat du `response_uri` — `wrong-vct` exige
le contrôle du `vct` présenté contre les `vct_values` de la DCQL query,
`present-revoked-credential` le fetch de la status list référencée
(draft-ietf-oauth-status-list), les deux vérifiés par le verifier. Le module
`invalid-session-transcript` est
exclu du plan par `@VariantNotApplicable(sd_jwt_vc)` : il n'apparaît ni comme
module ni comme saut attendu.

Fichiers spécifiques :

| Fichier | Rôle |
| --- | --- |
| `plans/oid4vp.json` | config du plan : alias, `credential.signing_jwk` (clé d'émission des credentials SD-JWT, membre privé `d`), `client.request_object_trust_anchor_pem` (ancre X.509 du request object), sans section `browser` |
| `oid4vp-pki.json` | PKI statique du verifier (CA + leaf) référencée par `oid4vp_pki_path` de `config.render.toml` — le `client_id` `x509_hash:` et la chaîne `x5c` des request objects sont stables d'un run à l'autre |
| `conformance-oid4vp-initiator.patch` | patch du driver (appliqué avant `conformance-oid4vci-initiator` par `prepare-suite.sh`) : dans `run-test-plan.py`, à l'état `WAITING`, appelle `OID4VP_INITIATOR` (script Python) qui crée la demande côté OP (`POST /oid4vp/presentation_requests`) puis livre le `request_uri` sur l'`/authorize` émulé de la suite — sans la variable d'environnement, le hook est inerte |
| `local/oid4vp_initiator.py` | l'initiateur : livraison du `request_uri` (GET ou POST `request_uri_method=post`), 404 = échec (code non nul), autres 4xx/5xx = avertissement |

Le verifier doit être activé côté OP : `oid4vp_enabled = true`,
`oid4vp_pki_path` et `oid4vp_credential_jwks` (clé publique de
`credential.signing_jwk`) dans `certification/config.render.toml`. Sans
`oid4vp_credential_jwks`, le contrôle de signature du credential est escamoté
(mode witness) et le module `invalid-credential-signature` échouerait en
conditions réelles. Le module `present-revoked-credential` exige en plus le
fetch de la status list : en local, `setup.sh` exporte
`PURIDENTITYSERVER_OID4VP_STATUS_LIST_ALLOW_LOCAL_TARGETS=true` (la suite la
publie sur `localhost.emobix.co.uk`, destination loopback refusée par défaut
par la garde anti-SSRF) — en mode hébergé, la suite est sur une URL publique
et le réglage reste à `false`. Les deux workflows exportent `OID4VP_INITIATOR` (chemin
absolu, converti par `cygpath -m` sous git-bash) et
`OID4VP_INITIATOR_OP_URL` sur le step Lancement du driver.

Aucun `expected-failures` déclaré : le plan est sans écart (rejeu local du
2026-11-12 après le contrôle du `vct` et de la status list : 9 PASSED /
5 REVIEW, 0 FAILURE, 0 WARNING — `present-revoked-credential` exige le fetch
réel de la liste, `wrong-vct` le contrôle du type présenté). Rejeu :
`bash certification/local/run-plan.sh oid4vp`, avec captures réelles via
`python certification/capture_screenshots.py --base-url https://localhost:9443
--suite-url https://localhost.emobix.co.uk:8443 --out <dir>` puis
`SCREENSHOTS_DIR=<dir> bash certification/local/run-plan.sh
oid4vp` — sans `SCREENSHOTS_DIR`, la suite retombe sur le PNG de secours
(mode witness).

## Rejeu local pytest (supprimé)

L'ancien rejeu « sans docker » (`tests/conformance/`, 435 scénarios rejoués
in-process, marker `conformance`, job `conformance-tests.yml`) a été **supprimé** :
le harness local docker (section précédente) rejoue la vraie suite et couvre
les mêmes plans de bout en bout. Le mini-RP client qu'il embarquait vit
maintenant dans `samples/oidc_harness/` (habillé par les smoke tests
`samples/fapi1-client/` et `samples/fapi2-client/`).

## Dépannage

- **`setup.sh` s'arrête sur « entree hosts absente »** : la résolution de
  `localhost.emobix.co.uk` vers `127.0.0.1` est indispensable (callbacks de la
  suite + alias réseau docker). Ajouter `127.0.0.1 localhost.emobix.co.uk` au
  fichier hosts système — sous Windows : `C:\Windows\System32\drivers\etc\hosts`
  ouvert avec le Bloc-notes **en administrateur** (le même fichier que
  `/etc/hosts` vu par git-bash) — puis relancer `setup.sh`.
- **`ruff` / `mypy` / `pytest` introuvables après un `setup.sh`** : le
  bootstrap synchronise l'environnement avec `uv sync --extra sql` (sans
  `--extra dev`), ce qui échappe les outils de dev. Restaurer avec
  `uv sync --extra dev --extra sql --locked` — `uv run <outil>` re-synchronise
  ensuite normalement.
- **Modules bloqués en `WAITING` après une substitution manuelle du plan** :
  `{SUITEURL}` doit être remplacé **avec** sa slash finale
  (`https://localhost.emobix.co.uk:8443/`), sinon le `match` de callback devient
  `…8443test/…`, ne s'applique jamais et chaque module reste `WAITING` jusqu'au
  timeout. `run-plan.sh` applique la substitution correcte (même valeur que
  l'env `SUITE_URL` du workflow local).
- **L'OP ne répond pas** : le service Render libre s'endort après ~15 min
  d'inactivité ; le workflow patiente (cold start ~1 min) avant d'échouer.
- **`DELETE /register/{client_id}` en 404 `invalid_client`** (module en
  WARNING « Error when calling registration_client_uri ») : le build Render
  démarre pendant que l'ancienne instance sert encore ; au swap, le disque
  éphémère est recréé et les clients enregistrés par la suite disparaissent.
  Le workflow déclenche donc le hook après le réveil (discovery) et attend le
  changement de `kid` du JWKS avant de lancer la suite — voir le run
  `36681480504` (`oidcc-response-type-missing`).
- **Module en état WAITING qui ne termine pas** : c'est le navigateur Selenium
  de la suite qui exécute les tâches `browser` du plan. Consulter le
  `log-detail.html` du module dans l'interface de la suite pendant le run
  (logs visibles dans l'étape du workflow) ; ajouter un
  `"browser": [...]` plus précis dans le plan concerné.
- **Module en `WAITING` jusqu'au timeout (tous les plans)** : la page
  `implicitCallback` de la suite (y compris en flux `code`) envoie la soumission
  implicite (`implicitSubmitUrl`) au `DOMContentLoaded`, mais HtmlUnit émet cette
  requête **après** `document.readyState == "complete"` ; si le WebRunner ferme le
  navigateur (`driver.close()` dans son `finally`) aussitôt, la requête est
  annulée, le test instance ne reçoit rien et le module reste en attente jusqu'au
  timeout. Chaque plan termine donc ses tâches `browser` par deux tâches ancrées
  sur le callback de la suite (`{SUITEURL}test/a/*/callback?*` puis `#*`,
  exclusives du callback d'erreur `…/callback/<aléatoire>` qui ne porte pas cette
  page), qui attendent le marqueur posé par la page
  (`["wait", "id", "submission_complete", 30]`), ajouté une fois l'envoi effectué
  (ou après le repli de 5 s de la page). Le `match` doit rester ancré : un
  `*callback*` matcherait aussi l'`/authorize` de l'OP (qui contient
  `redirect_uri=…/callback` dans sa query) et ferait échouer les tests en page
  d'erreur.
- **`sub` vide dans l'id_token** : l'instance n'a pas `require_login = true`
  (config.render.toml) — l'utilisateur anonyme reçoit un code sans sujet ;
  activer le réglage pour forcer la page `/login` (remplie par le `browser`
  du plan) avant toute émission.
- **Plan inconnu** : la version de la suite peut renommer un plan/sélecteur ;
  l'erreur de `run-test-plan.py` liste les identifiants disponibles.
- **`git apply` échoue sur un patch `certification/*.patch`** : une nouvelle
  release publiée de la suite a dérivé le contexte des patches (la
  certification joue toujours la dernière release, issue #150) — rafraîchir le
  patch fautif : rejouer ses changements sur
  `$SUITE_DIR/scripts/conformance.py` puis le regénérer avec
  `git diff scripts/conformance.py` (valider la séquence complète des 5
  patches dans l'ordre du workflow).
- **Conflit d'alias entre plans** : deux plans qui partagent le même `alias`
  s'entre-stoppent sur l'instance hébergée (ou échouent en `409 ... alias ... in
  use`). Chaque plan doit porter un alias distinct ; le workflow applique le patch
  lieu de le recréer à chaque run. C'est aussi cette garantie qui rend la
  **parallélisation intra-run** sûre (issue #122) : les 4 jobs matrix ne
  partagent aucun alias et `release_alias` ne stoppe que le sien.
- **« Stopping test due to alias conflict »** : la suite réserve l'alias à la
  *création* de chaque module ; si le module précédent n'est pas encore terminé
  (timeout `CONFORMANCE_MODULE_TIMEOUT` dépassé, run annulé en cours de route…),
  elle l'interrompt avec ce message avant de laisser place au suivant. Le patch
  `conformance-alias-release.patch` fait l'inverse : le driver libère lui-même
  l'alias (`DELETE api/runner/{id}` + attente de l'état final) avant chaque
  création de module, et à la fin de chaque plan. Voir « Libération de l'alias ».
- **« has moved to INTERRUPTED » / « Timed out waiting »** : un module ne se
  termine pas. L'interruption vient soit d'un échec de *configuration/demarrage*
  (contrairement au conflit d'alias, où c'est le module **précédent** qui est
  arrêté), soit d'un module bloqué en `WAITING` (navigation/login côté navigateur
  de la Fondation) jusqu'au timeout. Le patch `conformance-interrupted-diagnostics.patch`
  complète le message de `wait_for_state` avec la cause réelle (statut, résultat,
  10 dernières entrées de `GET api/log/{id}`) pour la lire directement dans le log
  du job.
- **500 `test module not found`** : la suite hébergée a renommé ou supprimé un
  test alors que le plan réutilisé référence encore l'ancien id : chaque
  création de module échoue alors de façon déterministe (jusqu'à 28 réessais ×
  `CONFORMANCE_RETRY_TIMEOUT` par module). Le patch
  réutilisé contre le catalogue (`api/runner/available`) **avant** le run et
  recrée le plan si un module n'existe plus : la membership fraîche prend effet
  dès ce run (les tests renommés y repassent, les tests supprimés en
  disparaissent proprement). Ce 500 n'est jamais réessayé (1 tentative au lieu
  de 28). Le run suivant réutilise le plan ainsi recréé (plan le plus récent
  privilégié par `_plan_matching_configuration`).
- **« Aucun export pour le plan » (garde-fou du workflow)** : le plan a
  crashé avant tout module terminé (`run-test-plan` en code retour non nul,
  `results/` vide) — le step Lancement échoue aussi (code non nul propagé).
  Causes vécues (issue #113) : client statique absent de la config
  (« must contain a client configuration »), variante de plan manquante au
  sélecteur (« requires a value for variant … »), ou
  `ValidateMTLSCertificatesAsX509` en précondition échouée
  (« couldn't find required object … mutual_tls_authentication »). Corriger
  la config du plan (`plans/<plan>.json`, `config.render.toml`) ou le
  sélecteur de `certification.yml`.
- **`mtls` / `mtls2` obligatoires (plans fapi1 et fapi2)** : la suite FAPI1
  Advanced Final valide le certificat client en X.509 à chaque module
  (`ValidateMTLSCertificatesAsX509`, precondition = interruption fatale même
  en mode continue) et lit `config.mtls.*` / `config.mtls2.*` — soit les clés
  de **racine** du plan (pas dans `client`) : `fapi1.json` porte `mtls`,
  `mtls2` et `mtls.ca`/`mtls2.ca` (certificats auto-signés PEM, clé PKCS8) ;
  les plans `fapi2.json` / `fapi2-message-signing.json` portent aussi `mtls`
  et `mtls2` depuis l'issue #318 (bascule en `client_auth_type=mtls`, clés
  RSA 2048 auto-signées mintées par `generate_pki.py`, `mtls.ca` facultatif).
- **Liaison mTLS des jetons (RFC 8705, issue #127)** : le flag
  `tls_client_certificate_bound_access_tokens` (par client) exige la
  présentation d'un certificat à chaque appel `/token` (et `/bc-authorize`),
  émet `cnf.x5t#S256` sur les access tokens et lie les refresh tokens au
  certificat d'émission. **Les 2 clients statiques FAPI1 de
  `config.render.toml` portent le flag** (issue #144) : la suite FAPI1 impose
  le sender-constrain mTLS, alors que les clients FAPI2 — sans flag, leur
  sender-constrain reste DPoP — authentifient en `tls_client_auth` avec le
  même certificat aux endpoints `/par` et `/token` (issue #318). L'OP lit le
  PEM via deux sources : le contexte TLS
  direct d'uvicorn, ou — derrière un proxy de terminaison — les en-têtes
  dont les noms sont configurables (`client_certificate_header` /
  `client_certificate_dn_header` dans `config.toml`, défauts
  `X-SSL-Client-Cert` / `X-SSL-Client-S-DN`). Ces en-têtes ne sont crus
  qu'avec le **secret partagé** `X-Proxy-Secret`
  (`client_certificate_proxy_secret`, fail-closed — CWE-290 / issue #320) :
  le proxy doit l'injecter (`proxy_set_header X-Proxy-Secret …`) et l'OP doit
  porter la même valeur en variable d'environnement
  `PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET` (jamais committée) —
  local : généré/substitué par `local/setup.sh` ; instance hébergée : voir
  `docs/certification-proxy.md` (secret de la VM Oracle + variable Render,
  à mettre à jour **avant** tout run après déploiement de l'issue #320).
  Sur l'instance Render derrière
  Cloudflare : activer mTLS sur le hostname (CA managée — le certificat CF
  est alors injecté dans `mtls.cert`/`mtls.key` du plan — ou BYOCA, plan
  Enterprise), poser une Transform Rule RFC 9440 (`cf.tls_client_auth.cert`
  → `X-SSL-Client-Cert`, gate `cert_verified`, Remove avant Set), puis
  activer dans cet ordre : (1) CF mTLS + Transform Rules, (2) déploiement du
  code, (3) flip des seeds `config.render.toml`, (4) rejeu. **Plafond
  environnemental** : la liste de cipher du edge Cloudflare accepte un
  certificat ECDSA (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`) que le check
  `DisallowInsecureCipher` (FAPI1-ADV-8.5-x, liste RSA-only) rejette — les
  modules `ensure-mtls-holder-of-key` / `bare` resteront FAILED sur ce seul
  check derrière CF ; le module `refresh-token` peut devenir 100 % vert.
  Tant que ces deux points ne sont pas levés (CF mTLS + flip des seeds), le
  plan **fapi1 garde ses modules FAILED sur le run hébergé** (à la demande,
  en mode strict depuis l'issue #218 — ces modules y font donc échec ; la
  sortie stricte #130 concerne le workflow local, où fapi1 passe).
  Démo locale hermétique : `samples/mtls-holder-of-key-client/` (en-têtes
  proxy personnalisés, PEM `\n`-échappé, 8 étapes).
- **OP déployé sans la config de la branche** (`error=invalid_client` au PAR) :
  `render.yaml` verrouille `branch: main` — le workflow ajoute `ref=$GITHUB_SHA`
  au deploy hook Render pour déployer le commit exact du run.
- **ERREUR sur Redis/nginx** : relancer ; le premier pull des images
  `registry.gitlab.com/openid/conformance-suite` est long (~10 min).

## Rejeu avec OpenID 2.0 migration active (issue #201)

Le flag `openid20_migration_enabled` est **désactivé par défaut** dans le code.
Il n'existe que pour couvrir le chemin OpenID 2.0 → OpenID Connect lors d'une
release ou d'un audit.

Avant une release impliquant le chemin de migration, valider le bilan en mode
flag ON :

1. Basculer le flag dans `certification/config.render.toml`
   (`openid20_migration_enabled = true`).
2. Rejouer **les 19 plans en matrix** (workflow `Certification OIDC (Local)` sur
   une branche de test, `plan=all`, sortie stricte) — ou en séquentiel via
   `certification/local/run-plan.sh` — avec les captures REVIEW obligatoires.
3. Comparer par plan les compteurs `PASSED`/`REVIEW` et vérifier **0 FAILED
   inattendu** (tout écart déclaré et expliqué).
4. Remettre `openid20_migration_enabled = false` dans `config.render.toml`, sauf
   décision documentée de garder l'activation dans la configuration de
   certification uniquement.

Dernier rejeu complet validé (issue #201, run local 40554511718) : 11 plans
stricts verts — 475 modules, 0 hors `PASSED`/`REVIEW`/`SKIPPED`.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `render.yaml` / `Dockerfile` / `.dockerignore` | déploiement de l'OP sur Render (SQLite, disque éphémère) |
| `config.render.toml` | config de l'instance de certification (registre dynamique ouvert, users de démo, `require_login = true`, `subject_pairwise_seed` pour les modules sector du plan dynamic, 2 clients statiques FAPI1 `private_key_jwt` + JWKS public, 2 clients FAPI2 `tls_client_auth` + `tls_client_auth_subject_dn` — issue #318) |
| `generate_pki.py` / `pki/` | génération idempotente (`--force` pour re-minter) des PKI commises : `pki/credential-pki.json` + `credential-root.pem` (racine/leaf x5c du credential SD-JWT, `credential_pki_path`), `pki/mdoc-iaca.json` + `mdoc-iaca.pem` (IACA mdoc, `mdoc_pki_path` ; le document signer est minté au démarrage de l'OP) — les PEM servent d'ancre `credential.*_pem` aux plans oid4vci — et `pki/fapi2-client{,2}.json` (certificats client mTLS RSA auto-signés, injectés dans les blocs `mtls`/`mtls2` des plans fapi2, issue #318) |
| `plans/basic|implicit|hybrid|formpost|dynamic|ciba|ciba-ping|fapi1|fapi2|fapi2-message-signing|ekyc|federation|oid4vci|oid4vci-mdoc|oid4vci-issuer-initiated|oid4vci-mdoc-issuer-initiated|oid4vp|ssf-transmitter.json` | configs des plans de la suite (alias **unique par plan**, discovery, règles navigateur login/consent ; `ciba`/`ciba-ping` partagent le plan `fapi-ciba-id1-test-plan` en variantes `ciba_mode=poll` / `ciba_mode=ping` — alias distincts ; fapi1/fapi2/fapi2-message-signing portent aussi `client`/`client2` en clé privée et `resource` ; `ekyc` porte la configuration eKYC `ekyc.verified_claims_request_list` ; `federation` porte l'Entity Identifier de l'OP, l'ancre de confiance `{SUITEURL}test/a/puridentityserver-federation/trust-anchor` et les clés de test RP/ancre du template officiel ; `oid4vp` porte le `credential.signing_jwk` et l'ancre `client.request_object_trust_anchor_pem` du verifier ; `oid4vci`/`oid4vci-mdoc` portent `resource.resourceUrl` (protected-resource), la section `credential` (PEM ancre x5c + status list, HAIP-6.1) et les `override` navigateur (refus de consentement, `match-limit` PAR) empruntés à `fapi2` ; les variantes `*-issuer-initiated` ajoutent `vci.credential_offer_endpoint`, issue #306 ; `ssf-transmitter` porte `ssf.transmitter.issuer` + le client seed `certification-ssf-transmitter` en `client_secret_basic` avec `{SSF_CLIENT_SECRET}`, issue #328) |
| `conformance-screenshots.patch` | patch du driver : remplit les placeholders REVIEW « capture d'écran » avec la **capture réelle** du module (`SCREENSHOTS_DIR/<testName>.png`) — avec `SCREENSHOTS_DIR` défini (CI), un fichier absent/vide/trop lourd lève une erreur fatale (captures obligatoires, issue #161) ; sans variable (exécution manuelle), le PNG 1x1 de secours, après une période de tolérance `SCREENSHOT_FILL_GRACE` (60 s) pendant laquelle le module a le droit de se terminer seul, pour que les modules Core se terminent sans intervention humaine (mode hébergé) |
| `capture_screenshots.py` | rejoue les scénarios de relecture (4 Core, 6 dynamic, 2 FAPI1 « page », 1 fédéré, 5 positifs du plan `oid4vp` — 18 PNG, issues #214 et #224) contre l'OP (Playwright/chromium headless) et dépose les PNG `screenshots/<testName>.png` ensuite téléversés par le driver — `--base-url` = OP, `--suite-url` = base des callbacks de la suite (hébergée par défaut, `https://localhost.emobix.co.uk:8443` en local) |
| `conformance-alias-release.patch` | patch du driver : libère l'alias avant chaque création de module (et à la fin du plan), pour qu'un module encore actif ne soit jamais interrompu par « alias conflict » |
| `conformance-ssf-trigger.patch` | 7ᵉ patch du driver (issue #328) : juste avant la création du module `openid-ssf-transmitter-stream-caep-interop`, lance `local/ssf_event_trigger.py` et attend son ack `BASELINE_OK` (inventaire des streams) **avant** de créer le module, puis récupère son code retour en fin de module — sans `SSF_EVENT_TRIGGER`, le hook est inerte |
| `conformance-interrupted-diagnostics.patch` | patch du driver : quand un module est interrompu ou dépasse le timeout, affiche dans la CI la cause réelle (statut, résultat + 10 dernières entrées du journal du test) au lieu d'un simple « has moved to INTERRUPTED » / « Timed out waiting » |
| `prune_stale_plans.py` | purge en fin de run : `DELETE /api/plan/{id}` sur les plans non publies les plus anciens, regroupés par **alias** (`alias: puridentityserver-<plan>`, pas `planName` qui porte le type OIDF — le filtre `planName` ne matchait jamais, issue #132) ; conserve la dernière version non publiée par alias (défaut `KEEP_PLANS=1`), jamais les plans publiés (l'API refuse en 405) |
| `report.py` | génère la page statique GH Pages à partir des JSON exportés ; recopie les captures réelles dans `_site/screenshots/` (`--screenshots`) et les affiche dans la section du module correspondant |
| `local/setup.sh` | bootstrap du harness **auto-hébergé** : alias réseau, clone + déploiement docker de la suite, cert auto-signé + nginx mTLS `op`, **secret partagé proxy ↔ OP** (généré dans `local/proxy-secret`, substitué `__PROXY_SECRET__` dans la copie du nginx montée en volume, exposé à l'OP via `PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET` — issue #320), config OP locale (issuer `https://op:9443`), OP uvicorn, attente de disponibilité |
| `local/nginx-mtls.conf` | nginx de terminaison mTLS devant l'OP local : certificat client optionnel (`optional_no_ca`), extraction `$ssl_client_escaped_cert` → `X-SSL-Client-Cert` (pas de newline brute) + `X-Proxy-Secret` (placeholder `__PROXY_SECRET__` substitué par `setup.sh`, fail-closed issue #320), proxy vers l'OP uvicorn de l'hôte |
| `local/ssf_event_trigger.py` | déclencheur d'événements CAEP (issue #328) : inventaire des streams (`ssf.read`), attente de leur création (relances), puis `POST /admin/ssf/events` `session-revoked` + `credential-change` (jeton `certification-admin`) — appelé par le hook du 7ᵉ patch pour le seul module `openid-ssf-transmitter-stream-caep-interop` ; ack `BASELINE_OK` sur stdout, trace sur stderr |
| `../.github/workflows/certification.yml` | workflow hébergé à la demande (`workflow_dispatch` uniquement) : `prepare` (deploy + captures, une fois), `plan` (les 19 plans en **trois vagues** - `dynamic` seul puis `ssf-transmitter` seul (isolation des rotations de clés, vague 1 et 2) puis les 17 autres en parallèle, cf. le déroulé du workflow ci-dessous ; les 9 du programme officiel **plus** `ciba-ping`, `ekyc` (identité assurance), `federation` (OpenID Federation 1.1) et les plans `oid4vci` / `oid4vci-mdoc` (émetteur VCI, formats SD-JWT VC et mdoc, variante `wallet_initiated`), `oid4vci-issuer-initiated` / `oid4vci-mdoc-issuer-initiated` (variante `issuer_initiated`, issue #306), `oid4vp` (verifier OpenID4VP), `ssf-transmitter` (transmitter SSF/CAEP, issue #328) et `authzen` (PDP Authorization API 1.0, issue #174), hors programme officiel — un job matrix chacun, **mode strict** : tout module hors SUCCESS/REVIEW met le job en échec), `report` (fusion des exports en artefact - publication OIDC des résultats à venir) |
| `../.github/workflows/certification-local.yml` | workflow **auto-hébergé strict** : déclenché à chaque merge sur `main`, sur les PR (`certification/**`) et à la demande ; 18 plans en matrix (les 19 de l'hébergé), code non nul du driver = job en échec, job `capture` **bloquant** (Playwright, artefact `certification-local-screenshots`, #158/#161 : captures REVIEW obligatoires), **publication GitHub Pages** (sauf sur les PR) |

## Captures d'écran des modules de relecture (modes hébergé et local)

Certains modules Core s'arrêtent sur un événement **REVIEW** demandant une capture
d'écran : sans intervention, le driver attend jusqu'au timeout
`CONFORMANCE_MODULE_TIMEOUT` puis marque le module en échec. Sur l'instance hébergée,
l'« upload » se fait à la main via la console navigateur — impossible en CI. Les
quatre modules concernés (verdicts `review` du run de référence) captent chacun une
page différente de l'OP :

| Module | Page capturée |
| --- | --- |
| `oidcc-response-type-missing` | erreur 400 « Paramètres requis manquants : `response_type` » (avant login) |
| `oidcc-ensure-registered-redirect-uri` | erreur 400 `invalid_redirect_uri`, servie avant login |
| `oidcc-prompt-login` | second formulaire de connexion (`prompt=login`) |
| `oidcc-max-age-1` | second formulaire de connexion (`max_age=1`, une seconde après le premier) |

Les modules FAPI1 « page » sont du même ressort : leurs
placeholders REVIEW attendent la page d'erreur réellement servie par l'OP. Les
14 autres modules FAPI1 et les 4 modules FAPI2 reçoivent leur erreur par une 302
vers la callback (RFC 6749 §4.1.2.1, issues #160/#178) et passent sans capture —
le retrait des 18 captures devenues inutiles est tracé en issue #214. Le plan
`federation` n'attend plus aucune capture depuis l'issue #352. Deux
étapes couvrent ce besoin :

1. **`capture_screenshots.py`** (étape « Captures d'écran réelles des modules de
   relecture ») : enregistre un client via RFC 7591, rejoue les **scénarios de
   relecture** (les 4 modules Core du tableau, les 6 modules du plan dynamic —
   arbitrages de `redirect_uri` absente/supplémentaire/non concordante et pages
   de connexion des clients DCR porteurs d'un `logo_uri`/`policy_uri`/`tos_uri`,
   issue #168 —, les 2 modules FAPI1 servis en page HTML
   et les 5 modules
   positifs du plan `oid4vp` — round-trip wallet complet puis page «
   Presentation acceptee » du verifier listant les claims du credential
   présenté, issues #224 et #302 — 17 PNG au total) avec
   chromium headless contre l'OP (`--base-url`),
   **contrôle chaque page
   avant export** (statut 400 + marqueur `<code>` du motif — ou extrait « manquants
   : redirect_uri » pour la page sans code de motif, ou titre et
   `form[action="/login"]`) puis dépose
   `screenshots/<testName>.png` — PNG sous les 500 Ko imposés par l'ImageAPI de la
   suite. Le callback des clients Core de capture est `https://rp.example.invalid/callback`
   (RFC 2606) : la navigation finale échoue au DNS, erreur que le script absorbe ;
   les clients FAPI statiques utilisent le callback de la suite (`--suite-url` :
   hébergé `https://www.certification.openid.net`, local
   `https://localhost.emobix.co.uk:8443`) et l'`aud` des assertions est lu au
   discovery de l'OP (issuer local `https://op:9443`). L'étape est
   **bloquante** (issue #161) : le script exige les captures attendues et un échec
   (installation du navigateur, OP indisponible, scène invalide…) fait échouer
   le run — plus aucun repli silencieux en CI. Les deux workflows l'exécutent :
   - **mode hébergé** : dans le job `prepare` contre l'instance Render, résultat
     publié en artefact `certification-screenshots` (18 captures) ;
   - **mode local** (#158) : job `capture` de `certification-local.yml` contre
     l'OP local (`https://localhost:9443`, cert auto-signé), **une seule fois par
     run** (18 captures), artefact
     `certification-local-screenshots` que les jobs `plan`
     téléchargent (env `SCREENSHOTS_DIR`, substitution du PNG de secours) et que
     le job `report` intègre au rapport.
2. **`conformance-screenshots.patch`** couple deux points du driver :
   - `conformance.py` : `screenshot_data_uri(test_name)` lit
     `SCREENSHOTS_DIR/<testName>.png` (répertoire fourni à l'étape des plans) ;
     `fill_required_screenshots(module_id, test_name)` liste les placeholders en
     attente (`GET api/log/{id}/images`, entrées avec le champ `upload`) puis les
     remplit (`POST api/log/{id}/images/{placeholder}`) avec cette **capture réelle** ;
     avec `SCREENSHOTS_DIR` défini (les deux workflows), un fichier absent, vide
     ou trop volumineux **lève une erreur fatale** et fait échouer le driver
     (captures obligatoires, issue #161) ; sans variable (exécution manuelle
     hors CI), il replonge sur le **PNG 1x1 de secours** (data URI
     `image/png`) ;
   - `run-test-plan.py` : appel de cette méthode pour les modules purement OP
     (pas de client à piloter), **après une période de tolérance** puis l'attente de
     `FINISHED`.

Le remplissage déclenche `setTestReviewNeeded`, ce qui relance le module jusqu'à
son terme : le verdict reste `REVIEW` (la suite n'attend que le justificatif), mais
la preuve exhibée est désormais la page réellement servie par l'OP, téléversée dans
le même run. Le rapport la rend visible aux deux endroits où l'on regarde un run :
la **page GitHub Pages** (`report.py --screenshots` recopie les PNG dans
`_site/screenshots/` et les affiche dans la section du module) et l'artefact
`certification-screenshots` (hébergé) ou `certification-local-screenshots` (local).
Le PNG de secours ne survit qu'à une exécution manuelle sans `SCREENSHOTS_DIR` :
en CI, la capture réelle de chaque module de relecture est exigée et son absence
fait échouer le run (issue #161).

### Captures du plan `federation` : aucune depuis l'issue #352

Le plan `federation` n'attend **plus aucune** capture. Ses 12 modules
`…-invalid-*` exigeaient jadis la page d'erreur photographiée ; depuis
l'issue #211, l'OP redirige le refus de tout request object fédéré vers la
`redirect_uri` du request object (validée contre la trust chain) : la suite
reçoit l'erreur par redirection et conclut le module **sans** placeholder de
capture. Le dernier d'entre eux, `invalid-client-id-in-request-object`
(`client_id` d'Entity Identifier inconnu), tombait sur la page 400
`invalid_client` (trust chain du `client_id` injoignable, RFC 6749 §4.1.2.1)
et restait en REVIEW avec sa capture autonome (issue #212) : depuis l'issue
#352, l'OP **retourne** ce refus au RP par la même 302 — le repli lit l'`iss`
lisible du request object (entité signataire dont la trust chain résout) et
valide la `redirect_uri` demandée contre ses `redirect_uris` publiés. Le
scénario de capture dédié (`_capture_federation_scenarios`) a été supprimé de
`capture_screenshots.py`. Un mini-stub hébergeant la trust chain pour
rejouer les 13 scénarios (`federation_capture_stub.py`, ancre seconde de
l'OP) avait déjà été retiré — inutile tant que les modules tournent en SUCCESS.
Une régression en REVIEW se verrait en échec strict (le dossier des captures
reste fourni à chaque plan dans `certification.yml`).

Le remplissage **immédiat** est interdit : le watcher de placeholders
d'`AbstractTestModule` conclut le test dès que la liste est vide pendant que le
module est `WAITING`, donc la finalisation démarre pendant que le navigateur
scripté est encore actif — les modules qui passent ensuite par le callback
(ex. `oidcc-ensure-request-without-nonce-fails`) échouent alors avec
*« runInBackground called after runFinalisationTaskInBackground »*
(module `INTERRUPTED`). Le driver attend donc d'abord `FINISHED` pendant
`SCREENSHOT_FILL_GRACE` secondes (60 par défaut) et ne remplit les placeholders
qu'en cas de dépassement de ce délai ; seul ce dépassement de délai est
rattrapé silencieusement, les autres erreurs sont propagées.

## Alias des plans : un plan par run (issue #132)

Chaque plan porte un **alias stable et distinct** : `puridentityserver-basic`,
`puridentityserver-implicit`, `puridentityserver-hybrid`. Sur l'instance hébergée
de la Fondation, cet alias est l'identité du test : tous les modules créés depuis
un plan l'héritent, et la suite **stoppe (ou rejette en 409)** tout nouveau module
qui réclame un alias déjà en cours d'utilisation. D'où la règle : les plans
ne doivent jamais partager le même alias, et un plan ne doit pas être recréé
en cours de run.

ses propres plans** (`POST /api/plan`, 1 run = 1 plan). Avantage : le lien
`plan-detail` est honnête (pas de mélange des modules des runs passés) et un
plan vert devient un candidat de publication (`POST /api/plan/{id}/publish`)
sans devoir nettoyer la membership stale.

**Purge en fin de run** : `certification/prune_stale_plans.py` liste les plans
du user (`GET /api/plan`), groupe par **alias** (`alias: puridentityserver-<plan>` ;
le champ `planName` porte le type de plan OIDF — ex. `oidcc-basic-...` — et ne
portait donc jamais notre préfixe : la purge restait silencieusement vide,
d'où l'accumulation à 48 plans), conserve la **dernière version non publiée**
par alias (défaut 1, réglable via `KEEP_PLANS`) et `DELETE` les autres par
alias - **jamais un plan publié** (l'API répond 405/403, traité en no-op).
Appelé par le job `report` de `.github/workflows/certification.yml`
(après la publication des artefacts). Le compte `CONFORMANCE_TOKEN` est requis ;
sans lui, la purge est ignorée silencieusement.

`conformance-alias-release.patch` reste appliqué : il libère l'alias avant
chaque création de module (`release_alias`), condition nécessaire même avec
des plans frais (cf. « Libération de l'alias »).

## Libération de l'alias : plus de « Stopping test due to alias conflict »

La suite réserve l'alias **au moment de la création** de chaque module
(`TestRunner.createTestAlias`) : si le test qui détient encore l'alias n'est pas
`FINISHED` / `INTERRUPTED`, elle l'arrête avec
*« Stopping test due to alias conflict - before this test finished, you have
started another test using the same alias »*. Concrètement, cela se produisait
dans deux cas :

1. **un module dépasse `CONFORMANCE_MODULE_TIMEOUT`** (il reste `WAITING` /
   `RUNNING` côté Fondation) : le driver enregistre l'échec et crée le module
   suivant, ce qui interrompt le précédent ;
2. **un run est annulé en cours de route** (push pendant le run, job tué) : ses
   modules continuent de tourner sur l'instance et le run suivant les interrompt
   dès sa première création.

Le patch `conformance-alias-release.patch` ajoute `Conformance.release_alias(alias)` :

- `GET api/runner/running` ne renvoie que **nos** tests (filtre côté serveur sur le
  propriétaire) ; pour chacun, `GET api/info/{id}` donne `alias` + `status` ;
- tout test portant notre alias et non encore finalisé est arrêté par nos soins
  (`DELETE api/runner/{id}` → *« The test was requested to stop via the conformance
  suite API »*) puis suivi jusqu'à `INTERRUPTED` (timeout 180 s) ;
- l'appel est fait **avant chaque création de module** et **à la fin de chaque plan** :
  la revendication de l'alias se fait donc toujours sur un détenteur déjà finalisé,
  d'où plus jamais le message de conflit.

Deux compléments côté workflow : `concurrency.cancel-in-progress: false` sérialise
les runs (un run en cours n'est plus tué en laissant ses modules orphelins), et les
modules qui restent bloqués sont arrêtés à la fin du plan plutôt que d'attendre le
prochain run. Au sein d'un run, les plans parallèles (issue #122) ne se gênent
pas : alias distincts par plan + `release_alias` limité au sien. Seule la
rotation des clés (module `oidcc-server-rotate-keys`, porté par `dynamic`)
riposte entre plans : elle est isolée en vague 1 (le run hébergé attend la fin
du job `dynamic` avant de lancer les dix autres), les dix autres plans ne
tournant qu'après elle.
