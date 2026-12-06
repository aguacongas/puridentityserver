# Test manuel : receiver Shared Signals (SSF / RISC, issue #327)

Script de démonstration/test manuel du **receiver OpenID Shared Signals
Framework** de PurIdentityServer : l'OP reçoit des **SET poussés** (RFC
8935) par un transmitter tiers configuré et **révoque localement** les
jetons du sujet concerné (profil RISC `sessions-revoked`).

Le script [`smoke_test.py`](smoke_test.py) lance :

- un **transmitter statique** (module [`transmitter.py`](transmitter.py),
  port `8011`) qui publie la metadata SSF
  (`/.well-known/ssf-configuration`) et son JWKS, puis **signe et pousse**
  les SET vers l'OP ;
- un serveur PurIdentityServer dédié (port `8128`, configuration générée
  par [`smoke_common.py`](../smoke_common.py) : client confidentiel
  `sample-ssf-receiver-client` déclarant son `sse_transmitter`, flag
  `ssf_enabled`).

Le scénario vérifie :

1. le transmitter local publie metadata (`issuer`, `jwks_uri`) et JWKS
   (`kid` aligné sur les SET signés) ;
2. connexion d'Alice (`POST /login`) puis émission d'un code
   d'autorisation (`/authorize`, Authorization Code) ;
3. échange du code contre un `access_token` (client confidentiel) ;
4. `/userinfo` rend le `sub` local d'Alice (UUID du pont identité) ;
5. `/introspect` du jeton → `active: true` ;
6. `POST /sse/events` avec un corps JSON (pas un JWT) → **400
   `invalid_request`** ;
7. SET d'événement `verification` (connu mais non traitable localement)
   → **200 ack silencieux**, le jeton reste actif ;
8. SET d'un issuer **non déclaré** et SET signé par une **autre clé** →
   **400** (jamais de 500), le jeton reste actif ;
9. SET RISC `sessions-revoked` pour Alice → **200 `{}`** ;
   `/introspect` bascule en `active: false` et `/userinfo` répond 401
   (révocation locale du sujet) ;
10. rejeu du même SET → **200 ack** sans re-traitement (anti-replay,
    fenêtre 600 s).

## Exécution

```bash
uv run python samples/ssf-receiver-client/smoke_test.py
```

Transmitter et serveur sont lancés par le test lui-même (aucun port à
préparer, deadline 120 s).

## Scénario manuel (serveur par défaut, port 8000)

La configuration par défaut du dépôt (`config.toml`) contient déjà le
client `sample-ssf-receiver-client` (issuer du transmitter =
`http://127.0.0.1:8011`, `ssf_enabled = true`).

1. **Lancer le transmitter statique** (metadata + JWKS sur le port 8011,
   clé créée à la volée et persistée dans le répertoire temporaire de
   l'OS) :

   ```bash
   uv run python samples/ssf-receiver-client/transmitter.py serve
   ```

2. **Lancer l'OP** (autre terminal) :

   ```bash
   uv run python -m puridentityserver
   ```

3. **Obtenir un access_token pour Alice** (Authorization Code) — dans un
   troisième terminal, avec un cookie jar :

   ```bash
   curl -s -c jar.txt -o /dev/null -w "%{http_code}\n" ^
     -X POST http://127.0.0.1:8000/login ^
     -H "Content-Type: application/x-www-form-urlencoded" ^
     -d "username=alice@example.com&password=password&next=http://127.0.0.1:8000/authorize"
   ```

   puis ouvrez dans le navigateur (ou reprenez la redirection `next`
   avec `-L`) :

   ```text
   http://127.0.0.1:8000/authorize?response_type=code&client_id=sample-ssf-receiver-client&redirect_uri=http://127.0.0.1:8000/callback&scope=openid%20profile&state=st
   ```

   et échangez le code reçu sur `redirect_uri` :

   ```bash
   curl -s -X POST http://127.0.0.1:8000/token ^
     -H "Content-Type: application/x-www-form-urlencoded" ^
     -d "grant_type=authorization_code&code=<CODE>&redirect_uri=http://127.0.0.1:8000/callback&client_id=sample-ssf-receiver-client&client_secret=sample-ssf-receiver-secret"
   ```

4. **Vérifier l'état du jeton** puis relever le `sub` d'Alice :

   ```bash
   curl -s -X POST http://127.0.0.1:8000/introspect ^
     -H "Content-Type: application/x-www-form-urlencoded" ^
     -d "token=<ACCESS_TOKEN>&client_id=sample-ssf-receiver-client&client_secret=sample-ssf-receiver-secret"
   curl -s http://127.0.0.1:8000/userinfo -H "Authorization: Bearer <ACCESS_TOKEN>"
   ```

5. **Pousser un SET** (le `--sub` doit être le `sub` relevé à l'étape 4 ;
   l'`aud` est l'issuer de l'OP) :

   ```bash
   uv run python samples/ssf-receiver-client/transmitter.py push ^
     --target http://127.0.0.1:8000 --sub <SUB> --aud http://127.0.0.1:8000
   ```

   → `HTTP 200 {}` ; re-lancez l'introspection : **`active: false`**,
   et `/userinfo` répond `401 invalid_token` (« Sujet révoqué »).

6. **Rejouer le même SET** : le push affiche le SET signé ; rejouez-le
   tel quel (même `jti`) :

   ```bash
   curl -s -X POST http://127.0.0.1:8000/sse/events ^
     -H "Content-Type: application/secevent+jwt" ^
     --data "<SET_AFFICHE>"
   ```

   → `200 {}` ack **sans** re-traitement (anti-replay, fenêtre 600 s) ;
   le jeton révoqué n'est pas révoqué deux fois et un `jti` déjà traité
   ne peut pas être rejoué pour déclencher une seconde action.

## Notes

- Le receiver est **monté conditionnellement** : `ssf_enabled = true`
  **et** au moins un client seed déclarant `sse_transmitter`. Sans
  cela, `POST /sse/events` répond `404`.
- `sse_transmitter` accepte l'issuer du transmitter (résolution de sa
  metadata `/.well-known/ssf-configuration` pour vérifier la signature)
  ou l'URL directe de ce document ; une table `{issuer, events}` borne la
  souscription à certains événements.
- Seuls les `sub_id` **locaux** sont révoqués (format `iss_sub`,
  `iss` = issuer local ou déclaré, `sub` résolu par le user store) ;
  un `sub` inconnu ou un format `opaque` → `400`.
- L'anti-replay retient le `jti` **après** validation sémantique, pendant
  600 s ; un SET déjà traité est donc acquitté `200` sans effet.
- Voir [`docs/ssf.md`](../../docs/ssf.md) pour le détail du receiver.
