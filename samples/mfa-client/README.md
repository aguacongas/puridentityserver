# Test manuel : authentification forte MFA (TOTP + codes de secours + step-up ACR)

Script de démonstration de l'**authentification forte** de
PurIdentityServer (issue #286 + étape #373 : step-up ACR). Il lance un
serveur en sous-processus avec une configuration **spécifique à ce
test** (générée par `smoke_common.py` : port `8132`, `mfa_enabled =
true`, compte seed `alice@example.com`, clients `mfa-stepup` et
`mfa-default-acr`) puis joue
le cycle de vie complet du second facteur, puis le parcours **step-up
`loa1` → `loa2`** et le **défaut ACR client** (issue #374). Le code TOTP est calculé par le script lui-même
(`puridentityserver.identity.totp`, RFC 6238) exactement comme le
ferait une application d'authentification tierce. Un second serveur
(port `8133`, configuration par défaut) prouve que `mfa_enabled` éteint
n'expose **aucune** route `/mfa` et ne publie **aucun** `loa2` en
discovery.

Le scénario vérifie :

1. `GET /mfa` sans session → **302** vers `/login` avec `next` reconduit
   (aucune page MFA hors session) ;
2. connexion puis `GET /mfa` → page d'enrollment : QR code SVG en data
   URI, clé manuelle base32 et lien d'annulation `mfa=cancelled` ;
3. `POST /mfa` `action=enroll` avec le code TOTP courant → page des
   **10 codes de secours** (affichés une seule fois) ;
4. `GET /mfa` → la page bascule sur la vérification (« 10 codes de
   secours restants ») ;
5. `action=verify` avec un code TOTP → **302** de retour ; rejeu du même
   code → erreur « code invalide » (anti-rejeu `last_totp_step`) ;
6. vérification par un code de secours → **302** ; son rejeu → refus,
   les autres codes restent valides (usage unique) ;
7. `action=regenerate` avec un code de secours valide → 10 nouveaux
   codes, sans recouvrement avec les précédents ;
8. reconnexion (la session repasse `loa1`) puis demande
   `acr_values=urn:openid:eap:loa2` → **302** `/mfa?next=<URL
   d'autorisation>` (step-up) — discovery publie `loa2` tant que
   `mfa_enabled` est actif ;
9. vérification MFA avec `next` = la demande → **302** de retour sur
   `/authorize`, cookie réécrit au niveau `loa2` ;
10. rejeu de la demande → `code` → échange `/token` →
    **`id_token.acr = urn:openid:eap:loa2`** (le niveau revendiqué n'est
    jamais supérieur à la preuve obtenue) ;
11. client `mfa-default-acr` seedé avec
    `default_acr_values = ["urn:openid:eap:loa2"]` (issue #374) :
    demande `/authorize` **sans** `acr_values` → **302** `/mfa?next=…`
    (le défaut client sert de cible step-up) → vérification → rejeu →
    `id_token.acr = urn:openid:eap:loa2` ;
12. serveur par défaut (`mfa_enabled` absent) → `GET /mfa` **404** et
    `urn:openid:eap:loa2` absent de `acr_values_supported`.

## Lancement

```bash
uv run python samples/mfa-client/smoke_test.py
```

Résultat attendu : les 12 étapes s'affichent avec `OK`, puis
`=== SCÉNARIO OK en <n>s ===`.

## Essai manuel avec une vraie application d'authentification

1. Activez la MFA dans `config.toml` (ou par variable d'environnement) :

   ```toml
   [settings]
   mfa_enabled = true
   ```

2. Démarrez le serveur et connectez-vous :

   ```bash
   uv run python -m puridentityserver
   # puis, dans le navigateur :
   #   http://127.0.0.1:8000/login   (alice@example.com / password)
   #   http://127.0.0.1:8000/mfa
   ```

3. Scannez le QR code avec votre application (Aegis, Google
   Authenticator, 1Password…), saisissez le code affiché pour confirmer
   l'enrollment, puis notez les 10 codes de secours affichés **une
   seule fois** ;
4. revenez sur `/mfa` : la page demande un code — l'application ou un
   code de secours conviennent (un code déjà utilisé est refusé).

### Parcours step-up `loa1` → `loa2` (issue #373)

Toujours avec `mfa_enabled = true` :

1. connectez-vous (mot de passe seul : la session est au niveau `loa1`) ;
2. demandez une autorisation exigeant le second facteur, par exemple :

   ```
   http://127.0.0.1:8000/authorize?response_type=code&client_id=sample-pkce-client
     &redirect_uri=<redirect_uri enregistré>&scope=openid+profile
     &acr_values=urn:openid:eap:loa2&state=stepup
     &code_challenge=<S256>&code_challenge_method=S256
   ```

3. l'OP **redirige vers `/mfa?next=<URL d'autorisation>`** plutôt que
   d'émettre un code ; saisissez un code (TOTP ou de secours) : le
   retour se fait **directement sur `/authorize`**, qui émet alors le
   code — l'`id_token` échangé porte `acr = urn:openid:eap:loa2` ;
4. variante politique par client : posez `require_mfa = true` dans le
   bloc `[[settings.clients_seed]]` du client — toute demande de ce
   client impose alors l'étape MFA, sans même avoir à passer
   `acr_values` ;
5. variante défaut ACR (issue #374) : posez
   `default_acr_values = ["urn:openid:eap:loa2"]` dans le bloc
   `[[settings.clients_seed]]` du client — une demande **sans**
   `acr_values` prend alors ce niveau par défaut (cible step-up
   comprise) ; une `acr_values` explicite prime toujours ;
6. avec `prompt=none` et un niveau `loa2` non atteint, l'OP renvoie
   `error=unmet_authentication_requirements` (RFC 9470 §2) ; le lien
   « Annuler » de la page (`mfa=cancelled`) renvoie
   `error=access_denied` — jamais une boucle de redirection `/mfa`.

Sans `mfa_enabled = true`, `/mfa` répond `404` : le serveur est
strictement inchangé par défaut.

## Réglages

| Réglage | Défaut | Rôle |
| --- | --- | --- |
| `PURIDENTITYSERVER_MFA_ENABLED` | `false` | Monte les routes `/mfa` et le store `mfa_credential` (aucune table créée sinon). Publication de `urn:openid:eap:loa2` en discovery uniquement alors. |
| `PURIDENTITYSERVER_MFA_FACTORS` | `totp` | Facteurs admis ; liste vide → page « indisponible » (aucune erreur serveur). |
| `require_mfa` (seed client) | `false` | Politique MFA par client : toute demande d'autorisation de ce client impose l'étape `/mfa` (ignoré si `mfa_enabled` est éteint). |
| `default_acr_values` (seed client) | `[]` | Valeurs ACR par défaut du client (OIDC Registration 1.0 §2) : une demande sans `acr_values` les prend pour niveau demandé, cible step-up comprise ; une demande explicite prime. |

## Ce que la MFA protège ici

- **secret TOTP chiffré au repos** (`SecretCipher`, clés tournantes) —
  jamais en clair dans la base ;
- **anti-rejeu** : chaque pas TOTP consommé interdit sa réutilisation ;
  la fenêtre reste bornée à ±1 pas de 30 s ;
- **codes de secours** stockés en empreintes SHA-256 (usage unique,
  alphabet sans `0/O` ni `1/I/L`) ;
- **anti force brute** : 5 codes invalides verrouillent temporairement
  la vérification (throttle partagé avec `/login`) ;
- **affichage unique** des codes de secours (`cache-control: no-store`).

Le step-up (issue #373) branche `/mfa` sur `/authorize` : le niveau
revendiqué dans `acr` n'est **jamais supérieur à la preuve obtenue** —
`loa2` n'est publié en discovery que si la MFA est active, et le claim
reste plafonné au niveau de la session (aucun `loa3` à ce stade).
