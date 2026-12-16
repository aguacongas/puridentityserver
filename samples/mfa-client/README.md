# Test manuel : authentification forte MFA (TOTP + codes de secours)

Script de démonstration de l'**authentification forte** de
PurIdentityServer (issue #286, étape 1/4 : enrollment). Il lance un
serveur en sous-processus avec une configuration **spécifique à ce
test** (générée par `smoke_common.py` : port `8132`, `mfa_enabled =
true`, compte seed `alice@example.com`) puis joue le cycle de vie
complet du second facteur. Le code TOTP est calculé par le script
lui-même (`puridentityserver.identity.totp`, RFC 6238) exactement comme
le ferait une application d'authentification tierce. Un second serveur
(port `8133`, configuration par défaut) prouve que `mfa_enabled` éteint
n'expose **aucune** route `/mfa`.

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
8. serveur par défaut (`mfa_enabled` absent) → `GET /mfa` **404**.

## Lancement

```bash
uv run python samples/mfa-client/smoke_test.py
```

Résultat attendu : les 8 étapes s'affichent avec `OK`, puis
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

Sans `mfa_enabled = true`, `/mfa` répond `404` : le serveur est
strictement inchangé par défaut.

## Réglages

| Réglage | Défaut | Rôle |
| --- | --- | --- |
| `PURIDENTITYSERVER_MFA_ENABLED` | `false` | Monte les routes `/mfa` et le store `mfa_credential` (aucune table créée sinon). |
| `PURIDENTITYSERVER_MFA_FACTORS` | `totp` | Facteurs admis ; liste vide → page « indisponible » (aucune erreur serveur). |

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

L'étape suivante (issue #373) branche `/mfa` sur le login pour exiger
le second facteur quand la demande porte `acr_values=…loa2` (step-up).
