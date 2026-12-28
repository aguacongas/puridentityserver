# Runbook — reverse proxy TLS mTLS gratuit devant Render (Oracle Cloud Always Free + OCI)

> Procédure de mise en place du proxy **nginx** avec `ssl_verify_client optional_no_ca` devant l'instance Render de certification (`puridentityserver-certification`), pour terminer la liaison mTLS (#127) sans casser les flux navigateur (`/authorize` sans cert) et sans toucher au pipeline de déploiement Render. Cible : **Oracle Cloud Infrastructure (OCI) — palier Always Free**.

**Automatisation** : `certification/proxy/provision-oci.ps1` (+ `provision_oci.py`) crée VCN, IGW, subnet, IP réservée, instance A1.Flex et injecte la clé SSH via l'API OCI (SDK Python, bypass du bug `oci.exe`). À lancer une fois la session OCI renouvelée (`oci session authenticate`).

## Pourquoi Oracle Cloud Always Free

OCI Always Free offre un palier gratuit pérenne (VMs Ampere A1, IP publique réservée, stockage) suffisant pour héberger un reverse proxy nginx de terminaison mTLS devant Render. Compte à créer sur <https://cloud.oracle.com>.

- **Compute** : `VM.Standard.A1.Flex` (Ampere ARM) — jusqu'à 4 OCPU / 24 GB RAM en gratuit, ou `VM.Standard.E2.1.Micro` (AMD, 1 OCPU / 1 GB) ;
- **Réseau** : VCN + subnet public + **IP publique réservée** (gratuite tant qu'attachée) ;
- **Stockage** : volume de démarrage 50 GB gratuit.
- **OCID** : identifiants OCI (`ocid1.tenancy...`, `ocid1.user...`) disponibles dans le tableau de bord.

Stack cible : **Oracle Linux 9** (ou Ubuntu 22.04) + nginx + certbot (RSA) + DuckDNS.

## 0. Provisionnement avec la CLI OCI (optionnel, reproductible)

La CLI OCI (module Python, version ≥ 3.0) permet d'automatiser toute la mise en place ci-dessous. Une fois authentifié (`oci session authenticate --profile-name DEFAULT`), les commandes suivantes créent le VCN, le subnet public, l'IP réservée et la VM dans **la région du compte OCI connecté** (contenu de `~/.oci/config` — le script respecte la région active sans valeur par défaut hardcodée). Le compartment racine est lu depuis `TENANCY_OCID` (ou `~/.oci/config`).

```bash
# Variables d'environnement à positionner une fois pour toute la session
export TENANCY_OCID="ocid1.tenancy.oc1..aaaa..."   # console OCI -> Profile -> Tenancy
# REGION non positionnee : le script utilise la region du compte connecte
# (contenu de ~/.oci/config). Surcharger uniquement si besoin.
export DISPLAY_NAME="puridentity-mtls-proxy"
# AVAILABILITY_DOMAIN non positionne : premier AD de la region (auto)

# 0. Authentification (session token, valide ~1h)
oci session authenticate --profile-name DEFAULT --region "${REGION}"

# 1. VCN
VCN_OCID=$(oci network vcn create \
    --compartment-id "${TENANCY_OCID}" \
    --display-name "puridentity-proxy-vcn" \
    --cidr-blocks '["10.0.0.0/16"]' \
    --query 'data.id' --raw-output)

# 2. Internet Gateway
IGW_OCID=$(oci network internet-gateway create \
    --compartment-id "${TENANCY_OCID}" \
    --vcn-id "${VCN_OCID}" \
    --display-name "puridentity-igw" \
    --is-enabled true \
    --query 'data.id' --raw-output)

# 3. Route table (route default -> IGW)
oci network route-table update --rt-id $(oci network route-table list \
    --compartment-id "${TENANCY_OCID}" --vcn-id "${VCN_OCID}" \
    --query 'data[0].id' --raw-output) \
    --route-rules "[{\"cidrBlock\":\"0.0.0.0/0\",\"networkEntityId\":\"${IGW_OCID}\"}]"

# 4. Security list (22 depuis l'admin, 443 depuis partout)
SL_OCID=$(oci network security-list list \
    --compartment-id "${TENANCY_OCID}" --vcn-id "${VCN_OCID}" \
    --query 'data[0].id' --raw-output)
oci network security-list update --security-list-id "${SL_OCID}" \
    --ingress-security-rules '[
      {"protocol":"6","source":"0.0.0.0/0","tcpOptions":{"destinationPortRange":{"min":443,"max":443}}},
      {"protocol":"6","source":"0.0.0.0/0","tcpOptions":{"destinationPortRange":{"min":22,"max":22}}}
    ]' \
    --egress-security-rules '[{"protocol":"all","destination":"0.0.0.0/0"}]'

# 5. Subnet public
SUBNET_OCID=$(oci network subnet create \
    --compartment-id "${TENANCY_OCID}" \
    --vcn-id "${VCN_OCID}" \
    --display-name "puridentity-proxy-subnet" \
    --cidr-block "10.0.0.0/24" \
    --route-table-id $(oci network route-table list \
        --compartment-id "${TENANCY_OCID}" --vcn-id "${VCN_OCID}" \
        --query 'data[0].id' --raw-output) \
    --security-list-ids "[\"${SL_OCID}\"]" \
    --query 'data.id' --raw-output)

# 6. IP publique réservée (gratuite tant qu'attachée)
RESERVED_IP_OCID=$(oci network public-ip create \
    --compartment-id "${TENANCY_OCID}" \
    --lifetime RESERVED \
    --display-name "puridentity-proxy-ip" \
    --query 'data.id' --raw-output)
PUBLIC_IP=$(oci network public-ip get --public-ip-id "${RESERVED_IP_OCID}" \
    --query 'data.ip-address' --raw-output)
echo "IP publique : ${PUBLIC_IP}"

# 7. Clé SSH (si pas déjà présente)
test -f ~/.ssh/id_ed25519 || ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519

# 8. Image Oracle Linux 9 la plus récente
IMAGE_OCID=$(oci compute image list \
    --compartment-id "${TENANCY_OCID}" \
    --operating-system "Oracle Linux" \
    --operating-system-version "9" \
    --shape "VM.Standard.A1.Flex" \
    --sort-by TIMECREATED --sort-order DESC \
    --limit 1 --query 'data[0].id' --raw-output)

# 9. Instance
INSTANCE_OCID=$(oci compute instance launch \
    --compartment-id "${TENANCY_OCID}" \
    --availability-domain "${AVAILABILITY_DOMAIN}" \
    --display-name "${DISPLAY_NAME}" \
    --shape "VM.Standard.A1.Flex" \
    --shape-config '{"ocpus":1.0,"memoryInGBs":6.0}' \
    --image-id "${IMAGE_OCID}" \
    --subnet-id "${SUBNET_OCID}" \
    --assign-public-ip false \
    --metadata "{\"ssh_authorized_keys\":\"$(cat ~/.ssh/id_ed25519.pub)\"}" \
    --query 'data.id' --raw-output)

# Attacher l'IP réservée (l'attachement se fait via une VNIC, commande simplifiée ci-dessous)
oci compute instance attach-vnic --instance-id "${INSTANCE_OCID}" \
    --subnet-id "${SUBNET_OCID}" --assign-public-ip false >/dev/null 2>&1 || true
echo "Instance ${INSTANCE_OCID} créée — IP publique réservée : ${PUBLIC_IP}"

# 10. Attendre que l'instance soit RUNNING
oci compute instance get --instance-id "${INSTANCE_OCID}" \
    --query 'data."lifecycle-state"' --raw-output
```

> Note : l'attachement d'une IP réservée à une VNIC déjà existante se fait via `oci network vnic assign-private-ip` + `oci network public-ip update --public-ip-id ... --private-ip-id ...`. Si la commande automatique ci-dessus ne suffit pas, attacher manuellement via la console (Compute → Instance → Attached VNICs → Edit → Reserved Public IP). L'objectif est qu'en fin d'étapes 1-10 la VM réponde sur `${PUBLIC_IP}`.

Une fois la VM accessible (`ssh opc@${PUBLIC_IP}`), poursuivre avec les étapes **3 à 7** du runbook (DuckDNS, nginx + certbot RSA, injection de `certification/proxy/nginx-oracle.conf`, tests). Le cloud-init correspondant (pour automatiser DuckDNS + nginx + certbot au premier boot) peut être ajouté via `--user-data-file` à l'étape 9 ; exemple minimal dans `certification/proxy/cloud-init.yaml` (à créer au besoin).

Le palier Always Free limite la somme des shapes Ampere A1 à 4 OCPU / 24 GB : rester sur `1.0` OCPU / `6.0` GB pour cette VM si d'autres ressources Always Free sont déjà en service.

## 1. Compte OCI et réseau (une fois)

1. Créer le compte sur <https://cloud.oracle.com> (compte gratuit, palier Always Free).
2. Console → **Networking → Virtual Cloud Networks → Create VCN** :
   - nom `puridentity-proxy-vcn`, CIDR `10.0.0.0/16` ;
   - créer un **subnet public** `10.0.0.0/24` avec **Route Table** → Internet Gateway ;
   - **Security List** (ou NSG) : ingress TCP 22 (admin, IP source restreinte) + TCP 443 (0.0.0.0/0) ; egress tout autorisé.
3. Réserver une IP publique : **Networking → IP Management → Reserved Public IPs → Create** (free), l'attacher à l'instance ci-dessous.

## 2. VM (une fois)

1. **Compute → Instances → Create Instance** :
   - nom `puridentity-mtls-proxy` ;
   - image **Oracle Linux 9** (ou Ubuntu 22.04) ;
   - shape `VM.Standard.A1.Flex` (1 OCPU / 6 GB) — à adapter, rester dans le palier Always Free (somme des A1 ≤ 4 OCPU / 24 GB) ;
   - VCN/subnet public choisis, IP publique réservée attachée ;
   - clé SSH (générer ou coller la vôtre).
2. Se connecter : `ssh opc@<IP>` (utilisateur par défaut `opc` sur Oracle Linux ; `ubuntu` sur Ubuntu).

## 3. DNS — DuckDNS (gratuit, dynamique)

1. Compte <https://www.duckdns.org>, sous-domaine ex. `puridentity-op-cert.duckdns.org`.
2. Sur la VM, installer le client de mise à jour (cron) :
   ```bash
   mkdir -p ~/duckdns && cd ~/duckdns
   cat > duck.sh <<'EOF'
   #!/bin/bash
   TOKEN="VOTRE_TOKEN_DUCKDNS"
   DOMAIN="puridentity-op-cert"
   echo url="https://www.duckdns.org/update?domains=${DOMAIN}&token=${TOKEN}&ip=" | curl -k -o ~/duckdns/duck.log -K -
   EOF
   chmod 700 duck.sh
   (crontab -l 2>/dev/null; echo "*/5 * * * * ~/duckdns/duck.sh >/dev/null 2>&1") | crontab -
   ~/duckdns/duck.sh && cat ~/duckdns/duck.log
   ```
3. Vérifier : `dig +short puridentity-op-cert.duckdns.org` → IP de la VM.

> Si l'IP est réservée (recommandé), DuckDNS reste utile comme alias DNS stable et comme filet de sécurité.

## 4. nginx + certbot (RSA obligatoire)

```bash
sudo dnf install -y nginx certbot python3-certbot-nginx   # Oracle Linux
# ou : sudo apt install -y nginx certbot python3-certbot-nginx  (Ubuntu)
sudo systemctl enable --now nginx

# Certificat Let's Encrypt RSA (la suite FAPI1 ne négocie que des suites
# TLS 1.2 RSA ; un cert ECDSA reproduirait le plafond DisallowInsecureCipher)
sudo certbot certonly --standalone --key-type rsa \
    -d puridentity-op-cert.duckdns.org \
    --agree-tos -m votre@email.example -n
```

## 5. nginx.conf (prêt à coller)

Fichier complet : [`certification/proxy/nginx-oracle.conf`](../certification/proxy/nginx-oracle.conf). À copier dans `/etc/nginx/conf.d/puridentity.conf` (ou `/etc/nginx/sites-available/` + symlink selon la distro), en remplaçant `{HOSTNAME}` par le sous-domaine DuckDNS **et** `{PROXY_SECRET}` par le secret partagé proxy ↔ OP (`PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET` côté Render — même valeur des deux côtés, issue #320).

Points clés (identiques au proxy local de certification) :
- `ssl_verify_client optional_no_ca` : demande le cert au handshake **sans bloquer** les navigateurs de la suite (`/authorize` sans cert) ; accepte les certs auto-signés de la suite.
- Transfert du PEM via `X-SSL-Client-Cert` (URL-encodé, `%0A`) — l'OP normalise dans `infrastructure/client_tls.py` (`_normalize_header_value`).
- Secret partagé `X-Proxy-Secret` : l'OP n'en croit les en-têtes de certificat qu'en sa présence (fail-closed, CWE-290 / issue #320) — un appel direct à l'origin Render sans passer par ce proxy ne peut donc pas forger `X-SSL-Client-Cert`.
- TLS 1.2/1.3 limité aux suites ECDHE (secret perfect forward) : toute suite RSA sans PFS fait échouer `DisallowInsecureCipher` (FAPI1) — même `ssl_ciphers` que `certification/local/nginx-mtls.conf`.
- Buffers de requête **et** de réponse à 32k (`client_header_buffer_size`, `large_client_header_buffers 4 32k`, `proxy_buffer(s)`) : la trust chain du plan `federation` pèse ~9 Ko dans la query de `/authorize` — au-delà du défaut nginx (4 × 8k), le module `with-jar-and-get-and-trust-chain` reçoit un **414** et `…-post-and-trust-chain` un **502** (les deux étaient `INTERRUPTED` avant ces réglages).
- `trust_proxy_headers = true` côté OP (déjà activé dans `config.render.toml`) pour reconstruire l'URL publique (claim `htu` DPoP, RFC 9449 §4.3).
- Pages publiques servies par l'app FastAPI (issue #367) : `GET /` (landing HTML,
  surface publique + paragraphes de comptes de démonstration déplacés de la
  page de connexion), `GET /robots.txt`, `GET /sitemap.xml`,
  `GET /favicon.ico` (204) et `GET /favicon.svg` (icône SVG). La landing porte
  `Cache-Control: public, max-age=60` côté amont ; la politique nginx ci-dessus
  la conserve telle quelle. Les pages ne sont pas exposées dans le schéma
  OpenAPI (`include_in_schema=False`). Le spider ZAP pivote sur `/` : sans page
  200, il n'explore pas la surface réelle.
- Durcissement des réponses (issue #358, alertes ZAP #332/#334) : `server_tokens off;` (plus de version dans `Server:`), HSTS `max-age=31536000; includeSubDomains` en `always`, masquage des marqueurs de proxy amont (`X-Render-Origin-Server`, `Rndr-Id`, `Via` — divulgation de chaîne, ZAP 40025), et politique de `Cache-Control` explicite via un `map` sur `"$upstream_http_cache_control|$upstream_status|$uri"` (issue #365, ZAP 10049 ; resserrée le 27/12/2026, ZAP 10015/10049) : valeur amont conservée telle quelle quand elle existe (jamais de doublon), sinon `public, max-age=60` **uniquement** sur les chemins publics idempotents connus (`/`, `/.well-known/*`, `/static/*`, robots.txt, sitemap.xml, favicon, branding.css) et `no-store` partout ailleurs (pages dynamiques — login, authorize, formulaires — et 5xx : erreurs proxy/backend). Avant ce resserrement, tout non-5xx sans `Cache-Control` amont recevait `public, max-age=60`, y compris `/login`. Le `map` est au niveau http, le fichier est inclus via `conf.d/`. Les alertes ZAP restantes après ce durcissement sont des écarts acceptés formalisés dans `.zap/rules.conf` — voir la section « Alertes ZAP acceptées » ci-dessous.
 - Durcissement du **port 80** (issue #334, alerte ZAP 40025) : bloc serveur dédié `listen 80 default_server;` (idem `[::]:80`) qui prime sur le serveur par défaut du `nginx.conf` d'origine (celui de l'OS, qui servait une page versionnée `nginx/1.20.1` + banner). Il répond **405** à TRACE/TRACK, **404** à OPTIONS (mêmes statuts que le port 443, mêmes banners masqués : ZAP ne détecte alors plus deux nœuds et n'alerte plus sur la divulgation du proxy) et **301 permanent** vers HTTPS pour tout le reste (GET/POST/... ; `Location` construit sur le nom d'hôte réel via `{HOSTNAME}`/`$request_uri`, aucun open redirect). HSTS n'est posé que sur le port 443 (une HSTS sur une 301 en clair serait ignorée par les navigateurs ; le navigateur est déjà redirigé vers HTTPS en une étape). Le port 80 reste exposé (le blind-spot de l'alerte 40025 balaie aussi ce port en HTTP clair).

```bash
sudo cp certification/proxy/nginx-oracle.conf /etc/nginx/conf.d/puridentity.conf
sudo sed -i 's/{HOSTNAME}/puridentity-op-cert.duckdns.org/g' /etc/nginx/conf.d/puridentity.conf
# Secret partage proxy <-> OP (issue #320) : genere une fois, conserve sur la
# VM, et reporte tel quel dans la variable d'environnement Render
# PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET.
# Idempotent : ne regenere jamais un secret deja en place (regenerer casserait
# la paire proxy <-> OP).
[ -s /etc/nginx/puridentity-proxy-secret ] || \
    openssl rand -hex 24 | sudo tee /etc/nginx/puridentity-proxy-secret >/dev/null
sudo chmod 600 /etc/nginx/puridentity-proxy-secret
sudo sed -i "s|{PROXY_SECRET}|$(sudo cat /etc/nginx/puridentity-proxy-secret)|g" /etc/nginx/conf.d/puridentity.conf
sudo nginx -t && sudo systemctl reload nginx
```

> Attention : la valeur écrite dans `/etc/nginx/puridentity-proxy-secret` doit
> être **reportée telle quelle** dans la variable d'environnement
> `PURIDENTITYSERVER_CLIENT_CERTIFICATE_PROXY_SECRET` du service Render
> (dashboard → Environment), puis redéployée — sans quoi l'OP ignore les
> en-têtes de certificat (fail-closed) et les modules mTLS échouent. Conserver
> ce fichier pour tout rechargement ultérieur (le regénérer casserait la paire).

**Redéploiement du template durci (issue #358, alerte ZAP 40025 issue #334) sur une VM existante** : recopier le
fichier et rejouer les substitutions ci-dessus (le secret est relu depuis
`/etc/nginx/puridentity-proxy-secret`, jamais régénéré), puis
`sudo nginx -t && sudo systemctl reload nginx`. Vérifier les en-têtes :

```bash
curl -sI "https://puridentity-op-cert.duckdns.org/.well-known/openid-configuration" | grep -iE '^(server|strict-transport-security|cache-control):'
# attendu : Server: nginx (sans version), Strict-Transport-Security présent,
# Cache-Control: public, max-age=60 (ou valeur amont conservée) — et plus de rndr-id / x-render-origin-server.

# Port 80 (alerte ZAP 40025) : redirection HTTPS + TRACE/OPTIONS durcis
curl -s -D - -o NUL "http://puridentity-op-cert.duckdns.org/" | grep -iE '^(HTTP|server|location):'
# attendu : 301 + Server: nginx (sans version) + Location: https://puridentity-op-cert.duckdns.org/
curl -s -D - -o NUL -X TRACE "http://puridentity-op-cert.duckdns.org/" | grep -iE '^(HTTP|server):'
# attendu : 405 + Server: nginx (sans version)
curl -s -D - -o NUL -X OPTIONS "http://puridentity-op-cert.duckdns.org/" | grep -iE '^(HTTP|server):'
# attendu : 404 + Server: nginx (sans version)
curl -s -D - -o NUL -X TRACE "https://puridentity-op-cert.duckdns.org/" | grep -iE '^(HTTP|server):'
# attendu : 405 (inchangé) — mêmes statuts et banner entre les deux ports.
```

`server_tokens off;` masque le banner mais ne met pas nginx à jour : l'alerte
ZAP 20020 (version affectée par des CVE connues) ne se résorbe durablement que par
le niveau de patch éditorial de la VM — `sudo apt update && sudo apt upgrade nginx`
(Ubuntu) ou, sur Oracle Linux, le passage au stream de module `nginx:1.26`
(`sudo dnf module enable nginx:1.26 && sudo dnf module update nginx`, issue #363)
— en contrôlant les correctifs de la distrib (un simple `dnf update nginx` est
une **no-op** sur le canal 1.20.1 ; le numéro exact peut ne pas changer quand la distrib
backporte). Après redéploiement et patch, relancer le scan
(`workflow_dispatch` sur `zap-full-scan.yml`) : les issues #332/#334 sont
auto-gérées par l'action et se mettront à jour.

## 5ter. Alertes ZAP acceptées (issue #430)

Les scans ZAP (baseline dans `certification.yml` `plan=zap`, full scan dans
`zap-full-scan.yml`) tournent sur l'OP public via le proxy DuckDNS et portent
`fail_action: false` : un run vert n'est donc pas une absence d'alertes. Les
alertes restantes après les durcissements #358/#427/#428 sont des **écarts
acceptés**, formalisés dans `.zap/rules.conf` (câblé via `rules_file_name` dans
les deux workflows, avec un checkout préalable) plutôt que masquées : toute
nouvelle alerte non couverte par ce fichier réapparaît en WARN dans le rapport.
Chaque règle doit être purgée dès qu'elle n'est plus consommée (un run sans
l'alerte correspondante doit faire repasser la règle à `WARN`).

| Plugin | Alerte | Portée | Justification |
|---|---|---|---|
| 10055 | CSP: Failure to Define Directive with No Fallback | `OUTOFSCOPE` sur `/session_state` uniquement | La page porte `frame-ancestors *` par nécessité : OIDC Session Management 1.0 §3.2 impose que `check_session_iframe` soit embarquable par tout RP (origines arbitraires). Restreindre casserait la spec ; la directive est présente, c'est le `*` que ZAP signale. |
| 10104 | User Agent Fuzzer | `OUTOFSCOPE` sur `/lang/*` uniquement | Faux positif : `/lang/*` répond un 302 déterministe à corps vide, seul le comparateur de ZAP voit une différence. |
| 40025 | Proxy Disclosure | `IGNORE` global | Inévitable : `Server: nginx` sans version (`server_tokens off`) et en-têtes `CF-RAY`/`Via` ajoutés par Cloudflare **après** le proxy. Les marqueurs amont Render (`Rndr-Id`, `X-Render-Origin-Server`, `Via` nginx) sont masqués par le `map` du template. |
| 10015 | Re-examine Cache-control Directives | `IGNORE` global | Politique délibérée (#428) : `public, max-age=60` sur allowlist de chemins publics idempotents, `no-store` partout ailleurs. |
| 10049 | Non-Storable / Storable and Cacheable Content | `IGNORE` global | Même politique : les `no-store` sont voulus sur les pages dynamiques, les contenus stockables sont exactement l'allowlist ci-dessus. |
| 90027 | Cookie Slack Detector | `IGNORE` global | Le cookie `puridentityserver_locale` (`Path=/`, 1 an, `SameSite=Lax`) est intentionnel ; il ne modifie que la langue des pages, jamais les réponses JSON. |

Ne jamais étendre une règle `OUTOFSCOPE`/`IGNORE` à une URL ou un plugin sans
avoir inspecté les instances du rapport JSON du dernier run (artefact
`zap-baseline` / `zap-full-scan`) : une règle globale masquerait un régressif
réel ailleurs. Après chaque changement de règles, relancer les deux scans et
vérifier que le chargement du fichier ne produit pas d'erreur (log du job :
`rules_file_name: .zap/rules.conf` puis `zap-*-scan.py ... -c .zap/rules.conf`).

Précision vérifiée sur les runs 52284342178 / 52284346749 (main, post #431) :
`OUTOFSCOPE` et `IGNORE` agissent sur le **comptage console** des scripts
packagés (`zap_get_alerts` dans `zap_common.py` : `WARN-NEW: 0`, `IGNORE: N`,
exit code 0), mais les artefacts HTML/MD/JSON sont des rapports bruts
`zap.core.*report()` **non filtrés** — les instances hors-périmètre
(`10055` sur `/session_state`, `10104` sur `/lang/*`) y restent listées,
limitées aux seules URLs visées. Le résumé console du log du job est donc la
source de vérité pour le statut, les artefacts pour l'inspection des
instances.

## 5bis. Notes Oracle Linux 9 (SELinux / firewalld)

Le provisionnement automatique (`provision_oci.py`) ouvre les ports 80/443/22 dans la Security List OCI **et** dans `firewalld`, et pose le booléen SELinux `httpd_can_network_connect=on`. Si vous installez à la main, exécuter ces commandes supplémentaires — **sinon nginx ne peut pas joindre le backend Render** (SELinux bloque `connect()` → `502 Permission denied`) :

```bash
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --reload
sudo setsebool -P httpd_can_network_connect on
```

Vérification : `sudo getsebool httpd_can_network_connect` doit afficher `--> on`, et `sudo ss -tlnp | grep :443` doit montrer `nginx`.

## 6. Tests de bout en bout

```bash
HOST=puridentity-op-cert.duckdns.org
# sans cert -> 200
curl -fsS "https://${HOST}/.well-known/openid-configuration" >/dev/null && echo "OK sans cert"
# handshake mTLS actif (cert demande)
openssl s_client -connect "${HOST}:443" -cipher AES128-SHA256 </dev/null 2>&1 | grep -E "Protocol|Cipher|Verify"
# cert auto-signe -> 200
openssl req -x509 -newkey rsa:2048 -keyout /tmp/client.key -out /tmp/client.pem -days 1 -nodes -subj "/CN=test"
curl --cert /tmp/client.pem --key /tmp/client.key -fsS "https://${HOST}/.well-known/openid-configuration" >/dev/null && echo "OK avec cert"
```

## 7. Côté repo (PR dédiée, ordre)

1. Variable GitHub `CERTIFICATION_OP_URL` = `https://puridentity-op-cert.duckdns.org` (le workflow, les captures Playwright et la suite passent par le proxy ; le deploy hook Render reste direct).
2. PR flip seeds : `certification/config.render.toml` — `tls_client_certificate_bound_access_tokens = true` sur les 2 clients FAPI1 statiques **uniquement après** le proxy live (sinon tout `/token` fapi1 casse). FAPI2 reste sans flag (DPoP).
3. Rejeu `certification.yml` (plan=all) : objectif 6 plans verts. Si `DisallowInsecureCipher` échoue encore, déclarer les blocs résiduels en `--expected-failures-file` (issue dédiée).
4. Follow-up #132 (rejeu des plans à chaque run) une fois le vert obtenu.

## Critères d'acceptation

- Discovery public joignable sans cert ; handshake mTLS actif (cert demandé) ;
- Suite de certification : modules `fapi1-holder-of-key` / `refresh-token` verts (cert transféré, flag actif) ;
- 6 plans de certification en succès (ou résidus couverts par `expected_failures` documentés) ;
- Rien à changer au pipeline Render (deploy hook inchangé).

## Sécurité

- Le certificat client n'est **jamais vérifié contre une CA** (`optional_no_ca`) : la suite présente des certs auto-signés que l'OP accepte tels quels (transfert via `X-SSL-Client-Cert`, RFC 8705).
- Le secret admin (`CERTIFICATION_ADMIN_CLIENT_SECRET`) reste géré côté Render et GitHub Actions — jamais dans la VM.
- Renouvellement Let's Encrypt : cron `certbot renew` (installé par défaut par certbot sur Oracle Linux/Ubuntu).
- Port 22 restreint à l'IP d'administration.
