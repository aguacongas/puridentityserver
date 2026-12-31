#!/usr/bin/env bash
# Imprime un access token d'administration pour l'OP de certification.
#
# Le client `certification-admin` (seed de certification/config.render.toml,
# meme configuration pour l'instance Render hebergee) obtient un jeton par le
# grant `client_credentials` avec le scope `admin`, qui satisfait la regle
# d'autorisation de l'API d'administration (`admin_required_claim`).
#
# Le jeton est utilise par le patch `conformance-key-rotation` du driver de
# la suite : il appelle `POST /signing-keys/rotate` juste avant de demarrer
# le module `oidcc-server-rotate-keys`, pour que la rotation des cles de
# signature de l'OP tombe ENTRE les deux releves du JWKS compares par le
# module.
#
# Le premier appel peut devoir reveler l'instance Render (cold start apres
# ~15 min sans trafic entre deux vagues) : jusqu'a 6 tentatives espacees de
# 10 s, au lieu d'un echec unique au hasard (issue #318).
#
# Usage : bash certification/local/admin-token.sh <url-op> [config]
set -euo pipefail

op_url="${1:?URL de l OP requise (ex. http://127.0.0.1:8000)}"
config="${2:-certification/config.render.toml}"

# `\r\?` : la copie de travail Windows (autocrlf) livre ce fichier en CRLF,
# le blob et la CI en LF — l'extraction doit passer dans les deux cas.
client_id="$(sed -n 's/^client_id = "\(certification-admin\)"\r\?$/\1/p' "$config" | head -n1)"
# Le secret n'est jamais commite : il est lu dans l'environnement (variable
# `CERTIFICATION_ADMIN_CLIENT_SECRET`).
client_secret="${CERTIFICATION_ADMIN_CLIENT_SECRET:-}"
if [ -z "$client_id" ] || [ -z "$client_secret" ]; then
  echo "[admin-token] client d'administration ou secret introuvable" \
    "(client_id dans $config, secret dans CERTIFICATION_ADMIN_CLIENT_SECRET)" >&2
  exit 1
fi

attempt=1
max_attempts=6
while [ "$attempt" -le "$max_attempts" ]; do
  if token="$(curl -sk --max-time 20 -X POST "${op_url%/}/token" \
    --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=admin" \
    --data-urlencode "client_id=${client_id}" \
    --data-urlencode "client_secret=${client_secret}" \
    | sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')" \
    && [ -n "$token" ]; then
    printf '%s\n' "$token"
    exit 0
  fi
  echo "[admin-token] tentative ${attempt}/${max_attempts} sans jeton (OP a reveler ?)" >&2
  attempt=$((attempt + 1))
  if [ "$attempt" -le "$max_attempts" ]; then
    sleep 10
  fi
done
echo "[admin-token] jeton indisponible apres ${max_attempts} tentatives" >&2
exit 1
