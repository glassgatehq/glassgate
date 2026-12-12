#!/usr/bin/env bash
set -euo pipefail

# Bootstrap a ready-to-run .env from .env.example with freshly generated cryptographic secrets.
# Safe to re-run: never overwrites existing non-placeholder secrets.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${GLASSGATE_ENV_FILE:-$ROOT_DIR/.env}"
EXAMPLE_FILE="$ROOT_DIR/.env.example"

DOMAIN=""
EMAIL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)
      DOMAIN="${2:-}"
      shift 2
      ;;
    --email)
      EMAIL="${2:-}"
      shift 2
      ;;
    -h|--help)
      cat <<'HELP'
Usage: bash scripts/init-env.sh [options]

Creates .env from .env.example (if missing) and generates high-entropy random
secrets for POSTGRES_PASSWORD, GLASSGATE_ROOT_WRAPPING_KEY, and
GLASSGATE_EXECUTOR_AUTH_TOKEN. Existing non-placeholder values are preserved.

Options:
  --domain <host>   Configure production domains and URLs (e.g. glassgate.example.com)
  --email <email>   Set GLASSGATE_ADMIN_EMAILS and GLASSGATE_ACME_EMAIL
  -h, --help        Show this help message
HELP
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

rand_hex() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  elif command -v node >/dev/null 2>&1; then
    node -e "process.stdout.write(require('crypto').randomBytes(${bytes}).toString('hex'))"
  else
    python3 -c "import secrets; print(secrets.token_hex(${bytes}))"
  fi
}

if [[ ! -f "$ENV_FILE" ]]; then
  if [[ ! -f "$EXAMPLE_FILE" ]]; then
    echo "Error: $EXAMPLE_FILE not found." >&2
    exit 1
  fi
  cp "$EXAMPLE_FILE" "$ENV_FILE"
  echo "Created $ENV_FILE from .env.example"
else
  echo "Using existing $ENV_FILE"
fi

chmod 600 "$ENV_FILE"

set_env_var() {
  local key="$1"
  local value="$2"
  if grep -qE "^${key}=" "$ENV_FILE"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$value" '
      BEGIN { replaced = 0 }
      $0 ~ ("^" k "=") && !replaced { print k "=" v; replaced = 1; next }
      { print }
    ' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  elif grep -qE "^# *${key}=" "$ENV_FILE"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$value" '
      BEGIN { replaced = 0 }
      $0 ~ ("^# *" k "=") && !replaced { print k "=" v; replaced = 1; next }
      { print }
    ' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  else
    printf "\n%s=%s\n" "$key" "$value" >> "$ENV_FILE"
  fi
  chmod 600 "$ENV_FILE"
}

replace_if_placeholder() {
  local key="$1"
  local placeholder="$2"
  local bytes="$3"
  local current=""
  current="$(awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE" || true)"
  if [[ -z "$current" || "$current" == "$placeholder" ]]; then
    set_env_var "$key" "$(rand_hex "$bytes")"
    echo "  Generated random $key"
  fi
}

replace_if_placeholder "POSTGRES_PASSWORD" "replace_with_strong_random_postgres_password" 24
replace_if_placeholder "GLASSGATE_DB_APP_PASSWORD" "replace_with_strong_random_app_db_password" 24
replace_if_placeholder "GLASSGATE_DB_EXECUTOR_PASSWORD" "replace_with_strong_random_executor_db_password" 24
replace_if_placeholder "GLASSGATE_DB_WORKER_PASSWORD" "replace_with_strong_random_worker_db_password" 24
replace_if_placeholder "GLASSGATE_ROOT_WRAPPING_KEY" "replace_with_output_of_openssl_rand_hex_32" 32
replace_if_placeholder "GLASSGATE_EXECUTOR_AUTH_TOKEN" "replace_with_output_of_openssl_rand_hex_32" 32

if [[ -n "$DOMAIN" ]]; then
  DOMAIN="${DOMAIN#https://}"
  DOMAIN="${DOMAIN#http://}"
  DOMAIN="${DOMAIN%%/*}"
  set_env_var "GLASSGATE_DOMAIN" "$DOMAIN"
  set_env_var "GLASSGATE_INSTANCE_ID" "glassgate-${DOMAIN}"
  echo "  Configured single-domain deployment for https://${DOMAIN} (MCP: https://${DOMAIN}/mcp)"
fi

if [[ -n "$EMAIL" ]]; then
  set_env_var "GLASSGATE_ADMIN_EMAILS" "$EMAIL"
  set_env_var "GLASSGATE_ACME_EMAIL" "$EMAIL"
  echo "  Configured admin/ACME email: $EMAIL"
fi

echo ""
echo "Ready! Start Glassgate:"
if [[ -n "$DOMAIN" ]]; then
  echo "  docker compose --profile tls up -d"
else
  echo "  docker compose up -d"
  echo "  Then open http://localhost:3000"
fi
