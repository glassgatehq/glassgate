#!/usr/bin/env bash
set -euo pipefail

# Zero-downtime deployment using prebuilt GHCR images + Traefik or Cloudflare Tunnel + docker-rollout.
# Prerequisites on target VPS:
#   1. Docker CE + Compose v2 plugin
#   2. docker-rollout plugin: https://github.com/Wowu/docker-rollout
#   3. `docker login ghcr.io` (if pulling from private GHCR packages)
#   4. `.env` configured with POSTGRES_PASSWORD, GLASSGATE_ROOT_WRAPPING_KEY,
#      GLASSGATE_EXECUTOR_AUTH_TOKEN, and either CLOUDFLARE_TUNNEL_TOKEN (tunnel mode)
#      or GLASSGATE_ACME_EMAIL / GLASSGATE_WEB_DOMAIN / GLASSGATE_API_DOMAIN (traefik mode).

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

EDGE_MODE="${GLASSGATE_EDGE_MODE:-}"
if [[ -z "${EDGE_MODE}" ]]; then
  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" && -f compose.tunnel.yaml ]]; then
    EDGE_MODE="tunnel"
  else
    EDGE_MODE="traefik"
  fi
fi

case "${EDGE_MODE}" in
  tunnel)
    COMPOSE_FILES=(-f compose.yaml -f compose.ghcr.yaml -f compose.tunnel.yaml)
    EDGE_SERVICES=(postgres cloudflared)
    ;;
  traefik)
    COMPOSE_FILES=(-f compose.yaml -f compose.ghcr.yaml -f compose.traefik.yaml)
    EDGE_SERVICES=(postgres docker-socket-proxy traefik)
    ;;
  *)
    echo "Error: Unsupported GLASSGATE_EDGE_MODE='${EDGE_MODE}' (expected 'tunnel' or 'traefik')." >&2
    exit 1
    ;;
esac

if ! docker rollout --help >/dev/null 2>&1; then
  echo "Error: docker-rollout plugin is required for zero-downtime swaps." >&2
  echo "Install it to ~/.docker/cli-plugins/docker-rollout (see docs/self-hosting/deployment.md)." >&2
  exit 1
fi

echo "==> Pulling latest images (edge mode: ${EDGE_MODE})..."
docker compose "${COMPOSE_FILES[@]}" pull

echo "==> Ensuring stateful/edge services (${EDGE_SERVICES[*]}, firewall, memory-inference) are running..."
docker compose "${COMPOSE_FILES[@]}" up -d --no-recreate "${EDGE_SERVICES[@]}"
docker compose "${COMPOSE_FILES[@]}" up -d --no-deps firewall memory-inference

echo "==> Waiting for postgres health..."
until docker compose "${COMPOSE_FILES[@]}" exec -T postgres pg_isready -U "${POSTGRES_USER:-glassgate_owner}" -d "${POSTGRES_DB:-glassgate}" </dev/null >/dev/null 2>&1; do
  sleep 2
done

echo "==> Running forward-only database migrations..."
docker compose "${COMPOSE_FILES[@]}" run --rm --no-deps migrate

if ! docker compose "${COMPOSE_FILES[@]}" exec -T postgres psql -U "${POSTGRES_USER:-glassgate_owner}" -d "${POSTGRES_DB:-glassgate}" -tAc "SELECT 1 FROM pg_extension WHERE extname = 'vector';" </dev/null 2>/dev/null | grep -q 1; then
  echo "Notice: pgvector is not yet active on the running postgres container (FTS + Graph + JSONB fallback active)."
  echo "To enable native pgvector halfvec HNSW with zero collation mismatch (same Alpine/musl base), run during a brief maintenance window:"
  echo "  docker compose ${COMPOSE_FILES[*]} up -d --no-deps postgres && docker compose ${COMPOSE_FILES[*]} run --rm --no-deps migrate"
fi

echo "==> Updating internal executor and worker..."
docker compose "${COMPOSE_FILES[@]}" up -d --no-deps executor worker

echo "==> Waiting for executor health..."
for _ in $(seq 1 30); do
  if docker compose "${COMPOSE_FILES[@]}" exec -T executor wget -qO- http://127.0.0.1:4002/healthz </dev/null >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

roll_or_start() {
  local svc="$1"
  if [[ -n "$(docker compose "${COMPOSE_FILES[@]}" ps -q "${svc}" 2>/dev/null || true)" ]]; then
    docker rollout "${COMPOSE_FILES[@]}" "${svc}"
  else
    docker compose "${COMPOSE_FILES[@]}" up -d --no-deps "${svc}"
  fi
}

echo "==> Rolling api and web with zero downtime..."
roll_or_start api
roll_or_start web

echo "==> Cleaning up dangling images..."
docker image prune -f >/dev/null 2>&1 || true

echo "==> Deployment complete."
docker compose "${COMPOSE_FILES[@]}" ps
