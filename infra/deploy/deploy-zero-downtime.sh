#!/usr/bin/env bash
set -euo pipefail

# Zero-downtime deployment using prebuilt GHCR images + Traefik + docker-rollout.
# Prerequisites on target VPS:
#   1. Docker CE + Compose v2 plugin
#   2. docker-rollout plugin: https://github.com/Wowu/docker-rollout
#   3. `docker login ghcr.io` (if pulling from private GHCR packages)
#   4. `.env` configured with GLASSGATE_ACME_EMAIL, GLASSGATE_IMAGE_REGISTRY,
#      GLASSGATE_WEB_DOMAIN, GLASSGATE_API_DOMAIN, POSTGRES_PASSWORD,
#      and GLASSGATE_ROOT_WRAPPING_KEY.

COMPOSE_FILES=(-f compose.yaml -f compose.ghcr.yaml -f compose.traefik.yaml)

if ! docker rollout --help >/dev/null 2>&1; then
  echo "Error: docker-rollout plugin is required for zero-downtime swaps." >&2
  echo "Install it to ~/.docker/cli-plugins/docker-rollout (see docs/self-hosting/deployment.md)." >&2
  exit 1
fi

echo "==> Pulling latest images..."
docker compose "${COMPOSE_FILES[@]}" pull

echo "==> Ensuring stateful/edge services (postgres, firewall, docker-socket-proxy, traefik) are running..."
docker compose "${COMPOSE_FILES[@]}" up -d --no-recreate postgres docker-socket-proxy traefik
docker compose "${COMPOSE_FILES[@]}" up -d --no-deps firewall

echo "==> Waiting for postgres health..."
until docker compose "${COMPOSE_FILES[@]}" exec -T postgres pg_isready -U "${POSTGRES_USER:-glassgate_owner}" -d "${POSTGRES_DB:-glassgate}" </dev/null >/dev/null 2>&1; do
  sleep 2
done

echo "==> Running forward-only database migrations..."
docker compose "${COMPOSE_FILES[@]}" run --rm --no-deps migrate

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
