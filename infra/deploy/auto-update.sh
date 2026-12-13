#!/usr/bin/env bash
set -euo pipefail

# Safe pull-based auto-updater for Glassgate.
# Pulls configured GHCR images for ${GLASSGATE_IMAGE_TAG:-latest}, compares digests
# against currently running containers, and only triggers deploy-zero-downtime.sh
# when an image actually changed. Never blindly restarts postgres or skips migrations.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${GLASSGATE_DEPLOY_DIR:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
LOCK_FILE="${GLASSGATE_AUTODEPLOY_LOCK:-/tmp/glassgate-autoupdate.lock}"

cd "${REPO_DIR}"

exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  echo "Another Glassgate auto-update is already running; skipping."
  exit 0
fi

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
    ;;
  traefik)
    COMPOSE_FILES=(-f compose.yaml -f compose.ghcr.yaml -f compose.traefik.yaml)
    ;;
  *)
    echo "Error: Unsupported GLASSGATE_EDGE_MODE='${EDGE_MODE}' (expected 'tunnel' or 'traefik')." >&2
    exit 1
    ;;
esac

REGISTRY="${GLASSGATE_IMAGE_REGISTRY:-ghcr.io/glassgatehq}"
TAG="${GLASSGATE_IMAGE_TAG:-latest}"

# Pull silently and check whether any app image ID changed compared to running containers
docker compose "${COMPOSE_FILES[@]}" pull --quiet

NEEDS_UPDATE=0
for svc in executor api worker web firewall memory-inference; do
  TARGET_IMAGE="${REGISTRY}/glassgate-${svc}:${TAG}"
  REMOTE_ID="$(docker image inspect --format '{{.Id}}' "${TARGET_IMAGE}" 2>/dev/null || true)"
  CONTAINER_ID="$(docker compose "${COMPOSE_FILES[@]}" ps -q "${svc}" 2>/dev/null | head -n1 || true)"
  RUNNING_ID=""
  if [[ -n "${CONTAINER_ID}" ]]; then
    RUNNING_ID="$(docker inspect --format '{{.Image}}' "${CONTAINER_ID}" 2>/dev/null || true)"
  fi
  if [[ -n "${REMOTE_ID}" && "${REMOTE_ID}" != "${RUNNING_ID}" ]]; then
    echo "Detected updated image for ${svc} (${RUNNING_ID:-none} -> ${REMOTE_ID})."
    NEEDS_UPDATE=1
  fi
done

if [[ "${NEEDS_UPDATE}" -eq 0 ]]; then
  exit 0
fi

echo "Applying zero-downtime update for tag ${TAG}..."
exec "${SCRIPT_DIR}/deploy-zero-downtime.sh"
