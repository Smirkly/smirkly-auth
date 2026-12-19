#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
platform="../smirkly-platform"

if [[ ! -f "$platform/compose.yaml" || ! -x "$platform/scripts/init-local.sh" ]]; then
  echo "Check out smirkly-platform next to smirkly-auth before opening this container." >&2
  exit 1
fi

"$platform/scripts/init-local.sh"
if [[ ! -f "$platform/.local/auth/config_vars.secdist.yaml" ]]; then
  echo "Update smirkly-platform to a revision with auth secdist support." >&2
  exit 1
fi

# Docker Desktop requires mount points to exist inside the source bind mount.
# Preserve any standalone configuration already present in this checkout.
mkdir -p .ccache build-debug build-release configs/secrets
if [[ ! -e configs/config_vars.yaml ]]; then
  touch configs/config_vars.yaml
fi

# Build from the repository Dockerfile. Some Docker Desktop versions reject
# the temporary Dockerfile generated outside the build context by Dev Containers.
docker compose -f docker-compose.devcontainer.yml build smirkly-auth-workspace
