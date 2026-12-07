#!/bin/bash
# Idempotent bring-up for step-ca (Smallstep workload PKI) on rootless Podman.
# Safe to re-run: starts the container if down, auto-inits the PKI only on first run
# (empty $STEPPATH volume). No root required.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
NET=iamlab-stepca-net
IMG=docker.io/smallstep/step-ca:latest
set -a; . "$D/.env"; set +a
PORT="${STEPCA_PORT:-18089}"
say(){ printf '  %s\n' "$*"; }

podman network exists "$NET" 2>/dev/null || { podman network create "$NET" >/dev/null && say "network created"; }

if ! podman container exists iamlab-stepca; then
  podman run -d --name iamlab-stepca --network "$NET" \
    -p "127.0.0.1:${PORT}:9000" \
    -v iamlab-stepca-data:/home/step \
    -e DOCKER_STEPCA_INIT_NAME="IAM Lab Workload CA" \
    -e DOCKER_STEPCA_INIT_DNS_NAMES="localhost,127.0.0.1,iamlab-stepca" \
    -e DOCKER_STEPCA_INIT_PROVISIONER_NAME="admin" \
    -e DOCKER_STEPCA_INIT_PASSWORD="$STEPCA_PASS" \
    -e DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT="false" \
    "$IMG" >/dev/null && say "container created (PKI auto-initialized)"
else
  podman start iamlab-stepca >/dev/null 2>&1 && say "container started"
fi
for i in $(seq 1 30); do [ "$(curl -sk -o /dev/null -w '%{http_code}' -m4 https://127.0.0.1:${PORT}/health 2>/dev/null)" = 200 ] && break; sleep 2; done
say "health: $(curl -sk -m4 https://127.0.0.1:${PORT}/health 2>/dev/null)"
echo "STEPCA_UP_DONE"
