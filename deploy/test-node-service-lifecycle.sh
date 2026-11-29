#!/usr/bin/env bash
# Real systemd/Go/Git/LevelDB lifecycle, exclusively in a disposable CI guest.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-all}"
case "$MODE" in install|validator|update|upgrade|all) ;; *) exit 2 ;; esac
if [[ "$MODE" == "all" ]]; then
  for mode in install validator update upgrade; do
    bash "$0" "$mode"
  done
  exit 0
fi
if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
  echo "SKIP: node-service-$MODE (Docker CI guest unavailable)"
  echo "SKIP_SUMMARY: node-service-$MODE"
  exit 77
fi
JOB="$(mktemp -d)"
IMAGE="aperod-lifecycle:$(basename "$JOB" | tr '[:upper:]' '[:lower:]')"
CONTAINER=""
cleanup() {
  [[ -z "$CONTAINER" ]] || docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker image rm -f "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$JOB"
}
trap cleanup EXIT
cp -R "$DIR" "$JOB/deploy"
cp "$DIR/fixtures/node-lifecycle/Dockerfile" "$JOB/Dockerfile"
(
  cd "$DIR/.."
  CGO_ENABLED=0 GOWORK=off GOFLAGS= GOENV=off GOAMD64=v1 \
    go build -o "$JOB/aperod-ring-index-maintenance" ./cmd/ring-index-maintenance
)
# Diagnose host mirror reachability separately from the build namespace.
# Keep the default isolated build and runtime network namespaces.
for mirror in archive.ubuntu.com security.ubuntu.com; do
  printf 'Checking HTTPS mirror reachability: %s\n' "$mirror"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
    --connect-timeout 10 --max-time 20 --output /dev/null \
    "https://$mirror/ubuntu/dists/noble/InRelease"
done
docker build -t "$IMAGE" "$JOB"
CONTAINER="$(docker run -d --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock "$IMAGE")"
for _ in $(seq 1 40); do
  if docker exec "$CONTAINER" systemctl is-system-running --wait >/dev/null 2>&1; then break; fi
  if docker exec "$CONTAINER" systemctl show -p SystemState --value | grep -qE '^running$|^degraded$'; then break; fi
  sleep 1
done
docker exec "$CONTAINER" python3 /reviewed-deploy/test-node-service-lifecycle.py "$MODE"
