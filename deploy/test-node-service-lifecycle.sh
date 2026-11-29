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
# Keep the default isolated build and runtime network namespaces.
# GitHub's runner-images uses Azure's official Ubuntu mirror. Try that
# reviewed alternative when the public archive is unreachable, not a random
# mirror or a TLS/signature bypass. Probe every suite used by this guest.
# Begin mirror selection (also exercised without a network in regression tests).
select_ubuntu_mirrors() {
  local pair suite base reachable
  for pair in public azure; do
    if [[ "$pair" == public ]]; then
      UBUNTU_ARCHIVE=https://archive.ubuntu.com/ubuntu
      UBUNTU_SECURITY=https://security.ubuntu.com/ubuntu
    else
      UBUNTU_ARCHIVE=https://azure.archive.ubuntu.com/ubuntu
      UBUNTU_SECURITY=https://azure.archive.ubuntu.com/ubuntu
    fi
    reachable=true
    for suite in noble noble-updates noble-backports noble-security; do
      base="$UBUNTU_ARCHIVE"
      [[ "$suite" != noble-security ]] || base="$UBUNTU_SECURITY"
      printf 'Checking HTTPS mirror reachability: %s (%s)\n' "$base" "$suite"
      if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
        --connect-timeout 5 --max-time 10 --output /dev/null \
        "$base/dists/$suite/InRelease"; then
        reachable=false
        break
      fi
    done
    if [[ "$reachable" == true ]]; then return 0; fi
  done
  echo "No reviewed HTTPS Ubuntu mirror serves all required suites" >&2
  return 1
}
# End mirror selection.
select_ubuntu_mirrors
docker build --build-arg "UBUNTU_ARCHIVE=$UBUNTU_ARCHIVE" \
  --build-arg "UBUNTU_SECURITY=$UBUNTU_SECURITY" -t "$IMAGE" "$JOB"
CONTAINER="$(docker run -d --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock "$IMAGE")"
for _ in $(seq 1 40); do
  if docker exec "$CONTAINER" systemctl is-system-running --wait >/dev/null 2>&1; then break; fi
  if docker exec "$CONTAINER" systemctl show -p SystemState --value | grep -qE '^running$|^degraded$'; then break; fi
  sleep 1
done
docker exec "$CONTAINER" python3 /reviewed-deploy/test-node-service-lifecycle.py "$MODE"
