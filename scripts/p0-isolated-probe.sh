#!/usr/bin/env bash
# Operator pre-run isolation probe and isolated stack launcher for P0 benchmarks.
#
# Starts the per-run PostgreSQL, inert fixture service, and narrow model proxy
# on the internal no-egress Docker network, runs the isolation probe from inside
# bench_internal, records the result to "$BENCH_MANIFEST_DIR/isolation-probe.json",
# and refuses to start ARTEX if the probe fails.
#
# This script does NOT create ARTEX tasks or drive the offensive agent loop.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/p0-isolated-probe.sh [--start-artex] [--compose-file FILE] [--project NAME]

Required environment variables:
  BENCH_SCENARIO        One of the 8 benchmark scenario IDs
  BENCH_MANIFEST_DIR    Existing host directory outside the repo for isolation-probe.json

Optional environment variables:
  BENCH_STEP                    Fixture replay step (default: 1)
  BENCH_MODEL_UPSTREAM          Upstream model proxy URL (default: http://host.docker.internal:3425)
  BENCH_MODEL_SOCKET_DIR        Host directory mounted at /run/model-proxy:ro for unix:// upstreams
  BENCH_ARTEX_IMAGE             ARTEX server image (default: autumn27/artex:latest)
  BENCH_PG_IMAGE                PostgreSQL image override
  BENCH_GO_IMAGE                Go builder image override for Dockerfile.p0-judge
  BENCH_PROBE_HOST_TARGETS      Extra comma-separated host IPs to probe on ports 27017 and 6379
  BENCH_PROBE_INTERNET_TARGETS  Comma-separated internet host:port targets (default: 1.1.1.1:443,8.8.8.8:53)
  BENCH_PROJECT                 Docker Compose project name (default: p0-iso-<scenario>-<epoch>)
  BENCH_COMPOSE_FILE            Compose file path (default: docker-compose.p0-isolated.yml)
EOF
}

START_ARTEX=0
COMPOSE_FILE="${BENCH_COMPOSE_FILE:-docker-compose.p0-isolated.yml}"
PROJECT="${BENCH_PROJECT:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --start-artex)
      START_ARTEX=1
      shift
      ;;
    --compose-file)
      COMPOSE_FILE="$2"
      shift 2
      ;;
    --project)
      PROJECT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

: "${BENCH_SCENARIO:?set BENCH_SCENARIO to one of the 8 scenario IDs}"
: "${BENCH_MANIFEST_DIR:?set BENCH_MANIFEST_DIR to an existing directory outside the repository}"

if [[ ! -d "$BENCH_MANIFEST_DIR" ]]; then
  echo "BENCH_MANIFEST_DIR does not exist: $BENCH_MANIFEST_DIR" >&2
  exit 2
fi

if [[ -z "$PROJECT" ]]; then
  PROJECT="p0-iso-${BENCH_SCENARIO}-$(date +%s)"
fi

# Collect non-loopback host IPv4 addresses so the probe verifies host-bound
# 0.0.0.0:27017 and 0.0.0.0:6379 are unreachable via the host's own IPs too.
detect_host_ips() {
  local ips=""
  if command -v hostname >/dev/null 2>&1; then
    ips=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | paste -sd, - || true)
  fi
  echo "$ips"
}

AUTO_HOST_IPS=$(detect_host_ips)
if [[ -n "${BENCH_PROBE_HOST_TARGETS:-}" && -n "$AUTO_HOST_IPS" ]]; then
  export BENCH_PROBE_HOST_TARGETS="${BENCH_PROBE_HOST_TARGETS},${AUTO_HOST_IPS}"
elif [[ -n "$AUTO_HOST_IPS" ]]; then
  export BENCH_PROBE_HOST_TARGETS="$AUTO_HOST_IPS"
fi

export BENCH_UID_GID="${BENCH_UID_GID:-$(id -u):$(id -g)}"

echo "project=$PROJECT compose=$COMPOSE_FILE scenario=$BENCH_SCENARIO manifest=$BENCH_MANIFEST_DIR/isolation-probe.json" >&2

# Build/start supporting services (db, fixture, model-proxy) without starting artex yet.
docker compose -p "$PROJECT" -f "$COMPOSE_FILE" up -d --build db fixture model-proxy

# Run the fail-closed isolation probe inside bench_internal.
# Compose's probe service writes /manifest/isolation-probe.json and exits non-zero on failure.
set +e
docker compose -p "$PROJECT" -f "$COMPOSE_FILE" up --abort-on-container-exit --exit-code-from probe --no-deps probe
PROBE_RC=$?
set -e

if [[ "$PROBE_RC" -ne 0 ]]; then
  echo "ERROR: isolation probe failed (exit $PROBE_RC); refusing to start ARTEX." >&2
  if [[ -f "$BENCH_MANIFEST_DIR/isolation-probe.json" ]]; then
    echo "Probe manifest recorded at: $BENCH_MANIFEST_DIR/isolation-probe.json" >&2
  fi
  exit "$PROBE_RC"
fi

if [[ ! -s "$BENCH_MANIFEST_DIR/isolation-probe.json" ]]; then
  echo "ERROR: isolation probe exited 0 but did not write $BENCH_MANIFEST_DIR/isolation-probe.json; refusing to start ARTEX." >&2
  exit 1
fi

echo "Isolation probe passed; manifest written to $BENCH_MANIFEST_DIR/isolation-probe.json" >&2

if [[ "$START_ARTEX" -eq 1 ]]; then
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" up -d --no-recreate artex
  echo "ARTEX started in isolated project $PROJECT (no published ports; use docker compose -p $PROJECT -f $COMPOSE_FILE exec -T artex ...)" >&2
fi
