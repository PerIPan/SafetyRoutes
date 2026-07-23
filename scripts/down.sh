#!/usr/bin/env bash
# Stop everything started by up.sh: the SafetyRoutes app + database, and Artemis.
# Pass -v to also wipe the SafetyRoutes database volume:  ./scripts/down.sh -v
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "▸ Stopping SafetyRoutes (app + database) …"
docker compose down "$@"

if [ -d "$ROOT/artemis/.git" ]; then
  echo "▸ Stopping Artemis …"
  # up.sh starts Artemis in development mode, so stop must target the same (dev) compose files —
  # run_docker_compose defaults to production, which would miss the running dev containers.
  ( cd "$ROOT/artemis" && ./scripts/run_docker_compose --mode=development stop ) \
    || echo "  (couldn't stop Artemis automatically — run: cd artemis && ./scripts/run_docker_compose --mode=development stop)"
fi

echo "✔ Stopped."
