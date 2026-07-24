#!/usr/bin/env bash
# One-command bring-up for SafetyRoutes.
#   - clones + starts Artemis (the website-scanning engine) via its own supported path
#   - builds + starts the SafetyRoutes app and database
#   - wires the two together (matching API token, port 5000)
# Idempotent: safe to re-run. The only thing you might add by hand is a GEMINI_API_KEY in .env.
#
# Prerequisites: Docker (with Compose v2) and git.
# Skip Artemis (server-packages + other-software tiers only): SKIP_ARTEMIS=1 ./scripts/up.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ARTEMIS_DIR="$ROOT/artemis"
ARTEMIS_REPO="https://github.com/CERT-Polska/Artemis"
ARTEMIS_TOKEN="safetyroutes-dev-token"   # must match ARTEMIS_API_TOKEN in .env / compose.yaml
ARTEMIS_PORT="5000"                       # the port current Artemis actually publishes

log()  { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m✔ %s\033[0m\n' "$*"; }
die()  { printf '\n\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

# Ensure KEY=VALUE in a .env-style file (replace an existing line or append). Portable (macOS + GNU).
set_env() {
  local f="$1" k="$2" v="$3"
  touch "$f"
  if grep -qE "^${k}=" "$f" 2>/dev/null; then
    grep -vE "^${k}=" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
  fi
  printf '%s=%s\n' "$k" "$v" >> "$f"
}

# ── 0. Prerequisites ──────────────────────────────────────────────────────────
command -v docker >/dev/null            || die "Docker is required — install Docker Desktop / Engine and retry."
docker compose version >/dev/null 2>&1  || die "Docker Compose v2 is required (the 'docker compose' command)."
command -v git >/dev/null               || die "git is required."
command -v curl >/dev/null              || die "curl is required (used for the readiness checks)."
docker info >/dev/null 2>&1             || die "The Docker daemon isn't running — start Docker and retry."

# ── 1. SafetyRoutes config ────────────────────────────────────────────────────
if [ ! -f "$ROOT/.env" ]; then
  cp "$ROOT/.env.example" "$ROOT/.env"
  ok "Created .env from .env.example. (Optional: add a GEMINI_API_KEY there for the AI summary.)"
else
  ok ".env already present — reusing it."
fi

# ── 2. Artemis (website engine) ───────────────────────────────────────────────
if [ "${SKIP_ARTEMIS:-}" = "1" ]; then
  log "SKIP_ARTEMIS=1 set — skipping Artemis. The website tier will be inactive."
else
  command -v python3 >/dev/null || die "Artemis's dev start needs python3 on the host. Install it, or run 'SKIP_ARTEMIS=1 ./scripts/up.sh' for the app-only stack."
  if [ ! -d "$ARTEMIS_DIR/.git" ]; then
    log "Cloning Artemis (CERT-Polska) into ./artemis …"
    git clone "$ARTEMIS_REPO" "$ARTEMIS_DIR"
  else
    ok "Artemis already cloned (./artemis) — reusing."
  fi

  [ -f "$ARTEMIS_DIR/.env" ] || cp "$ARTEMIS_DIR/env.example" "$ARTEMIS_DIR/.env"
  set_env "$ARTEMIS_DIR/.env" FRONTEND_USERNAME admin
  set_env "$ARTEMIS_DIR/.env" FRONTEND_PASSWORD safetyroutes
  set_env "$ARTEMIS_DIR/.env" API_TOKEN "$ARTEMIS_TOKEN"
  ok "Configured Artemis .env (login admin / safetyroutes, API_TOKEN=$ARTEMIS_TOKEN)."

  log "Starting Artemis. First run downloads ~8 GB of images + nuclei templates — this can take several minutes …"
  ( cd "$ARTEMIS_DIR" && ./scripts/start --mode=development )

  log "Waiting for Artemis on http://localhost:$ARTEMIS_PORT …"
  for i in $(seq 1 60); do
    # Any HTTP response means the server is up. The frontend returns 401 (basic auth is enabled once
    # FRONTEND_USERNAME/PASSWORD are set), which still means "up" — so accept any non-000 status.
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$ARTEMIS_PORT/" || true)
    if [ -n "$code" ] && [ "$code" != "000" ]; then ok "Artemis is answering (HTTP $code)."; break; fi
    [ "$i" = 60 ] && die "Artemis didn't answer on :$ARTEMIS_PORT. Logs: (cd artemis && ./scripts/run_docker_compose --mode=development logs)"
    sleep 5
  done
fi

# ── 3. SafetyRoutes app + database ────────────────────────────────────────────
log "Building + starting the SafetyRoutes app and database …"
docker compose up -d --build

log "Waiting for the app on http://localhost:3000 …"
# Probe the landing page, NOT /demo: on a fresh clone the schema is migrated but not seeded, so
# /demo legitimately 307-redirects to /new — which used to fail this gate and abort a healthy
# bring-up. `/` renders without any database rows, so a 200 here means "the app is serving".
for i in $(seq 1 40); do
  code=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:3000/ || true)
  [ "$code" = "200" ] && { ok "App is up."; break; }
  [ "$i" = 40 ] && die "The app didn't answer on :3000. Logs: docker compose logs app"
  sleep 3
done

# ── Done ──────────────────────────────────────────────────────────────────────
printf '\n\033[1;32m✔ SafetyRoutes is ready.\033[0m\n'
printf '  App:     http://localhost:3000\n'
printf '  Wizard:  http://localhost:3000/new\n'
printf '  Demo:    http://localhost:3000/demo   (run: make seed)\n'
if [ "${SKIP_ARTEMIS:-}" != "1" ]; then
  printf '  Artemis: http://localhost:%s   (admin / safetyroutes)\n' "$ARTEMIS_PORT"
fi
printf '\nNext:\n'
printf '  make seed          # load the sample report at /demo\n'
printf '  make scan-server   # run the bundled Trivy scan → reports/ (upload in the wizard)\n'
printf '  make down          # stop everything\n'
