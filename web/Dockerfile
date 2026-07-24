# SafetyRoutes app image — build the Next.js app, then run it (migrate-then-serve).
# Built and run by the repo-root compose.yaml, alongside the bundled Postgres.

# ── build ────────────────────────────────────────────────────────────────────
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
# npm install (not `npm ci`) tolerates platform-optional lockfile drift on a fresh clone.
# Reproducible builds (a synced lockfile + `npm ci`) are a later hardening step.
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build

# ── run ──────────────────────────────────────────────────────────────────────
FROM node:20-alpine AS run
WORKDIR /app
ENV NODE_ENV=production
# The website vuln scan shells out to `docker exec <nuclei container>` (see lib/nuclei-scan.ts),
# so the runtime needs the Docker CLI; compose mounts the host's Docker socket in.
RUN apk add --no-cache docker-cli
COPY --from=build /app/.next ./.next
# (no ./public — the app serves no static files from it; the favicon is app/icon.svg)
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/next.config.ts ./next.config.ts
COPY --from=build /app/db ./db
EXPOSE 3000
# Apply the schema on boot (idempotent), then serve — a fresh stack is ready on first run.
CMD ["sh", "-c", "npm run db:migrate && npm run start"]
