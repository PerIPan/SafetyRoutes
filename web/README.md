# SafetyRoutes — app

The Next.js + PostgreSQL application. **Start from the [repo-root README](../README.md)** — it
covers the one-command bring-up (`make up`), the scanner setup, and how the three tiers fit
together. This file only covers working inside `web/`.

## Layout

| Path | What's in it |
|---|---|
| `app/` | Routes — the wizard (`new/`), the report (`report/[id]/`), and the API under `app/api/` |
| `components/` | React components for the wizard and report |
| `lib/` | The engine: tier orchestration (`tiers/`), the Artemis + nuclei + Trivy adapters, CVE enrichment, and the SSRF/allowlist guard (`net-guard.ts`) |
| `db/` | `schema.sql` plus the idempotent `migrate.mjs` and `seed.mjs` |

## Local development

Needs Node.js 20+ and a Postgres. The bundled one is easiest:

```bash
docker compose -f ../infra/docker-compose.yml up -d db   # Postgres 16 on :5433
npm install
printf 'DATABASE_URL=postgres://safetyroutes:safetyroutes@localhost:5433/safetyroutes\n' > .env.local
npm run db:migrate     # apply db/schema.sql (idempotent)
npm run db:seed        # optional — sample report at /demo
npm run dev            # http://localhost:3000
```

Configuration is read from `.env.local`; every variable is documented in
[`.env.example`](../.env.example) at the repo root. The website tier additionally needs Artemis
running — see *"Setting up the scanner"* in the root README.

## Checks

```bash
npm test          # vitest
npm run build     # production build (also runs tsc)
```

## Note for AI agents

This project tracks a Next.js version whose APIs may differ from your training data — see
[`AGENTS.md`](AGENTS.md).
