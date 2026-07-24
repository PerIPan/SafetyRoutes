# SafetyRoutes — build log (HISTORICAL — snapshot of 30 June 2026)

> [!NOTE]
> **This is a point-in-time working log from the bootcamp build, kept for provenance.** Statements
> below such as "nothing has been pushed" and "scan in progress" were true on 30 June 2026 and are
> not true now — the work described here is merged and pushed. For the current state see
> **[TODO.md](../TODO.md)** and the root [README](../README.md).

**TL;DR (as of 30 June 2026):** The app is built and running locally with **all three tiers wired
and working**. Nothing has been pushed (local commits only, per your instruction). Agent reviews are
running. A real **authe.org website scan via Artemis is in progress**.

---

## Morning session (2026-06-30) — feature build (verified: 23 tests pass, tsc clean, migration applied)

All built locally; **nothing pushed**. **Trivy was NOT run** — deferred to do together.

- **Software autocomplete fix (Step 3).** Root cause was CSS, not data: the table wrapper's
  `overflow-hidden` clipped the absolutely-positioned dropdown. Removed it; rounded the header
  instead. (Proxy + upstream mitre both confirmed returning items.)
- **Artemis scan-depth selector (the configurability point).** Wizard step 1 now offers
  **Essentials / Standard / Thorough**, mapped to Artemis module sets in `lib/artemis.ts`
  (`MODULE_PROFILES` / `modulesForProfile`). Stored as `scans.scan_profile`; threaded through
  `/api/scans` → `/start` → `runWebsiteTier(domain, modules)`. Default Standard.
- **Actionability (architect + security-agent recs).** Persisted `findings.is_kev / epss / cvss`;
  tiers now enrich CVEs and **re-derive severity from the live DB** (uploaded Trivy `Severity` is
  untrusted) + validate CVE-id before any outbound call. Report is **KEV-first ordered**, grouped
  into bands **Fix now / Plan to fix / Needs a quick check / All clear**, with a top **"actively
  exploited" banner** and an "⚑ Exploited now" chip. "Advisory" relabelled **"Needs a quick check"**.
- **Integrated Trivy (built, not run).** Per 3 agents (architect/security/devops): the
  `trivy-upload` endpoint ingests raw JSON as the POST body; a per-scan `scans.upload_token` + token
  check guards the route, and execution stays on the user's host (correct trust boundary). The
  **one-liner** — `docker run aquasec/trivy … fs … | curl --data-binary @- …/trivy-upload?token=…`
  — plus the file-upload fallback are offered in the wizard's **Server-packages step**
  (`components/server-step.tsx`) at scan creation, or pushed automatically by the collector. (An
  earlier duplicate "add a server" section on the report page, `components/server-check.tsx`, was
  removed as redundant.)
- **LLM business-impact summary:** parked at your request. Proven manually in-session (Playwright
  read of authe.app + findings → plain-language write-up); productionizing it later = one
  `claude-opus-4-8` call fed {findings + light site look}.

**Still open (with you):** run Trivy together; decide whether uploaded findings should be downgraded
from `confirmed` (security agent's provenance point — left as-is for now to avoid changing report
semantics); add `trivy image <name>` variant; longer-term signed agent / GitHub Action.

### Adversarial review pass (4 agents) + fixes applied

Multi-agent review (security / correctness / architecture / frontend) with **per-finding adversarial
verification** (fresh skeptic, default-refute): **26 raised → 13 confirmed** (0 blocker, 0 high,
2 medium, 6 low, 5 nits). Verdict: *safe to keep; net improvement*. **Fixed all 13** (tsc clean,
23 tests pass, both pages 200, token-in-command verified):
- **a11y:** DepthHelp focus trap + initial/restore focus + body-scroll lock; autocomplete keyboard
  nav (arrow/Enter/Esc + combobox ARIA); help-trigger `aria-label`.
- **security/clarity:** constant-time upload-token compare + documented trust model in the route;
  token-disclosure UI note. *Deferred to multi-tenant (documented):* fail-closed token + non-
  destructive Trivy ingest.
- **DRY:** collapsed the 3 scan-depth copies into one client-safe `lib/scan-profiles.ts` (wizard,
  help modal, artemis module-map, and scans validation all consume it).
- **polish:** KEV wording standardized ("Actively exploited"); Trivy one-liner uses the server
  origin (no localhost flash); severity comment narrowed to match the code.

### Live-test fixes (Artemis login + scan accuracy)

- **Artemis web login was impossible** — `FRONTEND_USERNAME`/`FRONTEND_PASSWORD` default to `""`
  and were never set. Set **admin / safetyroutes** in `dev/artemis/docker-compose.override.yaml`
  and restarted the web container (verified the login POST is accepted).
- **Step-3 autocomplete:** verified working live via Playwright (type → dropdown → select fills
  vendor+product, 0 console errors). The earlier "broken" was a stale tab from before the
  overflow-hidden fix — a hard refresh clears it.
- **authe.app "all clear" was false.** Artemis evidence (analysis `f7925f17`): it ran only infra
  modules (classifier / IP / port / mail-DNS); the web modules (nuclei / vcs / dir-index / robots)
  produced nothing because **apex `authe.app` 301-redirects to `www.authe.app`**, AND it flagged a
  real **DMARC `p=none`** mail finding that our report silently dropped. Fixed:
  - **A (race):** settle 10s + re-fetch + union after "done", so late-indexed results (the DMARC
    one) aren't dropped.
  - **C:** persist `artemis_analysis_id`; new `fetchCoverage()` records modules/tasks actually run.
  - **D / B:** honest no-issue copy ("we ran N checks…"); when the web modules never ran, downgrade
    from a green all-clear to a **"couldn't fully check — your site likely redirects to www"**
    advisory (surfaced, NOT auto-followed, to respect the scan allowlist).
  - `mapResult` keeps titles short (paragraph results → detail moves to the explanation).
  - tsc clean, 23 tests pass. Live proof pending a re-run (do together).

---

## Post-review update (both agent reviews done + fixes applied)

Two agents reviewed the code (security + correctness). **The must-fixes are done; the rest is
documented below.**

**Fixed tonight (verified — 23 tests pass, build clean):**
- **Security #1 (CRITICAL): authorization gate.** Added a server-side **allowlist + SSRF guard**
  (`lib/net-guard.ts`) — `/start` now **403s** any domain not in `SCAN_ALLOWLIST`
  (your four domains) and refuses private/metadata IPs. Verified: `example.com`→403, `authe.org`→200.
- **Code #1 (CRITICAL): the wizard never triggered the website scan.** Now it calls `/start`.
- **Code #2: report was a one-shot render.** Added `ScanLive` — the report **auto-polls** per-source
  status and refreshes when the async Artemis scan finishes.
- **Code #7: `satisfiesRange` read a bare version as `==`** (silent false-negatives) → now returns
  "unknown" (→ Advisory).
- **Code #5: finding writes are now transactional** (advisory-locked) — no mid-rewrite empty reads.
- **Code #4: website findings could collide** on the unique key → added a result discriminator.
- **Code #10: `isDone` used the global Artemis queue** (never empty) → now per-analysis count.
  *(This is why the first authe.org scan stuck at "running"; a fresh one is running correctly.)*
- **Code #11: scan aborts** rather than falling back to Artemis's full profile on an API hiccup.
- **Code #9: positive "no issue" rows** now emitted by all tiers when nothing's found.
- **Code #3: `/start` errors** now set `source_status=failed` + audit (no more stuck "running").

**Fresh website scan to check this morning:** `/report/0e5436a0-8af5-4c19-9445-743008902024`
(authe.org, running with the fixed code — the report polls and updates itself).

**Deferred (documented, not blocking the demo on your own domains):**
- Security: ownership *verification* (DNS-TXT/`.well-known`) beyond the allowlist; per-endpoint
  auth + rate-limiting; CSP/security headers (`next.config.ts`); move ARTEMIS_API_TOKEN to a
  secret store + rotate; data-minimization/retention on stored raw Trivy reports.
- Correctness: pre-release version ordering (`1.0.0-rc1` vs `1.0.0`); fire-and-forget `/start`
  needs a real worker/queue before any serverless deploy; website→app→CVE enrichment (currently
  generic Confirmed findings); report groups findings flat (not by source section).

---

## What works (verified)

- **App runs** at <http://localhost:3000> — landing, 4-step wizard, server-rendered report.
- **Packages tier (Trivy)** — verified against your **real repos**:
  | Domain | Repo | Findings |
  |---|---|---|
  | mitre-explorer.org | `dev/mitre` | 15 |
  | authe.org | `dev/authe_standard` | 6 |
  | authe.app | `dev/authe_spec` | 19 |
  | openwhisperer.com | `dev/openwhisperer.com` | 0 (no deps — handled gracefully) |
- **Website tier (Artemis)** — full Artemis stack up (50 containers), API verified on
  **:5001** (macOS AirPlay squats :5000, so we remapped). A live scan of **authe.org** was
  accepted and is running end-to-end through SafetyRoutes.
- **Manual tier** — coded (declared product+version → mitre-explorer Applications → advisory).
- **Quality:** 23 unit tests pass (`npm test`); production build clean (`npm run build`).
- **Enrichment** via live mitre-explorer with a DB cache; degrades gracefully when unavailable.

## URLs to look at
- Sample/demo report: <http://localhost:3000/demo>
- Wizard: <http://localhost:3000/new>
- Real reports:
  - mitre-explorer.org → `/report/3a0bcd0b-05ed-4581-832b-6ccda8cec725`
  - authe.org (packages) → `/report/a0c07aef-9728-46b6-82fe-50f8de529bb3`
  - authe.app → `/report/91d297dd-7e9e-4fd4-b262-7e43929c3771`
  - openwhisperer.com → `/report/daf716bc-e333-4507-9b39-b6cc650ddf22`
  - **authe.org WEBSITE scan (Artemis, in progress)** → `/report/128474c3-0891-418b-b218-f1236e1bf1fe`

## How to run it (if anything stopped)
```bash
# 1. Postgres (app DB)
cd ~/SafetyRoutes && docker compose -f infra/docker-compose.yml up -d db
# 2. Artemis (website-scan engine) — API on :5001
cd ~/dev/artemis && docker compose up -d
# 3. The app
cd ~/SafetyRoutes/web && npm run dev        # http://localhost:3000
# tests / build
npm test ; npm run build
# (re)seed the demo report
npm run db:seed
```

## Where the code lives (`web/`)
- `lib/version.ts` — pure `isVersionAffected()` (+ tests) — the core domain logic
- `lib/purl.ts`, `lib/trivy.ts` — PURL + Trivy parsing (+ tests)
- `lib/mitre.ts` — **MitreExplorerClient** (live API + DB cache + graceful failure)
- `lib/artemis.ts` — **ArtemisGateway** (start / poll / fetch, real API contract)
- `lib/tiers/{packages,manual,website}.ts` — the three tiers, each `(input) → Finding[]`
- `app/api/scans/**` — REST: create, trivy-upload, declared-software, start, findings, report
- `app/{page,new,report/[id],demo}` — landing, wizard, report, demo redirect
- `db/schema.sql`, `db/migrate.mjs`, `db/seed.mjs`

## Architecture (as built, matches `IMPLEMENTATION_PLAN.md` v2)
3 input tiers fan into one `findings` table (source + confidence) → one source-tagged report.
Website=Artemis (Confirmed), Server=Trivy (Confirmed), Other=manual (Advisory). Enrichment is
additive/optional. Version matching is ours (server-side, tested), since mitre's `version=` is
a coarse substring filter.

## Not done / next (honest list)
- **Security hardening (Phase 6):** the consent checkbox is recorded but there's **no domain
  ownership verification yet** — fine for your own domains, required before scanning anyone
  else. SSRF guard, output-escaping/CSP, upload depth-caps: planned, not built.
- **Website-tier result mapping is generic** (title from Artemis `status_reason`). Once the
  authe.org scan finishes, we should look at the real results and enrich web-facing apps
  → mitre-explorer CVEs (currently those are added as plain Confirmed findings).
- **Report polish / PDF export / re-scan & reminders** — not yet.
- **Manual tier** coded but not yet exercised end-to-end via the UI.

## Open decisions still pending (from the plan)
1. Ownership-verification method (DNS TXT / `.well-known` / email) — for scanning beyond your own domains.
2. Report output: web-only (print-to-PDF) vs a PDF pipeline.
3. Hosting target (Vercel for the app; Artemis needs a Docker host).

## Notes
- **Nothing pushed.** Local commits only (`git log` shows them; remote is untouched past the
  earlier scaffold checkpoint).
- Background processes left running for you: Postgres (:5433), Artemis (:5001, 50 containers),
  Next dev (:3000). Stop Artemis with `cd ~/dev/artemis && docker compose down` if you want the
  RAM back.
- Agent code reviews were dispatched at the end of the session — findings summarized separately.
