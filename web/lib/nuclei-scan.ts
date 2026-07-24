// Step-2 website vulnerability scan: nuclei automatic-scan (`-as`) + a fixed exposures overlay.
//
// `-as` fingerprints the target (wappalyzer) and runs only the templates matching its stack —
// tens, not the full 13,320 — so it's fast and times out far less than a full run. But `-as`
// ONLY runs tech-tagged templates, so tech-agnostic leaks (.env, backups, exposed config/panels)
// never run. We therefore also run a small fixed overlay (`http/exposures/` + `http/exposed-panels/`)
// in parallel and union the results.
//
// Everything is best-effort and reports an EXPLICIT run status (`ran` / `error` / `timeout` /
// `unreachable`) so the report never mistakes a failed or timed-out scan for a clean site.
import { spawn } from 'node:child_process';
import { isInternalScanHost } from './net-guard';

// Resolved via PATH so this works on Linux, in-container, and on macOS alike. If your Next process
// has no `docker` on PATH (e.g. an IDE launched from Finder on macOS, which skips the login shell),
// set DOCKER_BIN to the absolute path — e.g. /opt/homebrew/bin/docker.
const DOCKER_BIN = process.env.DOCKER_BIN || 'docker';
const NUCLEI_CONTAINER = process.env.NUCLEI_CONTAINER || 'artemis-karton-nuclei-1';

// Internal scan targets (e.g. the bundled DVWA test app) live on the scanner's Docker network and
// are NOT resolvable from the host — so the host-side scheme probe would wrongly report them
// unreachable. They're known-reachable over http from inside the nuclei container, so we skip the
// probe and scan http://<host> directly. Membership uses net-guard's `isInternalScanHost` so the
// AUTHORIZATION decision and the TARGET-construction decision share one normalized source of truth
// (a divergent local copy let an authorized host fall into the un-SSRF-guarded probe path).

export interface NucleiHit {
  templateId: string;
  templatePath: string; // e.g. "http/exposed-panels/wordpress-login.yaml" — used to classify
  name: string;
  severity: string; // critical | high | medium | low | info
  description: string | null;
  remediation: string | null;
  matchedAt: string | null;
  cve: string | null;
  tags: string[]; // nuclei template tags (lowercased) — e.g. ["tech","wordpress","discovery"]
}

export interface NucleiResult {
  // ran = genuinely tested; unreachable = no HTTP response either scheme; blocked = the scanner's
  // connection was refused/timed out (firewall/anti-bot); no_fingerprint = reachable but no software
  // identified, so no templates ran; timeout/error = the run didn't finish.
  status: 'ran' | 'error' | 'timeout' | 'unreachable' | 'blocked' | 'no_fingerprint';
  hits: NucleiHit[];
  scheme: 'https' | 'http' | null; // which scheme we actually scanned
  technologies: string[]; // software the fingerprint identified (wappalyzer), e.g. ["wordpress","php"]
}

// nuclei's `-as` writes two reliable PER-TARGET lines to STDERR (verified against nuclei v3.9.0):
//   "Found N tags and M matches on detection templates on <url>"   — N>0 = software fingerprinted
//   "Skipped <host:port> from target list as found unresponsive permanently"  — the PRIMARY target
//     couldn't be reached (blocked/refused).
// These are the trustworthy signals. The incidental "connection refused" lines nuclei logs while
// probing extra ports/paths fire on healthy sites too, so we deliberately DON'T key off them —
// only whether the primary target itself was fingerprinted or skipped.
const FINGERPRINT = /Found (\d+) tags and \d+ matches on detection templates/i;
const skipRe = (authority: string) =>
  new RegExp(
    `Skipped ${authority.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} from target list as found unresponsive`,
    'i',
  );

/** Per-invocation signals the status decision is made from. */
export interface NucleiRunSignal {
  completed: boolean; // exited normally (not killed by the timeout)
  timedOut: boolean; // killed by the spawn timeout
  // tags from "Found N tags…" for the primary target: >0 = fingerprinted, 0 = reached but nothing
  // identified, null = the line never appeared (nuclei never got that far).
  fingerprintTags: number | null;
  primaryUnreachable: boolean; // the PRIMARY target host:port was skipped as unresponsive
}

/** Decide the overall scan status from the per-invocation signals + total hits. Pure and testable.
 *  Only the `-as` run (runs[0]) fingerprints. Priority: a hit or a real fingerprint = genuinely ran;
 *  primary target unreachable = blocked; reached-but-nothing-identified = no_fingerprint; else timed
 *  out / errored. A site with real tags never flips to blocked over incidental closed-port probes. */
export function decideNucleiStatus(
  runs: NucleiRunSignal[], hitCount: number, reachedByTags = false,
): NucleiResult['status'] {
  if (hitCount > 0) return 'ran';
  // A tag-targeted run built from Artemis's fingerprint reached the target and completed → the scan
  // genuinely ran, even if -as's own (slow) wappalyzer pass timed out before reporting a fingerprint.
  if (reachedByTags) return 'ran';
  const as = runs[0];
  if (!as) {
    if (runs.some((r) => r.completed)) return 'ran';
    if (runs.some((r) => r.timedOut)) return 'timeout';
    return 'error';
  }
  if ((as.fingerprintTags ?? 0) > 0) return 'ran'; // software identified → genuinely tested
  if (as.primaryUnreachable) return 'blocked'; // nuclei couldn't reach the primary target
  if (as.fingerprintTags === 0) return 'no_fingerprint'; // reached, but no software identified
  if (as.timedOut) return 'timeout';
  return 'error'; // the `-as` run never reported a fingerprint (crashed / unexpected)
}

// Pure "technology X is present" detections — noise for a plain-language report. We keep
// meaningful info-level templates (EOL software, exposures, disclosures) and drop the rest.
const NOISE = /(^|-)detect$|tech-detect|wappalyzer|waf-detect|favicon|screenshot|fingerprinthub/i;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

/** An exposed-panel discovery (an admin/login panel is reachable) — render as an advisory to
 *  "make sure it's protected", not a confirmed vulnerability. Real exposures (.env/backups) and
 *  CVEs are not panels and stay confirmed. */
export function isPanelHit(h: NucleiHit): boolean {
  return h.templatePath.includes('/exposed-panels/');
}

/** A nuclei hit that only fingerprints "technology / DNS record X is present" (tagged `discovery`
 *  or `tech`) — redundant with the software fingerprint and not an issue, so it's dropped from
 *  findings. Genuinely actionable detections are kept: anything with a CVE, an exposed panel, or
 *  end-of-life software (the `eol` tag / templateId, e.g. `php-eol`). */
export function isFingerprintNoise(h: NucleiHit): boolean {
  if (h.cve) return false; // has a CVE → a real finding
  if (isPanelHit(h)) return false; // exposed panel → keep as an advisory
  if (h.tags.includes('eol') || /eol/i.test(h.templateId)) return false; // end-of-life software → keep
  return h.tags.includes('discovery') || h.tags.includes('tech');
}

// Map the software Artemis fingerprinted (e.g. "Apache HTTP Server:2.4.7", "PHP:8.1.34", "React")
// to nuclei template tags, so we can run the matching vuln/CVE templates directly — without waiting
// on nuclei's own slow wappalyzer pass. CDN/OS-only tags (cloudflare, ubuntu) are intentionally
// unmapped: no useful web templates. Version-awareness is free — nuclei's CVE templates self-verify
// the exact version banner, so the `apache` tag safely covers Apache 2.4.7's version-gated CVEs.
const FINGERPRINT_TO_NUCLEI_TAG: Record<string, string> = {
  apache: 'apache', 'apache http server': 'apache', 'apache tomcat': 'tomcat', tomcat: 'tomcat',
  nginx: 'nginx', 'microsoft-iis': 'iis', iis: 'iis', litespeed: 'litespeed',
  php: 'php', wordpress: 'wordpress', woocommerce: 'woocommerce', elementor: 'wordpress',
  drupal: 'drupal', joomla: 'joomla', laravel: 'laravel', django: 'django',
  react: 'react', 'node.js': 'nodejs', nodejs: 'nodejs', express: 'express',
  jquery: 'jquery', bootstrap: 'bootstrap', jenkins: 'jenkins', grafana: 'grafana',
};

/** Turn Artemis's versioned fingerprint tags into a deduped set of nuclei `-tags` (base name,
 *  case-insensitive; version suffix stripped). Empty when nothing maps to a useful web tag. */
export function mapFingerprintToNucleiTags(fingerprint: string[]): string[] {
  const out = new Set<string>();
  for (const raw of fingerprint) {
    const base = raw.split(':')[0].trim().toLowerCase();
    const tag = FINGERPRINT_TO_NUCLEI_TAG[base];
    if (tag) out.add(tag);
  }
  return [...out];
}

// Normalize the product token from a Server / X-Powered-By header to a display label that matches
// Artemis's fingerprint style (so mergeFingerprint folds duplicates and mapFingerprintToNucleiTags
// recognizes it).
const HEADER_PRODUCT_LABEL: Record<string, string> = {
  apache: 'Apache HTTP Server', nginx: 'nginx', openresty: 'OpenResty',
  'microsoft-iis': 'Microsoft-IIS', litespeed: 'LiteSpeed', 'apache-coyote': 'Apache Tomcat',
  php: 'PHP', 'asp.net': 'ASP.NET', express: 'Express',
};

/** Derive a software fingerprint from HTTP response headers (`Server`, `X-Powered-By`). These are
 *  present even on a bare redirect — e.g. DVWA's root 302 → login.php, where wappalyzer sees no body
 *  and identifies nothing — so they fill "Detected software" for targets nuclei's `-as` can't
 *  fingerprint, and double as a fallback for real sites. Emits Artemis-style "Name:version" tags
 *  ("Apache HTTP Server:2.4.67", "PHP:8.5.6"); version omitted when the header carries none. */
export function fingerprintFromHeaders(headers: Headers): string[] {
  const out: string[] = [];
  const add = (raw: string | null) => {
    if (!raw) return;
    for (const token of raw.split(',')) {
      // "Apache/2.4.67 (Debian)" → name "Apache", version "2.4.67"; trailing "(Debian)" ignored.
      const m = /^\s*([A-Za-z][\w.+-]*)(?:\/([\w.+-]+))?/.exec(token.trim());
      if (!m) continue;
      const label = HEADER_PRODUCT_LABEL[m[1].toLowerCase()] ?? m[1];
      out.push(m[2] ? `${label}:${m[2]}` : label);
    }
  };
  add(headers.get('server'));
  add(headers.get('x-powered-by'));
  return [...new Set(out)];
}

function parseHit(line: string): NucleiHit | null {
  try {
    const j = JSON.parse(line) as Record<string, unknown>;
    const info = (j.info ?? {}) as Record<string, unknown>;
    const cls = (info.classification ?? {}) as Record<string, unknown>;
    const rawCve = cls['cve-id'];
    const cve = Array.isArray(rawCve) ? rawCve[0] : rawCve;
    const sev = String(info.severity ?? 'info').toLowerCase();
    const rawTags = info.tags;
    const tags = Array.isArray(rawTags)
      ? rawTags.map((t) => String(t).toLowerCase())
      : typeof rawTags === 'string'
        ? rawTags.split(',').map((t) => t.trim().toLowerCase())
        : [];
    return {
      templateId: String(j['template-id'] ?? j['templateID'] ?? ''),
      templatePath: String(j['template'] ?? j['template-path'] ?? ''),
      name: String(info.name ?? j['template-id'] ?? 'Finding'),
      severity: SEVERITIES.includes(sev) ? sev : 'info',
      description: typeof info.description === 'string' ? info.description.trim() : null,
      remediation: typeof info.remediation === 'string' ? info.remediation.trim() : null,
      matchedAt: typeof j['matched-at'] === 'string' ? (j['matched-at'] as string) : null,
      cve: cve ? String(cve).toUpperCase() : null,
      tags,
    };
  } catch {
    return null;
  }
}

/** Probe which scheme the site actually serves, and harvest a header-based fingerprint from the
 *  same response (free — the probe already fetches). Returns null if neither scheme returns a real
 *  HTTP response (parked domain / unreachable — don't waste nuclei's budget). */
async function resolveTarget(domain: string): Promise<{ url: string; headerTech: string[] } | null> {
  for (const scheme of ['https', 'http']) {
    const url = `${scheme}://${domain}/`;
    try {
      const res = await fetch(url, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(6000) });
      // A real HTTP status (even 3xx/4xx/5xx) means the scheme is served. A TLS error or
      // connection reset throws → not served.
      if (res && typeof res.status === 'number' && res.status > 0) {
        return { url, headerTech: fingerprintFromHeaders(res.headers) };
      }
    } catch {
      /* try the next scheme */
    }
  }
  return null;
}

interface OneRun extends NucleiRunSignal {
  hits: NucleiHit[];
  technologies: string[]; // wappalyzer tech-detect matches (from the `-as` run only)
}

// nuclei's wappalyzer template emits one JSON line per detected technology: {"template-id":"tech-detect",
// "matcher-name":"wordpress", …}. We collect matcher-name for the report's fingerprint.
function parseTech(line: string): string | null {
  try {
    const j = JSON.parse(line) as Record<string, unknown>;
    const id = String(j['template-id'] ?? j.template ?? '');
    if (!/tech-detect|wappalyzer|technolog/i.test(id)) return null;
    const name = String(j['matcher-name'] ?? '').trim() || id.replace(/-detect$/, '').trim();
    return name || null;
  } catch {
    return null;
  }
}

/** Run one nuclei invocation (docker exec) and parse its JSONL stdout + diagnostic stderr.
 *  `primaryAuthority` (host:port of the target) lets us detect when the primary target itself was
 *  skipped as unresponsive, vs. the incidental closed-port probes nuclei logs on every scan. */
function runOneNuclei(args: string[], timeoutMs: number, primaryAuthority: string): Promise<OneRun> {
  return new Promise((resolve) => {
    let out = '';
    let err = '';
    let settled = false;
    const fail = (): OneRun => ({
      hits: [], technologies: [], completed: false, timedOut: false, fingerprintTags: null, primaryUnreachable: false,
    });
    const done = (r: OneRun) => {
      if (!settled) {
        settled = true;
        resolve(r);
      }
    };
    let child;
    try {
      child = spawn(DOCKER_BIN, ['exec', NUCLEI_CONTAINER, 'nuclei', ...args], { timeout: timeoutMs });
    } catch {
      return done(fail());
    }
    child.stdout.on('data', (d: Buffer) => {
      out += d.toString();
    });
    child.stderr.on('data', (d: Buffer) => {
      err += d.toString();
    });
    child.on('error', () => done(fail()));
    child.on('close', (_code: number | null, signal: NodeJS.Signals | null) => {
      const seen = new Set<string>();
      const hits = out
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean)
        .map(parseHit)
        .filter((h): h is NucleiHit => !!h && h.templateId.length > 0 && !NOISE.test(h.templateId))
        .filter((h) => !isFingerprintNoise(h)) // drop pure tech/DNS fingerprint hits (kept in the fingerprint)
        .filter((h) => (seen.has(h.templateId) ? false : (seen.add(h.templateId), true)));
      const technologies = [
        ...new Set(out.split('\n').map((l) => l.trim()).filter(Boolean).map(parseTech).filter(Boolean) as string[]),
      ];
      const fp = err.match(FINGERPRINT);
      // node's spawn timeout kills the process with a signal; a clean exit has signal == null.
      done({
        hits,
        technologies,
        completed: signal == null,
        timedOut: signal != null,
        fingerprintTags: fp ? Number(fp[1]) : null,
        primaryUnreachable: skipRe(primaryAuthority).test(err),
      });
    });
  });
}

/** Targeted website vuln scan: `nuclei -as` + a fixed exposures/panels overlay, in parallel,
 *  unioned by template id. Best-effort with an explicit run status. */
export async function runNucleiAutomaticScan(
  domain: string,
  webappTech: string[] = [],
  { timeoutMs = 200_000 }: { timeoutMs?: number } = {},
): Promise<NucleiResult> {
  // Internal Docker target: skip the host probe (not resolvable from the host) and scan over http
  // in-container; its header fingerprint is supplied by the caller via `webappTech`. Real sites are
  // probed here, which also yields a header-based fingerprint fallback.
  const isInternal = isInternalScanHost(domain);
  const probe = isInternal ? { url: `http://${domain}/`, headerTech: [] } : await resolveTarget(domain);
  if (!probe) return { status: 'unreachable', hits: [], scheme: null, technologies: [] };
  const target = probe.url;
  const scheme: 'https' | 'http' = target.startsWith('https') ? 'https' : 'http';
  // host:port of the primary target — matched against nuclei's "Skipped <authority> … unresponsive"
  // line so a genuinely-unreachable target reads as blocked (not the incidental closed-port noise).
  const tu = new URL(target);
  const primaryAuthority = `${tu.hostname}:${tu.port || (scheme === 'https' ? '443' : '80')}`;

  // No -silent: nuclei's INF diagnostics (the "Found N tags…" fingerprint line and the primary-target
  // "Skipped … unresponsive" line) go to stderr, which runOneNuclei parses to classify blocked /
  // no_fingerprint. Results stay JSON on stdout via -j, and parseHit ignores any non-JSON line.
  const common = ['-j', '-no-color', '-duc', '-timeout', '10'];
  const asArgs = ['-u', target, '-as', ...common, '-rate-limit', '120'];
  // Fixed overlay for the tech-agnostic gap. exposed-panels run discovery-only (no creds);
  // default-login templates (which submit a credential pair) are explicitly excluded to keep
  // the no-brute-force invariant.
  const overlayArgs = [
    '-u', target,
    '-t', 'http/exposures/',
    '-t', 'http/exposed-panels/',
    '-severity', 'low,medium,high,critical',
    '-exclude-tags', 'dos,fuzz,intrusive,default-login',
    ...common,
    '-rate-limit', '60',
  ];
  // Targeted run from Artemis's fingerprint: run the vuln/CVE templates for the software we already
  // know is present (apache, php, wordpress, react…) without waiting on nuclei's own wappalyzer pass.
  // Same no-brute-force excludes; only runs when the fingerprint maps to a useful web tag.
  const techTags = mapFingerprintToNucleiTags(webappTech);
  const techArgs = techTags.length
    ? [
        '-u', target, '-tags', techTags.join(','),
        '-exclude-tags', 'dos,fuzz,intrusive,default-login',
        '-severity', 'low,medium,high,critical',
        ...common, '-rate-limit', '100',
      ]
    : null;

  const [asRun, overlayRun, techRun] = await Promise.all([
    runOneNuclei(asArgs, timeoutMs, primaryAuthority),
    runOneNuclei(overlayArgs, timeoutMs, primaryAuthority),
    techArgs ? runOneNuclei(techArgs, timeoutMs, primaryAuthority) : Promise.resolve(null),
  ]);

  // union by templateId (asRun first wins)
  const seen = new Set<string>();
  const hits = [...asRun.hits, ...overlayRun.hits, ...(techRun?.hits ?? [])].filter((h) =>
    seen.has(h.templateId) ? false : (seen.add(h.templateId), true),
  );

  // The tag-targeted run skips -as's slow wappalyzer pass; if Artemis fingerprinted the site and that
  // run reached + completed, the scan genuinely ran even when -as timed out (fixes the false "did not
  // run" on slower sites). asRun first: only `-as` reports a wappalyzer fingerprint.
  const reachedByTags =
    !!techRun && webappTech.length > 0 && techRun.completed && !techRun.timedOut && !techRun.primaryUnreachable;
  const status = decideNucleiStatus([asRun, overlayRun], hits.length, reachedByTags);

  // Fingerprint = wappalyzer tech (from `-as`) unioned with the header-derived tech from the probe.
  const technologies = [...new Set([...asRun.technologies, ...probe.headerTech])];
  return { status, hits, scheme, technologies };
}
