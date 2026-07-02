// Authorization + SSRF guard for active scanning (security review #1, PLAN §6 items 1-3).
// For the bootcamp posture (own test sites only): a server-side allowlist is the gate, plus a
// DNS-resolve check that refuses private/internal/metadata addresses (and rebinding) at scan time.
import { promises as dns } from 'node:dns';

const ALLOWLIST = (process.env.SCAN_ALLOWLIST ?? '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

// Bundled internal test targets (e.g. the DVWA container on the scanner's own Docker network). These
// are deliberately-vulnerable apps WE run for demos; they aren't FQDNs and resolve to private Docker
// IPs, so the SSRF guard would (correctly) refuse them. Allow these specific hosts — and only these —
// by design. Set INTERNAL_SCAN_HOSTS='' to disable entirely (e.g. on a deployed instance).
const INTERNAL_SCAN_HOSTS = new Set(
  (process.env.INTERNAL_SCAN_HOSTS ?? 'dvwa')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
);

/** A bundled, intentionally-allowed internal test target (bypasses allowlist + SSRF by design). */
export function isInternalScanHost(domain: string): boolean {
  return INTERNAL_SCAN_HOSTS.has(normalizeDomain(domain));
}

/** Sanitize messy wizard input into a canonical bare host — the ONLY shape Artemis's /api/add
 *  accepts (a scheme, port, path, trailing slash, or query string all yield "Invalid task").
 *  Strips scheme, userinfo, port, path, query, and fragment. "https://Foo.org/a?b=1" → "foo.org". */
export function normalizeDomain(input: string): string {
  const raw = input.trim().toLowerCase();
  // WHATWG URL parsing handles scheme/userinfo/port/path/query/fragment cleanly; prepend a scheme
  // when the input is a bare host so the parser has something to chew on.
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(raw) ? raw : `http://${raw}`);
    if (u.hostname) return u.hostname;
  } catch {
    /* malformed for the URL parser — fall through to the regex path */
  }
  return raw
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '') // scheme
    .replace(/[/?#].*$/, '') // path / query / fragment
    .replace(/^[^@]*@/, '') // userinfo
    .replace(/:\d+$/, ''); // port
}

export function isFqdn(domain: string): boolean {
  return /^(?=.{1,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,}$/i.test(domain);
}

/** Allowlisted? (empty allowlist = deny everything — fail closed.) */
export function domainAllowed(domain: string): boolean {
  return ALLOWLIST.includes(normalizeDomain(domain));
}

function ipv4Blocked(ip: string): boolean {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return true; // unparseable → block
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127) return true; // this-net, RFC1918, loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function ipv6Blocked(ip: string): boolean {
  const l = ip.toLowerCase();
  return (
    l === '::1' || l.startsWith('fc') || l.startsWith('fd') || // loopback, ULA
    l.startsWith('fe80') || l.startsWith('::ffff:') // link-local, ipv4-mapped
  );
}

export interface GuardResult { ok: boolean; reason?: string }

/** Resolve the domain and refuse if it (now) points at a private/internal address. */
export async function checkScanTarget(domain: string): Promise<GuardResult> {
  const d = normalizeDomain(domain);
  if (!isFqdn(d)) return { ok: false, reason: 'Target must be a domain name (not an IP or bare hostname).' };

  const ips: string[] = [];
  const [v4, v6] = await Promise.allSettled([dns.resolve4(d), dns.resolve6(d)]);
  if (v4.status === 'fulfilled') ips.push(...v4.value);
  if (v6.status === 'fulfilled') ips.push(...v6.value);
  // Fallback to getaddrinfo (the OS resolver) when the direct DNS query returns nothing:
  // dns.resolve4/6 hit a single configured nameserver and fail on transient errors, which would
  // otherwise abort the whole scan. The public/private-IP check below still applies to every IP.
  if (!ips.length) {
    try {
      const looked = await dns.lookup(d, { all: true });
      ips.push(...looked.map((r) => r.address));
    } catch {
      /* fall through to the not-resolved error */
    }
  }
  if (!ips.length) return { ok: false, reason: 'Domain did not resolve to a public address.' };

  for (const ip of ips) {
    if (ip.includes(':') ? ipv6Blocked(ip) : ipv4Blocked(ip)) {
      return { ok: false, reason: `Refusing to scan a private/internal address (${ip}).` };
    }
  }
  return { ok: true };
}

// Local-testing escape hatch: with SCAN_ALLOW_ANY=true the OWNERSHIP allowlist is bypassed, but the
// SSRF / private-IP guard below ALWAYS applies. Never enable this on a deployed or multi-user
// instance — unauthorised scanning of third-party sites is the one thing a scanning tool must not
// do by default. Flip it back to re-lock to own-sites-only.
const ALLOW_ANY = process.env.SCAN_ALLOW_ANY === 'true';

/** Combined gate: (allowlist unless opened) + SSRF. Returns ok or a 403-worthy reason. */
export async function authorizeScan(domain: string): Promise<GuardResult> {
  // Bundled internal test target (DVWA) — allowed by design; skips allowlist + SSRF (it's our own
  // deliberately-vulnerable container on the scanner's Docker network).
  if (isInternalScanHost(domain)) return { ok: true };
  if (!ALLOW_ANY && !domainAllowed(domain)) {
    return { ok: false, reason: 'This domain is not in the scan allowlist (own-sites-only for now).' };
  }
  return checkScanTarget(domain); // SSRF / private-IP guard always runs, even when opened
}
