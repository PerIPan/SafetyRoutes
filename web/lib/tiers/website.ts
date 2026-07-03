// Website tier: drive Artemis (+ Nuclei) over the ArtemisGateway → Confirmed findings.
// Runs async (the wizard/report poll scans.source_status.website). Degrades gracefully when
// Artemis isn't configured/reachable.
import {
  artemisConfigured, startScan, waitForScan, fetchResults, fetchCoverage, fetchWebappFingerprint,
  LCO_MODULES, type ArtemisTaskResult,
} from '../artemis';
import { websiteTimeoutForProfile, nucleiTimeoutForProfile } from '../scan-profiles';
import { plainSeverity } from '../severity';
import { idemKey, replaceSourceFindings } from '../findings';
import { setSourceStatus, setScanArtemis } from '../scans';
import { isInternalScanHost } from '../net-guard';
import { runNucleiAutomaticScan, isPanelHit, type NucleiResult } from '../nuclei-scan';
import { runDvwaScan, fetchDvwaFingerprint, type DvwaResult } from '../dvwa-scan';
import { getCveDetail } from '../mitre';
import type { Finding, FindingSeverity } from '../types';

// Interesting Artemis results can be indexed a few seconds after pending-tasks hits 0; settle
// before the final fetch so late findings aren't dropped.
const SETTLE_MS = 10_000;
// Web-facing Artemis modules (vs. infra-only: IP lookup, port scan, mail/DNS). If none of these
// produced a result, the public-website checks effectively didn't run (commonly because the site
// redirects elsewhere), so a green "no issues" would be misleading. (nuclei is no longer an
// Artemis module — its run-state is tracked separately via the NucleiResult status.)
const WEB_MODULES = ['vcs', 'directory_index', 'robots', 'webapp_identifier'];

// Friendly labels so a finding's title stays short/plain (some modules emit a paragraph).
const MODULE_LABEL: Record<string, string> = {
  mail_dns_scanner: 'Email & DNS setup',
  'nuclei-module': 'Known vulnerability',
  'nuclei-router': 'Known vulnerability',
  vcs: 'Exposed source control',
  directory_index: 'Exposed folder listing',
  robots: 'robots.txt',
  port_scanner: 'Open port',
  webapp_identifier: 'Web application',
  classifier: 'Site classification',
};

// Friendly names for the "What we checked" coverage note — what each enabled module actually looks at.
const CHECK_LABEL: Record<string, string> = {
  port_scanner: 'Open ports',
  vcs: 'Exposed source control (.git)',
  directory_index: 'Open folder listings',
  robots: 'robots.txt disclosure',
  humble: 'Security headers',
  mail_dns_scanner: 'Email & DNS (SPF/DMARC)',
  domain_expiration_scanner: 'Domain expiry',
  dns_scanner: 'DNS records',
  dangling_dns_detector: 'DNS takeover risk',
};

/** Fold a merged technology list so a versioned tag ("WordPress:6.9.1") suppresses a bare or
 *  differently-cased duplicate of the same product ("WordPress", "wordpress"). Artemis emits
 *  versioned/proper-case tags; nuclei's wappalyzer emits bare lowercase — this keeps the richest. */
function mergeFingerprint(tags: string[]): string[] {
  const byBase = new Map<string, string>();
  for (const raw of tags) {
    const s = raw.trim();
    if (!s) continue;
    const base = s.split(':')[0].trim().toLowerCase();
    const cur = byBase.get(base);
    if (!cur) {
      byBase.set(base, s);
    } else if (s.includes(':') && !cur.includes(':')) {
      byBase.set(base, s); // a versioned tag beats a bare one
    } else if (!s.includes(':') && !cur.includes(':') && cur === cur.toLowerCase() && s !== s.toLowerCase()) {
      byBase.set(base, s); // a proper-cased bare name beats an all-lowercase one
    }
  }
  return [...byBase.values()];
}

// Enrich website CVE findings (from nuclei / Artemis) with CVSS, EPSS and the KEV flag from
// mitre-explorer — the same source the server/Trivy tier uses. Nuclei only gives a CVE id; the
// scores + "actively exploited" flag come from mitre-explorer.org/api/v1/cves/{id}. Best-effort,
// deduped by CVE, and capped so a noisy website scan can't fan out unbounded outbound calls.
const CVE_RE = /^CVE-\d{4}-\d+$/i;
const MAX_WEBSITE_ENRICH = 30;
async function enrichWebsiteCves(findings: Finding[]): Promise<void> {
  const byCve = new Map<string, Finding[]>();
  for (const f of findings) {
    if (!f.cveId || !CVE_RE.test(f.cveId)) continue;
    const key = f.cveId.toUpperCase();
    const g = byCve.get(key);
    if (g) g.push(f);
    else byCve.set(key, [f]);
  }
  let calls = 0;
  for (const [cve, group] of byCve) {
    if (calls >= MAX_WEBSITE_ENRICH) break; // remaining keep their as-built 'done' status
    calls++;
    const d = await getCveDetail(cve).catch(() => null);
    for (const f of group) {
      if (d) {
        f.isKev = d.isKev ?? null;
        f.epss = d.epssScore ?? null;
        f.cvss = d.cvssScore ?? null;
        f.enrichmentStatus = 'done';
      } else {
        f.enrichmentStatus = 'unavailable';
      }
    }
  }
}

// The known-vulnerability (nuclei) line for the coverage note — states plainly whether it ran.
const NUCLEI_RUN_LABEL: Record<NucleiResult['status'], string> = {
  ran: 'Known-vulnerability scan (completed)',
  blocked: 'Known-vulnerability scan (blocked by the site)',
  no_fingerprint: 'Known-vulnerability scan (software not identified)',
  unreachable: 'Known-vulnerability scan (site unreachable)',
  timeout: 'Known-vulnerability scan (timed out)',
  error: 'Known-vulnerability scan (did not run)',
};

function digSeverity(result: unknown): FindingSeverity | null {
  // Nuclei results carry info.severity; be defensive about shape.
  const r = result as { info?: { severity?: string }; severity?: string } | null;
  const s = (r?.info?.severity ?? r?.severity ?? '').toString().toLowerCase();
  if (['critical', 'high', 'medium', 'low', 'info'].includes(s)) return s as FindingSeverity;
  return null;
}

/** Pull a CVE id out of an Artemis/Nuclei result so the finding can be enriched
 *  (scoring + ATT&CK techniques) and linked. Nuclei carries it in info.classification or the
 *  template id; a JSON scan is the most robust across the varying shapes. */
function digCve(result: unknown): string | null {
  try {
    const m = JSON.stringify(result ?? '').match(/CVE-\d{4}-\d{3,7}/i);
    return m ? m[0].toUpperCase() : null;
  } catch {
    return null;
  }
}

// Ports a public website is expected to answer on — open 80/443 is normal, not a problem.
const WEB_PORTS = new Set(['80', '443']);

/** Pull port numbers out of a port_scanner result ({ "<ip>": { "<port>": {...} } }),
 *  falling back to parsing the "Found ports: 443 (...), 80 (...)" status reason. */
function portsFromResult(result: unknown, reason: string | null): string[] {
  const ports = new Set<string>();
  try {
    for (const v of Object.values((result ?? {}) as Record<string, unknown>)) {
      if (v && typeof v === 'object') {
        for (const p of Object.keys(v as Record<string, unknown>)) {
          if (/^\d{1,5}$/.test(p)) ports.add(p);
        }
      }
    }
  } catch {
    /* ignore malformed shapes */
  }
  if (ports.size === 0 && reason) {
    for (const m of reason.matchAll(/\b(\d{1,5})\b/g)) ports.add(m[1]);
  }
  return [...ports];
}

function mapResult(scanId: string, r: ArtemisTaskResult): Finding | null {
  const reason = r.statusReason?.trim() || null;
  const label = r.receiver ? (MODULE_LABEL[r.receiver] ?? r.receiver) : null;

  // Open ports get special handling: 80/443 are expected for any website, so don't alarm the user
  // with a "Confirmed — fix these" for them. Only surface NON-web services (e.g. databases, remote
  // login, admin panels) reachable from the internet — and only as an advisory worth checking.
  if (r.receiver === 'port_scanner') {
    const nonWeb = portsFromResult(r.result, reason).filter((p) => !WEB_PORTS.has(p));
    if (nonWeb.length === 0) return null;
    const list = nonWeb.join(', ');
    return {
      scanId,
      source: 'website',
      confidence: 'advisory',
      title: `Extra service${nonWeb.length > 1 ? 's' : ''} reachable from the internet (port ${list})`,
      plainExplanation:
        `Besides the normal website ports (80/443), your server also answers on ${list}. ` +
        `That can be fine, but anything not meant for the public — databases, remote login, admin panels — ` +
        `should be closed off or restricted.`,
      severity: 'low',
      severityPlain: plainSeverity('low'),
      fixText: `Check whether port ${list} needs to be open to everyone. If not, restrict it in your firewall or hosting panel.`,
      cveId: null,
      module: r.receiver,
      artemisFindingId: r.target ? `${r.receiver}:${r.target}` : r.receiver,
      enrichmentStatus: 'done',
      idempotencyKey: idemKey(scanId, 'website', r.receiver ?? '', 'extra-ports', r.target ?? '', list),
    };
  }
  // Some modules (e.g. mail_dns_scanner) put a whole paragraph in status_reason — keep the title
  // short and move the detail into the explanation.
  const title =
    reason && reason.length <= 90
      ? reason
      : label
        ? `${label} — needs attention`
        : reason
          ? `${reason.slice(0, 90)}…`
          : null;
  if (!title) return null;
  const longReason = reason && reason.length > 90 ? reason : null;
  const severity = digSeverity(r.result);
  return {
    scanId,
    source: 'website',
    confidence: 'confirmed',
    title,
    plainExplanation: longReason ?? (r.target ? `Found at ${r.target}.` : null),
    severity,
    severityPlain: plainSeverity(severity),
    fixText: null,
    cveId: digCve(r.result),
    module: r.receiver,
    artemisFindingId: r.target ? `${r.receiver}:${r.target}` : r.receiver,
    enrichmentStatus: 'done',
    // include a result discriminator so distinct findings with the same module/target/title
    // (e.g. several Nuclei hits) don't collide on the unique key and get dropped.
    idempotencyKey: idemKey(
      scanId, 'website', r.receiver ?? '', title, r.target ?? '',
      JSON.stringify(r.result ?? '').slice(0, 200),
    ),
  };
}

/** When the known-vulnerability (nuclei) scan didn't genuinely run, surface WHY in plain language —
 *  so a blocked/thin scan never masquerades as a clean site. Reason is tailored per status. */
function nucleiGapFinding(scanId: string, domain: string, status: NucleiResult['status']): Finding {
  const reason =
    status === 'unreachable'
      ? `we couldn't reach it over http or https`
      : status === 'blocked'
        ? `it refused or timed out our scanner's connection — often a firewall or anti-bot protection (a site can look perfectly fine in a browser while still blocking automated scanners)`
        : status === 'no_fingerprint'
          ? `we reached it but couldn't identify the software it runs, so there was nothing specific to test`
          : status === 'timeout'
            ? `the scan timed out before it finished`
            : `the scan couldn't complete`;
  return {
    scanId,
    source: 'website',
    confidence: 'advisory',
    title: `We couldn't run the full vulnerability check on ${domain}`,
    plainExplanation:
      `The known-vulnerability scan didn't run because ${reason}. This is *not* a clean bill of health — ` +
      `there may be issues we simply couldn't see. It can also happen with single-page apps or sites behind a CDN/proxy.`,
    severity: 'info',
    severityPlain: plainSeverity('info'),
    fixText:
      status === 'blocked'
        ? `If you own this site, ask your host to allow our scanner (or pause anti-bot blocking) and re-run the check; otherwise verify it manually.`
        : domain.startsWith('www.')
          ? `If your site also opens at a different address, re-run the check against that one.`
          : `If your site also opens at www.${domain}, re-run the check against that.`,
    cveId: null,
    module: 'nuclei',
    artemisFindingId: 'nuclei:coverage-gap',
    enrichmentStatus: 'done',
    idempotencyKey: idemKey(scanId, 'website', 'nuclei-coverage-gap'),
  };
}

export async function runWebsiteTier(
  scanId: string,
  domain: string,
  modules: string[] = LCO_MODULES,
  profile?: string | null,
): Promise<{ count: number; status: string }> {
  // Internal test targets (DVWA) skip Artemis entirely: Artemis rejects bare internal hostnames
  // ("Invalid task: dvwa"), and the meaningful website vuln check for them is the nuclei `-as` scan
  // below (which reaches http://dvwa in-container). Real sites still require Artemis.
  const internal = isInternalScanHost(domain);
  if (!internal && !artemisConfigured()) {
    await setSourceStatus(scanId, 'website', {
      status: 'skipped',
      message: 'Artemis is not configured (set ARTEMIS_API_TOKEN).',
    });
    return { count: 0, status: 'skipped' };
  }

  // Depth tunes how long we wait for Artemis (the vuln scan is a separate nuclei -as step).
  const timeoutMs = websiteTimeoutForProfile(profile);
  await setSourceStatus(scanId, 'website', { status: 'running' });

  let analysisId: string | null = null;
  let outcome: 'done' | 'timed_out' = 'done';
  let webappTech: string[] = []; // rich fingerprint (app + versions) from Artemis webapp_identifier
  const findings: Finding[] = [];

  if (!internal) {
    analysisId = await startScan(domain, `sr-${scanId}`, modules);
    if (!analysisId) {
      await setSourceStatus(scanId, 'website', {
        status: 'failed',
        message: 'Could not start the Artemis scan.',
      });
      return { count: 0, status: 'failed' };
    }
    await setScanArtemis(scanId, analysisId); // persist which analysis backed this scan

    outcome = await waitForScan(analysisId, { timeoutMs }); // 'done' | 'timed_out'

    // Interesting results can land just after pending-tasks hits 0 — on a completed scan, settle,
    // re-fetch, and union (idempotency keys + the DB unique constraint dedupe overlaps) so late
    // findings (e.g. a mail/DNS result) aren't silently dropped.
    let raw = await fetchResults(analysisId);
    if (outcome === 'done') {
      await new Promise((r) => setTimeout(r, SETTLE_MS));
      raw = raw.concat(await fetchResults(analysisId));
    }
    for (const f of raw.map((r) => mapResult(scanId, r))) if (f) findings.push(f);

    // Rich software fingerprint (detected app + versioned tech, e.g. "WordPress:6.9.1") from the
    // always-on webapp_identifier module — surfaced in the report's "What we checked" note.
    webappTech = await fetchWebappFingerprint(analysisId).catch(() => []);
  } else {
    // DVWA has no Artemis fingerprint; derive it from its HTTP headers (Apache/PHP versions). This
    // fills "Detected software" AND feeds the tag-targeted nuclei run below (apache/php CVE
    // templates) for deeper demo coverage — DVWA's root 302 defeats nuclei's own wappalyzer pass.
    webappTech = await fetchDvwaFingerprint().catch(() => []);
  }

  // Step 2: targeted nuclei vuln scan — `-as` (fingerprint → matching templates) + a fixed
  // exposures/exposed-panels overlay. Best-effort; the explicit run status gates the "no issues"
  // message below so a failed/timed-out scan never reads as a clean site.
  let nuclei: NucleiResult = { status: 'error', hits: [], scheme: null, technologies: [] };
  try {
    nuclei = await runNucleiAutomaticScan(domain, webappTech, { timeoutMs: nucleiTimeoutForProfile(profile) });
  } catch {
    /* keep the safe default */
  }
  for (const h of nuclei.hits) {
    const sev = (['critical', 'high', 'medium', 'low', 'info'].includes(h.severity)
      ? h.severity
      : 'info') as FindingSeverity;
    const panel = isPanelHit(h);
    findings.push({
      scanId,
      source: 'website',
      // exposed-panel hits are discovery only → advisory ("make sure it's protected").
      confidence: panel || sev === 'info' ? 'advisory' : 'confirmed',
      title: panel ? `Admin/login panel reachable: ${h.name}` : h.name,
      plainExplanation: panel
        ? `An admin or login panel (${h.name}) is reachable from the internet${
            h.matchedAt ? ` at ${h.matchedAt}` : ''
          }. That can be fine, but make sure it's behind a strong password and not exposed unnecessarily.`
        : (h.description ?? (h.matchedAt ? `Found at ${h.matchedAt}.` : null)),
      severity: sev,
      severityPlain: plainSeverity(sev),
      fixText: panel
        ? 'Confirm this panel needs to be public; if not, restrict it (IP allowlist / VPN / take it offline).'
        : h.remediation,
      cveId: h.cve,
      module: 'nuclei',
      artemisFindingId: `nuclei:${h.templateId}`,
      enrichmentStatus: 'done',
      idempotencyKey: idemKey(scanId, 'website', 'nuclei', h.templateId, h.matchedAt ?? ''),
    });
  }

  // The site answers on plain http but not https — a real (low-severity) finding for an LCO.
  if (nuclei.scheme === 'http') {
    findings.push({
      scanId,
      source: 'website',
      confidence: 'advisory',
      title: `${domain} isn't served over a secure (https) connection`,
      plainExplanation:
        `Your website answers on plain http but we couldn't reach it over https, so visitors' ` +
        `connections aren't encrypted. Browsers increasingly warn people, and it undermines trust.`,
      severity: 'low',
      severityPlain: plainSeverity('low'),
      fixText: 'Add a free TLS certificate (e.g. Let’s Encrypt, or one-click via your host) to serve the site over https.',
      cveId: null,
      module: 'nuclei',
      artemisFindingId: 'nuclei:no-https',
      enrichmentStatus: 'done',
      idempotencyKey: idemKey(scanId, 'website', 'no-https'),
    });
  }

  // DVWA (internal teaching target): its lessons are auth-gated, so a passive scan can't see them.
  // Actively confirm DVWA's signature vulnerabilities (login + exploit) → Confirmed findings. This
  // runs ONLY for the internal target and is the point of the DVWA demo.
  if (internal) {
    let dvwa: DvwaResult = { status: 'error', findings: [] };
    try {
      dvwa = await runDvwaScan();
    } catch {
      /* keep the safe default */
    }
    for (const f of dvwa.findings) {
      findings.push({
        scanId,
        source: 'website',
        confidence: 'confirmed',
        title: f.title,
        plainExplanation: f.evidence ? `${f.explanation} (Evidence: ${f.evidence})` : f.explanation,
        severity: f.severity,
        severityPlain: plainSeverity(f.severity),
        fixText: f.fix,
        cveId: null,
        module: 'dvwa',
        artemisFindingId: `dvwa:${f.id}`,
        enrichmentStatus: 'done',
        idempotencyKey: idemKey(scanId, 'website', 'dvwa', f.id),
      });
    }
  }

  // If the known-vulnerability scan didn't genuinely run, say so explicitly — even when other checks
  // produced findings — so a partial scan never reads as complete. (DVWA uses its own active scan,
  // so this applies to real targets only; a genuine 'ran' adds nothing here.)
  if (!internal && nuclei.status !== 'ran') {
    findings.push(nucleiGapFinding(scanId, domain, nuclei.status));
  }

  // When nothing was flagged, be honest about what actually ran. A green "all clear" is ONLY
  // safe when the Artemis web-modules ran AND the nuclei vuln scan genuinely ran — otherwise a
  // failed/timed-out scan would masquerade as a clean site (the most dangerous LCO-facing bug).
  if (findings.length === 0) {
    // Internal targets have no Artemis coverage to consult — the nuclei run-state IS the gate.
    const webRan = internal
      ? nuclei.status === 'ran'
      : analysisId
        ? (await fetchCoverage(analysisId)).modules.some((m) => WEB_MODULES.includes(m))
        : false;
    const trulyClean = outcome === 'done' && webRan && nuclei.status === 'ran';
    findings.push(
      trulyClean
        ? {
            scanId, source: 'website', confidence: 'no_issue',
            title: `We checked ${domain} and found no obvious issues`,
            plainExplanation:
              `We ran the website checks — the vulnerability scan, exposed-file checks, and email/DNS — and nothing was flagged.`,
            severity: 'info', severityPlain: plainSeverity('info'),
            fixText: 'Nothing to do here.',
            module: 'artemis', enrichmentStatus: 'done',
            idempotencyKey: idemKey(scanId, 'website', 'no_issue'),
          }
        : {
            scanId, source: 'website', confidence: 'advisory',
            title: `We couldn't fully check ${domain}'s website`,
            plainExplanation:
              nuclei.status === 'unreachable'
                ? `We couldn't reach ${domain} over http or https, so the vulnerability scan didn't run. This is *not* a clean bill of health. It usually means the site opens at a different address (e.g. www.), is a single-page app, or sits behind a CDN/proxy.`
                : `The vulnerability scan didn't finish for ${domain} (it ${nuclei.status === 'timeout' ? 'timed out' : "couldn't complete"}), so this is *not* a clean bill of health. This can happen on slow hosts, single-page apps, or sites behind a CDN/proxy.`,
            severity: 'info', severityPlain: plainSeverity('info'),
            fixText: domain.startsWith('www.')
              ? 'If your site opens at a different address, re-run the check against that one.'
              : `If your site opens at www.${domain}, re-run the check against that.`,
            module: 'artemis', enrichmentStatus: 'done',
            idempotencyKey: idemKey(scanId, 'website', 'thin_scan'),
          },
    );
  }

  // "What we checked" coverage: the checks we ran + the honest vuln-scan state (see the note on the
  // report). Internal DVWA runs an active demo instead of the Artemis module set.
  const ran = internal
    ? ['Software fingerprint', 'Active vulnerability checks (DVWA demo)', NUCLEI_RUN_LABEL[nuclei.status]]
    : ['Software fingerprint', ...modules.map((m) => CHECK_LABEL[m] ?? m), NUCLEI_RUN_LABEL[nuclei.status]];

  // Merge Artemis's rich webapp fingerprint (app + versions) with nuclei's wappalyzer tech (CDN etc.),
  // folding bare/lowercase duplicates into the richest versioned form.
  const fingerprint = mergeFingerprint([...webappTech, ...nuclei.technologies]);

  // Enrich CVE findings with CVSS/EPSS/KEV from mitre-explorer (drives ranking, the KEV banner, and
  // the report's technical appendix). Best-effort — never blocks the report.
  await enrichWebsiteCves(findings);

  await replaceSourceFindings(scanId, 'website', findings);
  await setSourceStatus(scanId, 'website', {
    status: outcome, count: findings.length, ran, fingerprint,
  });
  return { count: findings.length, status: outcome };
}
