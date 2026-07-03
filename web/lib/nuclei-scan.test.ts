import { describe, it, expect } from 'vitest';
import {
  decideNucleiStatus, isFingerprintNoise, mapFingerprintToNucleiTags, fingerprintFromHeaders,
  type NucleiRunSignal, type NucleiHit,
} from './nuclei-scan';

const hit = (p: Partial<NucleiHit> = {}): NucleiHit => ({
  templateId: 't', templatePath: 'http/x/t.yaml', name: 'T', severity: 'info',
  description: null, remediation: null, matchedAt: null, cve: null, tags: [], ...p,
});

// nuclei's `-as` runs technology/DNS-record fingerprint templates; those pure detections are
// redundant with the software fingerprint and must not clutter the findings list as advisories.
describe('isFingerprintNoise', () => {
  it('drops DNS record fingerprints (discovery tag)', () => {
    expect(isFingerprintNoise(hit({ templateId: 'caa-fingerprint', tags: ['dns', 'caa', 'discovery'] }))).toBe(true);
    expect(isFingerprintNoise(hit({ templateId: 'nameserver-fingerprint', tags: ['dns', 'ns', 'discovery'] }))).toBe(true);
  });
  it('drops technology / plugin detections (tech tag)', () => {
    expect(isFingerprintNoise(hit({ templateId: 'wordpress-woocommerce', tags: ['tech', 'wordpress'] }))).toBe(true);
    expect(isFingerprintNoise(hit({ templateId: 'metatag-cms', tags: ['tech', 'cms', 'discovery'] }))).toBe(true);
  });
  it('keeps end-of-life software (eol tag or -eol id)', () => {
    expect(isFingerprintNoise(hit({ templateId: 'php-eol', tags: ['tech', 'php', 'eol'] }))).toBe(false);
  });
  it('keeps anything carrying a CVE', () => {
    expect(isFingerprintNoise(hit({ templateId: 'old-thing', tags: ['tech'], cve: 'CVE-2024-1234' }))).toBe(false);
  });
  it('keeps exposed panels', () => {
    expect(isFingerprintNoise(hit({ templatePath: 'http/exposed-panels/wp-login.yaml', tags: ['panel'] }))).toBe(false);
  });
  it('keeps a real exposure with no discovery/tech tag', () => {
    expect(isFingerprintNoise(hit({ templateId: 'git-config', tags: ['exposure', 'config'] }))).toBe(false);
  });
});

const run = (p: Partial<NucleiRunSignal> = {}): NucleiRunSignal => ({
  completed: false, timedOut: false, fingerprintTags: null, primaryUnreachable: false, ...p,
});

// The status feeds the report's honesty: only 'ran' can read as a clean site; blocked /
// no_fingerprint / timeout must surface a "we couldn't fully check" caveat. Signals mirror nuclei
// v3.9.0's per-target stderr: fingerprintTags from "Found N tags…", primaryUnreachable from
// "Skipped <target> … unresponsive permanently".
describe('decideNucleiStatus', () => {
  it('a vuln hit → ran (even with an incidental closed-port skip on another run)', () => {
    expect(decideNucleiStatus([run({ primaryUnreachable: true }), run({ completed: true })], 2)).toBe('ran');
  });
  it('primary target fingerprinted (tags > 0), clean → ran', () => {
    expect(
      decideNucleiStatus([run({ completed: true, fingerprintTags: 2 }), run({ completed: true })], 0),
    ).toBe('ran');
  });
  it('healthy site with incidental closed-port probes does NOT flip to blocked', () => {
    // -as fingerprinted 8 tags but also logged a closed :9001 probe → still "ran", never "blocked".
    expect(
      decideNucleiStatus([run({ completed: true, fingerprintTags: 8, primaryUnreachable: false })], 0),
    ).toBe('ran');
  });
  it('primary target unresponsive → blocked (0 tags + skipped)', () => {
    expect(
      decideNucleiStatus([run({ completed: true, fingerprintTags: 0, primaryUnreachable: true })], 0),
    ).toBe('blocked');
  });
  it('reached but nothing identified (0 tags, not skipped) → no_fingerprint', () => {
    expect(
      decideNucleiStatus([run({ completed: true, fingerprintTags: 0, primaryUnreachable: false })], 0),
    ).toBe('no_fingerprint');
  });
  it('killed by the timeout before any fingerprint → timeout', () => {
    expect(decideNucleiStatus([run({ timedOut: true }), run({ timedOut: true })], 0)).toBe('timeout');
  });
  it('the -as run never reported a fingerprint and did not complete → error', () => {
    expect(decideNucleiStatus([run(), run()], 0)).toBe('error');
  });
  it('a fingerprint-tag run that reached + completed → ran, even when -as timed out', () => {
    expect(decideNucleiStatus([run({ timedOut: true }), run({ timedOut: true })], 0, true)).toBe('ran');
  });
});

// DVWA's root 302-redirects with an empty body, so nuclei's wappalyzer pass fingerprints nothing —
// but Server/X-Powered-By still carry the Apache/PHP versions. These feed both "Detected software"
// and the tag-targeted nuclei run, so they must come out in Artemis's "Name:version" shape.
describe('fingerprintFromHeaders', () => {
  const h = (o: Record<string, string>) => new Headers(o);
  it('parses Server + X-Powered-By into versioned tags (DVWA)', () => {
    expect(
      fingerprintFromHeaders(h({ Server: 'Apache/2.4.67 (Debian)', 'X-Powered-By': 'PHP/8.5.6' })),
    ).toEqual(['Apache HTTP Server:2.4.67', 'PHP:8.5.6']);
  });
  it('feeds mapFingerprintToNucleiTags → apache,php (the demo tag-targeted run)', () => {
    const fp = fingerprintFromHeaders(h({ Server: 'Apache/2.4.67 (Debian)', 'X-Powered-By': 'PHP/8.5.6' }));
    expect(mapFingerprintToNucleiTags(fp)).toEqual(expect.arrayContaining(['apache', 'php']));
  });
  it('keeps a bare Server with no version', () => {
    expect(fingerprintFromHeaders(h({ Server: 'nginx' }))).toEqual(['nginx']);
  });
  it('handles a multi-value X-Powered-By and dedupes', () => {
    expect(fingerprintFromHeaders(h({ Server: 'Microsoft-IIS/10.0', 'X-Powered-By': 'ASP.NET' }))).toEqual([
      'Microsoft-IIS:10.0', 'ASP.NET',
    ]);
  });
  it('returns [] when neither header is present', () => {
    expect(fingerprintFromHeaders(h({ 'Content-Type': 'text/html' }))).toEqual([]);
  });
});

describe('mapFingerprintToNucleiTags', () => {
  it('maps versioned fingerprint tags to nuclei tags (base name, deduped)', () => {
    expect(
      mapFingerprintToNucleiTags(['Apache HTTP Server:2.4.7', 'PHP:8.1.34', 'WordPress:6.9.1', 'React']),
    ).toEqual(expect.arrayContaining(['apache', 'php', 'wordpress', 'react']));
  });
  it('ignores CDN/OS-only fingerprints with no useful web templates', () => {
    expect(mapFingerprintToNucleiTags(['Cloudflare', 'Ubuntu', 'Hostinger'])).toEqual([]);
  });
  it('dedupes related tech to one tag (Elementor + WordPress → wordpress)', () => {
    expect(mapFingerprintToNucleiTags(['WordPress:6.9.1', 'Elementor:3.21.8'])).toEqual(['wordpress']);
  });
});
