import { describe, it, expect } from 'vitest';
import { countTrivy, sanitizeSourceHost } from './inbox';

// countTrivy feeds the ingest route's structural caps (MAX_RESULTS / MAX_VULNS) and the "N
// vulnerabilities across M targets" line in the wizard, so it has to stay total on junk input —
// the whole point is that the payload is untrusted.
describe('countTrivy', () => {
  it('counts vulnerabilities across results', () => {
    const json = {
      Results: [
        { Target: 'a', Vulnerabilities: [{ VulnerabilityID: 'CVE-1' }, { VulnerabilityID: 'CVE-2' }] },
        { Target: 'b', Vulnerabilities: [{ VulnerabilityID: 'CVE-3' }] },
      ],
    };
    expect(countTrivy(json)).toEqual({ resultCount: 2, vulnCount: 3 });
  });

  it('treats a result with no Vulnerabilities key as zero, not a crash', () => {
    // Trivy omits the key entirely for a clean target — the common case for a well-patched server.
    expect(countTrivy({ Results: [{ Target: 'clean' }] })).toEqual({ resultCount: 1, vulnCount: 0 });
  });

  it('ignores a non-array Vulnerabilities value', () => {
    expect(countTrivy({ Results: [{ Vulnerabilities: 'nope' }, { Vulnerabilities: null }] })).toEqual({
      resultCount: 2,
      vulnCount: 0,
    });
  });

  it('returns zeroes when Results is missing or not an array', () => {
    for (const junk of [{}, { Results: null }, { Results: 'x' }, { Results: 42 }]) {
      expect(countTrivy(junk)).toEqual({ resultCount: 0, vulnCount: 0 });
    }
  });

  it('survives null, undefined, and primitives', () => {
    for (const junk of [null, undefined, 0, 'string', true]) {
      expect(countTrivy(junk)).toEqual({ resultCount: 0, vulnCount: 0 });
    }
  });

  it('counts an empty report as zero/zero', () => {
    expect(countTrivy({ Results: [] })).toEqual({ resultCount: 0, vulnCount: 0 });
  });
});

// source_host arrives in an attacker-controllable header and is rendered back into the wizard, so
// it is sanitized rather than trusted.
describe('sanitizeSourceHost', () => {
  it('keeps a normal hostname', () => {
    expect(sanitizeSourceHost('web-01.example.org')).toBe('web-01.example.org');
  });

  it('strips a trailing port without merging it into the name', () => {
    expect(sanitizeSourceHost('host:8080')).toBe('host');
    expect(sanitizeSourceHost('web-01.example.org:443')).toBe('web-01.example.org');
  });

  it('removes characters outside the hostname charset', () => {
    expect(sanitizeSourceHost('<script>alert(1)</script>')).toBe('scriptalert1script');
    expect(sanitizeSourceHost('bad host/../etc')).toBe('badhost..etc');
  });

  it('caps the length at 253 characters', () => {
    expect(sanitizeSourceHost('a'.repeat(300))).toHaveLength(253);
  });

  it('returns null for empty, missing, or fully-stripped input', () => {
    expect(sanitizeSourceHost(null)).toBeNull();
    expect(sanitizeSourceHost(undefined)).toBeNull();
    expect(sanitizeSourceHost('')).toBeNull();
    expect(sanitizeSourceHost('///')).toBeNull();
  });
});
