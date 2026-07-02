import { describe, it, expect } from 'vitest';
import { decideNucleiStatus, type NucleiRunSignal } from './nuclei-scan';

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
});
