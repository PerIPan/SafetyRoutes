import { describe, it, expect } from 'vitest';
import { plainSeverity, severityFromCvss } from './severity';

describe('plainSeverity', () => {
  it('gives a plain-language label for each level, with no CVSS jargon', () => {
    const labels = (['critical', 'high', 'medium', 'low'] as const).map(plainSeverity);
    for (const label of labels) {
      expect(label).not.toMatch(/cvss|score|vector/i);
    }
    expect(plainSeverity('critical')).toMatch(/^Critical/);
    expect(plainSeverity('high')).toMatch(/^High/);
    expect(plainSeverity('medium')).toMatch(/^Medium/);
    expect(plainSeverity('low')).toMatch(/^Low/);
  });

  it('falls back to Informational for info, null, and undefined', () => {
    expect(plainSeverity('info')).toBe('Informational');
    expect(plainSeverity(null)).toBe('Informational');
    expect(plainSeverity(undefined)).toBe('Informational');
  });
});

describe('severityFromCvss', () => {
  it('maps the standard CVSS bands', () => {
    expect(severityFromCvss('CRITICAL')).toBe('critical');
    expect(severityFromCvss('HIGH')).toBe('high');
    expect(severityFromCvss('MEDIUM')).toBe('medium');
    expect(severityFromCvss('LOW')).toBe('low');
  });

  it('accepts MODERATE as medium', () => {
    // GHSA advisories say MODERATE where CVSS says MEDIUM; both reach us via mitre-explorer.
    expect(severityFromCvss('MODERATE')).toBe('medium');
  });

  it('maps NONE and INFO to info', () => {
    expect(severityFromCvss('NONE')).toBe('info');
    expect(severityFromCvss('INFO')).toBe('info');
  });

  it('is case-insensitive', () => {
    expect(severityFromCvss('critical')).toBe('critical');
    expect(severityFromCvss('Moderate')).toBe('medium');
    expect(severityFromCvss('hIgH')).toBe('high');
  });

  it('returns null for unrecognized, empty, null, and undefined input', () => {
    // null (not a guessed severity) matters: the caller must fall back rather than invent a level.
    for (const junk of ['', 'UNKNOWN', 'SEVERE', null, undefined]) {
      expect(severityFromCvss(junk)).toBeNull();
    }
  });
});
