import { describe, it, expect } from 'vitest';
import { MODULE_SETS, LCO_MODULES, modulesForProfile } from './artemis';
import { SCAN_PROFILE_META } from './scan-profiles';

// These tests pin the safety promise the README makes ("What we scan — and what we don't"): the
// enabled-module allowlist is the ONLY thing standing between an LCO's website and Artemis's
// brute-forcers / active injectors. A careless edit to MODULE_SETS would silently break a
// good-faith-scanning guarantee, which is exactly the kind of regression a test should catch.

// Artemis modules that guess credentials or send attack payloads. Never enable these.
const FORBIDDEN = [
  'ftp_bruter',
  'ssh_bruter',
  'mysql_bruter',
  'postgresql_bruter',
  'wordpress_bruter',
  'admin_panel_login_bruter',
  'bruter',
  'sql_injection_detector',
  'lfi_detector',
  'orm_injection_detector',
  'api_scanner',
  // Artemis's bundled Nuclei — replaced by the decoupled, fingerprint-targeted `nuclei -as` step.
  'nuclei-module',
  'nuclei-router',
];

describe('MODULE_SETS', () => {
  it('never enables a brute-forcer or an active injector, at any depth', () => {
    for (const [profile, modules] of Object.entries(MODULE_SETS)) {
      for (const forbidden of FORBIDDEN) {
        expect(modules, `${profile} must not enable ${forbidden}`).not.toContain(forbidden);
      }
    }
  });

  it('includes port_scanner in every profile', () => {
    // port_scanner is the ENTRY POINT: it discovers the open HTTP service that the web modules then
    // scan. Drop it from a profile and that profile's web checks silently find nothing.
    for (const [profile, modules] of Object.entries(MODULE_SETS)) {
      expect(modules, `${profile} needs port_scanner`).toContain('port_scanner');
    }
  });

  it('gets broader with depth without ever losing a check', () => {
    // The depth selector is documented as "adds breadth, not intrusiveness" — so each level must be
    // a strict superset of the one below it.
    expect(MODULE_SETS.standard).toEqual(expect.arrayContaining(MODULE_SETS.essentials));
    expect(MODULE_SETS.thorough).toEqual(expect.arrayContaining(MODULE_SETS.standard));
    expect(MODULE_SETS.thorough.length).toBeGreaterThan(MODULE_SETS.essentials.length);
  });

  it('matches the depths the wizard offers', () => {
    expect(Object.keys(MODULE_SETS).sort()).toEqual(SCAN_PROFILE_META.map((p) => p.key).sort());
  });

  it('has no duplicate module ids', () => {
    for (const [profile, modules] of Object.entries(MODULE_SETS)) {
      expect(new Set(modules).size, `${profile} has a duplicate`).toBe(modules.length);
    }
  });

  it('keeps the mail + domain-expiry checks out of Essentials, per the help table', () => {
    expect(MODULE_SETS.essentials).not.toContain('mail_dns_scanner');
    expect(MODULE_SETS.essentials).not.toContain('domain_expiration_scanner');
    expect(MODULE_SETS.standard).toContain('mail_dns_scanner');
    expect(MODULE_SETS.standard).toContain('domain_expiration_scanner');
  });

  it('confines the deeper DNS checks to Thorough', () => {
    expect(MODULE_SETS.thorough).toContain('dns_scanner');
    expect(MODULE_SETS.thorough).toContain('dangling_dns_detector');
    expect(MODULE_SETS.standard).not.toContain('dns_scanner');
    expect(MODULE_SETS.standard).not.toContain('dangling_dns_detector');
  });
});

describe('modulesForProfile', () => {
  it('resolves each known profile to its set', () => {
    expect(modulesForProfile('essentials')).toEqual(MODULE_SETS.essentials);
    expect(modulesForProfile('standard')).toEqual(MODULE_SETS.standard);
    expect(modulesForProfile('thorough')).toEqual(MODULE_SETS.thorough);
  });

  it('falls back to Standard for unknown, null, or undefined input', () => {
    // A stored profile from an older row, or a typo, must never widen the scan or empty it out.
    for (const bad of [null, undefined, '', 'THOROUGH', 'aggressive', 'nuclei']) {
      expect(modulesForProfile(bad)).toEqual(MODULE_SETS.standard);
    }
  });

  it('never returns a forbidden module for arbitrary input', () => {
    for (const input of [null, 'standard', 'nonsense', 'bruter']) {
      for (const forbidden of FORBIDDEN) {
        expect(modulesForProfile(input)).not.toContain(forbidden);
      }
    }
  });
});

describe('LCO_MODULES', () => {
  it('is the Thorough set (documented back-compat default)', () => {
    expect(LCO_MODULES).toEqual(MODULE_SETS.thorough);
  });
});
