import { describe, it, expect } from 'vitest';
import { normalizeDomain, isFqdn } from './net-guard';

// Artemis's /api/add rejects anything that isn't a bare host: a trailing slash, path, scheme,
// port, or query string yields {"error":"Invalid task: ..."}. normalizeDomain is the single
// sanitizer that turns messy wizard input into a canonical, Artemis-valid host.
describe('normalizeDomain (Artemis target sanitization)', () => {
  it('strips a trailing slash (the confirmed "Invalid task" bug)', () => {
    expect(normalizeDomain('zarefaazezi.com/')).toBe('zarefaazezi.com');
  });
  it('strips a scheme', () => {
    expect(normalizeDomain('https://example.org')).toBe('example.org');
    expect(normalizeDomain('http://example.org/')).toBe('example.org');
  });
  it('strips a path', () => {
    expect(normalizeDomain('https://example.org/a/b/c')).toBe('example.org');
  });
  it('strips a port', () => {
    expect(normalizeDomain('example.org:8080')).toBe('example.org');
    expect(normalizeDomain('https://example.org:8443/x')).toBe('example.org');
  });
  it('strips a query string and fragment (previously survived)', () => {
    expect(normalizeDomain('example.org?utm=1')).toBe('example.org');
    expect(normalizeDomain('https://example.org/?a=b#top')).toBe('example.org');
  });
  it('lowercases and trims', () => {
    expect(normalizeDomain('  HTTPS://Example.ORG/  ')).toBe('example.org');
  });
  it('preserves subdomains', () => {
    expect(normalizeDomain('www.example.org/')).toBe('www.example.org');
  });
  it('is idempotent on an already-clean host', () => {
    expect(normalizeDomain('example.org')).toBe('example.org');
  });
  it('produces an FQDN-valid host from messy input', () => {
    expect(isFqdn(normalizeDomain('https://zarefaazezi.com/?x=1'))).toBe(true);
  });
});
