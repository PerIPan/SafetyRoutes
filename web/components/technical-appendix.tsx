"use client";

import { useState } from "react";

/** Machine-readable scan baseline: the detected software versions and every CVE found, stamped with
 *  the check time. Rendered at the bottom of the report so it lands in the saved PDF, and copyable so
 *  it can be fed into a future check to diff against (what's new, what's fixed). */
export interface ScanBaseline {
  format: string;
  scan_id: string;
  domain: string | null;
  checked_at: string; // ISO timestamp of the scan
  profile: string;
  tool: string;
  software: string[]; // fingerprint, e.g. ["Apache HTTP Server:2.4.67", "PHP:8.5.6"]
  cves: Array<{
    cve: string;
    severity: string | null;
    cvss: number | null;
    epss: number | null;
    kev: boolean;
    source: string;
    component: string | null;
    installed: string | null;
    fixed: string | null;
  }>;
}

export function TechnicalAppendix({ baseline }: { baseline: ScanBaseline }) {
  const [copied, setCopied] = useState(false);
  const json = JSON.stringify(baseline, null, 2);

  async function copy() {
    try {
      await navigator.clipboard.writeText(json);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked — the block is selectable by hand */
    }
  }

  return (
    <section className="mt-8 break-inside-avoid rounded-2xl border border-line bg-surface p-5">
      <div className="mb-1 flex items-center justify-between gap-3">
        <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-route-deep">
          Technical appendix
        </div>
        <button
          onClick={copy}
          className="rounded-lg border border-line bg-paper px-3 py-1 font-mono text-[11px] text-ink-soft print:hidden"
        >
          {copied ? "Copied ✓" : "Copy JSON"}
        </button>
      </div>
      <p className="mb-3 text-[12.5px] leading-relaxed text-muted">
        Machine-readable baseline — the software versions and CVEs found, stamped with the check time
        (<span className="font-mono text-ink-soft">{baseline.checked_at}</span>). Save it, then feed it
        into a later check to compare — what&apos;s new, what&apos;s been fixed.
        {baseline.cves.length === 0 && baseline.software.length > 0 && (
          <>
            {" "}
            No CVEs were matched this run; the recorded software versions still let a future check look
            them up.
          </>
        )}
      </p>
      <pre className="overflow-x-auto rounded-lg border border-line bg-[#0e1b1f] p-4 font-mono text-[11.5px] leading-relaxed text-[#d7e6e4]">
        {json}
      </pre>
    </section>
  );
}
