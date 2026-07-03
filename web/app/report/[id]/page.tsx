import Link from "next/link";
import { notFound } from "next/navigation";
import { getScan } from "@/lib/scans";
import { getFindings } from "@/lib/findings";
import { buildReport } from "@/lib/report";
import { Brand } from "@/components/ui";
import { ScanLive } from "@/components/scan-live";
import { BusinessSummary } from "@/components/business-summary";
import { FindingsView } from "@/components/findings-view";
import { ReportActions } from "@/components/report-actions";
import { CdnHelp } from "@/components/cdn-help";
import { TechnicalAppendix, type ScanBaseline } from "@/components/technical-appendix";

export const dynamic = "force-dynamic";

function SummaryCard({ n, label, color }: { n: number; label: string; color: string }) {
  return (
    <div className="flex items-center gap-3 rounded-xl border border-line bg-surface px-4 py-3">
      <span className="font-display text-[26px] font-bold leading-none" style={{ color }}>
        {n}
      </span>
      <span className="max-w-[12ch] text-[12px] leading-tight text-muted">{label}</span>
    </div>
  );
}

export default async function ReportPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const scan = await getScan(id);
  if (!scan) notFound();
  const { summary, findings } = buildReport(await getFindings(id));
  // A check is still in progress while any source is running/pending (matches ScanLive's isRunning).
  // Terminal states: done | skipped | timed_out | failed.
  const scanning = Object.values(scan.sourceStatus ?? {}).some(
    (v) => v && (v.status === "running" || v.status === "pending"),
  );
  // "What we checked" — the checks each source actually ran (populated by the tiers as they finish).
  const COVERAGE_LABEL: Record<string, string> = {
    website: "Website",
    server: "Server packages",
    other: "Other software",
  };
  const coverage = (["website", "server", "other"] as const)
    .map((src) => ({
      src,
      ran: scan.sourceStatus?.[src]?.ran ?? [],
      fingerprint: scan.sourceStatus?.[src]?.fingerprint ?? [],
    }))
    .filter((c) => c.ran.length > 0);

  // Machine-readable baseline for the PDF appendix — detected software + every CVE, stamped with the
  // scan time so a later check can diff against it. Deduped by CVE + where it was found.
  const seenCve = new Set<string>();
  // Software inventory: the website fingerprint (scanned stack) plus the declared "Other software"
  // (product:version) — so the Other-software tier is recorded even when it had no CVEs. Server
  // packages aren't dumped wholesale here; their vulnerable ones appear in `cves` with full coords.
  const declaredSoftware = [
    ...new Set(
      findings
        .filter((f) => f.source === "other" && f.packageName && f.installedVersion)
        .map((f) => `${f.packageName}:${f.installedVersion}`),
    ),
  ];
  const baseline: ScanBaseline = {
    format: "safetyroutes.baseline/1",
    scan_id: id,
    domain: scan.domain,
    // Normalize to ISO 8601 so the baseline stays machine-parseable for a future check (the DB can
    // hand back a Date or a localized string).
    checked_at: new Date(scan.createdAt).toISOString(),
    profile: scan.profile,
    tool: "SafetyRoutes",
    software: [...new Set([...(scan.sourceStatus?.website?.fingerprint ?? []), ...declaredSoftware])],
    cves: findings
      .filter((f) => f.cveId)
      .map((f) => ({
        cve: f.cveId as string,
        severity: f.severity ?? null,
        cvss: f.cvss ?? null,
        epss: f.epss ?? null,
        kev: !!f.isKev,
        source: f.source,
        component: f.packageName ?? f.purl ?? null,
        installed: f.installedVersion ?? null,
        fixed: f.fixedVersion ?? null,
      }))
      .filter((c) => {
        const k = `${c.cve}|${c.source}|${c.component ?? ""}`;
        return seenCve.has(k) ? false : (seenCve.add(k), true);
      }),
  };

  return (
    <main className="mx-auto max-w-4xl px-6 py-10">
      <div className="mb-8 flex items-center justify-between">
        <Brand />
        <span className="inline-flex items-center gap-2 rounded-full border border-[#C2E1DF] bg-[#E2F1F0] px-3 py-1.5 font-mono text-[11px] text-route-deep">
          <span className="h-[7px] w-[7px] rounded-full bg-route" />
          {scan.domain ?? "your organization"}
        </span>
      </div>

      <p className="mb-3 font-mono text-[12px] uppercase tracking-[0.14em] text-route-deep">
        Your report
      </p>
      <h1 className="mb-6 font-display text-[34px] font-semibold leading-tight tracking-tight text-ink">
        Here&apos;s what we found.
      </h1>

      <ScanLive scanId={id} initial={scan.sourceStatus} />

      {!scanning && findings.length > 0 && (
        <BusinessSummary scanId={id} initial={scan.businessReport} />
      )}

      {summary.kevCount > 0 && (
        <div className="mb-6 flex items-start gap-3 rounded-xl border border-[#E7C3B8] bg-[#FBEAE4] px-4 py-3.5">
          <span className="text-[18px] leading-none">⚑</span>
          <div className="text-[13.5px] leading-relaxed text-[#7A2E1C]">
            <b>
              {summary.kevCount} issue{summary.kevCount === 1 ? " is" : "s are"} being actively
              exploited right now.
            </b>{" "}
            Fix {summary.kevCount === 1 ? "it" : "these"} first — they&apos;re at the top under{" "}
            <b>Fix now</b>.
          </div>
        </div>
      )}

      <div className="mb-6 flex flex-wrap gap-3">
        <SummaryCard n={summary.confirmed} label="Confirmed — fix these" color="#C0492E" />
        <SummaryCard n={summary.advisory} label="Needs a quick check" color="#D9952F" />
        <SummaryCard n={summary.noIssue} label="Checked, looking good" color="#1F7A5A" />
      </div>

      {findings.length === 0 ? (
        scanning ? (
          <p className="rounded-xl border border-dashed border-line bg-surface px-5 py-8 text-center text-muted">
            Your check is running — results will appear here automatically as they come in.
          </p>
        ) : (
          <p className="rounded-xl border border-dashed border-line bg-surface px-5 py-8 text-center text-muted">
            No findings yet. Run a check from the{" "}
            <Link href="/new" className="text-route-deep underline">
              wizard
            </Link>
            .
          </p>
        )
      ) : (
        <FindingsView findings={findings} />
      )}

      {findings.some(
        (f) => f.source === "website" && f.module === "artemis" && f.confidence === "advisory",
      ) && <CdnHelp />}

      {coverage.length > 0 && (
        <section className="mt-8 rounded-2xl border border-line bg-surface p-5">
          <div className="mb-1 text-right font-mono text-[11px] uppercase tracking-[0.12em] text-route-deep">
            What we checked
          </div>
          <p className="mb-3 text-[12.5px] text-muted">
            The checks that ran on this scan. Anything that couldn&apos;t complete is flagged above as
            &ldquo;needs a quick check.&rdquo;
          </p>
          <div className="grid gap-4 sm:grid-cols-3">
            {coverage.map(({ src, ran, fingerprint }) => (
              <div key={src}>
                <div className="mb-1.5 text-[13px] font-semibold text-ink">
                  {COVERAGE_LABEL[src] ?? src}
                </div>
                {src === "website" && (
                  <p className="mb-2 text-[12.5px] leading-relaxed text-muted">
                    Detected software:{" "}
                    <span className="text-ink-soft">
                      {fingerprint.length > 0 ? fingerprint.join(", ") : "none identified"}
                    </span>
                  </p>
                )}
                <ul role="list" className="space-y-1 text-[13px] text-ink-soft">
                  {ran.map((label, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="mt-[1px] text-safe">✓</span>
                      <span>{label}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </section>
      )}

      {!scanning && findings.length > 0 && <TechnicalAppendix baseline={baseline} />}

      <ReportActions scanId={id} initial={scan.sourceStatus} />

      {scan.authorization && (
        <p className="mt-6 font-mono text-[11px] text-muted">
          <Link href={`/report/${id}/authorization`} className="text-route-deep underline">
            View the scan authorization record →
          </Link>
        </p>
      )}
    </main>
  );
}
