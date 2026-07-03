"use client";

import { useEffect, useRef, useState } from "react";
import type { BusinessReport } from "@/lib/types";

/** Plain-language business-impact summary at the top of the report. Renders the cached report if
 *  present, otherwise asks the server to generate one (Gemini, or a deterministic fallback). */
export function BusinessSummary({
  scanId,
  initial,
}: {
  scanId: string;
  initial: BusinessReport | null;
}) {
  const [report, setReport] = useState(initial);
  const [loading, setLoading] = useState(!initial);
  // Guard against React StrictMode's double effect-invoke firing two generate POSTs (2x Gemini spend)
  // before the DB cache is written. A ref (not AbortController) — aborting would cancel the one fetch.
  const started = useRef(false);

  useEffect(() => {
    if (report || started.current) return;
    started.current = true;
    fetch(`/api/scans/${scanId}/business-report`, { method: "POST" })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("report failed"))))
      .then((body) => setReport(body.report))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [report, scanId]);

  return (
    <div className="mb-7 space-y-4">
      <section className="rounded-2xl border border-[#C2E1DF] bg-[#F7FCFB] p-6">
        <div className="mb-2 text-right font-mono text-[13px] uppercase tracking-[0.12em] text-route-deep">
          Executive summary
        </div>
        {loading && (
          <p className="text-[18px] text-muted">Writing a business-friendly summary…</p>
        )}
        {!loading && !report && (
          <p className="text-[18px] text-muted">A summary could not be generated.</p>
        )}
        {report && (
          <>
            <h2 className="font-display text-[30px] font-semibold leading-tight text-ink">{report.headline}</h2>
            <p className="mt-3 text-[18px] leading-relaxed text-ink-soft">{report.overview}</p>

            {report.impacts.length > 0 && (
              <div className="mt-4">
                <div className="mb-1.5 text-[14px] font-semibold uppercase tracking-wide text-muted">
                  What this could mean
                </div>
                <ul className="list-disc space-y-2 pl-6 text-[18px] leading-relaxed text-ink-soft">
                  {report.impacts.map((im, i) => (
                    <li key={i}>{im.statement}</li>
                  ))}
                </ul>
              </div>
            )}

            <p className="mt-4 text-[16px] text-[#1F7A5A]">{report.positive}</p>
            <p className="mt-4 font-mono text-[12px] text-muted">
              {report.generatedBy === "gemini"
                ? "Drafted with Google Gemini"
                : "Generated from report rules"}
              {" · "}Review before external distribution
            </p>
          </>
        )}
      </section>

      {report && report.actions.length > 0 && (
        <section className="rounded-2xl border border-[#C2E1DF] bg-white p-6">
          <div className="mb-1.5 text-right font-mono text-[13px] uppercase tracking-[0.12em] text-route-deep">
            Start here
          </div>
          <p className="mb-3 text-[16px] text-muted">
            Who can help, and what to ask them to do — in order.
          </p>
          <ol className="list-decimal space-y-2.5 pl-6 text-[18px] leading-relaxed text-ink-soft">
            {report.actions.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ol>
          {report.startWith && (
            <p className="mt-4 border-t border-[#E3EFEE] pt-4 text-[18px] font-semibold text-route-deep">
              {report.startWith}
            </p>
          )}
        </section>
      )}
    </div>
  );
}
