import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { ReportDownloads } from "../../components/ReportDownloads";
import {
  Card,
  EmptyState,
  ErrorState,
  RunStatusBadge,
  Spinner,
} from "../../components/ui";
import { formatDateTime } from "../../lib/format";

export function Reports() {
  const assessments = useAsync(() => api.assessments(), []);
  const [severityFilter, setSeverityFilter] = useState("");

  const all = assessments.data ?? [];
  // A run without a report has no findings of any severity.
  const rows = all.filter((item) => {
    if (!severityFilter) return true;
    if (!item.summary) return false;
    const counts = item.summary.findings_by_severity as Record<string, number>;
    return (counts[severityFilter] ?? 0) > 0;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Reports</h1>
          <p className="mt-1 text-sm text-tx-3">
            One report per assessment, in the format the reader needs: HTML to
            read or print, Markdown for a ticket, JSON for the full record,
            SARIF and JUnit for pipelines. Downloads carry the current review
            state.
          </p>
        </div>
        <select
          aria-label="Filter by severity present"
          className="input w-full sm:w-56"
          value={severityFilter}
          onChange={(event) => setSeverityFilter(event.target.value)}
        >
          <option value="">All reports</option>
          <option value="critical">Contains critical findings</option>
          <option value="high">Contains high findings</option>
          <option value="medium">Contains medium findings</option>
          <option value="low">Contains low findings</option>
        </select>
      </div>

      <Card>
        {assessments.loading && !assessments.data ? (
          <Spinner />
        ) : assessments.error && !assessments.data ? (
          <ErrorState message={assessments.error} onRetry={assessments.reload} />
        ) : rows.length === 0 ? (
          <EmptyState
            title={all.length === 0 ? "No reports yet" : "No report matches"}
            detail={
              all.length === 0
                ? "A report is produced when an assessment finishes."
                : "No assessment has findings of that severity."
            }
          />
        ) : (
          <ul className="divide-y divide-line">
            {rows.map((item) => (
              <li
                key={item.id}
                className="flex flex-col gap-3 px-5 py-4 lg:flex-row lg:items-center lg:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link
                      to={`/app/assessments/${item.id}`}
                      className="font-mono text-xs text-violet-300 hover:text-violet-200"
                    >
                      {item.id}
                    </Link>
                    <RunStatusBadge status={item.status} />
                  </div>
                  <p className="mt-1 break-words text-xs text-tx-3">
                    {item.target_name} · {formatDateTime(item.created_at)} ·{" "}
                    {item.summary
                      ? `${item.summary.findings_total} findings / ${item.summary.checks_executed} checks`
                      : item.status === "running"
                        ? "still running"
                        : "no report"}
                  </p>
                </div>
                {item.summary ? <ReportDownloads assessmentId={item.id} /> : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
