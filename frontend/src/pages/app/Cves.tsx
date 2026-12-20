import { Fragment, useEffect, useState } from "react";
import {
  Bug,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Flame,
  Info,
  Search,
  Siren,
} from "lucide-react";
import { api } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import type { CveRecord, CveSeverity } from "../../lib/types";
import {
  Card,
  EmptyState,
  ErrorState,
  Spinner,
  StatCard,
} from "../../components/ui";

const PAGE_SIZE = 50;

const SEVERITY_OPTIONS: { value: string; label: string }[] = [
  { value: "", label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "none", label: "None (0.0)" },
  { value: "unscored", label: "Not scored" },
];

const SORT_OPTIONS: { value: string; label: string }[] = [
  { value: "published_desc", label: "Newest first" },
  { value: "published_asc", label: "Oldest first" },
  { value: "score_desc", label: "Highest CVSS first" },
  { value: "score_asc", label: "Lowest CVSS first" },
];

const RELEVANCE_OPTIONS: { value: string; label: string }[] = [
  { value: "", label: "All matches" },
  { value: "named", label: "Named AI product or term" },
  { value: "generic", label: "Generic term only" },
];

const SEVERITY_STYLES: Record<CveSeverity, string> = {
  critical: "border-red-500/40 bg-red-500/10 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  none: "border-line-strong bg-ink-700 text-tx-2",
  unscored: "border-line-strong bg-ink-700 text-tx-3",
};

function CvssBadge({ record }: { record: CveRecord }) {
  const style = SEVERITY_STYLES[record.severity] ?? SEVERITY_STYLES.unscored;
  if (record.cvss_score === null) {
    return <span className={`chip ${style}`}>not scored</span>;
  }
  return (
    <span
      className={`chip ${style}`}
      title={`CVSS v${record.cvss_version} ${record.cvss_vector}`}
    >
      {record.cvss_score.toFixed(1)} {record.severity}
    </span>
  );
}

export function Cves() {
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [year, setYear] = useState("");
  const [relevance, setRelevance] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [sort, setSort] = useState("published_desc");
  const [page, setPage] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);

  // Debounce typing so each keystroke does not hit the API.
  useEffect(() => {
    const handle = window.setTimeout(() => setSearch(searchInput.trim()), 300);
    return () => window.clearTimeout(handle);
  }, [searchInput]);

  // Any filter change returns to the first page.
  useEffect(() => {
    setPage(0);
    setExpanded(null);
  }, [search, severity, category, year, relevance, kevOnly, sort]);

  const summary = useAsync(() => api.cveSummary(), []);
  const cves = useAsync(
    () =>
      api.cves({
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
        year: year || undefined,
        relevance: relevance || undefined,
        kev: kevOnly ? "true" : undefined,
        sort,
        limit: String(PAGE_SIZE),
        offset: String(page * PAGE_SIZE),
      }),
    [search, severity, category, year, relevance, kevOnly, sort, page],
  );

  const meta = summary.data?.meta;
  const total = cves.data?.total ?? 0;
  const first = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const last = Math.min(total, (page + 1) * PAGE_SIZE);
  const lastPage = Math.max(0, Math.ceil(total / PAGE_SIZE) - 1);
  const years = Object.keys(summary.data?.by_year ?? {}).sort().reverse();

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">AI CVE Catalogue</h1>
        <p className="mt-1 text-sm text-tx-3">
          Publicly disclosed vulnerabilities in AI, machine-learning and LLM
          software, from the NIST National Vulnerability Database.
        </p>
      </div>

      <div className="flex gap-3 rounded-2xl border border-amber-400/25 bg-amber-400/5 px-5 py-4">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden />
        <div className="space-y-1 text-xs leading-relaxed text-tx-2">
          <p>
            <span className="font-medium text-tx-1">Reference data, not findings.</span>{" "}
            NullTrace AI does not scan for or test any of these CVEs, and
            nothing listed here says anything about your assessed targets.
          </p>
          <p>
            The NVD has no "AI" flag. This is a bundled snapshot
            {meta ? ` retrieved ${meta.retrieved_utc.slice(0, 10)}` : ""} of
            every non-rejected NVD record whose description matched one of{" "}
            {meta ? meta.keyword_count : "the"} documented keywords — so it
            includes some unrelated matches and misses CVEs whose description
            never names the AI component. Rows matched only by a generic term
            are labelled. The NVD is the authoritative source.
          </p>
          <p className="text-tx-3">
            This product uses the NVD API but is not endorsed or certified by
            the NVD.
          </p>
        </div>
      </div>

      {summary.error ? (
        <Card>
          <ErrorState message={summary.error} onRetry={summary.reload} />
        </Card>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            label="CVEs catalogued"
            value={summary.data ? summary.data.total.toLocaleString() : "—"}
            hint={
              summary.data
                ? `${summary.data.named.toLocaleString()} name an AI product or term`
                : undefined
            }
            icon={<Bug className="h-4 w-4" aria-hidden />}
            tone="violet"
          />
          <StatCard
            label="Critical"
            value={summary.data ? summary.data.by_severity.critical.toLocaleString() : "—"}
            hint="CVSS 9.0 – 10.0"
            icon={<Flame className="h-4 w-4" aria-hidden />}
            tone="red"
          />
          <StatCard
            label="High"
            value={summary.data ? summary.data.by_severity.high.toLocaleString() : "—"}
            hint="CVSS 7.0 – 8.9"
          />
          <StatCard
            label="Known exploited"
            value={summary.data ? summary.data.cisa_kev.toLocaleString() : "—"}
            hint="Listed in the CISA KEV catalog"
            icon={<Siren className="h-4 w-4" aria-hidden />}
          />
        </div>
      )}

      <Card className="p-4">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
          <div className="relative md:col-span-2">
            <Search
              className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-tx-3"
              aria-hidden
            />
            <input
              className="input pl-9"
              placeholder="Search CVE ID, product, CWE, or description…"
              aria-label="Search the CVE catalogue"
              value={searchInput}
              maxLength={200}
              onChange={(event) => setSearchInput(event.target.value)}
            />
          </div>
          <Select label="Severity" value={severity} onChange={setSeverity} options={SEVERITY_OPTIONS} />
          <Select
            label="Category"
            value={category}
            onChange={setCategory}
            options={[
              { value: "", label: "All categories" },
              ...(meta?.categories ?? []).map((name) => ({ value: name, label: name })),
            ]}
          />
          <Select
            label="Year published"
            value={year}
            onChange={setYear}
            options={[
              { value: "", label: "All years" },
              ...years.map((value) => ({ value, label: value })),
            ]}
          />
          <Select label="Sort" value={sort} onChange={setSort} options={SORT_OPTIONS} />
          <div className="md:col-span-2">
            <Select label="Match type" value={relevance} onChange={setRelevance} options={RELEVANCE_OPTIONS} />
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-sm text-tx-2 md:col-span-2">
            <input
              type="checkbox"
              className="h-4 w-4 accent-violet-500"
              checked={kevOnly}
              onChange={(event) => setKevOnly(event.target.checked)}
            />
            Known exploited only (CISA KEV)
          </label>
        </div>
      </Card>

      <Card>
        {cves.loading && !cves.data ? (
          <Spinner />
        ) : cves.error ? (
          <ErrorState message={cves.error} onRetry={cves.reload} />
        ) : !cves.data || cves.data.items.length === 0 ? (
          <EmptyState
            title="No CVEs match"
            detail="Adjust the filters. The catalogue only contains records that matched the documented keyword set on the snapshot date."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-[11px] uppercase tracking-wider text-tx-3">
                    <th className="w-8 py-3 pl-4" aria-label="Expand" />
                    <th className="px-3 py-3 font-medium">CVE</th>
                    <th className="px-3 py-3 font-medium">Description</th>
                    <th className="px-3 py-3 font-medium">CVSS</th>
                    <th className="px-3 py-3 font-medium">Weakness</th>
                  </tr>
                </thead>
                <tbody className={`divide-y divide-line ${cves.loading ? "opacity-60" : ""}`}>
                  {cves.data.items.map((record) => {
                    const open = expanded === record.cve_id;
                    return (
                      <Fragment key={record.cve_id}>
                        <tr
                          className="cursor-pointer align-top hover:bg-ink-800/50"
                          onClick={() => setExpanded(open ? null : record.cve_id)}
                        >
                          <td className="py-3 pl-4 text-tx-3">
                            <button
                              type="button"
                              aria-expanded={open}
                              aria-label={`${open ? "Hide" : "Show"} details for ${record.cve_id}`}
                              onClick={(event) => {
                                event.stopPropagation();
                                setExpanded(open ? null : record.cve_id);
                              }}
                            >
                              {open ? (
                                <ChevronDown className="h-4 w-4" aria-hidden />
                              ) : (
                                <ChevronRight className="h-4 w-4" aria-hidden />
                              )}
                            </button>
                          </td>
                          <td className="whitespace-nowrap px-3 py-3">
                            <p className="font-mono text-xs font-medium text-tx-1">
                              {record.cve_id}
                            </p>
                            <p className="mt-0.5 text-[11px] text-tx-3">{record.published}</p>
                            <div className="mt-1 flex flex-wrap gap-1">
                              {record.cisa_kev ? (
                                <span className="chip border-red-500/40 bg-red-500/10 text-red-300">
                                  exploited
                                </span>
                              ) : null}
                              {record.relevance === "generic" ? (
                                <span
                                  className="chip border-line-strong bg-ink-700 text-tx-3"
                                  title="Matched only by a generic term such as 'machine learning'; may be unrelated to AI software."
                                >
                                  generic match
                                </span>
                              ) : null}
                            </div>
                          </td>
                          <td className="px-3 py-3">
                            <p className={`text-xs leading-relaxed text-tx-2 ${open ? "" : "line-clamp-2"}`}>
                              {record.description}
                            </p>
                            {record.vendor_product.length > 0 ? (
                              <p className="mt-1 truncate font-mono text-[11px] text-tx-3">
                                {record.vendor_product.slice(0, 3).join(" · ")}
                              </p>
                            ) : null}
                          </td>
                          <td className="whitespace-nowrap px-3 py-3">
                            <CvssBadge record={record} />
                          </td>
                          <td className="px-3 py-3 font-mono text-[11px] text-tx-3">
                            {record.cwe.length > 0 ? record.cwe.slice(0, 2).join(", ") : "—"}
                          </td>
                        </tr>
                        {open ? (
                          <tr className="bg-ink-900/40">
                            <td />
                            <td colSpan={4} className="px-3 pb-4 pt-1">
                              <dl className="grid gap-x-8 gap-y-2 text-xs sm:grid-cols-2">
                                <Detail label="Categories" value={record.categories.join("; ")} />
                                <Detail label="Matched keywords" value={record.matched_keywords.join(", ")} />
                                <Detail
                                  label="CVSS vector"
                                  value={
                                    record.cvss_vector
                                      ? `v${record.cvss_version} · ${record.cvss_vector}`
                                      : "Not scored by the NVD or the CNA at snapshot time"
                                  }
                                  mono
                                />
                                <Detail label="Weaknesses" value={record.cwe.join(", ") || "None assigned"} mono />
                                <Detail label="Affected products (CPE)" value={record.vendor_product.join(", ") || "None listed"} mono />
                                <Detail
                                  label="NVD status"
                                  value={`${record.nvd_status} · last modified ${record.last_modified}`}
                                />
                              </dl>
                              <a
                                href={record.nvd_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="mt-3 inline-flex items-center gap-1.5 text-xs font-medium text-violet-300 hover:text-violet-200"
                              >
                                View current record on nvd.nist.gov
                                <ExternalLink className="h-3 w-3" aria-hidden />
                              </a>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-5 py-3">
              <p className="text-xs text-tx-3">
                {first.toLocaleString()}–{last.toLocaleString()} of {total.toLocaleString()}
              </p>
              <div className="flex gap-2">
                <button
                  type="button"
                  className="btn-ghost px-3 py-1.5 text-xs"
                  disabled={page === 0}
                  onClick={() => setPage((value) => Math.max(0, value - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn-ghost px-3 py-1.5 text-xs"
                  disabled={page >= lastPage}
                  onClick={() => setPage((value) => Math.min(lastPage, value + 1))}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

function Detail({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] uppercase tracking-wider text-tx-3">{label}</dt>
      <dd className={`mt-0.5 break-words text-tx-2 ${mono ? "font-mono text-[11px]" : ""}`}>
        {value}
      </dd>
    </div>
  );
}

function Select({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
}) {
  return (
    <select
      aria-label={label}
      className="input"
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      {options.map((option) => (
        <option key={option.value || "all"} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}
