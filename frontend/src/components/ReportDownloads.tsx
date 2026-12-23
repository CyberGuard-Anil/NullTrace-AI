import { useState } from "react";
import { Download } from "lucide-react";
import { api, type ReportFormat } from "../lib/api";
import { ErrorNote } from "./ui";

const FORMATS: { id: ReportFormat; label: string; hint: string }[] = [
  { id: "html", label: "HTML", hint: "to read, print or save as PDF" },
  { id: "markdown", label: "Markdown", hint: "for a ticket or a wiki" },
  { id: "json", label: "JSON", hint: "the complete record" },
  { id: "sarif", label: "SARIF", hint: "for code-scanning tools" },
  { id: "junit", label: "JUnit XML", hint: "for a CI pipeline" },
];

/** Report download in every format, with a failure the person can see. */
export function ReportDownloads({
  assessmentId,
  disabled = false,
}: {
  assessmentId: string;
  disabled?: boolean;
}) {
  const [format, setFormat] = useState<ReportFormat>("html");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.downloadReport(assessmentId, format);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-w-0 flex-col items-stretch gap-1.5 sm:items-end">
      <div className="flex min-w-0 items-center gap-2">
        <label className="sr-only" htmlFor={`format-${assessmentId}`}>
          Report format for {assessmentId}
        </label>
        <select
          id={`format-${assessmentId}`}
          className="input min-w-0 flex-1 py-1.5 text-xs sm:w-auto sm:flex-none"
          value={format}
          disabled={disabled}
          onChange={(event) => setFormat(event.target.value as ReportFormat)}
        >
          {FORMATS.map((item) => (
            <option key={item.id} value={item.id}>
              {item.label} — {item.hint}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="btn-ghost shrink-0 py-1.5 text-xs"
          disabled={disabled || busy}
          onClick={() => void download()}
        >
          <Download className="h-4 w-4" aria-hidden />
          {busy ? "Preparing…" : "Download"}
        </button>
      </div>
      {error ? <ErrorNote>Download failed: {error}</ErrorNote> : null}
    </div>
  );
}
