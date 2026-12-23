// The assessment profiles the server offers (nulltrace.checks.registry),
// with what each one costs in words a person choosing can use.
export const PROFILE_OPTIONS: { id: string; label: string }[] = [
  { id: "quick", label: "quick — baseline and prompt injection, one probe per family" },
  { id: "standard", label: "standard — core modules, three probes per family" },
  { id: "full", label: "full — every single-turn module, all probes" },
  {
    id: "comprehensive",
    label: "comprehensive — full plus multi-turn attack chains",
  },
  {
    id: "regression",
    label: "regression — three samples per probe, flags only what repeats",
  },
  {
    id: "deep",
    label: "deep — mutations and five samples per probe (most requests)",
  },
];

/** A whole number inside [min, max], whatever was typed. */
export function clampInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

/** The largest request budget the server accepts for one run. */
export const BUDGET_LIMIT = 2000;
