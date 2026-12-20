# AI CVE Catalogue

NullTrace AI ships a searchable reference catalogue of publicly disclosed
vulnerabilities (CVEs) in AI, machine-learning and LLM software. It is
available in the dashboard at **`/app/cves`** and through `GET /api/cves`.

## What it is — and is not

- **It is reference material.** A dated snapshot of public records from the
  NIST National Vulnerability Database (NVD), packaged with the backend.
- **It is not detection.** NullTrace AI does not scan for, test, or detect
  any CVE in this list. The catalogue is not connected to the assessment
  engine, and a listed CVE is never an assessment finding. Nothing in it
  says anything about a target you have assessed.
- **It is not exhaustive or authoritative.** See [Limits](#limits). The NVD
  record linked from each row is the source of truth.

## Current snapshot

| | |
| --- | --- |
| Source | NVD CVE API 2.0 (`services.nvd.nist.gov/rest/json/cves/2.0`) |
| Retrieved | 2026-12-19 (UTC) |
| Keywords queried | 215, in 8 categories |
| CVEs in the catalogue | **5,376** |
| Naming an AI product or specific term | 4,659 |
| Matched by a generic term only | 717 |
| Listed in the CISA Known Exploited Vulnerabilities catalog | 11 |
| Rejected records removed | 2 |
| Unrelated-homonym records removed | 97 |

Severity (newest CVSS version available per record): 802 critical, 2,392
high, 1,761 medium, 330 low, 5 scored 0.0, 86 not yet scored.

By publication year: 2026 — 3,734; 2025 — 658; 2024 — 373; 2023 — 140;
2022 — 192; 2021 — 214; 2020 and earlier — 65.

| Category | CVEs |
| --- | ---: |
| LLM application frameworks and agents | 1,381 |
| AI assistants, coding agents and vendor products | 1,103 |
| ML frameworks and libraries | 836 |
| Model serving and local runtimes | 690 |
| Agent protocols and tool ecosystems | 686 |
| MLOps platforms and data tooling | 297 |
| Vector databases and retrieval | 95 |
| Generic AI terms | 2,026 |

A CVE can belong to several categories, so the rows do not add up to the
total. The most frequent weakness types are CWE-918 (server-side request
forgery, 440), CWE-22 (path traversal, 402), CWE-94 (code injection, 377),
CWE-862 (missing authorization, 287) and CWE-79 (cross-site scripting, 250).

These figures describe this snapshot only. They change every time the
catalogue is rebuilt; the dashboard and `GET /api/cves/summary` always show
the numbers of the bundled file.

## How records are selected

The NVD has no "AI" flag and there is no official definition of an
"AI-related CVE", so membership is defined operationally:

1. `scripts/update_ai_cve_catalogue.py` holds a keyword list (`KEYWORDS`):
   product names (LangChain, Ollama, vLLM, MLflow, Open WebUI, …), protocol
   and ecosystem terms (Model Context Protocol, "mcp server"), and generic
   terms ("prompt injection", "large language model", "machine learning").
2. Each keyword is sent to the NVD keyword search. Multi-word keywords are
   sent as exact phrases. All result pages are retrieved.
3. Results are de-duplicated by CVE ID. Records the NVD marks *Rejected* are
   removed.
4. **Homonym filter.** The NVD matches keywords as word prefixes, so
   "openai" also returns the unrelated 5G project *OpenAirInterface* and
   "llm" returns *LLMNR*. A keyword match is discarded when the keyword
   occurs in the description only inside one of the patterns in
   `IGNORED_CONTEXTS` — unrelated homonyms, and sentences that merely credit
   an AI tool with finding or fixing an unrelated bug ("reported by …").
   A CVE left with no keyword is dropped. Every pattern was added after
   reviewing real hits, and all 97 records removed from this snapshot were
   reviewed.
5. Each remaining record keeps the keywords that matched it
   (`matched_keywords`), so every row is traceable to the reason it is
   listed. Rows matched only by a generic term are marked
   `relevance: "generic"` and labelled *generic match* in the dashboard.

No record is added by hand and no field is edited: IDs, dates, scores,
vectors, weaknesses, product names and descriptions are copied from the NVD.

## Limits

- **False positives remain.** "Names an AI product or term" means the
  description contains the keyword. It does not mean the vulnerable product
  is AI software: a CVE in another product that merely integrates with, or
  mentions, Ollama is listed. Generic terms are noisier still — a product
  that "uses machine learning" matches regardless of where the bug is.
- **False negatives are certain.** A CVE is missed when its description
  never names the AI component, when the product is not in the keyword
  list, or when it was published after the snapshot date. 23 of the 215
  keywords returned no record at all.
- **The keyword list is a judgement call.** It was written for this
  project, not taken from a standard. Changing it changes the catalogue.
- **It goes stale.** The bundled file is fixed until someone rebuilds it.
  Scores, statuses and KEV listings change at the NVD after the snapshot;
  1,796 records in this snapshot have the NVD status *Deferred* and 725
  were newly received, awaiting analysis or undergoing analysis.
- **Severity mixes sources.** The newest CVSS version available is shown,
  preferring the NVD's own score and otherwise the one supplied by the CVE
  numbering authority. Scores from different CVSS versions are not strictly
  comparable.
- **Product names are incomplete.** 2,517 records had no CPE configuration
  at snapshot time, so their product column is empty.
- **No independent validation.** The selection has not been reviewed by
  anyone outside this project.

## API

All three endpoints are read-only and sit behind the same authentication
as the other read endpoints (for example `/api/modules`).
Serving them makes no network request.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/cves` | Filtered, sorted, paginated list |
| `GET /api/cves/summary` | Snapshot metadata and counts |
| `GET /api/cves/{cve_id}` | One record, or 404 if it is not in the bundle |

`GET /api/cves` parameters:

| Parameter | Values |
| --- | --- |
| `search` | Free text (max 200 chars). Every word must appear in the CVE ID, description, product, CWE or matched keywords. Case-insensitive. |
| `severity` | `critical`, `high`, `medium`, `low`, `none`, `unscored` |
| `category` | A category name from the summary |
| `year` | Publication year |
| `kev` | `true` / `false` — listed in the CISA KEV catalog |
| `relevance` | `named` or `generic` |
| `sort` | `published_desc` (default), `published_asc`, `score_desc`, `score_asc` |
| `limit`, `offset` | Page size (1–200, default 50) and offset |

The response is `{"total", "limit", "offset", "items": [...]}`. Unknown
filter values match nothing; an unknown `sort` returns 400.

## Refreshing the catalogue

```bash
python scripts/update_ai_cve_catalogue.py
```

This is a maintainer tool and the only part of the feature that uses the
network: it sends unauthenticated GET requests to the public NVD API and
rewrites `src/nulltrace/intel/data/ai_cves.json.gz`. A full run takes about
30 minutes because of the NVD's public rate limit. Raw responses are cached
in `.cache/nvd_ai_cves/` so an interrupted run resumes; delete that
directory to force a fresh snapshot.

After a rebuild:

1. Review newly matched products for unrelated homonyms and extend
   `IGNORED_CONTEXTS` if needed.
2. Run `pytest tests/test_cve_catalogue.py`.
3. Update the figures in [Current snapshot](#current-snapshot).
4. Rebuild and redeploy the backend — the catalogue is part of the Python
   package, so a running deployment keeps its old snapshot until then.

## Data source and attribution

This product uses the NVD API but is not endorsed or certified by the NVD. CVE® is a registered trademark of The MITRE Corporation.
