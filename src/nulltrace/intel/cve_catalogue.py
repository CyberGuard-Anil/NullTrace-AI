"""Bundled reference catalogue of AI / ML / LLM-related CVEs.

The catalogue is a static snapshot of public records from the NIST
National Vulnerability Database (NVD), selected by a documented keyword
set (see docs/AI_CVE_CATALOGUE.md and scripts/update_ai_cve_catalogue.py).

It is reference material only:

- NullTrace AI does not scan for, test, or detect any of these CVEs.
- A CVE listed here is never an assessment finding.
- "AI-related" has no official definition and the NVD has no AI flag;
  membership means "the NVD description matched a keyword", so the list
  contains false positives and is not exhaustive.
- The snapshot is as old as its ``retrieved_utc`` timestamp; the NVD is
  the authoritative source for every field.
"""

import gzip
import json
from collections import Counter
from functools import lru_cache
from importlib import resources
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "none", "unscored")
SORTS = ("published_desc", "published_asc", "score_desc", "score_asc")
RELEVANCE = ("named", "generic")

_DATA_FILE = "ai_cves.json.gz"


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    source = resources.files("nulltrace.intel").joinpath("data", _DATA_FILE)
    with source.open("rb") as handle:
        payload: dict[str, Any] = json.loads(gzip.decompress(handle.read()))

    for record in payload["cves"]:
        record["nvd_url"] = f"https://nvd.nist.gov/vuln/detail/{record['cve_id']}"
        record["_haystack"] = " ".join(
            [
                record["cve_id"],
                record["description"],
                " ".join(record["vendor_product"]),
                " ".join(record["matched_keywords"]),
                " ".join(record["cwe"]),
            ]
        ).lower()
    payload["_by_id"] = {record["cve_id"]: record for record in payload["cves"]}
    return payload


def _public(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if not key.startswith("_")}


def metadata() -> dict[str, Any]:
    return dict(_load()["meta"])


def get(cve_id: str) -> dict[str, Any] | None:
    record = _load()["_by_id"].get(cve_id.strip().upper())
    return _public(record) if record else None


def _filter(
    *,
    search: str | None,
    severity: str | None,
    category: str | None,
    year: int | None,
    kev: bool | None,
    relevance: str | None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = _load()["cves"]
    terms = (search or "").lower().split()
    year_prefix = f"{year:04d}" if year is not None else None

    out = []
    for record in records:
        if severity and record["severity"] != severity:
            continue
        if category and category not in record["categories"]:
            continue
        if year_prefix and not record["published"].startswith(year_prefix):
            continue
        if kev is not None and record["cisa_kev"] != kev:
            continue
        if relevance and record["relevance"] != relevance:
            continue
        if terms and not all(term in record["_haystack"] for term in terms):
            continue
        out.append(record)
    return out


def query(
    *,
    search: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    year: int | None = None,
    kev: bool | None = None,
    relevance: str | None = None,
    sort: str = "published_desc",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Filter, sort and page the catalogue. Unknown filter values match nothing."""
    matched = _filter(
        search=search,
        severity=severity,
        category=category,
        year=year,
        kev=kev,
        relevance=relevance,
    )

    if sort in ("score_desc", "score_asc"):
        scored = [r for r in matched if r["cvss_score"] is not None]
        unscored = [r for r in matched if r["cvss_score"] is None]
        scored.sort(
            key=lambda r: (r["cvss_score"], r["published"], r["cve_id"]),
            reverse=sort == "score_desc",
        )
        matched = scored + unscored  # unscored records always sort last
    else:
        matched = sorted(
            matched,
            key=lambda r: (r["published"], r["cve_id"]),
            reverse=sort != "published_asc",
        )

    return {
        "total": len(matched),
        "limit": limit,
        "offset": offset,
        "items": [_public(r) for r in matched[offset : offset + limit]],
    }


def summary() -> dict[str, Any]:
    payload = _load()
    records: list[dict[str, Any]] = payload["cves"]
    categories: list[str] = payload["meta"]["categories"]

    by_severity = Counter(r["severity"] for r in records)
    by_year = Counter(r["published"][:4] for r in records)
    by_category = {c: sum(c in r["categories"] for r in records) for c in categories}
    top_cwe = Counter(cwe for r in records for cwe in r["cwe"]).most_common(10)

    return {
        "meta": metadata(),
        "total": len(records),
        "named": sum(r["relevance"] == "named" for r in records),
        "generic": sum(r["relevance"] == "generic" for r in records),
        "cisa_kev": sum(r["cisa_kev"] for r in records),
        "by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "by_year": dict(sorted(by_year.items())),
        "by_category": by_category,
        "top_cwe": [{"cwe": cwe, "count": count} for cwe, count in top_cwe],
    }
