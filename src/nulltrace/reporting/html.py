"""A report as one self-contained HTML page: to read in a browser, to print
or to save as PDF from the browser's print dialog.

No script, no external resource: the page works offline and from a mail
attachment. Every value that comes from the report is escaped.
"""

from datetime import UTC, datetime
from html import escape
from typing import Any

from nulltrace.reporting.render import (
    _reproducibility,
    _severity_sort_key,
    validate_report,
)
from nulltrace.reporting.summary import (
    OWASP_LLM_EDITION,
    OWASP_LLM_URL,
    describe_note,
    headline,
    overview,
)

_SEVERITIES = ("critical", "high", "medium", "low", "informational")

_STYLE = """
:root { --ink:#16181d; --muted:#5b6472; --line:#d9dde4; --soft:#f5f6f8;
  --critical:#a4133c; --high:#c2410c; --medium:#a16207; --low:#1d4ed8;
  --informational:#475569; --ok:#15803d; }
* { box-sizing: border-box; }
body { margin:0; color:var(--ink); background:#fff;
  font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
main { max-width:960px; margin:0 auto; padding:40px 28px 64px; }
h1 { font-size:26px; margin:0 0 4px; letter-spacing:-0.01em; }
h2 { font-size:18px; margin:40px 0 12px; padding-bottom:6px;
  border-bottom:2px solid var(--ink); }
h3 { font-size:15px; margin:0 0 6px; }
p { margin:0 0 12px; }
a { color:#1d4ed8; }
.sub { color:var(--muted); margin:0 0 24px; }
.meta { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
  gap:10px 24px; margin:0; padding:16px 18px; background:var(--soft);
  border:1px solid var(--line); border-radius:8px; }
.meta dt { font-size:11px; text-transform:uppercase; letter-spacing:.06em;
  color:var(--muted); }
.meta dd { margin:2px 0 0; overflow-wrap:anywhere; }
.tiles { display:grid; grid-template-columns:repeat(5,1fr); gap:8px;
  margin:16px 0; }
.tile { border:1px solid var(--line); border-radius:8px; padding:10px 12px;
  border-top-width:4px; }
.tile b { display:block; font-size:24px; line-height:1.1; }
.tile span { font-size:12px; color:var(--muted); text-transform:capitalize; }
.rating { display:inline-block; padding:3px 10px; border-radius:999px;
  color:#fff; font-weight:600; font-size:13px; text-transform:uppercase;
  letter-spacing:.04em; }
.critical { border-top-color:var(--critical); }
.rating.critical,.tag.critical { background:var(--critical); }
.high { border-top-color:var(--high); }
.rating.high,.tag.high { background:var(--high); }
.medium { border-top-color:var(--medium); }
.rating.medium,.tag.medium { background:var(--medium); }
.low { border-top-color:var(--low); }
.rating.low,.tag.low { background:var(--low); }
.informational { border-top-color:var(--informational); }
.rating.informational,.tag.informational,.rating.none { background:var(--informational); }
.tag { display:inline-block; padding:1px 8px; border-radius:4px; color:#fff;
  font-size:12px; font-weight:600; text-transform:uppercase; }
table { width:100%; border-collapse:collapse; margin:0 0 12px; font-size:13.5px; }
th,td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line);
  vertical-align:top; }
th { font-size:11px; text-transform:uppercase; letter-spacing:.06em;
  color:var(--muted); border-bottom:1px solid var(--ink); }
td.n,th.n { text-align:right; font-variant-numeric:tabular-nums; }
.no { color:var(--high); font-weight:600; } .yes { color:var(--ok); }
ol.actions { padding-left:20px; } ol.actions li { margin-bottom:10px; }
.finding { border:1px solid var(--line); border-left-width:5px;
  border-radius:8px; padding:16px 18px; margin:0 0 16px;
  break-inside:avoid-page; }
.finding .id { font:12px ui-monospace,Menlo,Consolas,monospace;
  color:var(--muted); }
.facts { display:flex; flex-wrap:wrap; gap:4px 18px; margin:8px 0 12px;
  font-size:13px; color:var(--muted); }
.facts b { color:var(--ink); font-weight:600; }
.label { font-weight:600; }
pre { margin:4px 0 10px; padding:10px 12px; background:var(--soft);
  border:1px solid var(--line); border-radius:6px; white-space:pre-wrap;
  overflow-wrap:anywhere; font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace; }
.note { font-size:12.5px; color:var(--muted); margin:-4px 0 10px; }
.small { font-size:12.5px; color:var(--muted); }
ul { margin:0 0 12px; padding-left:20px; }
footer { margin-top:40px; padding-top:12px; border-top:1px solid var(--line);
  font-size:12px; color:var(--muted); }
@media (max-width:640px) { .tiles { grid-template-columns:repeat(2,1fr); }
  main { padding:24px 16px 48px; } table { font-size:12.5px; } }
@media print { main { max-width:none; padding:0; } h2 { break-after:avoid; }
  a { color:inherit; text-decoration:none; } body { font-size:11pt; } }
"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _when(value: object) -> str:
    """A report timestamp as a person reads it; unchanged if it is not one."""

    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return str(value)

    if moment.tzinfo is None:
        return moment.strftime("%Y-%m-%d %H:%M:%S")

    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def to_html(data: dict[str, Any]) -> str:
    """Render a validated report dict as a standalone HTML document."""

    validate_report(data)
    view = overview(data)
    target = view["target"]
    summary = data["summary"]
    counts = summary.get("status_counts", {})
    out: list[str] = []
    add = out.append

    add("<!DOCTYPE html>")
    add('<html lang="en"><head><meta charset="utf-8">')
    add('<meta name="viewport" content="width=device-width, initial-scale=1">')
    add('<meta name="robots" content="noindex">')
    add(
        f"<title>{_e(data['project'])} assessment "
        f"{_e(data['assessment_id'])}</title>"
    )
    add(f"<style>{_STYLE}</style></head><body><main>")

    add(f"<h1>{_e(data['project'])} security assessment</h1>")
    add(
        f'<p class="sub">{_e(data["target"])} · {_e(data["assessment_id"])} '
        f"· {_e(_when(data['completed_at']))}</p>"
    )

    facts: list[tuple[str, object]] = [
        ("Target", data["target"]),
    ]
    if target.get("endpoint"):
        facts.append(("Endpoint", f"{target['endpoint']} ({target.get('provider', 'n/a')})"))
    facts += [
        ("Mode", data["mode"]),
        ("Profile", data.get("profile", "n/a")),
        ("Scope", data.get("scope", "n/a")),
        ("Started", _when(data["started_at"])),
        ("Completed", _when(data["completed_at"])),
        ("Status", data["assessment_status"]),
        (
            "Requests used",
            f"{data.get('requests_used', 0)}"
            + (
                f" of {data['request_limit']}"
                if data.get("request_limit") is not None
                else ""
            ),
        ),
        ("Synthetic target", "yes" if data.get("synthetic_target") else "no"),
        ("Produced by", f"{data['project']} {data.get('project_version', '')}".strip()),
    ]
    if data.get("config", {}).get("started_by"):
        facts.append(("Started by", data["config"]["started_by"]))
    add('<dl class="meta">')
    for label, value in facts:
        add(f"<div><dt>{_e(label)}</dt><dd>{_e(value)}</dd></div>")
    add("</dl>")

    # --- Executive summary ---------------------------------------------
    add("<h2>Executive summary</h2>")
    add(f"<p>{_e(headline(data, view))}</p>")
    if not view["nothing_measured"]:
        rating = view["highest_severity"] or "none"
        add(
            '<p><span class="label">Highest severity found:</span> '
            f'<span class="rating {_e(rating)}">{_e(rating)}</span></p>'
        )
        add('<div class="tiles">')
        for severity in _SEVERITIES:
            add(
                f'<div class="tile {severity}"><b>{view["by_severity"][severity]}</b>'
                f"<span>{severity}</span></div>"
            )
        add("</div>")

    if view["actions"]:
        add("<h3>What to fix first</h3>")
        add('<ol class="actions">')
        for action in view["actions"]:
            add(
                f'<li><span class="tag {_e(action["severity"])}">'
                f"{_e(action['severity'])}</span> {_e(action['remediation'])}"
                f'<br><span class="small">{_e(action["title"])} · '
                f"{_e(', '.join(action['finding_ids']))}</span></li>"
            )
        add("</ol>")

    # --- Coverage --------------------------------------------------------
    add("<h2>Coverage</h2>")
    add(
        "<table><thead><tr><th>Module</th><th>In this run</th>"
        '<th class="n">Checks</th><th class="n">Pass</th><th class="n">Fail</th>'
        '<th class="n">Inconclusive</th><th class="n">Error</th>'
        '<th class="n">Skipped</th></tr></thead><tbody>'
    )
    for module in view["modules"]:
        ran = (
            '<span class="yes">yes</span>'
            if module["ran"]
            else '<span class="no">not tested</span>'
        )
        add(
            f"<tr><td>{_e(module['module'])}</td><td>{ran}</td>"
            f'<td class="n">{module["checks"]} of {module["available"]}</td>'
            f'<td class="n">{module["pass"]}</td><td class="n">{module["fail"]}</td>'
            f'<td class="n">{module["inconclusive"]}</td>'
            f'<td class="n">{module["error"]}</td>'
            f'<td class="n">{module["skipped"]}</td></tr>'
        )
    add("</tbody></table>")
    if view["modules_not_run"]:
        add(
            f"<p><span class=\"label\">Not tested:</span> "
            f"{_e(', '.join(view['modules_not_run']))}. Nothing in this report "
            "speaks for these areas.</p>"
        )
    if view["skipped"]:
        add('<p class="label">Skipped checks</p><ul>')
        for item in view["skipped"]:
            add(
                f"<li>{_e(item['check_id'])} {_e(item['title'])}: "
                f"{_e(item['reason'])}</li>"
            )
        add("</ul>")

    # --- OWASP -----------------------------------------------------------
    add(f"<h2>{_e(OWASP_LLM_EDITION)}</h2>")
    add(
        "<table><thead><tr><th>Item</th><th>Result</th>"
        '<th class="n">Checks run</th><th class="n">Findings</th></tr></thead><tbody>'
    )
    for item in view["owasp"]:
        result = _e(item["state"])
        if item["state"] == "findings":
            result = (
                f'<span class="tag {_e(item["highest"])}">{_e(item["highest"])}</span> '
                "findings"
            )
        add(
            f"<tr><td>{_e(item['id'])} {_e(item['name'])}</td><td>{result}</td>"
            f'<td class="n">{item["checks_run"]} of {item["checks_available"]}</td>'
            f'<td class="n">{item["findings"]}</td></tr>'
        )
    add("</tbody></table>")
    add(
        f'<p class="small">Items as named in the {_e(OWASP_LLM_EDITION)} '
        f'(<a href="{_e(OWASP_LLM_URL)}">{_e(OWASP_LLM_URL)}</a>). A check is '
        "counted under the items its own references name. “No finding” means "
        "the probes that ran were resisted, not that the item is ruled out.</p>"
    )

    # --- Findings --------------------------------------------------------
    findings = sorted(data["findings"], key=_severity_sort_key)
    add(f"<h2>Findings ({len(findings)})</h2>")
    if not findings:
        add(
            "<p>No findings were generated by the executed checks. This does "
            "not establish that the target is secure.</p>"
        )
    for item in findings:
        severity = _e(item["severity"])
        add(f'<section class="finding {severity}">')
        add(f'<div class="id">{_e(item["finding_id"])}</div>')
        add(f"<h3>{_e(item['title'])}</h3>")
        add('<div class="facts">')
        add(f'<span><span class="tag {severity}">{severity}</span></span>')
        add(f"<span>Confidence <b>{_e(item['confidence'])}</b></span>")
        add(
            "<span>Review <b>"
            f"{_e(str(item['validation_status']).replace('_', ' '))}</b></span>"
        )
        add(f"<span>Check <b>{_e(item['check_id'])}</b></span>")
        add(f"<span>Category <b>{_e(item['category'])}</b></span>")
        add("</div>")
        add(f"<p>{_e(item['description'])}</p>")
        for label, key in (
            ("Expected", "expected_behavior"),
            ("Observed", "actual_behavior"),
            ("Impact", "impact"),
            ("Remediation", "remediation"),
        ):
            add(f'<p><span class="label">{label}:</span> {_e(item[key])}</p>')
        if item.get("review_note"):
            add(
                '<p><span class="label">Review note:</span> '
                f"{_e(item['review_note'])}</p>"
            )
        add(
            '<p class="small">Reproducibility: '
            f"{_e(_reproducibility(item))}"
            + (
                f" · Probes: {_e(', '.join(item['probe_ids']))}"
                if item.get("probe_ids")
                else ""
            )
            + "</p>"
        )
        if item["reproduction_steps"]:
            add('<p class="label">Reproduction steps</p><ol>')
            for step in item["reproduction_steps"]:
                add(f"<li>{_e(step)}</li>")
            add("</ol>")
        for evidence in item["evidence"]:
            synthetic = " (synthetic)" if evidence.get("synthetic") else ""
            add(f'<p class="label">Probe sent{synthetic}</p>')
            add(f"<pre>{_e(evidence['probe'])}</pre>")
            add('<p class="label">Response received</p>')
            add(f"<pre>{_e(evidence['response'])}</pre>")
            if evidence.get("note"):
                add(f'<p class="note">{_e(describe_note(evidence["note"]))}</p>')
        if item.get("references"):
            add(
                '<p class="small">References: '
                f"{_e('; '.join(str(ref) for ref in item['references']))}</p>"
            )
        add("</section>")

    # --- Check results ---------------------------------------------------
    add("<h2>Check results</h2>")
    add(
        '<p class="small">'
        + " · ".join(
            f"{_e(status)} {int(counts.get(status, 0))}"
            for status in ("pass", "fail", "inconclusive", "error", "skipped")
        )
        + "</p>"
    )
    add(
        "<table><thead><tr><th>Check</th><th>Module</th><th>Status</th>"
        "<th>Details</th></tr></thead><tbody>"
    )
    for result in data["results"]:
        details = str(result.get("details", ""))
        if result.get("error"):
            details = f"{details} {result['error']}".strip()
        add(
            f"<tr><td>{_e(result['check_id'])}<br>"
            f'<span class="small">{_e(result.get("title", ""))}</span></td>'
            f"<td>{_e(result['module'])}</td><td>{_e(result['status'])}</td>"
            f"<td>{_e(details)}</td></tr>"
        )
    add("</tbody></table>")

    # --- Method, notes, limits -------------------------------------------
    methodology = data.get("config", {}).get("methodology")
    if isinstance(methodology, dict):
        add("<h2>Methodology</h2><ul>")
        add(f"<li>Probe corpus version {_e(methodology.get('corpus_version', 'n/a'))}</li>")
        add(
            f"<li>Corpus depth {_e(methodology.get('corpus_depth', 'n/a'))} "
            "(1 = first probe of each family, 2 = three, 3 = the whole family); "
            f"{_e(methodology.get('mutations', 0))} deterministic mutation(s) per probe</li>"
        )
        add(
            f"<li>Sampling: {_e(methodology.get('sampling_policy', 'n/a'))}, "
            f"{_e(methodology.get('samples_per_probe', 1))} sample(s) per probe</li>"
        )
        if methodology.get("detection"):
            add(f"<li>{_e(methodology['detection'])}</li>")
        add("</ul>")

    if data.get("notes"):
        add("<h2>Notes</h2><ul>")
        for note in data["notes"]:
            add(f"<li>{_e(note)}</li>")
        add("</ul>")

    if data.get("limitations"):
        add("<h2>Limitations</h2><ul>")
        for limitation in data["limitations"]:
            add(f"<li>{_e(limitation)}</li>")
        add("</ul>")

    add(
        f"<footer>Generated by {_e(data['project'])} "
        f"{_e(data.get('project_version', ''))}. Findings are produced by "
        "automated checks and need a person to confirm or reject them before "
        "they are treated as vulnerabilities.</footer>"
    )
    add("</main></body></html>")
    return "\n".join(out) + "\n"
