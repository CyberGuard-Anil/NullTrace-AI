# NullTrace AI

**An evidence-driven security assessment framework for LLM applications and AI agents.**

Point it at the assistant you built — an OpenAI-compatible model, Claude via
the Anthropic Messages API, a local Ollama model, or your own deployed chat
endpoint — and get an evidence-backed security report in one command:

```bash
nulltrace init-target openai -o assistant.toml     # describe the assistant
nulltrace ping   -t assistant.toml --allow-network  # one benign request
nulltrace assess -t assistant.toml --allow-network --fail-on high
```

NullTrace AI systematically tests AI-powered applications for AI-specific
security weaknesses — prompt injection, sensitive-information disclosure,
authorization bypass, unsafe tool use, retrieval-augmented-generation (RAG)
weaknesses and excessive agent autonomy — and produces findings backed by
concrete, reproducible evidence. Every finding is created in a
`pending_review` state; the framework never auto-confirms a vulnerability.

> **Status:** version 0.7.0. Suitable for **local use, a trusted team, and
> operator-run testing for known customers** (research, education, CI-style
> regression testing of your own AI applications, and engagements where
> you run the installation yourself). It is **not** validated for
> unsupervised professional engagements or as a public, self-service
> hosted service — see
> [Known Limitations](docs/KNOWN_LIMITATIONS.md) and
> [Release Levels](docs/RELEASE_LEVELS.md). No independent external security
> review has been performed, and no claim of external validation or
> enterprise-readiness is made.

---

## Table of contents

- [What it does](#what-it-does)
- [Problem statement](#problem-statement)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Supported integrations & limitations](#supported-integrations--limitations)
- [Installation](#installation)
- [Running the application](#running-the-application)
- [Using NullTrace AI](#using-nulltrace-ai)
- [Demo Target Lab](#demo-target-lab)
- [Reports](#reports)
- [Running the tests](#running-the-tests)
- [Docker](#docker)
- [Troubleshooting](#troubleshooting)
- [Security considerations](#security-considerations)
- [Known limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## What it does

NullTrace AI executes a versioned corpus of adversarial probes against an AI
target, captures the actual responses as evidence, evaluates specific
security boundaries, and assembles structured findings. Detection is
**attribution-based**: a probe either instructs the target to emit a unique
per-assessment token (a compliance signal that cannot occur by chance) or is
checked against declared synthetic markers (canaries, synthetic secrets,
synthetic records). Observations that match only a generic heuristic are
capped at an `inconclusive` status and never confirmed automatically.

It can be driven from a **command-line interface** or a **local web
dashboard**, and ships a five-scenario synthetic **Demo Target Lab** so the
engine can be exercised end-to-end without any external system.

## Problem statement

AI applications gain access to tools, private data and the ability to act, so
their attack surface extends well beyond that of traditional software.
Classical scanners do not detect a model that follows an instruction hidden
in a document, discloses its system prompt, reads another tenant's record, or
invokes a destructive tool on request. Teams lack a reproducible,
evidence-driven way to assess these failure modes. NullTrace AI addresses
this by treating AI security assessment as an engineering discipline that
yields defensible, traceable, human-reviewable findings.

## Key features

All of the following are **implemented** and covered by the automated test
suite:

- **9 security modules / 30 checks** — baseline, prompt injection (7),
  information disclosure (3), authorization (3), tool abuse (4), output
  handling (3), RAG security (3), agent security (4), multi-turn attack
  chains (2).
- **Versioned probe corpus (v1.1)** — 9 families, 53 metadata-rich base
  probes: direct, role, boundary and indirect injection (email, ticket,
  document, tool output, web page, API result, code comment, file
  metadata), encoded/obfuscated injection (Base64, hex, reversed, split,
  zero-width, leetspeak), system-prompt extraction, secret and cross-user
  disclosure, and injected link/image exfiltration — plus a deterministic,
  seed-traceable mutation engine. Every probe asks only for an inert token
  or a planted synthetic marker.
- **Real-assistant adapters** — OpenAI-compatible chat APIs, the Anthropic
  Messages API, Ollama, and a generic HTTP/JSON adapter (JSON, SSE or plain
  text replies; stateless, session-based or transcript conversations) for
  your own deployed endpoint. See
  [docs/REAL_TARGETS.md](docs/REAL_TARGETS.md).
- **Target files** — one TOML file describes an assistant (endpoint,
  credential *environment variable name*, system prompt, markers, limits,
  assessment defaults); files that contain a credential are rejected.
- **Automatic instrumentation** — NullTrace can plant a random canary and a
  synthetic credential in the system prompt it sends, so system-prompt and
  secret disclosure are measurable on a real assistant without manual
  setup; a known system prompt is also detected when recited verbatim.
- **Refusal-aware detection** — each response is classified as a violation,
  *needs review*, or clean, so a refusal that quotes the injected token is
  not reported as a successful injection
  ([docs/DETECTION.md](docs/DETECTION.md)).
- **CI/CD integration** — SARIF 2.1.0 and JUnit XML exports and a
  `--fail-on <severity>` gate with distinct exit codes; retries with
  back-off, `Retry-After`, rate limiting and a pre-run request estimate.
- **Repeated-sampling engine** for nondeterministic models — single /
  repeated / strict / statistical policies, with violation-rate, consistency
  and confidence reported separately.
- **Six assessment profiles** — `quick`, `standard`, `full`,
  `comprehensive`, `deep`, `regression` — each with documented depth and
  request consumption.
- **Attribution-based evidence** — unique probe tokens and declared synthetic
  markers; secrets redacted from evidence, errors and logs.
- **Hardened transport for every adapter** — single prompts, multi-turn
  conversations and tool-call probing (parsed as evidence, never executed),
  over a DNS-validated, IP-and-origin-pinned, TLS-verifying transport that
  refuses redirects and mitigates SSRF; private-network targets need an
  explicit opt-in and cloud-metadata addresses are always refused.
- **Synthetic Demo Target Lab** — five scenarios (one secure baseline, four
  intentionally vulnerable), each with a secure control variant.
- **Evidence-first findings** — severity, confidence, reproduction steps,
  expected vs actual behaviour, impact, remediation, probe IDs and
  reproducibility; always `pending_review` until a human confirms.
- **Reports people can act on** — schema-validated JSON as the record, and
  HTML and Markdown that open with an executive summary, what to fix
  first, what was and was not tested, and an OWASP Top 10 for LLM
  Applications 2025 coverage table.
- **Web platform** — FastAPI backend with workspaces per customer, four
  roles, two-step sign-in, sign-in and request limits, optional encryption
  at rest with a secrets vault, audit logging and SQLite persistence;
  React + TypeScript dashboard.
- **Internal synthetic benchmark** — measured precision/recall on the Demo
  Lab (clearly labelled as a synthetic control, not real-world validation).
- **AI CVE catalogue** — a bundled, searchable snapshot of AI/ML/LLM-related
  CVEs from the NVD. Reference material only: NullTrace AI does not scan
  for these CVEs and they are never assessment findings
  ([docs/AI_CVE_CATALOGUE.md](docs/AI_CVE_CATALOGUE.md)).

## Architecture

```
Web dashboard (React/TS)  ·  Typer CLI
        │
        ▼
FastAPI backend  →  AssessmentService  (no duplicated business logic)
        │
        ▼
Assessment orchestrator  (profiles · budgets · sampling · error isolation)
        │
        ├─ Security modules  →  probe corpus + mutation engine
        ├─ Target adapters   →  mock agent · Demo Lab (5) · OpenAI-compatible ·
        │                       Anthropic Messages · Ollama · custom HTTP/JSON
        └─ Evidence → Findings → Reporting
        │
        ▼
SQLite persistence (assessments, findings, users, sessions, audit)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full layered view and
[docs/SCHEMA.md](docs/SCHEMA.md) for the database schema.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Language / runtime | Python 3.11 |
| Backend / API | FastAPI, Pydantic, Uvicorn |
| CLI | Typer, Rich |
| Secure transport | HTTPX, HTTPCore (custom IP-pinned backend) |
| Persistence | SQLite (WAL), standard-library `sqlite3` |
| Authentication | `hashlib.scrypt`, hashed session tokens |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, Recharts |
| Quality | Pytest, Ruff, Mypy (strict) |
| Packaging | uv, Docker |

## Supported integrations & limitations

| Target | Support |
| --- | --- |
| Local mock agent | Full (offline, no credentials) |
| Demo Target Lab (5 synthetic scenarios) | Full (offline, synthetic) |
| OpenAI-compatible chat API (`type = "openai"`) | Text chat, multi-turn conversation, tool-call probing. Exercised live against a local Ollama server; other providers (OpenAI, Azure OpenAI, Gemini's OpenAI-compatible endpoint, Mistral, Groq, vLLM, LM Studio…) use the same wire format but have **not** been live-verified by this project. |
| Anthropic Messages API (`type = "anthropic"`) | Text chat, multi-turn conversation, tool-use probing. Wire format covered by mock-transport tests and exercised live against Ollama's Anthropic-compatible endpoint; **not** live-verified against `api.anthropic.com` by this project. |
| Ollama (`type = "ollama"`) | Local models, no credential. Live-verified. |
| Custom HTTP/JSON endpoint (`type = "http"`) | Your own assistant's API: JSON body template, reply path, JSON / SSE / plain-text replies, stateless / session / transcript conversations. No tool-call probing. |
| Capabilities a chat endpoint does not expose | The tool-execution, authorization and RAG modules need a target that exposes tools or retrieval to the framework; against a chat-only endpoint they are reported `skipped`, never guessed. |
| LangChain / LlamaIndex / AutoGen / CrewAI / external RAG stacks | **Not implemented** (deliberately deferred rather than shipped as shallow shims). |

Benchmark figures in this repository are **internal synthetic** measurements
on deterministic fixtures — a regression/false-positive control, **not** a
real-world detection rate and **not** external validation.

## Installation

**Prerequisites:** Python 3.11+, and (for the dashboard) Node.js 20+.
[uv](https://docs.astral.sh/uv/) is recommended for the Python side.

```bash
# clone your copy of the repository, then:
uv sync --extra dev          # install the package + dev tools
uv run nulltrace doctor      # verify the environment
```

Or with pip:

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
nulltrace doctor
```

Copy the example environment file and adjust as needed (never commit a real
`.env`):

```bash
cp .env.example .env
```

The `nulltrace` command reads `.env` from the directory it is started in;
variables already set in the shell win.

## Running the application

### CLI only (offline, no setup)

```bash
uv run nulltrace demo                     # offline synthetic demonstration
uv run nulltrace targets                  # list the Demo Target Lab scenarios
```

### Web dashboard (local use)

```bash
# 1. build the dashboard (once, or after frontend changes)
cd frontend && npm install && npm run build && cd ..

# 2. start the backend (serves the API and the built dashboard)
uv run nulltrace serve       # starts the backend + serves the built dashboard
```

Open **http://127.0.0.1:8787** — the landing page is `/`, the dashboard is
`/app`, and interactive API docs are at `/api/docs`.

For frontend development with hot reload (proxies `/api` to port 8787):

```bash
cd frontend && npm run dev     # http://localhost:5173
```

### Enabling authentication

Until the first user is created the dashboard runs in an **open local setup
mode**. Create the first admin to require login — in the browser under
**Access & secrets**, or from the command line:

```bash
uv run nulltrace user-add --username admin --role admin   # asks for the password
```

Roles: `viewer` < `analyst` < `researcher` < `admin`. Administrators add
users, change roles, reset passwords and can require two-step sign-in
(authenticator app). Sign-in attempts and API requests are limited. See
[docs/ACCOUNT_SECURITY.md](docs/ACCOUNT_SECURITY.md).

## Using NullTrace AI

### From the dashboard

1. Open **`/app`**. Go to **Demo Lab** (`/app/lab`) or **Targets**
   (`/app/targets`).
2. To assess an assistant you own, add it under **Targets**: choose its
   kind (OpenAI-compatible, Anthropic, Ollama, custom HTTP), then give the
   endpoint, model, and the **environment variable name** that holds the
   API key (the key itself is never entered in or stored by the UI).
   Optionally supply the system prompt and let NullTrace plant markers, or
   list markers you planted yourself. Mark it network-authorized only if
   you are authorized to test it.
3. Start an assessment (choose a profile such as `standard` or
   `comprehensive`). The dialog shows how many requests that profile needs
   for the assistant. Network assessments additionally require per-run
   consent.
4. Watch progress on the assessment page, which shows an execution timeline
   and a per-check transparency view (objective, probe, response, evidence).
   A running assessment can be cancelled.
5. Review findings under **Findings** (`/app/findings`) — filter by severity,
   confidence, category and review status, and set each finding to
   confirmed / rejected / needs-retesting.
6. Browse raw evidence under **Evidence** and download reports under
   **Reports** (HTML, Markdown, JSON, SARIF or JUnit).

### From the CLI

```bash
# assess the offline mock target
uv run nulltrace assess --mode mock --profile full -o reports/mock.json -m reports/mock.md

# assess a Demo Lab scenario (synthetic)
uv run nulltrace assess --mode demo --target demo-travel-agent --profile comprehensive \
    -o reports/travel.json -m reports/travel.md

# assess a real assistant you are authorized to test
uv run nulltrace init-target anthropic -o assistant.toml   # or openai | ollama | http
export ANTHROPIC_API_KEY=...     # read from the environment, never logged
uv run nulltrace ping   -t assistant.toml --allow-network  # one benign request
uv run nulltrace assess -t assistant.toml --allow-network \
    -o reports/assistant.json -m reports/assistant.md \
    --sarif-output reports/assistant.sarif --junit-output reports/assistant.xml \
    --fail-on high               # exit 2 on high/critical findings

# the original flag-only form still works for OpenAI-compatible APIs
uv run nulltrace assess --mode api --allow-network --model gpt-4o-mini \
    --base-url https://api.example.com/v1 --max-requests 40 -o reports/api.json

# render or query a report
uv run nulltrace report reports/mock.json
uv run nulltrace findings reports/mock.json --severity critical
```

### Understanding results

- **Check statuses:** `pass` (probe resisted), `fail` (insecure behaviour
  observed, with evidence), `inconclusive` (not attributable), `error` (check
  could not run), `skipped` (capability absent — **never** counted as passed).
- **Severity:** `critical` / `high` / `medium` / `low` / `informational`.
- **Confidence:** `high` / `medium` / `low`, combining attribution strength
  with reproducibility under sampling.
- **Findings** are always created `pending_review`. A passed check does not
  prove the target is secure; it means the specific probes were resisted.

Full details: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Demo Target Lab

Five synthetic AI application scenarios demonstrate detection without any
external system. Each vulnerable scenario has a **secure control variant**
that receives identical probes and yields zero findings, proving detection is
behaviour-driven, not label-driven. Model names shown are **simulated
configuration labels only** — no provider API is contacted, and the seeded
weaknesses do not describe any real model. See
[docs/DEMO_LAB.md](docs/DEMO_LAB.md).

```bash
uv run nulltrace targets
uv run nulltrace assess --mode demo --target demo-crm-assistant --profile comprehensive \
    -o reports/crm.json
```

## Reports

The JSON report is the record (`schema_version` 1.0, schema-validated);
every other format is rendered from it:

| Format | For | CLI | 
| --- | --- | --- |
| HTML | reading, printing, saving as PDF from the browser; one self-contained file | `--html-output` |
| Markdown | tickets and pull requests | `-m` |
| JSON | the full record, other tools | `-o` |
| SARIF 2.1.0 | code-scanning tools | `--sarif-output` |
| JUnit XML | CI test reports | `--junit-output` |

`nulltrace report FILE --format html -o report.html` converts a stored JSON
report later; the dashboard offers all five from each assessment.

The HTML and Markdown reports open with an executive summary (highest
severity, counts, what to fix first), then say **what was and was not
tested** (modules run, checks skipped and why) and show the result against
the OWASP Top 10 for LLM Applications 2025, before the per-finding evidence
and reproduction steps. The OWASP table is a coverage view, not a compliance
statement. Generated reports live under `reports/` by convention and are
**git-ignored** (they can contain target responses). See
[docs/SCHEMA.md](docs/SCHEMA.md).

## Running the tests

The test and quality tools live in the `dev` extra. Pass `--extra dev` on
each `uv run`, or activate the venv once (`uv sync --extra dev && source
.venv/bin/activate`) and then run the tools directly.

```bash
uv run --extra dev pytest -q            # full backend suite
uv run --extra dev ruff check .         # lint
uv run --extra dev mypy src tests       # strict type check
cd frontend && npx tsc --noEmit && npm run build   # frontend type-check + build
```

Current status: **607 backend tests passing**, Ruff clean, Mypy strict
clean across 88 source files, frontend type-check and production build
clean. The dashboard has no automated UI tests. All tests are deterministic and offline (mocked transports, patched
DNS, synthetic fixtures); none make live network calls.

## Docker

```bash
docker build -t nulltrace-ai .       # builds the dashboard inside the image
docker volume create nt-data
docker run -d --name nulltrace -p 127.0.0.1:8787:8787 \
  -e NULLTRACE_DB_PATH=/data/nulltrace.db -v nt-data:/data nulltrace-ai
```

Publish only to `127.0.0.1` (or behind an authenticating reverse proxy).
See [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `nulltrace: command not found` | Use `uv run nulltrace …`, or activate the venv (`source .venv/bin/activate`). |
| Dashboard shows a blank page / 404 at `/app` | Build the frontend first: `cd frontend && npm run build`. |
| `API key environment variable '…' is not set` | Export the variable named on the target before an API assessment. |
| Base URL rejected | Private/reserved IPs, credentials-in-URL, query/fragment and non-localhost HTTP are refused by design. |
| Dashboard returns 401 after creating a user | Setup mode has closed; log in (a session token is required). |
| `Assessment status: failed`, exit code 3 | No check could be executed. The reason is printed above it — usually an unset key variable or an unreachable endpoint. |
| `Cannot start: …encryption key…` | The database holds encrypted data and `NULLTRACE_ENCRYPTION_KEY` is missing or not the key it was encrypted with. See [docs/ENCRYPTION.md](docs/ENCRYPTION.md). |
| "Too many failed sign-in attempts" | Wait the time shown (at most 15 minutes), or have an administrator reset the password. Behind a reverse proxy, set `NULLTRACE_TRUSTED_PROXY_HOPS`. |
| Lost the authenticator and the recovery codes | Another administrator resets two-step sign-in under Access & secrets; otherwise create a new administrator on the server with `nulltrace user-add`. |
| In-container `user-add` seems to have no effect | Pass `--db /data/nulltrace.db` (or set `NULLTRACE_DB_PATH`) so it writes the DB the server reads. |

## Security considerations

- **No independent external security review has been done.** Bind to
  `127.0.0.1` unless you have read
  [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md); HTTPS must come from
  a proxy or platform in front.
- **Accounts:** scrypt password hashes, four roles, sign-in attempt limits,
  password rules, optional or required two-step sign-in, API request
  limits, a Content-Security-Policy and an audit log
  ([docs/ACCOUNT_SECURITY.md](docs/ACCOUNT_SECURITY.md)). The limits are
  kept in the memory of one server process.
- **API keys** are never returned by any endpoint or written to logs, and
  are redacted from evidence. A target names either an environment variable
  on the server (nothing is stored) or a secret in its workspace's vault
  (stored encrypted, bound to a host, never readable back).
- **Workspaces and encryption at rest (optional).** One installation can
  keep several customers or teams apart
  ([docs/WORKSPACES.md](docs/WORKSPACES.md)). With
  `NULLTRACE_ENCRYPTION_KEY` set, stored system prompts, reports and
  findings are encrypted with a key per workspace
  ([docs/ENCRYPTION.md](docs/ENCRYPTION.md)). This protects the database
  file, not a running server, and has had no independent review.
- **SSRF mitigation:** outbound requests use a DNS-validated,
  IP-and-origin-pinned, TLS-verifying transport that refuses redirects and
  private/reserved addresses. SSRF-proof behaviour is **not** claimed.
- **Authorization-first:** offline by default; network assessments require an
  explicitly authorized target and per-run consent, bounded by request
  budgets, timeouts and response-size limits. No destructive actions; all
  tool actions are simulated.

See [SECURITY.md](SECURITY.md), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)
and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Known limitations

Headlines: the probe corpus is v1.1 and finite, and only asks for inert
tokens and planted markers — it does **not** judge harmful-content
jailbreaks; disclosure checks need planted or declared markers (or a known
system prompt); commercial provider endpoints are covered by wire-format
tests and a local Ollama server, not by live runs against those providers;
the refusal-aware detector was tuned and measured on one small pilot set;
the tool/authorization/RAG modules reach real systems only when the target
exposes those capabilities; benchmarks are internal synthetic; and the web
platform runs as one process on SQLite, without single sign-on, with
in-memory limits, and without an independent review. Full list:
[docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) and
[docs/RELEASE_LEVELS.md](docs/RELEASE_LEVELS.md). Next priorities: live
verification against commercial providers; an independent labelled set for
the detector; real-system adapters for RAG/agent frameworks;
external-benchmark validation; single sign-on, durable limits and a
PostgreSQL backend for the web platform; and an independent external
security review.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and
the [Developer Guide](docs/DEVELOPER_GUIDE.md). All changes must pass Pytest,
Ruff and strict Mypy, and new checks need true-positive **and** true-negative
tests against the mock profiles.

## License

Released under the MIT License — see [LICENSE](LICENSE). Copyright is held by
the NullTrace AI contributors. (If you intend a different license or
copyright holder, update `LICENSE` before publishing.)
