# Web platform guide

The web platform is a FastAPI backend plus a React dashboard around the
same assessment engine the CLI uses. It is built for a single machine or a
trusted team; what a hosted installation needs on top is listed under
[Hosting it for other people](#hosting-it-for-other-people).

## Install & run

Backend (serves the API and, when built, the dashboard):

```bash
uv sync --extra dev          # or: pip install -e ".[dev]"
uv run nulltrace serve
```

Frontend (Node 20+):

```bash
cd frontend
npm install
npm run build                # output in frontend/dist, served by the backend
```

`nulltrace serve` reads a `.env` file in the directory it is started from
(variables already set in the shell win). With the Docker image the
dashboard is built inside the image; no Node is needed on the host.

Open http://127.0.0.1:8787 — the landing page is `/`, the dashboard is
`/app`, interactive API docs are `/api/docs`.

Frontend development with hot reload (proxies `/api` to port 8787):

```bash
npm run dev                  # http://localhost:5173
```

## Architecture

```text
React SPA (frontend/)  ──fetch──▶  FastAPI (nulltrace.web.api)
                                      │
                                      ▼
                        AssessmentService (nulltrace.web.service)
                          │  runs assessments via core.runner (no
                          │  duplicated business logic)
                          ▼
                        SQLite (nulltrace.web.db — targets,
                        assessments, findings; WAL mode)
```

- Mock assessments run synchronously (instant, offline).
- API-mode assessments run in a background thread under their request
  budget and a time limit; the UI polls the assessment until it leaves
  `running`, and a researcher can cancel it
  (`POST /api/assessments/{id}/cancel`).
- `POST /api/assessments/estimate` says how many requests a profile needs
  for a target, before anything is sent.
- Reports download as HTML (to read, print or save as PDF from the
  browser), Markdown, JSON, SARIF 2.1.0 and JUnit XML
  (`GET /api/assessments/{id}/report?format=`). Each starts with an
  executive summary, what to fix first, which modules were and were not
  tested, and a table against the OWASP Top 10 for LLM Applications 2025.
- The stored report JSON is the canonical artifact; human review patches
  both the findings table and the stored report, so downloads always
  reflect review state.
- The **AI CVE Catalogue** page (`/app/cves`, `GET /api/cves*`) serves a
  static NVD snapshot packaged with the backend
  (`nulltrace.intel.cve_catalogue`). It is read-only reference data,
  separate from the assessment pipeline and the database, and the backend
  makes no network request to serve it. See
  [AI_CVE_CATALOGUE.md](AI_CVE_CATALOGUE.md).

## Security posture

- **Local-only by default.** Bind to 127.0.0.1. Until the first user is
  created the dashboard is in setup mode and open to anyone who can reach
  it; `NULLTRACE_API_TOKEN` adds a shared-token header check
  (`X-API-Token`) for that window, including for creating the first user.
  The first account is always an administrator.
- **Accounts:** scrypt password hashes, 12-hour sessions sent in the
  `X-Session-Token` header (no cookie, so no cross-site request forgery
  surface), four roles, sign-in attempt limits, password rules, optional
  or required two-step sign-in, forced password change after a reset, and
  an audit log. See [ACCOUNT_SECURITY.md](ACCOUNT_SECURITY.md).
- **Limits:** API requests per session and address, a 1 MiB body limit,
  and a cap on assessments running at once per workspace and overall.
- **Browser protections:** a Content-Security-Policy that allows scripts
  and connections only from the server itself, no framing, no referrer,
  and `no-store` on API answers.
- **Audit log:** `GET /api/audit` returns the workspace's log;
  `?scope=platform` (platform administrators only) returns the
  installation's: workspaces created and deleted, and sign-in attempts for
  names that do not exist.
- **Workspaces:** assistants, assessments, findings, reports, users and
  the audit log belong to one workspace, and a user can reach only their
  own. A platform administrator creates workspaces and can work inside
  any of them. See [WORKSPACES.md](WORKSPACES.md) for how to test an
  assistant for a customer, and for what the separation does not do.
- **API keys:** a target names either a secret in its workspace's
  encrypted vault or an environment variable on the server. The key is
  used by the backend at assessment time, registered with the redaction
  engine, and never logged or returned by any endpoint. A vault secret is
  stored encrypted and bound to a host; an environment variable is not
  stored at all. See [ENCRYPTION.md](ENCRYPTION.md).
- **Encryption at rest (optional):** with `NULLTRACE_ENCRYPTION_KEY` set,
  system prompts, reports, findings and review notes are stored
  encrypted, with a key per workspace.
- **Network authorization is double-gated:** a target must be marked
  network-authorized at configuration time AND each run must set
  `allow_network`. Configuring a target never triggers a request.
- **CORS** allows only localhost Vite dev origins; the production build
  is served same-origin.
- **Downloads** are generated from database content; no user-supplied
  file paths are ever read. The SPA static file handler resolves paths
  and refuses anything outside the dist directory.
- **Input validation:** pydantic schemas bound every field; a target is
  turned into the same validated definition the CLI reads from a target
  file, so endpoints get the same checks (HTTPS except explicit
  localhost; private, reserved and link-local addresses rejected;
  validation is offline). A web request can never make the server read a
  local file (`system_prompt_file` is CLI-only).
- **Real-assistant targets:** OpenAI-compatible, Anthropic, Ollama and
  custom HTTP endpoints, with an optional system prompt, automatic
  instrumentation and declared markers (see
  [REAL_TARGETS.md](REAL_TARGETS.md)). The system prompt is stored in the
  database and is not returned by the targets listing.
- **Credential variables:** a target sends the value of the variable it
  names to the endpoint its creator chose. Variables starting with
  `NULLTRACE_` are always refused. Set
  `NULLTRACE_TARGET_ENV_ALLOWLIST` to restrict the names, and bind each
  name to the host it belongs to (`OPENAI_API_KEY@api.openai.com`) so an
  allowed key cannot be pointed at a server a user controls. Prefix an
  entry with a workspace slug (`acme-corp:ACME_KEY@api.acme.example`) to
  assign it to that workspace; a workspace other than Default can use
  only variables assigned to it. The policy is checked when a target is
  registered and again when an assessment starts.
- **Private networks:** targets on private addresses are refused unless
  the operator sets `NULLTRACE_ALLOW_PRIVATE_TARGETS=1` *and* the target
  opts in. Explicit localhost is allowed without it (local-first tool);
  cloud-metadata addresses are always refused.
- **Error disclosure:** assessment failures are stored redacted;
  stack traces are never returned to the client, and a rejected request is
  answered without repeating the rejected value.

## Hosting it for other people

Implemented: accounts and roles, workspaces, encryption at rest, the
limits and browser protections above. Still the operator's job, and not
done by the application:

- **TLS.** Terminate HTTPS at a reverse proxy or hosting platform.
- **`NULLTRACE_TRUSTED_PROXY_HOPS`** must match the number of proxies, or
  per-address limits treat all visitors as one.
- **One server process.** Limits and counters live in memory; SQLite is
  the only database.
- **The encryption key and backups** (`nulltrace backup`), kept apart from
  each other.
- **An independent security review.** None has been done; see
  [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and
  [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

Not implemented: single sign-on, self-service sign-up or password reset by
e-mail, billing, PostgreSQL.

## Environment variables

See `.env.example`. Summary: `NULLTRACE_DB_PATH`,
`NULLTRACE_FRONTEND_DIST`, `NULLTRACE_API_TOKEN`,
`NULLTRACE_ALLOW_PRIVATE_TARGETS`, `NULLTRACE_TARGET_ENV_ALLOWLIST`,
`NULLTRACE_ENCRYPTION_KEY`, `NULLTRACE_BOOTSTRAP_ADMIN_USERNAME` and
`NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD`, `NULLTRACE_REQUIRE_MFA`,
`NULLTRACE_RATE_LIMIT_PER_MINUTE`, `NULLTRACE_TRUSTED_PROXY_HOPS`,
`NULLTRACE_MAX_RUNNING`, `NULLTRACE_MAX_RUNNING_PER_WORKSPACE`,
`NULLTRACE_MAX_RUN_MINUTES`, plus whichever API-key variables your
targets name.
