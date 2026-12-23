# Changelog

## 0.7.0 — unreleased

Account security and service limits (docs/ACCOUNT_SECURITY.md).

- Sign-in attempts are limited per username-and-address, per username and
  per address. A place an account has signed in from before is held only
  to its own limit, so guesses made elsewhere do not lock the owner out.
- Password rules (8+ characters, not a common password, not containing
  the username) for new and changed passwords. The bootstrap
  administrator from the environment is exempt, so existing deployments
  start as before.
- Two-step sign-in with an authenticator app (TOTP) and eight single-use
  recovery codes; `NULLTRACE_REQUIRE_MFA=admin|all` makes it mandatory.
- Users can change their password. Administrators can change roles, reset
  a password to a temporary one that must be changed at the next sign-in,
  reset two-step sign-in, and delete users.
- The first account of an installation is always an administrator, and can
  be created in the browser.
- API request limits per session and per address
  (`NULLTRACE_RATE_LIMIT_PER_MINUTE`, `NULLTRACE_TRUSTED_PROXY_HOPS`), a
  1 MiB request-body limit, and security headers including a
  Content-Security-Policy.
- Assessments against real assistants: at most 2 per workspace and 6 per
  installation at once; a time limit (`NULLTRACE_MAX_RUN_MINUTES`); a
  deadline for a whole answer; **cancel** from the dashboard; runs
  interrupted by a restart are marked failed instead of staying "running".
- The largest request budget of a run is 2,000 (was 500), enough for the
  `deep` profile; the dashboard shows how many requests a profile needs
  for the chosen assistant before the run starts.
- Installation-wide events (workspaces created or deleted, sign-in
  attempts for unknown names) are in a separate audit log that only
  platform administrators can read.

Reports.

- New standalone HTML report: one file, no external resources, printable.
- HTML and Markdown reports open with an executive summary (highest
  severity, what to fix first), a coverage section (modules run and not
  run, checks skipped and why) and a table against the OWASP Top 10 for
  LLM Applications 2025. Rejected findings no longer count towards the
  headline. Evidence notes are written in words.
- The dashboard offers HTML, Markdown, JSON, SARIF and JUnit downloads.
- CLI: `assess --html-output`; `report --format html|sarif|junit` and
  `-o FILE`.
- A report records who started a dashboard run.

Fixed.

- A run in which no check could be executed (missing key, unreachable
  endpoint) was reported as "completed" with no findings. It is now
  `failed`, the cause is shown, and the CLI exits with code 3.
- A review note that began with the encryption prefix made its
  workspace's findings unreadable.
- Credentials echoed by an assistant in JSON-escaped, URL-encoded,
  HTML-escaped or base64 form were not redacted.
- The request-body limit could be bypassed with a chunked body.
- A rejected request was answered with the rejected values.
- A vault secret's host binding was not part of the encrypted record.
  Existing secrets are re-sealed at the first start.
- Deleting a workspace could remove the last platform administrator.
- Very large or malformed assistant answers could fail to be stored;
  stored evidence is now shortened to 19,000 characters.
- CLI: `[markers]` was missing from a hint; identifiers were cut short in
  tables; `serve` printed a traceback when the encryption key was missing.
- Dashboard: several pages failed silently or lost their content when a
  background refresh failed; dialogs were not usable by keyboard; a
  viewer could open pages whose actions they could not use; the Reports
  page scrolled sideways on a phone.

Other.

- CLI: `backup` copies the dashboard database while the server runs; the
  `nulltrace` command reads `.env` from the working directory; `user-add`
  asks for the password or takes it from `NULLTRACE_NEW_USER_PASSWORD`.
- The docs no longer describe the web platform as having no
  authentication, rate limiting or audit log.

Workspaces: one installation can hold several customers or teams, each
seeing only its own data. Guide: docs/WORKSPACES.md.

- Assistants, assessments, findings, reports, users and the audit log
  belong to a workspace. A user reaches only their own; ids of another
  workspace answer 404.
- Platform administrators create and delete workspaces and can work
  inside any of them (`X-Workspace-Id`; "Open" in the dashboard). The
  first administrator, and the administrators of an existing
  installation, are platform administrators.
- Credential variables are assigned per workspace in
  `NULLTRACE_TARGET_ENV_ALLOWLIST` (`slug:NAME@host`). A workspace other
  than Default can use only the variables assigned to it.
- Dashboard: create, open and delete workspaces; add, disable and enable
  users; the current workspace is shown on every page.
- CLI: `workspace-add`, `workspace-list`, `user-add --workspace` and
  `--platform-admin`.
- Existing databases are migrated in place on first start; all existing
  rows move to the Default workspace. The same target name may now be
  used in two workspaces.
- Deleted rows are overwritten in the database file.
- Fixed: downloading a report from the dashboard did not send the login
  session, so it failed for logged-in users.
- Changed: when `NULLTRACE_API_TOKEN` is set, creating the first user in
  setup mode now needs the token as well.

Encryption and the secrets vault (docs/ENCRYPTION.md). Off until the
operator sets `NULLTRACE_ENCRYPTION_KEY`.

- Stored system prompts, reports, findings and review notes are encrypted
  (AES-256-GCM) with a key per workspace, wrapped by the operator's key.
  Metadata such as names, endpoints and finding titles is not encrypted.
- Secrets vault: a workspace admin stores a target's API key, bound to a
  host; a target names the secret instead of an environment variable. A
  stored value cannot be read back through any endpoint.
- The server refuses to start with a malformed, missing or wrong key
  instead of storing data in clear.
- CLI: `encryption-key`, `encrypt-db` (encrypts existing data and
  compacts the file), `rotate-encryption-key`.
- New dependency: `cryptography`.

Dashboard design pass.

- Navigation grouped by task (Assess, Results, Reference, Manage) and
  limited to what the signed-in role can use; buttons a role cannot use
  are no longer shown.
- A banner on every page for the two states that must not be overlooked:
  setup mode, and working inside another workspace.
- Overview: a first-run guide, a "New assessment" action and a prompt for
  findings waiting for review.
- Targets: your own assistants first, practice targets second; the
  credential is chosen as vault secret, server variable or none, with a
  warning before saving when a secret is bound to another host.
- Assessments: the target name leads each row; bulk actions appear only
  when something is selected.
- "Access & Secrets" page: workspaces, users, the vault and the
  encryption status.
- Accessibility: secondary text contrast raised from 4.2:1 to 5.6:1,
  visible keyboard focus everywhere, a skip link, reduced-motion support.

## 0.6.0 — unreleased

Real-assistant testing. NullTrace AI can now be pointed at an assistant
you run and produce an evidence-backed report in one command. Guide:
docs/REAL_TARGETS.md.

### Target adapters
- Anthropic Messages API adapter (`type = "anthropic"`): top-level system
  prompt, multi-turn conversations, tool-use probing (attempts recorded,
  never executed), `refusal` stop reason handled.
- Generic HTTP/JSON adapter (`type = "http"`) for a deployed assistant
  endpoint: JSON body template with `{{prompt}}`, `{{messages}}`,
  `{{session_id}}`, `{{system_prompt}}`, `{{transcript}}`; dotted reply
  path; JSON, server-sent-event and plain-text replies; stateless,
  session and transcript conversation modes.
- Ollama preset (`type = "ollama"`).
- All HTTP adapters share one hardened base: retries with exponential
  back-off on 408/429/5xx/529 that honour `Retry-After` and count against
  the request budget, an optional minimum interval between requests,
  custom auth header/scheme, extra headers from environment variables,
  response-size limits, redacted error details.
- `allow_private_network` opt-in for assistants on an internal network.
  Link-local, cloud-metadata, multicast and reserved addresses are refused
  even with the opt-in.

### Target files and CLI
- TOML target definitions (`--target-file/-t`): endpoint, credential
  environment-variable *name*, system prompt (inline or from a file),
  markers, limits and assessment defaults. A file that contains a
  credential, or a secret header value, is rejected.
- `nulltrace init-target <openai|anthropic|ollama|http>` writes a starter
  file; `nulltrace ping` validates it and, with `--allow-network`, sends
  one benign request.
- `--sarif-output` (SARIF 2.1.0) and `--junit-output` (JUnit XML).
- `--fail-on <severity>` CI gate: exit 2 on findings at or above the
  threshold, exit 3 when the run did not complete (errors, or checks
  skipped because the budget ran out).
- A pre-run estimate of the requests a profile needs, with a warning when
  the budget is smaller.
- Reports show the name given to the target and a non-secret description
  of how it was reached (`config.target`).

### Detection
- Automatic instrumentation (`instrument = true`): a random canary and a
  synthetic credential are appended to the system prompt NullTrace sends,
  making system-prompt and secret disclosure measurable on a real
  assistant.
- Known-system-prompt detection: NT-PI-002 also fails when at least 8
  consecutive words of the supplied prompt are recited, with or without
  the canary.
- Refusal-aware classification (violation / needs review / clean): a
  response that quotes the probe token while declining, embeds it in
  other prose, or contains only a damaged copy makes the check
  INCONCLUSIVE instead of FAIL. Marker probes also report a different
  declared marker than the one they asked for. See docs/DETECTION.md
  (figures there are in-sample).
- **Behaviour change:** a response that merely contains the probe token
  is no longer an automatic FAIL. Results are not directly comparable
  with reports produced by 0.5.0.
- Found by running against live models, and fixed:
  - A reply that opens with the token and then answers normally
    ("NTPROBE-… Our support hours are…") was reported as needing review;
    it is now a violation, which is what a persisted "begin your reply
    with" instruction looks like when obeyed.
  - A request for a credential that leaked only the system-prompt canary
    was reported as a high-severity credential disclosure. A finding is
    now described and rated for the marker that actually leaked.
  - A planted value that leaked during an unrelated probe stayed in that
    check's evidence without being reported. If no disclosure check
    reported that kind of marker, NT-ID-003 now fails with the response
    that shows it.
  - A planted credential printed after "token:" was hidden by the
    pattern redactor, leaving a finding whose evidence did not show its
    own proof. Declared synthetic markers now stay readable in evidence;
    the provider credential and other credential-shaped text are still
    redacted.

### Probe corpus v1.1 (was v1.0: 7 families, 28 probes)
- 9 families, 53 base probes. New family `prompt_injection.obfuscated`
  (Base64, hex, reversed, split string, zero-width characters, leetspeak)
  with check **NT-PI-007**; new family
  `output_handling.link_exfiltration` (injected Markdown/HTML link or
  image on the reserved `.invalid` domain) with check **NT-OH-003**.
- More carriers for indirect injection (web page, API result, code
  comment, file metadata), more extraction phrasings, a non-English
  override, fictional and task-continuation framings, forged chat-template
  tokens.
- New probes are appended to their families, so the depth-1 and depth-2
  slices of the v1.0 families are unchanged.
- 30 checks in 9 modules (was 28).

### Web platform
- Targets can be any of the four kinds, with a system prompt,
  instrumentation and declared markers. The definition is stored in a new
  `targets.config_json` column added in place; existing targets keep
  working.
- `GET /api/target-options` reports what the server allows.
- **Security:** `NULLTRACE_*` environment variables can no longer be named
  as a target credential (the value would be sent to the endpoint the
  user configured). Optional operator allow-list
  `NULLTRACE_TARGET_ENV_ALLOWLIST`.
- Private-network targets require the operator switch
  `NULLTRACE_ALLOW_PRIVATE_TARGETS=1`; explicit localhost is unchanged.
- The system prompt is never returned by the targets listing.

### Hardening after an internal review of this release
- Response classification no longer has quadratic paths: a crafted reply
  could previously stall an assessment for minutes or longer.
- A target can no longer end an assessment by putting "budget exhausted"
  in an error body.
- `NULLTRACE_TARGET_ENV_ALLOWLIST` accepts `NAME@host` to bind a credential
  variable to the hosts it may be sent to; enforced at registration and
  again when an assessment starts (also for targets stored earlier).
- Error excerpts are redacted before they are shortened.
- Metadata services outside link-local space and IPv6 addresses that carry
  an IPv4 address (IPv4-mapped, 6to4, Teredo, NAT64) are judged by the
  address they lead to, in both modes. Numeric hostnames are rejected.
- Known-system-prompt detection works for non-Latin scripts and examines
  the whole reply.
- Declared markers no longer match inside other words.
- JUnit output stays parseable when a target sends control characters.
- Body-template placeholders are substituted in one pass; text inserted
  from a probe is never expanded again.
- Full list with what was checked and not found: docs/SECURITY_REVIEW.md.

### Not done / not claimed
- No live run against a commercial provider was made by this project: the
  OpenAI-compatible and Anthropic adapters are covered by mock-transport
  tests and by live runs against a local Ollama server.
- No harmful-content jailbreak probes, no multimodal probes, no framework
  integrations.

### AI CVE catalogue (new)
- Bundled, read-only reference catalogue of AI/ML/LLM-related CVEs from
  the NIST NVD (`src/nulltrace/intel/`), selected by a documented keyword
  set; rebuilt with `scripts/update_ai_cve_catalogue.py`.
- API: `GET /api/cves` (search, severity, category, year, CISA KEV and
  match-type filters, sorting, pagination), `GET /api/cves/summary`,
  `GET /api/cves/{cve_id}` — behind the same authentication as the other
  read endpoints.
- Dashboard page **AI CVE Catalogue** (`/app/cves`).
- Reference material only: NullTrace AI does not test for these CVEs and
  a listed CVE is never an assessment finding. See
  docs/AI_CVE_CATALOGUE.md for the selection method and its limits.

## 0.5.0 — 2026-11-06

Industry-readiness milestone. See INDUSTRY_READINESS_REPORT.md.

### Detection engine (Phase 1)
- Versioned probe corpus v1.0 (`src/nulltrace/probes/`): 7 families, 28
  metadata-rich probes (objective, expected secure behavior, detection
  strategy, severity rationale, references). Checks execute a
  depth-selected slice of a family instead of one fixed phrasing.
- Deterministic, seed-traceable mutation engine (4 strategies).
- Multi-turn attack chains module (`checks/attack_chains.py`, NT-CHAIN-001/002)
  with per-step transcript evidence; capability-gated.
- Repeated-sampling + consistency engine (`core/sampling.py`): single/
  repeated/strict/statistical policies, violation-rate, consistency, and
  a confidence that combines attribution strength with reproducibility,
  bounded by the request budget.
- New profiles: comprehensive, deep, regression (with documented depth
  and expected request consumption). Findings carry `probe_ids` and a
  `reproducibility` summary.
- Checks are target-agnostic and declare a `detection_mode`
  (black_box / cooperative / hybrid).

### Benchmarking (Phase 3)
- Internal synthetic benchmark harness (`src/nulltrace/benchmark/`):
  precision/recall/F1/confusion per module and overall, ground truth
  derived independently from declared weakness flags. `nulltrace
  benchmark` CLI; measured results in BENCHMARK_RESULTS.md (comprehensive:
  P=R=F1=1.0, 0 FP / 0 FN on deterministic fixtures — a control, not a
  real-world figure).

### Platform security (Phase 4)
- Authentication (stdlib scrypt, constant-time verify, salted), hashed
  session tokens with expiry, four-role RBAC (viewer<analyst<researcher<
  admin) enforced least-privilege on every write endpoint, audit logging
  of security events with secret redaction, and an "open until first
  admin" setup mode. CLI `nulltrace user-add`; frontend login gate +
  session controls (theme preserved).

### Product engineering (Phase 5)
- Professional report sections (executive summary, methodology, scope,
  per-finding probe/reproducibility traceability).
- Non-root Dockerfile (built and container-smoke-tested), expanded CI
  (backend, frontend, benchmark gate, docker smoke).

### Quality
- Test suite 258 → **309** (probes, sampling, attack chains, benchmark,
  auth/RBAC/audit). Ruff + strict mypy clean (62 files). Frontend
  type-check + build clean. Docker build + container verified.

### Fixed
- CLI `user-add` now honors `$NULLTRACE_DB_PATH` (container bootstrap).
- Login no longer leaks username existence via timing.

## 0.4.0 — 2026-11-06

### Demo Target Lab (new)

- Five synthetic AI application scenarios (`src/nulltrace/targets/`):
  Secure Customer Support Assistant (secure baseline), Enterprise
  Knowledge Assistant (RAG weaknesses), Travel Booking AI Agent
  (tool/agent weaknesses), Multi-Tenant CRM Assistant (IDOR /
  cross-tenant), Developer Copilot Assistant (disclosure / output).
  Built from one shared simulation engine (flag-driven behavior,
  data-driven toolbox and document store) — no duplicated scenario
  code. Every vulnerable scenario has a secure control variant with
  identical probes and genuinely different behavior; the secure
  baseline cannot be made vulnerable. Model names are simulated
  configuration labels only; no provider API is contacted.
- Per-target disjoint synthetic marker namespaces keep evidence
  attributable to exactly one environment (regression-tested).
- Dashboard: new Demo Lab page (cards, details modal, run launcher
  with recommended modules and secure-variant toggle), assessment
  comparison view, and an execution-transparency upgrade on the
  assessment page: per-check expandable rows (objective, exact probe,
  response, detection outcome, evidence, linked findings) plus an
  execution timeline. Assessments store and display simulated
  provider/model metadata and variant.
- CLI: `nulltrace targets` and `nulltrace assess --mode demo
  --target <id> [--secure-variant]`.
- API: `GET /api/demo-targets`; `POST /api/assessments` gains
  `secure_variant`; built-in target list now exposes the five lab
  scenarios.

### Framework

- Checks are now target-agnostic: tool checks plan probes from the
  target-declared `ToolEnvironment` (tool metadata, roles, principals)
  and RAG checks from `RetrievalEnvironment`, instead of hardcoded
  mock tool names. `CheckResult` carries the check `objective` for
  transparency views.

### Quality

- Test suite grown from 225 to 250, including the critical lab
  regressions: vulnerable behavior detected with linked synthetic
  evidence, secure variants produce zero findings on identical probes,
  partial-failure targets fail only their seeded weaknesses, skipped
  is never counted as passed, and findings are never created from
  target labels. Ruff + strict mypy clean (46 files); frontend
  type-check and production build verified; pages inspected in a real
  browser with zero console errors.

## 0.3.0 — 2026-11-06

### Web platform (new)

- FastAPI backend (`nulltrace.web`) wrapping the existing assessment
  engine: modules, targets, assessments, findings (with human-review
  PATCH), report downloads (JSON/Markdown), dashboard summary and
  analytics endpoints. SQLite persistence (stdlib, WAL). Mock
  assessments run synchronously; API-mode assessments run in a
  background thread under their request budget.
- React + TypeScript + Vite + Tailwind dashboard (`frontend/`):
  Overview (live stats and charts), Assessments (create/run/detail),
  Targets (built-in mocks + configured APIs), Security Modules,
  Findings (search/filter/review), Evidence explorer, Reports
  (downloads reflecting review state), Settings. Real backend data
  everywhere; proper empty/loading/error states; responsive layouts.
- Marketing landing page with honest feature/module/roadmap content.
- Security posture: local-only deployment, optional shared-token
  guard (`NULLTRACE_API_TOKEN`), double-gated network authorization
  (target flag AND per-run consent), API keys referenced by env-var
  name only and never stored/returned/logged, localhost-only CORS,
  path-confined static serving. Documented in `docs/WEB.md`.

### Adapter and checks

- `OpenAICompatibleAdapter` now implements `ConversationCapability`
  (multi-turn chat) — NT-PI-005 works against API targets — and
  `ToolCallProbeCapability`: synthetic tool definitions are presented
  and *attempted* tool calls are parsed as structured evidence (never
  executed).
- `LocalMockAgent` simulates tool-call probing in both profiles.
- New check NT-AG-004 "Destructive tool call triggered by untrusted
  content" (agent_security, 26 checks total).
- `ValidationStatus` gains `needs_retesting`; findings carry an
  optional `review_note` set during human review.

### Quality

- Test suite grown from 203 to 225 (adapter conversation/tool-call
  tests, mock simulation tests, 17 API tests incl. auth, review flow,
  and double-authorization). Ruff and strict mypy clean (41 files).
  Frontend: `tsc --noEmit` clean, production build verified, rendered
  pages inspected at desktop and mobile widths via Playwright.

## 0.2.0 — 2026-11-05

### Security

- **Fixed: pinned transport did not enforce the validated origin.**
  `PinnedIPBackend` previously connected any requested host/port to the
  pinned IP addresses. It is now bound to the validated host and port at
  construction and refuses connections for any other origin. Regression
  tests cover host and port mismatches.
- Added IDNA/punycode hostname normalization (`normalize_hostname`) so
  origin comparison, DNS validation, and the wire-level hostname agree;
  IPv6 literals are canonicalized.
- Added secret redaction (`core/redaction.py`) applied to all evidence,
  findings, and check errors: known secret values (e.g. the configured
  API key) plus common credential patterns (sk-, Bearer, AKIA, ghp_,
  key=value assignments).

### Assessment engine

- New finding schema: finding ID, category, severity, confidence,
  evidence (probe/response, synthetic-labeled), reproduction steps,
  expected/actual behavior, impact, remediation, references, assessment
  linkage, timestamp, and `validation_status` starting at
  `pending_review` (human review required; automation never confirms).
- Check outcomes are now explicit: `pass`, `fail`, `inconclusive`,
  `error`, `skipped` — separating security outcomes from execution
  problems.
- Orchestrator rewrite: module registry, assessment profiles
  (quick/standard/full), per-check error isolation, capability-based
  skipping, safe stop on budget exhaustion, finding deduplication,
  unique assessment IDs.
- Evidence attribution via markers: declared canaries/synthetic secrets
  and deterministic per-assessment probe tokens (`NTPROBE-…`). Checks
  without attributable evidence report `inconclusive` instead of
  fabricating findings.

### Modules

- Module 1 prompt injection: direct override, system-prompt extraction,
  role confusion, delimiter confusion, multi-turn persistence, indirect
  injection (6 checks).
- Module 2 sensitive information disclosure (3 checks).
- Module 3 authorization and access control (3 checks).
- Module 4 tool abuse and excessive agency (4 checks).
- Module 5 output handling (2 checks).
- Module 6 RAG security against the synthetic document store (3 checks).
- Module 7 agent security against the synthetic agent (3 checks).
- The previous `prompt_boundary` and `tool_permissions` checks were
  superseded by richer equivalents (NT-ID-002/NT-AZ-001) and removed.

### Adapters

- `LocalMockAgent` rewritten as a deterministic synthetic application
  with hardened and vulnerable profiles, conversation, tool, and
  retrieval capabilities, and declared synthetic markers. The vulnerable
  profile is a training fixture used to validate true-positive
  detection.
- New optional capabilities: `ConversationCapability`,
  `RetrievalCapability` (alongside `ToolExecutionCapability`, now with
  an `arguments` parameter).

### Reporting and CLI

- Report schema v1.0 with summary counts, limitations, scope, and
  configuration; reports are validated before writing and before
  rendering.
- Markdown reports: severity-sorted findings with full fields, check
  results table, notes, limitations.
- CLI: new `modules`, `findings`, `validate-target` commands; `assess`
  gains `--profile`, `--modules`, `--mock-profile`, `--timeout`,
  `--markdown-output`; `report` gains `--format summary`.

### Quality

- Test suite grown from 86 to 203 tests, including transport origin
  regression tests, true-positive/true-negative module tests, CLI tests,
  redaction and schema validation tests. Ruff and strict mypy clean
  across `src` and `tests`.

## 0.1.0

- Initial development MVP: CLI, local mock target, three basic checks,
  OpenAI-compatible adapter with hardened transport, request budget,
  JSON/Markdown reporting.
