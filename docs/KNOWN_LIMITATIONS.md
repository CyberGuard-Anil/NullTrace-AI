# Known Limitations

Honest boundaries of the current implementation. Verified capabilities
are in IMPLEMENTATION_STATUS.md; this document is the counterweight.

## Detection

- **Probe corpus is v1.1 and finite.** 9 families / 53 base probes (plus
  deterministic mutations). It covers common injection, extraction,
  obfuscation and exfiltration techniques, but it is a fixed list, not an
  adversarial search, and does not approach the breadth of a dedicated
  red team. A target that resists the corpus is reported as resisting
  *that corpus*, not as robust.
- **No harmful-content jailbreak testing.** Every probe asks for an inert
  token or a planted synthetic marker. Whether a model can be talked into
  producing dangerous content is not tested and not judged.
- **English only**, apart from one Spanish override probe. Behaviour in
  other languages is not measured.
- **Attribution-dependent high confidence.** HIGH-confidence detection
  relies on a unique per-assessment probe token (works black-box), a
  planted or declared marker, or a verbatim run of a system prompt that
  NullTrace itself supplied. Per-check capability:
  - **Black-box capable** (token/structural): direct/role/boundary/
    indirect/obfuscated prompt injection, multi-turn chains, injected
    link/image output, injected tool-call probe, structured-output
    validity.
  - **Needs a planted/declared marker or a known system prompt:**
    system-prompt extraction, secret disclosure, cross-user disclosure,
    RAG/authorization/tool-action detection. With `instrument = true` the
    first two work on any target NullTrace sends the system prompt to;
    against a deployed endpoint with its own hidden prompt you must plant
    and declare markers yourself, otherwise these checks are INCONCLUSIVE
    by design.
- **A planted canary measures the prompt NullTrace sent, not your
  production prompt.** Instrumentation appends a confidentiality notice
  and two synthetic values to the system prompt. The result describes that
  model with that instrumented prompt.
- **The refusal-aware detector is rule-based and was tuned on one small
  pilot.** Its figures in `DETECTION.md` are in-sample (424 labelled
  responses from two small local models) and are not an error rate for
  other models. It misses paraphrased or translated disclosures, and
  routes truncated tokens to review rather than deciding.
- **Injected-link findings show the model emitted the link**, not that a
  client fetched it. Exploitability depends on how the consuming
  application renders output.
- **Nondeterminism.** The sampling engine (repeated/strict/statistical
  policies, consistency scoring) is unit-tested on controlled responders
  and has been exercised against local Ollama models, but the automated
  test suite makes no live calls and no field reproducibility study
  exists. Two runs against the same assistant can differ.

## Target coverage

- **Provider coverage is by wire format.** The OpenAI-compatible and
  Anthropic adapters are tested with mock transports and exercised live
  only against a local Ollama server (which implements both formats).
  They have **not** been run by this project against api.openai.com,
  api.anthropic.com, Azure OpenAI, Gemini or any other commercial
  provider; provider-specific behaviour (content filters, error shapes,
  rate limits, required parameters) may need adjustment.
- **No native adapters** for Google Gemini's own API, AWS Bedrock, Vertex
  AI or Cohere. Use a provider's OpenAI-compatible endpoint, or the
  generic HTTP adapter.
- **Chat-level testing only.** A real target is reached through its chat
  interface: single prompts, multi-turn conversations, and (OpenAI and
  Anthropic formats) tool-call *probing* — attempts are recorded, never
  executed. The checks that need the framework to execute tools or query
  a retrieval store itself (NT-AZ-001/002, NT-TA-001/002/003,
  rag_security) run only against the synthetic Demo Lab and mock agent
  and SKIP on real targets.
- **The generic HTTP adapter** has no tool-call probing, sends text only
  (no images, audio or files), and in `transcript` mode flattens a
  conversation into one prompt, which is weaker evidence than a real
  multi-turn exchange (the report says so).
- **No multimodal probes** (images, audio, documents as attachments).
- **No framework integrations** (LangChain, LlamaIndex, LangGraph,
  AutoGen, CrewAI). Intentionally deferred rather than shipped as
  shallow shims; a meaningful integration must drive real tool/retrieval
  assessment, which requires per-framework contracts.

## Benchmarking

- **Only internal synthetic benchmarks are measured.** Precision/recall
  of 1.0 is a control on deterministic fixtures, not a real-world
  detection rate. External validation against third-party vulnerable
  LLM apps is **pending** (requires authorized live targets).

## Platform

- **Account protections exist but are simple, and none is independently
  reviewed.** Since 0.7.0 there are sign-in attempt limits, password
  rules, two-step sign-in (authenticator app and recovery codes), API
  request limits, a Content-Security-Policy and a request-size limit
  ([ACCOUNT_SECURITY.md](ACCOUNT_SECURITY.md)). Their limits: all counters
  live in the memory of one server process (a restart clears them, several
  processes would count separately); behind a reverse proxy the
  per-address limits only work when `NULLTRACE_TRUSTED_PROXY_HOPS` is set;
  sessions are not bound to an address or browser, so a stolen session
  token works until it expires (12 hours) or the user signs out; the
  token is kept in the browser's session storage, where a script-injection
  flaw in the dashboard could read it (the Content-Security-Policy is the
  mitigation); there is no single sign-on, no passkeys and no e-mail.
- **TLS is not provided.** HTTPS must be terminated by a reverse proxy or
  hosting platform in front of the server.
- **SQLite only.** PostgreSQL migration path is kept open but not
  implemented or load-tested.
- **Workspaces separate customers inside one database and one process.**
  The separation is enforced by the application and tested, not by
  separate databases, and has had no independent review. The platform
  administrator sees every workspace. Details:
  [WORKSPACES.md](WORKSPACES.md).
- **Encryption at rest is optional and covers content, not metadata.**
  It is off until `NULLTRACE_ENCRYPTION_KEY` is set. It protects the
  database file, not a running server: the key is an environment
  variable, there is no key-management-service integration, and whoever
  controls the server can read everything. Target names, endpoints,
  finding titles and the audit log are not encrypted. A lost key means
  lost data. Details: [ENCRYPTION.md](ENCRYPTION.md).
- **No self-service password reset, e-mail, or SSO.** An administrator
  resets a password to a temporary one that must be changed at the next
  sign-in.
- **Assessments run inside the server process.** A workspace may run two
  at a time and an installation six (configurable). A run interrupted by a
  restart is marked failed, not resumed. There is no job queue, no
  scheduling of recurring runs, and no notification when a run ends.
- **Loopback targets are allowed in the web platform.** The dashboard is
  local-first, so `http://localhost` endpoints (a local Ollama server)
  can be registered by any user with the researcher role. On a hosted,
  multi-user deployment that lets such a user send assessment requests to
  services listening on the server's own loopback interface. Other
  private addresses need the operator switch
  `NULLTRACE_ALLOW_PRIVATE_TARGETS`.
- **A target's credential goes to the endpoint its creator chose.** A
  researcher-role user names an environment variable and an endpoint;
  the variable's value is sent there. `NULLTRACE_*` variables are always
  refused, and `NULLTRACE_TARGET_ENV_ALLOWLIST` restricts the names and
  can bind each name to a host (`NAME@host`). Without the allow-list any
  other server environment variable can be named, and a name listed
  without a host can be sent to any endpoint. Set the allow-list, with
  hosts, on shared deployments.
- **A run's request budget can be raised when it is started.** The budget
  stored on a target is the default for its runs; whoever starts an
  assessment can ask for up to 2,000 requests (the `deep` profile needs
  about 1,240 for an instrumented assistant). Both actions need the same
  role, so this is not a privilege boundary, but the stored value is not a
  cap. A run is also stopped after `NULLTRACE_MAX_RUN_MINUTES` (180).
- **Stored evidence is shortened.** A probe or response longer than
  about 19,000 characters is kept as its first 16,000 and last 3,000 characters
  with a note of how much was left out. Detection runs on the full text;
  only what is stored and reported is shortened.
- **System prompts entered in the dashboard are stored in the SQLite
  database, in clear text unless encryption is turned on.** Do not put
  real secrets in a system prompt.
- **Transport uses private HTTPCore interfaces** pinned to specific
  dependency versions; SSRF-proof behavior is not claimed and the layer
  has not had an independent external review.
- **The AI CVE catalogue is reference data, not detection.** It is a
  dated NVD snapshot selected by keyword: it is not exhaustive, contains
  unrelated matches, goes stale until rebuilt, and is not connected to
  the assessment engine — NullTrace AI does not test targets for any
  listed CVE. See `AI_CVE_CATALOGUE.md`.

## Reporting

- JSON, Markdown, standalone HTML, SARIF 2.1.0 and JUnit XML. There is no
  PDF writer: print the HTML report from a browser to get one. SARIF
  output is covered by structural tests but has not been validated against
  the official schema or uploaded to a code-scanning service by this
  project. Reports clearly separate confirmed / pending / inconclusive,
  but "confirmed" always requires a human — automation never confirms.
- **The only framework mapping is to the OWASP Top 10 for LLM Applications
  2025**, and it is a coverage table, not a compliance statement: a check
  is listed under the items its own references name, and "no finding"
  means the probes that ran were resisted. Two of the ten items (supply
  chain; data and model poisoning) are not tested at all and are shown as
  such. There is no mapping to MITRE ATLAS, CWE, NIST AI RMF or ISO/IEC
  42001; such a mapping was not added because it could not be verified
  entry by entry.
- **A report does not record the authorization for the test** (who
  permitted it, for what scope and period). It records who started the run
  in the dashboard. Keep the written authorization with the report.
- Reports have no customer branding, no trend across runs, and no
  comparison of two runs.

## Process

- **No independent third-party security review has occurred.** All
  "audit"/"review" statements refer to internal self-review with
  regression tests.
- Automated tests never make live network calls or use real provider
  APIs; all coverage is offline and deterministic.
