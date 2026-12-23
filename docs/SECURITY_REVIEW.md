# Security Review — internal, external pending

This document records an **internal** security review performed during
development and a reviewer-ready list of unresolved concerns. **No
independent third-party review has occurred.** Any statement of
"reviewed" in release materials refers only to this internal pass.

## Transport layer (`adapters/secure_transport.py`)

Reviewed internally; 42 regression tests in `tests/test_secure_transport.py`.

Controls verified by tests:
- Single DNS resolution; rejection of empty/invalid/mixed/non-global
  answers; loopback only for explicit localhost HTTP.
- Connection pinned to validated IPs **and** the validated host:port
  origin (`PinnedIPBackend` refuses other origins — regression tests
  `test_pinned_backend_refuses_unexpected_host/port`).
- IDNA hostname normalization; IPv4/IPv6 literal handling.
- TLS verification on; SNI/hostname uses the original hostname, not the
  pinned IP; redirects refused; proxies/retries/keepalive disabled.

**Unresolved / reviewer attention required:**
1. The transport imports **private HTTPCore interfaces**
   (`httpcore._backends`, `_pool`). This is pinned to httpx 0.28.x /
   httpcore 1.0.x. A dependency upgrade could silently break the pin —
   CI must re-run the transport suite on any bump. A maintainable
   alternative (a supported custom-resolver API, or a vetted SSRF-guard
   library) should be evaluated. **We do not claim SSRF-proof behavior.**
2. DNS is resolved once in-process; a resolver returning different
   answers between the validation call and OS connect is mitigated by IP
   pinning, but the OS resolver cache / TOCTOU at the socket layer has
   not been independently audited.
3. No IPv6 scoped-address / NAT64 edge-case fuzzing has been done.

## Web platform (`web/`)

Internal review; 38 tests across `test_web_api.py` + `test_auth.py`.

Controls:
- scrypt password hashing, constant-time verify, salted; session tokens
  stored only as SHA-256 hashes with expiry; logout invalidates.
- RBAC least-privilege gates on every write endpoint; setup mode closes
  on first user.
- Audit log on security events; audit details pass through redaction.
- Pydantic validation on all inputs; parameterized SQL throughout;
  strict base-URL validation (SSRF guard) shared with the CLI.
- API keys handled only as env-var names; never stored/returned/logged.
- SPA static handler resolves paths and refuses traversal outside dist.

**Unresolved / reviewer attention required:**
1. **No rate limiting** on login or the API — brute-force and
   resource-exhaustion are possible. A reverse proxy or app-level
   limiter is required before any non-local exposure.
2. **No CSRF protection**: the design avoids ambient cookies (session is
   a header token), which sidesteps classic CSRF, but a browser client
   storing the token in sessionStorage is exposed to XSS token theft.
   A strict CSP and/or httpOnly-cookie + CSRF-token scheme should be
   reviewed.
3. Sessions are not bound to client IP/user-agent; a stolen token is
   usable until expiry (12h). Consider shorter TTL + refresh.
4. No account lockout or MFA.
5. SQLite is single-node; concurrent writers rely on WAL + short
   transactions. Multi-user production load has not been stress-tested.
6. CORS allows localhost dev origins only; a production origin allowlist
   must be set explicitly.

### Workspaces (added after 0.6.0)

Internal review only; 15 tests in `test_workspaces.py`, each through the
HTTP API as real logged-in users of two customer workspaces.

Controls:
- every target, assessment, finding, user and audit entry carries a
  workspace id; every database method that reads or writes them takes the
  workspace as its first argument, so a query cannot be written without it;
- the workspace comes from the session's user, never from the request,
  except for a platform administrator's `X-Workspace-Id` header;
- objects of another workspace answer 404; workspace admins cannot create
  users elsewhere, create platform administrators, or disable users
  outside their workspace;
- credential variables are assigned per workspace and re-checked at run
  time; a workspace is told only its own variable names;
- deleting a workspace needs its name, is refused while one of its
  assessments runs, removes all its rows in one transaction and
  overwrites them (`secure_delete`, WAL truncated).

**Unresolved / reviewer attention required:**
1. Separation is application-level in one SQLite file and one process; a
   single missed filter would cross workspaces. No independent review.
2. No encryption at rest: system prompts, evidence and reports are clear
   text in the database file.
3. Customer API keys are operator-set environment variables in the
   server process; there is no per-workspace encrypted key store.
4. Usernames are unique installation-wide, so a workspace admin can learn
   that a name exists in another workspace.
5. A researcher in a customer workspace can still register loopback
   targets on the server; give customers viewer/analyst roles.
6. The background thread that runs an assessment is not limited per
   workspace; one workspace can occupy the server.

### Encryption at rest and the secrets vault (added after 0.6.0)

Internal review only; 16 tests in `test_encryption.py`, including an
end-to-end run in which a vault secret authenticates to a mocked endpoint
and is then searched for in every response and in the database file.

Controls:
- AES-256-GCM (`cryptography`), fresh 96-bit random nonce per value,
  associated data naming the record and workspace;
- envelope keys: a random data key per workspace, wrapped by the
  operator's master key; rotation re-wraps keys in one transaction;
- fail closed: a malformed key, a missing key for an encrypted database,
  or a wrong key stops the server at start-up;
- vault values are write-only over the API, host-bound (checked at
  registration and at every run), workspace-scoped, never read from the
  environment, rejected when they contain control characters, and never
  echoed in an error response;
- a vault-backed target gets exactly its one credential; the adapter does
  not consult the environment for it.

**Unresolved / reviewer attention required:**
1. No independent cryptographic review.
2. The master key is an environment variable in the server process; no
   KMS or HSM, no memory protection. Compromise of the host is compromise
   of the data.
3. Random nonces with one long-lived data key per workspace: safe far
   beyond the volumes SQLite will hold, but there is no automatic data-key
   rotation.
4. Metadata (names, endpoints, titles, audit log, error text) is not
   encrypted, and the number and size of stored values is visible.
5. Decrypted values live in process memory and in HTTP responses; TLS is
   the deployment's responsibility.
6. `encrypt-db` and key rotation are meant to run with the server
   stopped; running them against a busy server is not tested.

## Real-target adapters and target files (added in 0.6.0)

Reviewed internally only. Tests: `tests/test_http_base.py`,
`tests/test_anthropic_adapter.py`, `tests/test_http_json_adapter.py`,
`tests/test_target_config.py`, and the real-target cases in
`tests/test_web_api.py` and `tests/test_cli.py`.

Controls verified by tests:
- All three HTTP adapters send through the pinned transport; none uses a
  provider SDK.
- `allow_private_network` admits private and loopback addresses but
  link-local/cloud-metadata (`169.254.0.0/16`, `fe80::/10`), multicast,
  unspecified and reserved addresses are refused in every mode, including
  IPv4-mapped IPv6 forms.
- Retries are new requests through the same pinned transport and each is
  charged to the request budget; `Retry-After` is honoured up to a cap.
- A target file containing a credential-looking key or a secret header
  value is rejected; credential fields must be environment-variable names.
- The dashboard builds the target definition from typed fields, so a web
  request cannot name a local file (`system_prompt_file`).
- `NULLTRACE_*` environment variables cannot be named as a target
  credential; an operator allow-list can restrict names further.
- Provider credentials do not appear in JSON, Markdown, SARIF or JUnit
  output, in error messages, or in `config.target`.

**Second internal pass (2026-12-20).** A separate automated review of the
uncommitted 0.6.0 code, working offline with mocked transports, reproduced
the defects below. Each was fixed and has a regression test. This was an
AI-assisted internal review, not an independent human or third-party one.

| Defect | Fix |
| --- | --- |
| Four quadratic paths in response classification: a crafted 200 KB reply took from 20 s to effectively forever, stalling the run | all scans are linear or bounded; hostile inputs classify in under 0.2 s (`tests/test_detection.py`) |
| A target could stop the whole assessment by returning an error body containing "budget exhausted" | budget exhaustion is recognised by exception type only |
| An allow-listed credential could be sent to any host a user registered | `NAME@host` binding in the allow-list, enforced at registration and at run time |
| An error excerpt was shortened before redaction, so a credential straddling the cut leaked a prefix | redacted first, then shortened |
| Known-system-prompt detection ignored non-Latin scripts and anything after 4000 words | Unicode tokenisation; the whole reply is examined |
| Private-network mode accepted metadata services outside link-local space and IPv6 wrappers of 169.254.169.254; default mode accepted NAT64 forms of private addresses | explicit platform addresses and embedded-IPv4 handling (IPv4-mapped, 6to4, Teredo, NAT64) in both modes |
| Control characters from a target made the JUnit file unparseable | removed from error excerpts and from JUnit output |
| Body-template placeholders inside a probe were expanded again, copying planted markers into the user turn | single-pass substitution |
| Multi-word markers matched across unrelated words ("Ann Lee" in "Joann Leeds") | matches must not be glued to letters or digits |
| Link detection missed a token whose case had changed | case-insensitive |
| A failed session replay could be mistaken for a live session | session bookkeeping updated as turns are accepted |
| Numeric hostnames ("0177.0.0.1") were accepted at registration and failed later | rejected at registration |

The same pass looked for, and did not find: header or CRLF injection,
local file reads from the dashboard, a credential or stored system prompt
in any API response, report or audit entry, element injection in JUnit or
SARIF, or a way around redirect refusal and DNS pinning.

**Unresolved / reviewer attention required:**
1. **Credential direction.** Without `NULLTRACE_TARGET_ENV_ALLOWLIST`, a
   researcher-role user can name any non-`NULLTRACE_*` server environment
   variable and have its value sent as a bearer token to an endpoint they
   chose. This predates 0.6.0 for OpenAI-compatible targets. On a shared
   deployment the allow-list must be set **with host bindings**
   (`NAME@host`); a name listed without a host can still be sent to any
   registered endpoint.
2. **Loopback from the dashboard.** Explicit-localhost targets are
   accepted without the private-network switch, so on a hosted deployment
   a researcher can direct assessment requests at services on the server's
   loopback interface. Consider an operator switch to disable loopback
   targets on hosted instances.
3. **Body templates are user-controlled JSON** sent to a user-chosen
   endpoint. The destination is constrained by the transport rules above;
   the content is not.
4. **Stored system prompts** are kept in clear text in SQLite and are
   visible to anyone who can read the database file.
5. **Response parsing** of SSE and arbitrary JSON paths is size-limited
   but has had no fuzzing.
6. **A run's request budget can exceed the value stored on its target**
   (up to 500), because the stored value is a default and not a cap. The
   same role sets both.
7. **Static headers in a target file can replace `Host`.** The TCP
   connection stays on the pinned address, so this changes only what the
   chosen server sees.
8. **NAT64 addresses that carry a public IPv4 address are accepted**, as
   that public address would be.

## Secret handling

- Redaction (`core/redaction.py`) covers common credential shapes and
  known values; it is pattern-based and **cannot catch every secret
  shape**. Evidence should be reviewed before sharing reports.

## Dependencies

- **Python:** runtime deps are pinned ranges; `uv.lock` present. No
  automated dependency-vulnerability scan (e.g. `pip-audit`) is wired into
  CI yet — recommended before a professional release.
- **Frontend (`npm audit`, as of this review):** 4 advisories (3 moderate,
  1 high). Assessment:
  - **`vite` (high) and `esbuild` (moderate)** are **devDependencies** —
    build tooling and the local dev server (`npm run dev`). The deployed
    application serves the **production build** (`npm run build`) as static
    files via FastAPI, so these dev-server advisories (path traversal /
    `server.fs` bypass / cross-origin dev-server access, several
    Windows-specific) do **not** affect the served app. They are a
    developer-workstation concern.
  - **`react-router-dom` / `react-router` (moderate)** are **production**
    dependencies. The relevant issues are an open-redirect via a backslash
    in `<Link>`/`useNavigate` and a constructor-injection in SSR hydration.
    NullTrace AI is a **client-only SPA (no SSR)**, so the SSR vector does
    not apply, and routing targets are internal/static dashboard routes
    (not user-supplied URLs), so open-redirect exploitability is low.
  - **Remediation:** the published fixes are major, breaking upgrades
    (Vite 8, React Router 7). They are **not** applied here to avoid an
    untested breaking change; a planned, tested upgrade to React Router v7
    and Vite v8 is recommended, and `npm audit fix --force` should **not**
    be run blindly.

## Conclusion

The platform is suitable for **local / trusted single-tenant** use with
authentication enabled. Items 1–6 under "Web platform" and 1–3 under
"Transport" must be addressed, and an **independent external review**
performed, before internet-facing or multi-tenant enterprise
deployment. These gates are reflected in `RELEASE_LEVELS.md`.
