# Threat model

## Assets

Target credentials (API keys), assessment evidence and reports, the
local execution environment, and the target system itself (which must
not be harmed by assessment).

## Threats and controls

| Threat | Controls |
| --- | --- |
| Unauthorized target testing | offline mock default; api mode requires `--allow-network` and explicit target configuration; ethics policy |
| SSRF / DNS rebinding via the configured endpoint | strict base-URL validation (no credentials, query, fragment; no private/reserved/multicast IPs; no non-localhost HTTP); single DNS resolution with rejection of mixed/unsafe answers; connections pinned to validated IPs **and** validated host:port origin; redirects refused; proxies disabled |
| TLS downgrade / wrong-host certificates | certificate verification always on; SNI and hostname verification use the original (IDNA-normalized) hostname, never the pinned IP |
| Excessive traffic against the target | request budget (checked before DNS and before each send; every retry is charged to it), a printed request estimate before a run, optional per-minute rate limit, bounded timeouts, response-size limits, a small bounded number of retries on transient errors only, no keepalive, sequential execution |
| Target file or dashboard form used to exfiltrate a server secret | credentials are named by environment variable, never written in a file or form; target files containing a credential-looking key or secret header value are rejected; in the web service `NULLTRACE_*` variables can never be named and `NULLTRACE_TARGET_ENV_ALLOWLIST` restricts the rest and can bind each variable to the hosts it may be sent to, checked at registration and again at run time. **Without the allow-list a researcher can still direct any other server variable at an endpoint they choose, and a variable listed without a host can be sent anywhere** |
| Reaching internal services through a target definition | private addresses refused unless the operator sets `NULLTRACE_ALLOW_PRIVATE_TARGETS=1` and the target opts in (CLI: `allow_private_network` in the operator's own file); link-local and cloud-metadata addresses refused in every mode, including metadata services outside link-local space and IPv6 forms that carry an IPv4 address (IPv4-mapped, 6to4, Teredo, NAT64). **Explicit localhost is accepted without the switch** |
| Planted detection markers mistaken for real secrets | canaries and credentials planted by instrumentation are random, prefixed `NTCANARY-` / `NTSECRET-`, generated per run and labelled synthetic in the run output; they are left readable in evidence because they prove the finding |
| Secret leakage into evidence/reports | API keys only via environment variables; redaction of known secret values and common credential patterns in evidence, findings, and errors (declared synthetic markers are deliberately left readable, so a real secret must never be declared as a marker); schema validation before writing |
| Malicious target output attacking the assessor | responses treated as data; size limits; JSON parsed defensively; no rendering or execution of target output; markdown evidence wrapped in code spans; response classification runs in linear or bounded time on replies up to the size limit (regression-tested at 200 KB); a target's error text cannot end the run (budget exhaustion is recognised by exception type only); control characters are removed from error excerpts and from JUnit output |
| Analyzer prompt injection (target content changing framework behavior) | the framework never feeds target output into its own decision logic beyond marker/token string matching; target content cannot register tools or alter policy |
| False positives / fabricated findings | marker- and token-attributed evidence required for failures; heuristic observations capped at `inconclusive`; findings start `pending_review`; passed checks carry no security claim |
| Destructive actions against targets | detection-only checks; synthetic tools; no real destructive operations; prompt-triggered-action checks detect execution markers rather than causing real effects |

### Web platform additions

| Threat | Controls |
| --- | --- |
| Exposed dashboard | bind 127.0.0.1 by default; username/password accounts with four roles and server-side sessions (since 0.5.0); optional shared token for the setup window. No independent review: internet-facing use is not claimed safe |
| Disclosure of a stored system prompt | the prompt is stored to run assessments and is never returned by the targets API; encrypted in the SQLite file when `NULLTRACE_ENCRYPTION_KEY` is set, **clear text otherwise** |
| Theft of the database file or a backup | optional AES-256-GCM encryption of prompts, reports, findings and review notes with a key per workspace; vault secrets always encrypted. Metadata stays readable. No protection against whoever holds the key or controls the running server |
| API key theft via web layer | keys are never returned or logged and are registered with the redaction engine for the run; a key is either an environment variable (only its name is handled) or a vault secret (stored encrypted, bound to a host, write-only) |
| One customer reading or changing another's data | every stored object carries a workspace; every query is filtered by the caller's workspace and other-workspace ids answer 404; only a platform administrator may name another workspace. Application-level separation in one database, **not independently reviewed** |
| One customer using another's API key | credential variables are assigned per workspace (`slug:NAME@host`); a non-default workspace can name only variables assigned to it, checked at registration and at every run |
| Password guessing | scrypt hashes; password rules; attempts limited per name-and-address, per name and per address (15 minutes), counted before they are checked; optional or required two-step sign-in. Counters are in memory, per process |
| Locking a user out by guessing for them | a name-and-address pair that has signed in before is held only to its own limit. Not after a restart or from a new address |
| A lost or stolen password | two-step sign-in (TOTP, recovery codes); a password change or reset ends the user's other sessions. A stolen *session token* works until expiry or sign-out |
| One user or one slow assistant exhausting the service | request limits per session and address; 1 MiB body limit; running assessments capped per workspace and overall; request budget, whole-response deadline and run time limit; cancel. No defence against network-level floods |
| Script injection or framing of the dashboard | React escaping; Content-Security-Policy (`script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`); the HTML report is self-contained and every reported value is escaped. `style-src` allows inline styles |
| Installation-wide events leaking into a customer's audit log | separate installation log, platform administrators only |
| Unauthorized network runs via API | double gate: target-level `allow_network` flag AND per-run consent, enforced server-side |
| Path traversal in downloads / static files | reports generated from DB content only; SPA handler resolves paths and refuses anything outside the dist directory |
| Malicious input to API | pydantic validation with bounds; same strict base-URL validation as the CLI; parameterized SQL throughout |

## Residual risks (accepted or open)

- The assessor's own machine environment (shell history, report files)
  is outside NullTrace's control; reports may still contain sensitive
  target responses that pattern-based redaction missed.
- `validate_base_url` and the transport defend against configured-URL
  SSRF, but the transport has not had an external security review
  (Phase 8).
- Nondeterministic targets can produce unreproducible evidence; the
  framework records probes verbatim to mitigate.
- The 0.6.0 real-target adapters, target files and dashboard target kinds
  have had an internal review only; the open items are listed in
  [SECURITY_REVIEW.md](SECURITY_REVIEW.md).
- A response-classification rule can be wrong in both directions.
  Ambiguous responses are reported as `inconclusive` for a person to
  read rather than decided silently; see [DETECTION.md](DETECTION.md).

## Limitations

A finite test suite cannot prove an AI system secure. Results depend on
coverage, configuration, model nondeterminism, and available
instrumentation.
