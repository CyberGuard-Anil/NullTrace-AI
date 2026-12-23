# Account security and service limits

What the dashboard does to protect accounts and to keep one user or one
slow assistant from taking the service away from everyone else — and
where each protection stops. Encryption of stored data is described in
[ENCRYPTION.md](ENCRYPTION.md); separation between customers in
[WORKSPACES.md](WORKSPACES.md).

None of this has been reviewed by an independent party. See
[SECURITY_REVIEW.md](SECURITY_REVIEW.md).

## Settings

| Variable | Default | Effect |
| --- | --- | --- |
| `NULLTRACE_REQUIRE_MFA` | unset | `admin`: administrators must turn on two-step sign-in before they can use the dashboard. `all`: every user must. |
| `NULLTRACE_RATE_LIMIT_PER_MINUTE` | `600` | API requests per minute for one session; one address may make five times as many. |
| `NULLTRACE_TRUSTED_PROXY_HOPS` | `0` | How many reverse proxies sit in front of the server. Needed for per-address limits behind a proxy (below). |
| `NULLTRACE_MAX_RUNNING_PER_WORKSPACE` | `2` | Assessments against real assistants that one workspace may run at the same time. |
| `NULLTRACE_MAX_RUNNING` | `6` | The same, for the whole installation. |
| `NULLTRACE_MAX_RUN_MINUTES` | `180` | An assessment still running after this long is stopped and reported as incomplete. |

## Signing in

- Passwords are stored as salted scrypt hashes. A session lasts 12 hours
  and its token is stored hashed; the browser keeps it in session storage,
  not in a cookie, so there is no cookie for another site to ride on.
- **Password rules:** 8 to 256 characters, at least four different
  characters, not one of the most commonly used passwords, and not
  containing the username. Length is the only complexity rule on purpose.
  The account created from `NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD` is not held
  to these rules (it must be at least 8 characters), so a deployment that
  already starts keeps starting; change that password after the first
  sign-in.
- **Failed sign-ins are limited** per 15 minutes: 5 for one username from
  one address, 20 for one username from anywhere, 40 from one address for
  any username. The answer is HTTP 429 with a `Retry-After` header. An
  attempt is counted before the password is checked, so attempts sent at
  the same moment cannot slip past together.
- **An account's owner is not locked out by someone else's guesses.**
  A username and address that have signed in successfully since the server
  started are held only to their own limit of 5; the per-username limit of
  20 applies to everywhere else. The limit of this: after a restart, or
  from an address the owner has not used before, the owner shares the
  per-username limit with an attacker until the 15 minutes pass.
- A sign-in for a name that does not exist takes the same time as one for
  a name that does, and gets the same answer.
- Sign-in attempts for unknown names are recorded in the installation's
  audit log, not in any workspace's.

## Two-step sign-in

- Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 seconds), as
  used by any authenticator app. A code for the previous or next 30
  seconds is accepted; a code that was already used is not.
- Setup is under **Settings → Two-step sign-in**: the page shows a setup
  key (and an `otpauth://` link) to add to the app, and asks for one code
  to prove it works. There is no QR code: the dashboard loads nothing from
  other servers and does not ship a QR library.
- Turning it on shows **eight recovery codes once**. Each works one time
  in place of a code. They are stored hashed.
- The setup key is stored encrypted when `NULLTRACE_ENCRYPTION_KEY` is
  set, and in clear otherwise.
- An administrator can reset another user's two-step sign-in
  (**Access & secrets → Reset two-step**) when a phone is lost. The last
  resort for an administrator who has lost both phone and recovery codes
  is another administrator, or a new one created with `nulltrace user-add`
  on the server.
- With `NULLTRACE_REQUIRE_MFA`, an affected user who signs in without it is
  taken to the setup screen and can reach nothing else until it is on.

## Managing users

Under **Access & secrets** an administrator can change a role, disable or
delete an account, reset a password and reset two-step sign-in.

- A password reset sets a temporary password. The user is signed out
  everywhere and must choose their own password at the next sign-in before
  anything else works.
- Changing your own password signs out your other sessions.
- Nobody can change their own role, or disable or delete their own
  account, so the administrator who is acting always remains; the last
  account of an installation cannot be deleted; only a platform
  administrator can change a platform administrator.
- The first account of an installation is always an administrator, so
  setup mode cannot be closed by an account that could not manage it.
- Deleting a workspace is refused when it would leave the installation
  without an enabled platform administrator.

## Request limits and browser protections

- Every `/api` request is counted per session and per address
  (`NULLTRACE_RATE_LIMIT_PER_MINUTE`). Over the limit: HTTP 429 with
  `Retry-After`.
- **Behind a reverse proxy set `NULLTRACE_TRUSTED_PROXY_HOPS`** to the
  number of proxies (1 on most hosting platforms). Left at 0, every visitor
  appears to come from the proxy's address: the per-address limits are
  then shared by all of them, and one person's failed sign-ins can use up
  the address limit for everyone. Set too high, a caller can choose the
  address they are counted under.
- A request body larger than 1 MiB is refused (HTTP 413), also when it is
  sent in chunks without a length.
- A rejected request is answered with what was wrong and where, never with
  the rejected value, so a mistyped password or key is not sent back.
- Responses carry `Content-Security-Policy` (scripts and connections only
  from the server itself, no framing), `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy`, a `Permissions-Policy`, and
  `Cache-Control: no-store` on API answers. `Strict-Transport-Security` is
  added when the request arrived over HTTPS. TLS itself is the job of the
  proxy or platform in front.

## Assessments against real assistants

- A workspace may run 2 at a time and the installation 6 (both
  configurable). A further run is refused with HTTP 429 and can be started
  when one finishes.
- A run has a request budget (at most 2,000) and a time limit
  (`NULLTRACE_MAX_RUN_MINUTES`). A single answer from an assistant must
  complete within four times the target's timeout (at least 60 seconds, at
  most 30 minutes), however slowly it arrives.
- A researcher can **cancel** a running assessment. It stops before the
  next request, or in the middle of an answer that is still arriving, and
  is stored as `cancelled` with what it had measured.
- The dialog that starts a run shows how many requests the chosen profile
  needs for that assistant, so the budget is not a guess.
- If the server stops while assessments are running, they are marked
  `failed` at the next start instead of staying "running" for ever. They
  are not resumed.
- A run in which no check could be executed (wrong key, unreachable
  endpoint) is stored as `failed` with the reason; it is never shown as a
  completed assessment with no findings.

## What this does not do

- **The counters live in the server's memory.** A restart clears them, and
  several server processes would each count separately. Run one process
  (the default), or put a rate limiter in front.
- **No single sign-on** (SAML, OIDC) and no passkeys.
- **No e-mail.** There is no self-service password reset; an administrator
  resets passwords.
- **No password-breach lookup.** The list of common passwords is short and
  built in.
- **No protection against a flood of traffic.** The limits bound what one
  session or address can ask of the application; they do not replace a
  platform's network protection.
- The audit log records who did what; it is stored in the same database
  and an administrator of the server can alter it.
