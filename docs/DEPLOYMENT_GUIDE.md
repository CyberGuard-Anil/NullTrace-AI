# Deployment Guide

NullTrace AI is built for a single machine or a trusted team, and can be
hosted for customers by an operator who runs it (see
[WORKSPACES.md](WORKSPACES.md)). It has not had an independent security
review; read section 5 and `SECURITY_REVIEW.md` before putting it on the
public internet.

Commands below are written `uv run nulltrace …`; inside the activated
virtual environment plain `nulltrace …` is the same thing.

## 1. Local development

Backend:

```bash
uv sync --extra dev
uv run nulltrace serve
```

Frontend (dev server with hot reload, proxies /api to :8787):

```bash
cd frontend && npm install && npm run dev   # http://localhost:5173
```

Or build the dashboard and let the backend serve it same-origin:

```bash
cd frontend && npm run build && cd ..
uv run nulltrace serve
# http://127.0.0.1:8787  (landing /, dashboard /app, API docs /api/docs)
```

## 2. First-run: enable authentication

Until the first user exists the dashboard is in **open setup mode**
(local bootstrap only). Create the first admin, which closes setup mode:

```bash
uv run nulltrace user-add --username admin --role admin
# The password is asked for without being shown. In a script, set
# NULLTRACE_NEW_USER_PASSWORD for this one command instead.
```

The same can be done in the browser: while no user exists,
**Access & secrets** offers "Create the first administrator". The first
account is always an administrator. On a hosted deployment set
`NULLTRACE_BOOTSTRAP_ADMIN_USERNAME` and
`NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD` instead, so the server is never
reachable in setup mode.

Roles: `viewer` < `analyst` < `researcher` < `admin`.
- viewer: read dashboards/findings/reports
- analyst: + review findings
- researcher: + run/delete assessments, manage targets
- admin: + manage users, view audit log

Admins create further users under **Access & secrets**, where they also
change roles, reset passwords and two-step sign-in, and disable or delete
accounts. Sign-in limits, password rules and two-step sign-in are
described in [ACCOUNT_SECURITY.md](ACCOUNT_SECURITY.md).

## 3. Docker (local/trusted)

```bash
docker build -t nulltrace-ai .        # builds the dashboard inside the image
docker volume create nt-data
docker run -d --name nulltrace -p 127.0.0.1:8787:8787 \
  -e NULLTRACE_DB_PATH=/data/nulltrace.db \
  -v nt-data:/data nulltrace-ai
# create the first admin inside the container (asks for the password):
docker exec -it -e NULLTRACE_DB_PATH=/data/nulltrace.db nulltrace \
  nulltrace user-add --username admin --role admin
```

The image runs as a non-root user and persists its SQLite DB in the
`/data` volume. Publish only to `127.0.0.1` (or a private network behind
an authenticating reverse proxy).

## 4. Environment variables

| Variable | Purpose | Default |
| --- | --- | --- |
| `NULLTRACE_DB_PATH` | SQLite database path | `data/nulltrace.db` |
| `NULLTRACE_FRONTEND_DIST` | Built dashboard directory | `frontend/dist` |
| `NULLTRACE_API_TOKEN` | Optional shared-secret guard for the open setup window (`X-API-Token`) | unset |
| `NULLTRACE_ALLOW_PRIVATE_TARGETS` | `1` lets dashboard users register assistants on private-network addresses (each target must also opt in). Leave unset on hosted deployments | unset |
| `NULLTRACE_TARGET_ENV_ALLOWLIST` | Comma-separated environment variables a target may use as its credential, each optionally bound to the hosts it may be sent to: `OPENAI_API_KEY@api.openai.com,STAGING_KEY@*.staging.example.com`. A bare name may be sent to any registered endpoint. Set this on any shared deployment | unset (any non-`NULLTRACE_*` name) |
| `NULLTRACE_ENCRYPTION_KEY` | Turns on encryption of stored prompts, reports and findings and the secrets vault. Generate with `nulltrace encryption-key`; set it as a secret of the hosting platform, never in the repository or beside the database. A lost key cannot be recovered. See [ENCRYPTION.md](ENCRYPTION.md) | unset (stored in clear, vault off) |
| `NULLTRACE_BOOTSTRAP_ADMIN_USERNAME`, `NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD` | When both are set and no user exists, this administrator is created at start-up, so a hosted server is never open in setup mode. Never overwrites an existing user | unset |
| `NULLTRACE_REQUIRE_MFA` | `admin` or `all`: who must use two-step sign-in | unset (optional for everyone) |
| `NULLTRACE_TRUSTED_PROXY_HOPS` | Number of reverse proxies in front of the server (1 on most hosting platforms). Without it all visitors share one address for rate limits | `0` |
| `NULLTRACE_RATE_LIMIT_PER_MINUTE` | API requests per minute for one session | `600` |
| `NULLTRACE_MAX_RUNNING_PER_WORKSPACE`, `NULLTRACE_MAX_RUNNING` | Assessments against real assistants running at once, per workspace and overall | `2`, `6` |
| `NULLTRACE_MAX_RUN_MINUTES` | Time limit of one assessment | `180` |
| `OPENAI_API_KEY` (or your target's env var) | Read by the backend at assessment time for API targets; never stored | unset |

Copy `.env.example` → `.env` (never commit `.env`). The `nulltrace`
command reads `.env` from the directory it is started in; variables
already set in the environment win. A target's API key is either a
variable in the backend process environment, referenced by name, or a
secret in its workspace's encrypted vault.

## 5. Production considerations (required before non-local use)

The application limits sign-in attempts and API requests, sends a
restrictive Content-Security-Policy, and caps running assessments (see
[ACCOUNT_SECURITY.md](ACCOUNT_SECURITY.md)). The operator still has to:

- Terminate TLS at a reverse proxy or hosting platform.
- Set `NULLTRACE_TRUSTED_PROXY_HOPS` to the number of proxies.
- Set `NULLTRACE_ENCRYPTION_KEY`, the bootstrap administrator variables
  and `NULLTRACE_TARGET_ENV_ALLOWLIST`; consider `NULLTRACE_REQUIRE_MFA`.
- Run one server process: counters are kept in memory and the database is
  SQLite. PostgreSQL is not supported.
- Back up the database regularly (section 6) and keep the encryption key
  somewhere else.
- Obtain an independent security review before offering it to the public.

## 6. Backup & restore (SQLite)

```bash
# backup (consistent, safe while the server runs)
uv run nulltrace backup backups/nulltrace-$(date +%F).db
# restore: stop the server first
cp backups/nulltrace-YYYY-MM-DD.db data/nulltrace.db
```

`--db PATH` names another database than `$NULLTRACE_DB_PATH`. The command
refuses to overwrite an existing file.

Reports written to `reports/` are plain JSON/Markdown artifacts and can
be archived directly.

With encryption on, a backup is only readable together with the
encryption key it was made under. Store the key somewhere other than the
backups, and keep the old key for as long as you keep backups made before
a key change.

## 7. CI/CD

`.github/workflows/ci.yml` runs: ruff, strict mypy, the full pytest
suite (incl. security-regression and auth tests), an internal-benchmark
gate (fails on any false positive/negative), frontend type-check +
production build, and a Docker build + container health smoke test.
