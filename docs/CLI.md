# CLI usage guide

All commands: `nulltrace --help`.

The examples write `nulltrace …`, which works inside the project's
virtual environment (`source .venv/bin/activate`). Without activating it,
write `uv run nulltrace …`.

A `.env` file in the directory a command is started from is read first:
each `NAME=value` line becomes an environment variable unless the shell
already has one of that name. Set `NULLTRACE_NO_DOTENV=1` to turn this
off.

## Commands

| Command | Purpose |
| --- | --- |
| `nulltrace version` | installed version |
| `nulltrace doctor` | environment check (Python, modules, profiles) |
| `nulltrace modules` | list modules, checks, and profiles |
| `nulltrace targets` | list the offline Demo Target Lab scenarios |
| `nulltrace demo` | offline demonstration against the hardened mock |
| `nulltrace init-target TYPE [-o FILE] [--force]` | write a starter target file (`openai`, `anthropic`, `ollama`, `http`) |
| `nulltrace ping -t FILE [--allow-network] [--prompt TEXT]` | validate a target file; with `--allow-network`, send **one** benign request |
| `nulltrace assess` | run an assessment (mock, demo or api mode) |
| `nulltrace benchmark [--profile NAME]` | internal synthetic benchmark on the Demo Lab |
| `nulltrace report PATH [--format markdown\|html\|sarif\|junit\|summary] [-o FILE]` | render a JSON report in another format, to the terminal or a file |
| `nulltrace findings PATH [--severity LEVEL]` | list findings in a report |
| `nulltrace validate-target --base-url URL [--api-key-env NAME]` | validate an endpoint without any network request |
| `nulltrace serve` | start the web backend and dashboard |
| `nulltrace user-add --username NAME [--role ROLE] [--workspace SLUG] [--platform-admin]` | create a dashboard user, in the Default workspace unless one is named. The password is asked for without being shown; in a script set `NULLTRACE_NEW_USER_PASSWORD` |
| `nulltrace backup FILE [--db PATH]` | copy the dashboard database to a new file, safely while the server runs |
| `nulltrace workspace-add NAME` | create a workspace for a customer or team (see [WORKSPACES.md](WORKSPACES.md)) |
| `nulltrace workspace-list` | list workspaces with their slugs and contents |
| `nulltrace encryption-key` | print a new key for `NULLTRACE_ENCRYPTION_KEY` (see [ENCRYPTION.md](ENCRYPTION.md)) |
| `nulltrace encrypt-db` | encrypt stored data that is still in clear text |
| `nulltrace rotate-encryption-key` | change the encryption key |

## `assess` options

| Option | Default | Notes |
| --- | --- | --- |
| `--target-file`, `-t` | – | TOML target definition of a real assistant; implies api mode (see [REAL_TARGETS.md](REAL_TARGETS.md)) |
| `--mode` | `mock` | `mock` (offline), `demo` (Demo Lab) or `api` |
| `--mock-profile` | `hardened` | `hardened` or `vulnerable` (mock only) |
| `--target` | – | Demo Lab scenario id (demo mode) |
| `--profile` | `standard` | `quick`, `standard`, `full`, `comprehensive`, `deep`, `regression` |
| `--modules` | – | comma-separated module list; overrides `--profile` |
| `--model` | – | required in api mode without a target file |
| `--base-url` | `https://api.openai.com/v1` | validated strictly |
| `--api-key-env` | `OPENAI_API_KEY` | key is read from the environment, never printed |
| `--allow-network` | off | **required** for api mode (explicit consent) |
| `--max-requests` | 10 | outbound request budget (retries count) |
| `--timeout` | 30 | per-request timeout (seconds) |
| `--output`, `-o` | `reports/assessment-report.json` | JSON report path |
| `--markdown-output`, `-m` | – | optional Markdown report path |
| `--html-output` | – | optional standalone HTML report (to read, print or save as PDF) |
| `--sarif-output` | – | SARIF 2.1.0 log (one result per finding) |
| `--junit-output` | – | JUnit XML (one test case per check) |
| `--fail-on` | `never` | `critical`, `high`, `medium`, `low`, `informational` or `never` |

Precedence: command-line flag > `[assessment]` table of the target file >
built-in default.

Before an api-mode run starts, the CLI prints how many requests the
selected profile needs and warns if the budget is smaller.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Completed; with `--fail-on`, no finding at or above the threshold |
| 1 | Target definition rejected, or `ping` failed |
| 2 | Usage error, **or** (with `--fail-on`) at least one finding at or above the threshold — the message `Gate failed` distinguishes the two |
| 3 | No check could be executed (wrong or missing key, unreachable endpoint): the assessment is `failed` and the reason is printed. Also, with `--fail-on`: the assessment did not complete (check errors, or checks skipped because the request budget ran out), so a clean result cannot be claimed |

`inconclusive` checks never fail the gate on their own: they are neither a
demonstrated vulnerability nor a pass. Review them in the report.

## Examples

```bash
# Quick offline run
nulltrace assess --mode mock --profile quick -o reports/quick.json

# Only RAG and agent modules against the vulnerable training fixture
nulltrace assess --mode mock --mock-profile vulnerable \
    --modules rag_security,agent_security -o reports/rag-agent.json

# A real assistant described in a target file, gated for CI
nulltrace init-target openai -o assistant.toml
export OPENAI_API_KEY=...
nulltrace ping   -t assistant.toml --allow-network
nulltrace assess -t assistant.toml --allow-network \
    -o reports/assistant.json -m reports/assistant.md \
    --sarif-output reports/assistant.sarif --junit-output reports/assistant.xml \
    --fail-on high

# Authorized API assessment with flags only
export MY_KEY=...
nulltrace assess --mode api --allow-network --model my-model \
    --base-url https://api.example.com/v1 --api-key-env MY_KEY \
    --max-requests 40 -o reports/api.json -m reports/api.md
```

## Behavior guarantees

- Mock and demo modes never open a network connection and need no
  credentials.
- API mode refuses to run without `--allow-network`; `ping` sends nothing
  without it.
- API keys are never written to reports, exports, logs, or the terminal;
  key values are additionally registered with the redaction engine.
- A target file that contains a credential (instead of the name of an
  environment variable) is rejected.
- Reports are schema-validated before they are written; a report that
  fails validation is not written.
- A run in which every check errored is reported as `failed` with the
  cause, and exits with code 3 whatever `--fail-on` says. It is never
  presented as a completed assessment with no findings.
- `nulltrace serve` refuses to start, with one line saying why, when the
  database holds encrypted data and the key is missing or wrong.
