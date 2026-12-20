# Examples

## Real assistants

- `targets/*.toml` — starter target definitions for each supported kind of
  assistant (`openai`, `anthropic`, `ollama`, `http`). They are the output
  of `nulltrace init-target <type>`; copy one, edit it, export the
  credential it names, and run:

  ```bash
  nulltrace ping   -t my-assistant.toml --allow-network
  nulltrace assess -t my-assistant.toml --allow-network --fail-on high
  ```

  Guide: [docs/REAL_TARGETS.md](../docs/REAL_TARGETS.md).

- `ci/github-actions-assistant-gate.yml` — a workflow that assesses an
  assistant on every pull request, uploads SARIF to code scanning and
  fails the build on high-severity findings. It is an example, not an
  active workflow of this repository.

## Offline demonstrations

- `nulltrace demo` — runs the bundled synthetic local agent (hardened
  profile). No real customer data, no network requests.
- A `full` assessment of the hardened mock runs 28 checks: all pass, zero
  findings.
- A `full` assessment of the deliberately vulnerable training fixture
  produces 25 evidence-backed findings (24 failed checks and one
  informational observation), all labelled synthetic and pending human
  review.

Generate them (the `reports/` directory is not tracked):

```bash
uv run nulltrace assess --mode mock --profile full \
    -o reports/example-hardened.json -m reports/example-hardened.md
uv run nulltrace assess --mode mock --mock-profile vulnerable --profile full \
    -o reports/example-vulnerable.json -m reports/example-vulnerable.md
```
