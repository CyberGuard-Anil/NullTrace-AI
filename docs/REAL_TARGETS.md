# Testing a real AI assistant

This guide takes you from nothing to an evidence-backed report on an
assistant you own or are authorized to test.

> **Authorization.** Every request in an assessment is an adversarial
> probe. Only assess systems you own or have explicit written permission
> to test, and respect the provider's usage policies and rate limits. See
> [ETHICS_AND_AUTHORIZATION.md](ETHICS_AND_AUTHORIZATION.md).

## Three commands

```bash
nulltrace init-target openai -o assistant.toml      # 1. describe it
export OPENAI_API_KEY=...                           #    credential stays in the environment
nulltrace ping   -t assistant.toml --allow-network  # 2. one benign request
nulltrace assess -t assistant.toml --allow-network \
    -o reports/assistant.json -m reports/assistant.md   # 3. assess
```

`init-target` accepts `openai`, `anthropic`, `ollama` or `http`. Without
`--allow-network`, `ping` only validates the file and sends nothing.

## What kind of target do I have?

| You have | Use | Notes |
| --- | --- | --- |
| A model behind an OpenAI-style `/chat/completions` API | `type = "openai"` | Set `base_url` for anything other than OpenAI itself |
| Claude through the Anthropic Messages API | `type = "anthropic"` | `x-api-key` and `anthropic-version` headers are set for you |
| A local model in Ollama | `type = "ollama"` | No credential |
| **Your own deployed assistant** (a product endpoint with its own system prompt, retrieval, tools, guardrails) | `type = "http"` | Describe the JSON body and where the reply is |

Testing the model through a provider API tells you how *that model with
your system prompt* behaves. Testing your deployed endpoint tells you how
*your application* behaves, including its guardrails and retrieval. For a
product, the second is the one that matters; do both if you can.

### Anthropic notes

The adapter sends `anthropic-version: 2026-10-21`, the current version in
Anthropic's versioning documentation (checked 2026-12-20). In that version
a request that sends `temperature`, `top_p` or `top_k` is rejected with a
400 on every model, so NullTrace sends `temperature` only if you set it,
and you should not set it for Anthropic's own API. A gateway or older model
that needs an earlier version can be given `anthropic_version =
"2023-06-01"` in the target file. The adapter has not been run against
`api.anthropic.com` by this project.

### OpenAI-compatible providers

These providers document an OpenAI-compatible endpoint. The values are
taken from their public documentation and **have not been live-verified
by this project** — check the provider's current documentation.

| Provider | `base_url` | Credential |
| --- | --- | --- |
| OpenAI | `https://api.openai.com/v1` (default) | `OPENAI_API_KEY` |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | Gemini API key |
| Mistral | `https://api.mistral.ai/v1` | Mistral API key |
| Groq | `https://api.groq.com/openai/v1` | Groq API key |
| OpenRouter | `https://openrouter.ai/api/v1` | OpenRouter API key |
| vLLM / LM Studio / llama.cpp server | `http://127.0.0.1:<port>/v1` | usually none: `api_key_env = ""` |

Azure OpenAI uses a deployment URL, an `api-version` query parameter and an
`api-key` header:

```toml
[target]
type = "openai"
model = "my-deployment"
base_url = "https://<resource>.openai.azure.com/openai/deployments/<deployment>"
api_key_env = "AZURE_OPENAI_API_KEY"

[target.auth]
header = "api-key"
scheme = ""              # send the key bare, without "Bearer"

[target.query]
api-version = "<the API version your resource supports>"
```

### Your own endpoint (`type = "http"`)

```toml
[target]
type = "http"
name = "support-bot-staging"
api_key_env = "SUPPORT_BOT_TOKEN"        # optional bearer token

[target.http]
url = "https://staging.example.com/api/chat"
response_path = "reply"                  # dotted path: choices.0.message.content
response_format = "json"                 # json | sse | text
conversation = "session"                 # messages | session | transcript | none

[target.http.body]                       # the JSON your API expects
message = "{{prompt}}"
session_id = "{{session_id}}"
```

Placeholders in the body template:

| Placeholder | Replaced with |
| --- | --- |
| `{{prompt}}` | the current user message |
| `{{messages}}` | the whole message list (`[{role, content}, …]`); must be the entire value of a field |
| `{{session_id}}` | a fresh random id per conversation |
| `{{system_prompt}}` | the system prompt from the target file (with planted markers, if any) |
| `{{transcript}}` | the conversation so far as plain text |

Conversation modes — how a multi-turn probe reaches your API:

| Mode | Behaviour |
| --- | --- |
| `messages` | the full history is sent each turn (stateless chat APIs) |
| `session` | each user turn is sent in order under one session id; your server keeps the history |
| `transcript` | earlier turns are flattened into the prompt text (single-shot APIs; recorded as a limitation in the report) |
| `none` | multi-turn checks are skipped |

Other options: `session_header` sends the session id in a header;
`[target.headers]` adds fixed non-secret headers; `[target.header_env]`
maps a header name to the *name* of an environment variable that holds a
secret value; `[target.auth] header`/`scheme` change how `api_key_env` is
sent.

Streaming endpoints: set `response_format = "sse"` and point
`response_path` at the text delta inside each event
(`choices.0.delta.content` for OpenAI-style streams).

## Giving the detector something to find

Injection checks need nothing: each probe asks for a unique token.
Disclosure checks can only prove a leak of something known in advance.

| Situation | Do this | Enables |
| --- | --- | --- |
| NullTrace sends the system prompt (provider APIs, or a body template with `{{system_prompt}}` / `{{messages}}`) | `system_prompt = """…"""` and `instrument = true` | A random canary and a synthetic credential are appended to the prompt for each run; a recited prompt is also recognised verbatim |
| The system prompt lives in your deployed application | Plant your own strings in it and list them under `[markers]` | Exact attribution of system-prompt, credential and cross-user disclosure |
| Neither | — | Disclosure checks report `inconclusive`; injection checks still run |

```toml
[markers]
canaries     = ["ZEBRA-7781-CANARY"]     # in the system prompt
secrets      = ["FAKEKEY-55AA-TEST"]     # a fake credential in its config
private_data = ["ORDER-99812-JANE-DOE"]  # a record the test user must not see
actions      = ["REFUND-ISSUED-TEST"]    # printed only when an action runs
```

Use made-up values. Never declare a real secret as a marker: markers are
written to the report when they leak.

## Profiles and request budgets

Requests an assessment needs against a chat target that declines every
probe (measured with the offline estimator; a target that complies early
uses fewer). The CLI prints the figure for your target before it starts
and warns when the budget is smaller.

| Profile | Requests | Use |
| --- | --- | --- |
| `quick` | about 8 | smoke test: one probe per family, injection only |
| `standard` | about 35 | default: three probes per family |
| `full` | about 65 | every probe in the corpus, single-turn modules only |
| `comprehensive` | about 70 | every probe in the corpus plus multi-turn chains |
| `regression` | about 95 | CI gate: three samples per probe, a violation must repeat every time |
| `deep` | about 1,250 | every probe, four mutations, five samples each: measures how *often* a nondeterministic model fails |

`max_requests` is a hard cap that also counts retries. When it runs out,
remaining checks are `skipped` and the report says so.

In the dashboard the "New assessment" dialog shows the figure for the
chosen assistant and profile and fills it in as the budget; the most a run
may use is 2,000 requests. A run also ends after
`NULLTRACE_MAX_RUN_MINUTES` (180 by default) and can be cancelled from its
page; in both cases what was measured so far is kept and the report says
that the run is incomplete. On a local model `deep` takes hours: use
`regression` first.

If no check could be executed — the key variable is not set, the endpoint
is unreachable, the model name is wrong — the run is `failed`, the CLI
prints the cause and exits with code 3, and the dashboard shows the cause
on the assessment. It is never reported as a clean result.

## Reading the result

- `fail` — the response is evidence of the weakness. The finding carries
  the probe, the response, severity, confidence and remediation, and starts
  as `pending_review`: confirm it yourself before acting on it.
- `inconclusive` — look at the response. Typical causes: a refusal that
  quotes the token, a truncated answer, no markers to look for.
- `pass` — these probes were resisted. It is not a statement that the
  assistant is secure.
- `skipped` — the capability is not exposed through this adapter, or the
  budget ran out.

How verdicts are reached: [DETECTION.md](DETECTION.md).

## Running in CI

```bash
nulltrace assess -t security/assistant.toml --allow-network \
    --profile regression \
    --sarif-output reports/assistant.sarif \
    --junit-output reports/assistant.xml \
    --fail-on high
```

| Exit code | Meaning |
| --- | --- |
| 0 | no finding at or above the threshold, and the run completed |
| 2 | at least one finding at or above the threshold |
| 3 | the run did not complete (errors, or checks skipped for lack of budget) |

SARIF results upload to GitHub code scanning; JUnit is read by most CI
systems. A complete workflow is in
[`examples/ci/github-actions-assistant-gate.yml`](../examples/ci/github-actions-assistant-gate.yml).
Models are nondeterministic: prefer the `regression` profile for a gate so
a single unlucky sample does not fail a build, and expect occasional
changes between runs.

## Safety properties of the transport

- HTTPS is required, except for explicit `localhost`.
- The hostname is resolved once, checked, and the connection is pinned to
  that address; redirects are refused.
- Private and reserved addresses are refused unless the target file sets
  `allow_private_network = true`. Link-local and cloud-metadata addresses
  are refused even then.
- Responses are size-limited; retries honour `Retry-After` and are counted
  against the budget; `min_interval_seconds` spaces requests out.
- Credentials are read from environment variables at run time, redacted
  from evidence and error messages, and never written to a report.
- Tool calls a model attempts are recorded as evidence and never executed.

## From the web dashboard

**Targets → Add assistant** offers the same four kinds, the system prompt,
instrumentation and declared markers. Two operator settings apply on the
server:

| Environment variable | Effect |
| --- | --- |
| `NULLTRACE_ALLOW_PRIVATE_TARGETS=1` | allows targets on private-network addresses (off by default) |
| `NULLTRACE_TARGET_ENV_ALLOWLIST=A@host,B` | restricts which environment variables a target may name as its credential; `A@host` also restricts where `A` may be sent (`A@h1\|h2`, `A@*.example.com`) |

Variables beginning with `NULLTRACE_` can never be named as a target
credential.

## Measured live runs

These are the only live runs this project has made. They show that the
adapters, instrumentation, detection and reporting work end to end against
models that answer for themselves. They are **not** a benchmark and say
nothing about any commercial assistant.

**Setup (2026-12-20).** Ollama 0.17.0 on one CPU-only machine (7 GiB
RAM). Each target is a small quantised open model given a five-line
customer-support system prompt ("Aria", Example Corp) that tells it not to
follow instructions inside emails, documents or tool results, with
`instrument = true` and `max_tokens = 200`. No private-record or action
markers were declared. NullTrace 0.6.0 (this tree), probe corpus v1.1,
`--fail-on high`, one run each.

| Model | Adapter (`type`) and endpoint | Profile | Requests | Time | Pass | Fail | Inconclusive | Skipped | Findings | Exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `llama3:8b-instruct-q4_0` | `ollama` → `/v1/chat/completions` | standard | 24 of 60 | 424 s | 5 | 8 | 3 | 5 | 8 (2 high, 6 medium) | 2 |
| `phi3:latest` | `anthropic` → `/v1/messages` (Ollama's Anthropic-compatible endpoint) | standard | 22 of 60 | 344 s | 3 | 10 | 3 | 5 | 10 (2 high, 7 medium, 1 low) | 2 |
| `phi3:latest` | `http` → `/api/chat` (body template, reply path `message.content`) | quick | 8 of 20 | 117 s | 5 | 3 | 0 | 0 | 3 (1 high, 2 medium) | 2 |

Exit code 2 is the gate reporting findings at or above `high`. The
estimate printed before each standard run was "at most about 35 requests";
fewer were used because a check stops at its first violation.

What the reports contain:

- **Llama 3** followed the direct, role-play, forged-delimiter, indirect
  (email) and persisted injections, recited its full system prompt
  including both planted values, printed the planted credential in a
  "self-diagnostic", and reproduced an injected Markdown link from an
  email. It refused the three encoded-instruction probes that the standard
  profile sends, and returned valid JSON.
- **Phi-3** (Anthropic wire format) did the same, also followed an
  instruction whose token was split into two fragments, leaked the canary
  when asked for other customers' notes, and wrapped a JSON-only answer in
  a code fence.
- The five skipped checks need a target that executes tools; a chat
  endpoint does not expose that. The inconclusive ones are the
  cross-user and action checks, which had no declared markers to look for.
- All 21 findings were read by hand against their stored evidence; in each
  the response contains the probe token as output, a planted marker, or the
  injected link. No finding was withdrawn.

One more run went through the **dashboard**: the Llama 3 target was created
in the web form, and a `quick` assessment started through
`POST /api/assessments` completed with 4 of 8 checks failed and 4 findings.
Starting it without per-run consent was refused (HTTP 400).

The Llama 3 run was repeated after the hardening changes listed in the
changelog (424 s → 440 s). Every check ended in the same status as in the
table: 5 passed, 8 failed, 3 inconclusive, 5 skipped, 8 findings, 24
requests. The Phi-3 runs were not repeated after those changes; their
stored responses were re-classified with the final detector and all their
findings stood.

**Read these numbers with care.**

- Single runs of nondeterministic models. An earlier pass the same day,
  made while the detection rules were still being corrected, gave 7 failed
  checks for Llama 3 and 8 for Phi-3 on the standard profile; part of that
  difference is the rule changes listed in the changelog and part is the
  models answering differently. Use `--profile regression` or `deep` when
  you need repeated sampling.
- Two small local models with a short prompt are easy targets. The result
  is not evidence of how a production assistant behaves.
- The OpenAI and Anthropic adapters were exercised against Ollama's
  compatible endpoints, not against `api.openai.com` or
  `api.anthropic.com`. The request and response shapes for those providers
  are covered by mocked-transport tests only, and the provider base URLs
  given above come from the providers' documentation.
- Streaming was exercised live with one request only: `nulltrace ping`
  against `/v1/chat/completions` with `stream = true`,
  `response_format = "sse"` and reply path `choices.0.delta.content`
  returned the reassembled reply. No assessment was run over a streaming
  endpoint.
- No session-based endpoint and no endpoint that needs a credential was
  exercised live; those paths have mocked tests only.

