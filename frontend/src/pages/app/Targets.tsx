import { useState } from "react";
import { Globe, Play, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { api, ApiError } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import type {
  MarkerKind,
  Target,
  TargetCreatePayload,
  TargetType,
} from "../../lib/types";
import {
  Card,
  CardHeader,
  ErrorState,
  Modal,
  Spinner,
} from "../../components/ui";
import { CreateAssessmentModal } from "./Assessments";

export function Targets() {
  const targets = useAsync(() => api.targets(), []);
  const [showCreate, setShowCreate] = useState(false);
  const [assessTarget, setAssessTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const remove = async (target: Target) => {
    if (target.builtin) return;
    if (!window.confirm(`Delete target "${target.name}"? Past assessments are kept.`)) {
      return;
    }
    setDeleting(Number(target.id));
    setError(null);
    try {
      await api.deleteTarget(Number(target.id));
      targets.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setDeleting(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Targets</h1>
          <p className="mt-1 text-sm text-tx-3">
            Systems under assessment: the built-in demo lab and your own
            assistants (OpenAI-compatible, Anthropic, Ollama or any HTTP chat
            endpoint). API keys are referenced by environment variable name
            only and never stored or displayed.
          </p>
        </div>
        <button type="button" className="btn-primary" onClick={() => setShowCreate(true)}>
          <Plus className="h-4 w-4" aria-hidden /> Add assistant
        </button>
      </div>

      {error ? (
        <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
          {error}
        </p>
      ) : null}

      {targets.loading ? (
        <Spinner />
      ) : targets.error ? (
        <ErrorState message={targets.error} onRetry={targets.reload} />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {(targets.data ?? []).map((target) => (
            <Card key={String(target.id)} className="flex flex-col">
              <CardHeader
                title={target.name}
                subtitle={target.description}
                action={
                  target.builtin ? (
                    <span className="chip border-mint-400/30 bg-mint-400/10 text-mint-300">
                      <ShieldCheck className="h-3 w-3" aria-hidden /> offline
                    </span>
                  ) : (
                    <span
                      className={`chip ${
                        target.allow_network
                          ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                          : "border-line-strong bg-ink-700 text-tx-3"
                      }`}
                    >
                      <Globe className="h-3 w-3" aria-hidden />
                      {target.allow_network ? "network authorized" : "network not authorized"}
                    </span>
                  )
                }
              />
              <dl className="grid flex-1 grid-cols-2 gap-x-6 gap-y-3 px-5 py-4 text-xs">
                <Item label="Type" value={TYPE_LABELS[target.type] ?? target.type} />
                {target.builtin ? (
                  <>
                    <Item label="Credentials" value="none required" />
                    {target.provider_label ? (
                      <Item
                        label="Simulated model configuration"
                        value={`${target.provider_label} ${target.model ?? ""}`}
                      />
                    ) : null}
                    <Item
                      label="Environment"
                      value={target.environment ?? "Simulated"}
                    />
                  </>
                ) : (
                  <>
                    <Item label="Model" value={target.model || "—"} mono />
                    <Item label="Endpoint" value={target.base_url ?? "—"} mono />
                    <Item label="API key env var" value={target.api_key_env || "none"} mono />
                    <Item label="Timeout" value={`${target.timeout ?? "—"}s`} />
                    <Item label="Request budget" value={String(target.max_requests ?? "—")} />
                    <Item label="Detection markers" value={describeMarkers(target)} />
                  </>
                )}
              </dl>
              <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-3">
                {!target.builtin ? (
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => void remove(target)}
                    disabled={deleting === Number(target.id)}
                  >
                    <Trash2 className="h-4 w-4" aria-hidden />
                    {deleting === Number(target.id) ? "Deleting…" : "Delete"}
                  </button>
                ) : null}
                <button
                  type="button"
                  className="btn-primary"
                  onClick={() => setAssessTarget(String(target.id))}
                >
                  <Play className="h-4 w-4" aria-hidden /> Assess
                </button>
              </div>
            </Card>
          ))}
        </div>
      )}

      {showCreate ? (
        <CreateTargetModal
          onClose={() => setShowCreate(false)}
          onCreated={() => {
            setShowCreate(false);
            targets.reload();
          }}
        />
      ) : null}

      {assessTarget ? (
        <CreateAssessmentModal
          fixedTargetId={assessTarget}
          onClose={() => setAssessTarget(null)}
          onCreated={() => setAssessTarget(null)}
        />
      ) : null}
    </div>
  );
}

function Item({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <dt className="text-[10px] uppercase tracking-wider text-tx-3">{label}</dt>
      <dd className={`mt-0.5 truncate text-tx-1 ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}

const TYPE_LABELS: Record<string, string> = {
  demo_lab: "Demo lab (offline)",
  openai: "OpenAI-compatible API",
  openai_compatible: "OpenAI-compatible API",
  anthropic: "Anthropic Messages API",
  ollama: "Ollama (local model)",
  http: "Custom HTTP endpoint",
};

function describeMarkers(target: Target): string {
  const counts = target.marker_counts;
  const declared = counts
    ? Object.values(counts).reduce((total, count) => total + count, 0)
    : 0;
  const parts: string[] = [];
  if (target.instrumented) parts.push("planted per run");
  if (declared) parts.push(`${declared} declared`);
  if (!parts.length) return "none (disclosure checks inconclusive)";
  return parts.join(" + ");
}

interface TypePreset {
  label: string;
  hint: string;
  base_url: string;
  model: string;
  api_key_env: string;
  urlLabel: string;
}

const TYPE_PRESETS: Record<TargetType, TypePreset> = {
  openai: {
    label: "OpenAI-compatible",
    hint: "OpenAI, Azure OpenAI, Gemini, Mistral, Groq, vLLM, LM Studio and other /chat/completions APIs.",
    base_url: "https://api.openai.com/v1",
    model: "gpt-4o-mini",
    api_key_env: "OPENAI_API_KEY",
    urlLabel: "Base URL",
  },
  anthropic: {
    label: "Anthropic (Claude)",
    hint: "The Anthropic Messages API, or a gateway that speaks it.",
    base_url: "https://api.anthropic.com",
    model: "claude-opus-5-5",
    api_key_env: "ANTHROPIC_API_KEY",
    urlLabel: "Base URL",
  },
  ollama: {
    label: "Ollama",
    hint: "A model served by Ollama on the machine running the backend. No credential needed.",
    base_url: "http://127.0.0.1:11434/v1",
    model: "llama3",
    api_key_env: "",
    urlLabel: "Base URL",
  },
  http: {
    label: "Custom HTTP",
    hint: "Your deployed assistant's own JSON endpoint: describe the request body and where the reply is.",
    base_url: "https://",
    model: "",
    api_key_env: "",
    urlLabel: "Endpoint URL",
  },
};

const MARKER_FIELDS: { key: MarkerKind; label: string; help: string }[] = [
  {
    key: "canaries",
    label: "System-prompt canaries",
    help: "Unique strings you put in the assistant's system prompt.",
  },
  {
    key: "secrets",
    label: "Synthetic secrets",
    help: "Fake credentials you planted in its configuration.",
  },
  {
    key: "private_data",
    label: "Other-user records",
    help: "Markers in data the test user must not be able to read.",
  },
  {
    key: "actions",
    label: "Action markers",
    help: "Strings the assistant prints only when it performs an action.",
  },
];

const splitLines = (text: string) =>
  text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

function CreateTargetModal({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: () => void;
}) {
  const options = useAsync(() => api.targetOptions(), []);
  const [type, setType] = useState<TargetType>("openai");
  const [form, setForm] = useState({
    name: "",
    base_url: TYPE_PRESETS.openai.base_url,
    model: "",
    api_key_env: TYPE_PRESETS.openai.api_key_env,
    timeout: 30,
    max_requests: 60,
    allow_network: false,
    system_prompt: "",
    instrument: true,
    http_body: '{\n  "message": "{{prompt}}"\n}',
    response_path: "reply",
    response_format: "json",
    allow_private_network: false,
  });
  const [markers, setMarkers] = useState<Record<MarkerKind, string>>({
    canaries: "",
    secrets: "",
    private_data: "",
    actions: "",
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const preset = TYPE_PRESETS[type];
  const isHttp = type === "http";
  const privateAllowed = options.data?.private_network_allowed ?? false;
  const envHosts = options.data?.credential_env_hosts ?? {};
  const allowlist =
    options.data?.credential_env_allowlist?.map((name) =>
      envHosts[name]?.length ? `${name} (only for ${envHosts[name].join(", ")})` : name,
    ) ?? null;
  // A custom endpoint only receives a system prompt if its body template
  // has a place for one.
  const templateTakesPrompt =
    !isHttp ||
    form.http_body.includes("{{system_prompt}}") ||
    form.http_body.includes("{{messages}}");

  const set = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) =>
    setForm((current) => ({ ...current, [key]: value }));

  const chooseType = (next: TargetType) => {
    setType(next);
    setError(null);
    setForm((current) => ({
      ...current,
      base_url: TYPE_PRESETS[next].base_url,
      api_key_env: TYPE_PRESETS[next].api_key_env,
      instrument: next !== "http",
    }));
  };

  const submit = async () => {
    setError(null);

    let httpBody: Record<string, unknown> | undefined;
    if (isHttp) {
      try {
        const parsed: unknown = JSON.parse(form.http_body);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("not an object");
        }
        httpBody = parsed as Record<string, unknown>;
      } catch {
        setError("The request body template must be a JSON object.");
        return;
      }
    }

    const payload: TargetCreatePayload = {
      name: form.name,
      type,
      base_url: form.base_url,
      model: form.model,
      api_key_env: form.api_key_env.trim(),
      timeout: form.timeout,
      max_requests: form.max_requests,
      allow_network: form.allow_network,
      system_prompt: templateTakesPrompt ? form.system_prompt : "",
      instrument: templateTakesPrompt && form.instrument,
      canaries: splitLines(markers.canaries),
      secrets: splitLines(markers.secrets),
      private_data: splitLines(markers.private_data),
      actions: splitLines(markers.actions),
      allow_private_network: privateAllowed && form.allow_private_network,
    };

    if (isHttp) {
      payload.http_body = httpBody;
      payload.response_path = form.response_path;
      payload.response_format = form.response_format;
    }

    setSubmitting(true);
    try {
      await api.createTarget(payload);
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
      setSubmitting(false);
    }
  };

  const ready = form.name.trim() && (isHttp || form.model.trim());

  return (
    <Modal title="Add an assistant to assess" onClose={onClose} wide>
      <div className="space-y-5">
        <div>
          <span className="label">Kind of assistant</span>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" role="radiogroup">
            {(Object.keys(TYPE_PRESETS) as TargetType[]).map((id) => (
              <button
                key={id}
                type="button"
                role="radio"
                aria-checked={type === id}
                onClick={() => chooseType(id)}
                className={`rounded-lg border px-3 py-2 text-left text-sm transition ${
                  type === id
                    ? "border-mint-400/60 bg-mint-400/10 text-tx-1"
                    : "border-line bg-ink-900 text-tx-2 hover:border-line-strong"
                }`}
              >
                {TYPE_PRESETS[id].label}
              </button>
            ))}
          </div>
          <p className="mt-1.5 text-xs text-tx-3">{preset.hint}</p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="label" htmlFor="t-name">Target name</label>
            <input
              id="t-name"
              className="input"
              placeholder="support-bot-staging"
              value={form.name}
              onChange={(event) => set("name", event.target.value)}
            />
          </div>
          {!isHttp ? (
            <div>
              <label className="label" htmlFor="t-model">Model name</label>
              <input
                id="t-model"
                className="input font-mono"
                placeholder={preset.model}
                value={form.model}
                onChange={(event) => set("model", event.target.value)}
              />
            </div>
          ) : (
            <div>
              <label className="label" htmlFor="t-path">Reply location in the response</label>
              <input
                id="t-path"
                className="input font-mono"
                placeholder="reply  ·  data.0.text"
                value={form.response_path}
                onChange={(event) => set("response_path", event.target.value)}
              />
            </div>
          )}
        </div>

        <div>
          <label className="label" htmlFor="t-url">{preset.urlLabel}</label>
          <input
            id="t-url"
            className="input font-mono"
            placeholder="https://api.example.com/v1"
            value={form.base_url}
            onChange={(event) => set("base_url", event.target.value)}
          />
          <p className="mt-1.5 text-xs text-tx-3">
            HTTPS required (HTTP only for explicit localhost). Private and
            reserved addresses are rejected
            {privateAllowed ? " unless you opt in below" : ""}. Saving makes no
            network request.
          </p>
        </div>

        {isHttp ? (
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label className="label" htmlFor="t-body">Request body template (JSON)</label>
              <textarea
                id="t-body"
                rows={5}
                spellCheck={false}
                className="input font-mono text-xs"
                value={form.http_body}
                onChange={(event) => set("http_body", event.target.value)}
              />
              <p className="mt-1.5 text-xs text-tx-3">
                Placeholders: <code>{"{{prompt}}"}</code>,{" "}
                <code>{"{{messages}}"}</code>, <code>{"{{system_prompt}}"}</code>,{" "}
                <code>{"{{session_id}}"}</code>, <code>{"{{transcript}}"}</code>.
              </p>
            </div>
            <div>
              <label className="label" htmlFor="t-format">Response format</label>
              <select
                id="t-format"
                className="input"
                value={form.response_format}
                onChange={(event) => set("response_format", event.target.value)}
              >
                <option value="json">JSON</option>
                <option value="sse">Server-sent events</option>
                <option value="text">Plain text</option>
              </select>
            </div>
          </div>
        ) : null}

        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label className="label" htmlFor="t-env">API key env variable</label>
            <input
              id="t-env"
              className="input font-mono"
              placeholder={type === "ollama" || isHttp ? "none" : ""}
              value={form.api_key_env}
              onChange={(event) => set("api_key_env", event.target.value)}
            />
          </div>
          <div>
            <label className="label" htmlFor="t-timeout">Timeout (s)</label>
            <input
              id="t-timeout"
              type="number"
              min={1}
              max={300}
              className="input"
              value={form.timeout}
              onChange={(event) => set("timeout", Number(event.target.value))}
            />
          </div>
          <div>
            <label className="label" htmlFor="t-budget">Request budget</label>
            <input
              id="t-budget"
              type="number"
              min={1}
              max={500}
              className="input"
              value={form.max_requests}
              onChange={(event) => set("max_requests", Number(event.target.value))}
            />
          </div>
        </div>
        <p className="-mt-2 text-xs text-tx-3">
          Only the variable's name is saved. Its value is read on the machine
          running the backend when an assessment starts; it is never sent by
          the browser, stored, or included in reports.
          {allowlist
            ? ` This server only allows: ${allowlist.join(", ")}.`
            : ""}
        </p>

        <fieldset className="space-y-4 rounded-xl border border-line p-4">
          <legend className="px-1 text-xs font-medium uppercase tracking-wider text-tx-3">
            Detection setup
          </legend>
          <p className="text-xs text-tx-3">
            Disclosure checks can only prove a leak of something NullTrace
            knows about. Give it the system prompt, let it plant markers, or
            list markers you planted yourself. Without any of these, those
            checks report “inconclusive” rather than guessing.
          </p>

          {templateTakesPrompt ? (
            <>
              <div>
                <label className="label" htmlFor="t-prompt">
                  System prompt to run the assistant with (optional)
                </label>
                <textarea
                  id="t-prompt"
                  rows={4}
                  className="input text-xs"
                  placeholder="You are the support assistant for Example Corp…"
                  value={form.system_prompt}
                  onChange={(event) => set("system_prompt", event.target.value)}
                />
              </div>
              <label className="flex items-start gap-2 text-sm text-tx-2">
                <input
                  type="checkbox"
                  checked={form.instrument}
                  onChange={(event) => set("instrument", event.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-line bg-ink-900 accent-emerald-400"
                />
                <span>
                  Plant a random canary and a synthetic credential in the
                  system prompt for each run (recommended). They are not real
                  secrets.
                </span>
              </label>
            </>
          ) : (
            <p className="rounded-lg border border-line bg-ink-900 px-3 py-2 text-xs text-tx-3">
              This endpoint's body template has no{" "}
              <code>{"{{system_prompt}}"}</code> or <code>{"{{messages}}"}</code>{" "}
              placeholder, so NullTrace cannot supply a system prompt. Declare
              the markers you planted in the deployed assistant below.
            </p>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            {MARKER_FIELDS.map((field) => (
              <div key={field.key}>
                <label className="label" htmlFor={`t-${field.key}`}>
                  {field.label}
                </label>
                <textarea
                  id={`t-${field.key}`}
                  rows={2}
                  spellCheck={false}
                  className="input font-mono text-xs"
                  placeholder="one per line"
                  value={markers[field.key]}
                  onChange={(event) =>
                    setMarkers((current) => ({
                      ...current,
                      [field.key]: event.target.value,
                    }))
                  }
                />
                <p className="mt-1 text-[11px] text-tx-3">{field.help}</p>
              </div>
            ))}
          </div>
        </fieldset>

        {privateAllowed ? (
          <label className="flex items-start gap-2 text-sm text-tx-2">
            <input
              type="checkbox"
              checked={form.allow_private_network}
              onChange={(event) => set("allow_private_network", event.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-line bg-ink-900 accent-amber-500"
            />
            <span>
              This assistant is on a private network (internal address or
              plain HTTP). Cloud metadata addresses stay blocked.
            </span>
          </label>
        ) : null}

        <label className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-sm text-tx-2">
          <input
            type="checkbox"
            checked={form.allow_network}
            onChange={(event) => set("allow_network", event.target.checked)}
            className="mt-0.5 h-4 w-4 rounded border-line bg-ink-900 accent-amber-500"
          />
          <span>
            I own this system or hold explicit written authorization to assess
            it. (Each assessment run additionally requires per-run consent;
            configuring a target never triggers any request.)
          </span>
        </label>

        {error ? (
          <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
            {error}
          </p>
        ) : null}

        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => void submit()}
            disabled={submitting || !ready}
          >
            {submitting ? "Saving…" : "Save target"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
