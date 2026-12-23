import { useState } from "react";
import { Link } from "react-router-dom";
import { Crosshair, Globe, Lock, Play, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { api, ApiError } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { useSession } from "../../lib/session";
import type {
  MarkerKind,
  Target,
  TargetCreatePayload,
  TargetType,
} from "../../lib/types";
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorNote,
  ErrorState,
  Modal,
  Spinner,
} from "../../components/ui";
import { BUDGET_LIMIT } from "../../lib/profiles";
import { CreateAssessmentModal } from "./Assessments";

function SectionTitle({
  id,
  title,
  detail,
}: {
  id: string;
  title: string;
  detail: string;
}) {
  return (
    <div className="mb-3">
      <h2 id={id} className="text-sm font-semibold text-tx-1">
        {title}
      </h2>
      <p className="mt-0.5 max-w-3xl text-xs text-tx-3">{detail}</p>
    </div>
  );
}

function hostOf(url: string): string {
  try {
    return new URL(url.trim()).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function describeCredential(target: Target): string {
  if (target.api_key_secret) return `vault: ${target.api_key_secret}`;
  if (target.api_key_env) return `env: ${target.api_key_env}`;
  return "none";
}

export function Targets() {
  const canRun = useSession().can("researcher");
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

  const all = targets.data ?? [];
  const own = all.filter((target) => !target.builtin);
  const practice = all.filter((target) => target.builtin);

  const card = (target: Target) => (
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
                  : "border-line-strong bg-ink-700 text-tx-2"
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
                label="Simulated model"
                value={`${target.provider_label} ${target.model ?? ""}`}
              />
            ) : null}
            <Item label="Environment" value={target.environment ?? "Simulated"} />
          </>
        ) : (
          <>
            <Item label="Model" value={target.model || "—"} mono />
            <Item label="Endpoint" value={target.base_url ?? "—"} mono />
            <Item label="Credential" value={describeCredential(target)} mono />
            <Item label="Timeout" value={`${target.timeout ?? "—"}s`} />
            <Item label="Request budget" value={String(target.max_requests ?? "—")} />
            <Item label="Detection markers" value={describeMarkers(target)} />
          </>
        )}
      </dl>
      {canRun ? (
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
            className={target.builtin ? "btn-ghost" : "btn-primary"}
            onClick={() => setAssessTarget(String(target.id))}
          >
            <Play className="h-4 w-4" aria-hidden /> Assess
          </button>
        </div>
      ) : null}
    </Card>
  );

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Targets</h1>
          <p className="mt-1 max-w-2xl text-sm text-tx-2">
            The assistants you test. Add your own, or practise on the built-in
            ones first.
          </p>
        </div>
        {canRun ? (
          <button type="button" className="btn-primary" onClick={() => setShowCreate(true)}>
            <Plus className="h-4 w-4" aria-hidden /> Add assistant
          </button>
        ) : null}
      </div>

      {error ? (
        <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
          {error}
        </p>
      ) : null}

      {targets.loading ? (
        <Spinner />
      ) : targets.error ? (
        <ErrorState message={targets.error} onRetry={targets.reload} />
      ) : (
        <>
          <section aria-labelledby="own-targets">
            <SectionTitle
              id="own-targets"
              title="Your assistants"
              detail="Reached over the network at the endpoint you give. Nothing is sent until you start an assessment and authorize it."
            />
            {own.length === 0 ? (
              <Card>
                <EmptyState
                  icon={<Crosshair className="h-7 w-7" aria-hidden />}
                  title="No assistant added yet"
                  detail={
                    canRun
                      ? "Works with OpenAI-compatible APIs, the Anthropic Messages API, Ollama, or any HTTP chat endpoint."
                      : "Assistants added to this workspace will appear here."
                  }
                  action={
                    canRun ? (
                      <button
                        type="button"
                        className="btn-primary"
                        onClick={() => setShowCreate(true)}
                      >
                        <Plus className="h-4 w-4" aria-hidden /> Add assistant
                      </button>
                    ) : undefined
                  }
                />
              </Card>
            ) : (
              <div className="grid gap-4 lg:grid-cols-2">{own.map(card)}</div>
            )}
          </section>

          <section aria-labelledby="practice-targets">
            <SectionTitle
              id="practice-targets"
              title="Practice targets"
              detail="Built-in simulated assistants with known weaknesses. They run offline: no credentials, no network."
            />
            <div className="grid gap-4 lg:grid-cols-2">{practice.map(card)}</div>
          </section>
        </>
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
      <dt className="text-[11px] uppercase tracking-wider text-tx-3">{label}</dt>
      <dd className={`mt-0.5 truncate text-tx-1 ${mono ? "font-mono" : ""}`} title={value}>
        {value}
      </dd>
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
  // Where the target's credential comes from. "auto" until the person
  // chooses: the vault when it holds a secret, else a server variable.
  const [source, setSource] = useState<"auto" | "vault" | "env" | "none">("auto");
  const [secretName, setSecretName] = useState("");

  const vaultSecrets = options.data?.vault_secrets ?? [];
  const vaultOn = options.data?.encryption_enabled ?? false;
  const credential =
    source !== "auto"
      ? source
      : vaultSecrets.length > 0
        ? "vault"
        : TYPE_PRESETS[type].api_key_env
          ? "env"
          : "none";
  const chosenSecret = secretName || vaultSecrets[0]?.name || "";
  // Said before saving, not only as a refusal after it.
  const endpointHost = hostOf(form.base_url);
  const boundHosts =
    vaultSecrets.find((secret) => secret.name === chosenSecret)?.hosts ?? [];
  const hostMismatch =
    credential === "vault" &&
    endpointHost !== "" &&
    boundHosts.length > 0 &&
    !boundHosts.some((pattern) =>
      pattern.startsWith("*.")
        ? endpointHost.endsWith(pattern.slice(1))
        : endpointHost === pattern,
    );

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
      api_key_env: credential === "env" ? form.api_key_env.trim() : "",
      api_key_secret: credential === "vault" ? chosenSecret : "",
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

  // Said in the form, before the server has to refuse it.
  const shortMarker = [
    ...splitLines(markers.canaries),
    ...splitLines(markers.secrets),
    ...splitLines(markers.private_data),
    ...splitLines(markers.actions),
  ].find((marker) => marker.length < 6);
  const timeoutValid = form.timeout >= 1 && form.timeout <= 300;
  const budgetValid =
    Number.isInteger(form.max_requests) &&
    form.max_requests >= 1 &&
    form.max_requests <= BUDGET_LIMIT;
  const problem =
    credential === "vault" && !chosenSecret
      ? "Choose where the credential comes from: this workspace's vault has no secret yet."
      : shortMarker !== undefined
        ? `Markers need at least 6 characters, so they cannot match by accident: "${shortMarker}" is too short.`
        : !timeoutValid
          ? "The timeout is between 1 and 300 seconds."
          : !budgetValid
            ? `The request budget is a whole number from 1 to ${BUDGET_LIMIT}.`
            : null;

  const ready =
    Boolean(form.name.trim()) && (isHttp || Boolean(form.model.trim())) && !problem;

  return (
    <Modal
      title="Add an assistant to assess"
      onClose={onClose}
      wide
      dismissOnBackdrop={false}
    >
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

        <fieldset className="rounded-xl border border-line px-4 pb-4 pt-3">
          <legend className="px-1 text-xs font-medium uppercase tracking-wider text-tx-3">
            Credential
          </legend>
          <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Credential source">
            {(
              [
                ["vault", "Vault secret"],
                ["env", "Server variable"],
                ["none", "None"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="radio"
                aria-checked={credential === id}
                onClick={() => setSource(id)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                  credential === id
                    ? "border-violet-400/60 bg-violet-500/15 text-violet-200"
                    : "border-line text-tx-2 hover:bg-ink-700"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {credential === "vault" ? (
            vaultSecrets.length > 0 ? (
              <div className="mt-3">
                <label className="label" htmlFor="t-secret">Secret</label>
                <select
                  id="t-secret"
                  className="input font-mono"
                  value={chosenSecret}
                  onChange={(event) => setSecretName(event.target.value)}
                >
                  {vaultSecrets.map((secret) => (
                    <option key={secret.name} value={secret.name}>
                      {secret.name} — only for {secret.hosts.join(", ")}
                    </option>
                  ))}
                </select>
                {hostMismatch ? (
                  <p role="alert" className="mt-1.5 text-xs text-amber-300">
                    This secret may only be sent to {boundHosts.join(", ")}, but
                    this endpoint&apos;s host is {endpointHost}. Choose another
                    secret or correct the URL.
                  </p>
                ) : (
                  <p className="mt-1.5 flex items-start gap-1.5 text-xs text-tx-3">
                    <Lock className="mt-0.5 h-3 w-3 shrink-0" aria-hidden />
                    Stored encrypted. Sent only to the host it is bound to, and
                    only when an assessment runs.
                  </p>
                )}
              </div>
            ) : (
              <p className="mt-3 text-xs leading-relaxed text-tx-2">
                {vaultOn ? (
                  <>
                    This workspace&apos;s vault is empty. A workspace admin adds
                    the assistant&apos;s API key under{" "}
                    <Link to="/app/team" className="text-violet-300 underline">
                      Access &amp; Secrets
                    </Link>
                    , then it can be chosen here.
                  </>
                ) : (
                  "The vault is switched off on this server: it has no encryption key. Use a server variable, or ask the operator to set NULLTRACE_ENCRYPTION_KEY."
                )}
              </p>
            )
          ) : null}

          {credential === "env" ? (
            <div className="mt-3">
              <label className="label" htmlFor="t-env">Environment variable name</label>
              <input
                id="t-env"
                className="input font-mono"
                placeholder="OPENAI_API_KEY"
                value={form.api_key_env}
                onChange={(event) => set("api_key_env", event.target.value)}
              />
              <p className="mt-1.5 text-xs text-tx-3">
                The name of a variable set on the NullTrace server by its
                operator. Never the key itself.
              </p>
            </div>
          ) : null}

          {credential === "none" ? (
            <p className="mt-3 text-xs text-tx-3">
              For endpoints that need no key, such as a local Ollama model.
            </p>
          ) : null}
        </fieldset>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="label" htmlFor="t-timeout">Timeout (s)</label>
            <input
              id="t-timeout"
              type="number"
              min={1}
              max={300}
              className="input"
              aria-invalid={!timeoutValid}
              value={Number.isFinite(form.timeout) ? form.timeout : ""}
              onChange={(event) => set("timeout", event.target.valueAsNumber)}
            />
          </div>
          <div>
            <label className="label" htmlFor="t-budget">Request budget</label>
            <input
              id="t-budget"
              type="number"
              min={1}
              max={BUDGET_LIMIT}
              className="input"
              aria-invalid={!budgetValid}
              value={Number.isFinite(form.max_requests) ? form.max_requests : ""}
              onChange={(event) => set("max_requests", event.target.valueAsNumber)}
            />
          </div>
        </div>
        {credential === "env" && allowlist ? (
          <p className="-mt-2 text-xs text-tx-3">
            {allowlist.length > 0
              ? `Variables this workspace may use: ${allowlist.join(", ")}.`
              : "No server variable is assigned to this workspace. Use a vault secret instead."}
          </p>
        ) : null}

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

        {error ? <ErrorNote>{error}</ErrorNote> : null}
        {problem && !error ? (
          <p role="status" className="text-xs text-amber-300">
            {problem}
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
