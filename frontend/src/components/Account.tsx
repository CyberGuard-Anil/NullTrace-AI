import { useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, ShieldCheck, ShieldOff, Smartphone } from "lucide-react";
import { api, ApiError, type Me } from "../lib/api";
import { ErrorNote } from "./ui";

function message(err: unknown): string {
  return err instanceof ApiError || err instanceof Error ? err.message : String(err);
}

/** Change one's own password. Every other session is signed out. */
export function ChangePasswordForm({
  onDone,
  currentLabel = "Current password",
}: {
  onDone: () => void;
  currentLabel?: string;
}) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  const mismatch = again !== "" && next !== again;
  const ready = current !== "" && next.length >= 8 && next === again && !busy;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    setDone(false);
    try {
      await api.changePassword(current, next);
      setDone(true);
      onDone();
    } catch (err) {
      setError(message(err));
    } finally {
      // Typed passwords do not stay in the page, whatever happened.
      setCurrent("");
      setNext("");
      setAgain("");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3" autoComplete="off">
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <label className="label" htmlFor="pw-current">{currentLabel}</label>
          <input
            id="pw-current"
            type="password"
            className="input"
            autoComplete="current-password"
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
          />
        </div>
        <div>
          <label className="label" htmlFor="pw-new">New password</label>
          <input
            id="pw-new"
            type="password"
            className="input"
            autoComplete="new-password"
            minLength={8}
            aria-describedby="pw-rules"
            value={next}
            onChange={(event) => setNext(event.target.value)}
          />
        </div>
        <div>
          <label className="label" htmlFor="pw-again">New password again</label>
          <input
            id="pw-again"
            type="password"
            className="input"
            autoComplete="new-password"
            aria-invalid={mismatch}
            value={again}
            onChange={(event) => setAgain(event.target.value)}
          />
        </div>
      </div>
      <p id="pw-rules" className="text-xs text-tx-3">
        At least 8 characters, not a common password, and not containing your
        username. A long phrase is better than a short puzzle.
        {mismatch ? (
          <span className="ml-1 text-amber-300">The two new passwords differ.</span>
        ) : null}
      </p>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {done ? (
        <p role="status" className="flex items-center gap-1.5 text-xs text-mint-300">
          <Check className="h-3.5 w-3.5" aria-hidden /> Password changed. Other
          sessions were signed out.
        </p>
      ) : null}
      <div className="flex justify-end">
        <button type="submit" className="btn-primary" disabled={!ready}>
          <KeyRound className="h-4 w-4" aria-hidden />
          {busy ? "Changing…" : "Change password"}
        </button>
      </div>
    </form>
  );
}

function grouped(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/** Turn two-step sign-in on or off for one's own account. */
export function TwoStepPanel({ me, onChange }: { me: Me; onChange: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(
    null,
  );
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  // The codes are shown once; the person confirms before they go away.
  if (recovery) {
    return (
      <div className="space-y-3">
        <p className="flex items-center gap-2 text-sm font-medium text-mint-300">
          <ShieldCheck className="h-4 w-4" aria-hidden /> Two-step sign-in is on
        </p>
        <p className="text-xs leading-relaxed text-tx-2">
          Save these recovery codes somewhere safe, such as a password manager.
          Each one signs you in once if you lose your phone.{" "}
          <strong className="text-tx-1">They are not shown again.</strong>
        </p>
        <ul className="grid grid-cols-2 gap-2 rounded-lg border border-line bg-ink-900 p-3 font-mono text-sm text-tx-1 sm:grid-cols-4">
          {recovery.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <div className="flex flex-wrap justify-end gap-2">
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              void navigator.clipboard
                ?.writeText(recovery.join("\n"))
                .then(() => setCopied(true));
            }}
          >
            <Copy className="h-4 w-4" aria-hidden /> {copied ? "Copied" : "Copy"}
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => {
              setRecovery(null);
              setSetup(null);
              onChange();
            }}
          >
            I have saved them
          </button>
        </div>
      </div>
    );
  }

  if (me.mfa_enabled) {
    return (
      <form
        className="space-y-3"
        autoComplete="off"
        onSubmit={(event) => {
          event.preventDefault();
          void run(async () => {
            try {
              await api.mfaDisable(password, code);
              onChange();
            } finally {
              setPassword("");
              setCode("");
            }
          });
        }}
      >
        <p className="flex items-center gap-2 text-sm font-medium text-mint-300">
          <ShieldCheck className="h-4 w-4" aria-hidden /> Two-step sign-in is on
        </p>
        <p className="text-xs text-tx-2">
          {me.recovery_codes_left} recovery code
          {me.recovery_codes_left === 1 ? "" : "s"} left.
          {me.recovery_codes_left <= 2
            ? " Turn two-step sign-in off and on again to get a new set."
            : ""}
        </p>
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="label" htmlFor="mfa-off-password">Password</label>
            <input
              id="mfa-off-password"
              type="password"
              className="input"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </div>
          <div>
            <label className="label" htmlFor="mfa-off-code">
              Code from your app, or a recovery code
            </label>
            <input
              id="mfa-off-code"
              className="input font-mono"
              autoComplete="one-time-code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
            />
          </div>
        </div>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        <div className="flex justify-end">
          <button
            type="submit"
            className="btn-danger"
            disabled={busy || !password || !code}
          >
            <ShieldOff className="h-4 w-4" aria-hidden /> Turn off
          </button>
        </div>
      </form>
    );
  }

  if (setup) {
    return (
      <form
        className="space-y-3"
        autoComplete="off"
        onSubmit={(event) => {
          event.preventDefault();
          void run(async () => {
            const result = await api.mfaEnable(code);
            setCode("");
            setRecovery(result.recovery_codes);
          });
        }}
      >
        <ol className="list-decimal space-y-2 pl-5 text-xs leading-relaxed text-tx-2">
          <li>
            Open an authenticator app (Google Authenticator, Microsoft
            Authenticator, 1Password, Aegis…) and add an account by entering
            this setup key:
            <span className="mt-1.5 block select-all break-all rounded-lg border border-line bg-ink-900 px-3 py-2 font-mono text-sm tracking-wider text-tx-1">
              {grouped(setup.secret)}
            </span>
            <a
              href={setup.otpauth_uri}
              className="mt-1.5 inline-flex items-center gap-1 text-violet-300 underline"
            >
              <Smartphone className="h-3.5 w-3.5" aria-hidden /> On this device:
              open in the authenticator app
            </a>
          </li>
          <li>Enter the 6-digit code the app shows.</li>
        </ol>
        <div className="max-w-xs">
          <label className="label" htmlFor="mfa-code">Code</label>
          <input
            id="mfa-code"
            className="input font-mono tracking-widest"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={7}
            data-autofocus
            value={code}
            onChange={(event) => setCode(event.target.value)}
          />
        </div>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={() => setSetup(null)}>
            Cancel
          </button>
          <button
            type="submit"
            className="btn-primary"
            disabled={busy || code.replace(/\D/g, "").length !== 6}
          >
            Turn on
          </button>
        </div>
      </form>
    );
  }

  return (
    <form
      className="space-y-3"
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault();
        void run(async () => {
          try {
            setSetup(await api.mfaSetup(password));
          } finally {
            setPassword("");
          }
        });
      }}
    >
      <p className="text-xs leading-relaxed text-tx-2">
        After your password, sign-in asks for a code from an app on your phone.
        Someone who learns your password still cannot get in.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1 basis-56">
          <label className="label" htmlFor="mfa-password">
            Your password, to start
          </label>
          <input
            id="mfa-password"
            type="password"
            className="input"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </div>
        <button type="submit" className="btn-primary" disabled={busy || !password}>
          <ShieldCheck className="h-4 w-4" aria-hidden /> Set up
        </button>
      </div>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </form>
  );
}
