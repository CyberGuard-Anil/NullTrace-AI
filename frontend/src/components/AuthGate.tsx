import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { LogIn, ShieldCheck } from "lucide-react";
import { api, ApiError, SIGNED_OUT_EVENT, type AuthStatus } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Logo } from "./Logo";
import { ErrorNote, Spinner } from "./ui";

interface AuthContextValue {
  status: AuthStatus;
  refresh: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthGate");
  return value;
}

export function AuthGate({ children }: { children: ReactNode }) {
  const status = useAsync(() => api.authStatus(), []);
  const [ended, setEnded] = useState(false);
  const reload = status.reload;

  // Any request that finds the session gone brings the person back here.
  useEffect(() => {
    const onSignedOut = () => {
      setEnded(true);
      reload();
    };
    window.addEventListener(SIGNED_OUT_EVENT, onSignedOut);
    return () => window.removeEventListener(SIGNED_OUT_EVENT, onSignedOut);
  }, [reload]);

  if (status.loading) return <Spinner label="Checking session…" />;

  // If the status call itself fails (backend down), show the login form so
  // the user can retry rather than a blank screen.
  const data: AuthStatus = status.data ?? {
    setup_mode: false,
    authenticated: false,
    user: null,
  };

  const open = data.setup_mode || data.authenticated;

  if (!open) {
    return (
      <LoginScreen
        notice={
          status.error
            ? "The server could not be reached. Check that it is running."
            : ended
              ? "Your session has ended. Sign in again to continue."
              : null
        }
        onSuccess={() => {
          setEnded(false);
          status.reload();
        }}
      />
    );
  }

  return (
    <AuthContext.Provider value={{ status: data, refresh: status.reload }}>
      {children}
    </AuthContext.Provider>
  );
}

function LoginScreen({
  onSuccess,
  notice,
}: {
  onSuccess: () => void;
  notice: string | null;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  // Accounts with two-step sign-in are asked for a code after the password.
  const [step, setStep] = useState<"password" | "code">("password");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = useCallback(
    async (event: React.FormEvent) => {
      event.preventDefault();
      setBusy(true);
      setError(null);
      try {
        await api.login(username, password, step === "code" ? code : "");
        onSuccess();
      } catch (err) {
        if (err instanceof ApiError && err.mfaRequired) {
          setStep("code");
        } else {
          setError(err instanceof ApiError ? err.message : String(err));
          setCode("");
        }
        setBusy(false);
      }
    },
    [username, password, code, step, onSuccess],
  );

  return (
    <main className="flex min-h-screen items-center justify-center bg-ink-950 px-4">
      <div className="hero-glow absolute inset-0" aria-hidden />
      <div className="card relative w-full max-w-sm p-6">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <Logo to="/" />
          <h1 className="flex items-center gap-1.5 text-xs font-normal text-tx-3">
            <ShieldCheck className="h-3.5 w-3.5 text-mint-300" aria-hidden />
            {step === "code" ? "Two-step sign-in" : "Sign in to your workspace"}
          </h1>
        </div>
        {notice && !error ? (
          <p
            role="status"
            className="mb-4 rounded-lg border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-xs text-amber-200"
          >
            {notice}
          </p>
        ) : null}
        <form onSubmit={submit} className="space-y-4">
          {step === "password" ? (
            <>
              <div>
                <label className="label" htmlFor="username">
                  Username
                </label>
                <input
                  id="username"
                  className="input"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  autoFocus
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  required
                />
              </div>
              <div>
                <label className="label" htmlFor="password">
                  Password
                </label>
                <input
                  id="password"
                  type="password"
                  className="input"
                  autoComplete="current-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  required
                />
              </div>
            </>
          ) : (
            <div>
              <label className="label" htmlFor="code">
                Code from your authenticator app
              </label>
              <input
                id="code"
                className="input font-mono tracking-widest"
                autoComplete="one-time-code"
                autoFocus
                value={code}
                onChange={(event) => setCode(event.target.value)}
                required
              />
              <p className="mt-1.5 text-xs text-tx-3">
                Lost your phone? Enter one of your recovery codes instead.
              </p>
            </div>
          )}
          {error ? <ErrorNote>{error}</ErrorNote> : null}
          <button
            type="submit"
            className="btn-primary w-full"
            disabled={
              busy || !username || !password || (step === "code" && !code.trim())
            }
          >
            <LogIn className="h-4 w-4" aria-hidden />
            {busy ? "Signing in…" : step === "code" ? "Verify" : "Sign in"}
          </button>
          {step === "code" ? (
            <button
              type="button"
              className="w-full text-center text-xs text-tx-3 underline hover:text-tx-1"
              onClick={() => {
                setStep("password");
                setCode("");
                setPassword("");
                setError(null);
              }}
            >
              Use a different account
            </button>
          ) : null}
        </form>
        <p className="mt-4 text-center text-[11px] leading-relaxed text-tx-3">
          No account, or forgot your password? Ask the administrator of your
          workspace: they can create one or reset it.
        </p>
      </div>
    </main>
  );
}
