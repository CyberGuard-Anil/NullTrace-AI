import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { KeyRound, LogOut } from "lucide-react";
import { useAuth } from "../components/AuthGate";
import { ChangePasswordForm, TwoStepPanel } from "../components/Account";
import { Logo } from "../components/Logo";
import { ErrorState, Spinner } from "../components/ui";
import {
  ACCOUNT_EVENT,
  api,
  getSelectedWorkspace,
  setSelectedWorkspace,
  setSessionToken,
  type Me,
} from "./api";
import { useAsync } from "./useAsync";

// What the signed-in person may do, in the workspace this tab is working
// in. The server enforces every one of these; this only decides what the
// interface offers, so nobody is shown a button that would be refused.
export type Role = "viewer" | "analyst" | "researcher" | "admin";

const RANK: Record<Role, number> = {
  viewer: 0,
  analyst: 1,
  researcher: 2,
  admin: 3,
};

export interface Session {
  me: Me;
  /** True when the person holds at least this role. */
  can: (role: Role) => boolean;
  /** A platform administrator working inside another workspace. */
  visiting: boolean;
  reload: () => void;
}

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession outside SessionProvider");
  return value;
}

function Screen({ children }: { children: ReactNode }) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-ink-950 p-4 sm:p-8">
      {children}
    </main>
  );
}

// Setup mode guarded by a shared token (NULLTRACE_API_TOKEN): ask for it
// here, since nothing behind this screen can load without it.
function SetupTokenPrompt({ onSaved }: { onSaved: () => void }) {
  const [token, setToken] = useState("");

  return (
    <form
      className="card w-full max-w-sm space-y-4 p-6"
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault();
        setSessionToken(token.trim());
        setToken("");
        onSaved();
      }}
    >
      <div className="flex justify-center">
        <Logo to="/" />
      </div>
      <p className="text-xs leading-relaxed text-tx-2">
        This installation has no accounts yet and is protected by a setup
        token. Enter the value of <code>NULLTRACE_API_TOKEN</code> that the
        operator set on the server.
      </p>
      <div>
        <label className="label" htmlFor="setup-token">Setup token</label>
        <input
          id="setup-token"
          type="password"
          className="input font-mono"
          autoFocus
          value={token}
          onChange={(event) => setToken(event.target.value)}
        />
      </div>
      <button type="submit" className="btn-primary w-full" disabled={!token.trim()}>
        <KeyRound className="h-4 w-4" aria-hidden /> Continue
      </button>
    </form>
  );
}

// An account with something left to do can do only that.
function AccountRequired({ me, onDone }: { me: Me; onDone: () => void }) {
  const { refresh } = useAuth();

  return (
    <Screen>
      <div className="card w-full max-w-2xl space-y-5 p-6">
        <div className="flex items-center justify-between gap-3">
          <Logo to="/" />
          <button
            type="button"
            className="btn-ghost py-1.5 text-xs"
            onClick={() => void api.logout().finally(refresh)}
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden /> Sign out
          </button>
        </div>
        {me.must_change_password ? (
          <>
            <div>
              <h1 className="text-base font-semibold">Choose your own password</h1>
              <p className="mt-1 text-xs leading-relaxed text-tx-2">
                An administrator set a temporary password for{" "}
                <strong className="text-tx-1">{me.username}</strong>. Replace
                it before you continue.
              </p>
            </div>
            <ChangePasswordForm onDone={onDone} currentLabel="Temporary password" />
          </>
        ) : (
          <>
            <div>
              <h1 className="text-base font-semibold">Set up two-step sign-in</h1>
              <p className="mt-1 text-xs leading-relaxed text-tx-2">
                This installation requires it for your account.
              </p>
            </div>
            <TwoStepPanel me={me} onChange={onDone} />
          </>
        )}
      </div>
    </Screen>
  );
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  const me = useAsync(() => api.me(), []);
  const reload = me.reload;

  useEffect(() => {
    window.addEventListener(ACCOUNT_EVENT, reload);
    return () => window.removeEventListener(ACCOUNT_EVENT, reload);
  }, [reload]);

  const selected = getSelectedWorkspace();

  if (!me.data) {
    if (!me.error) {
      return (
        <Screen>
          <Spinner label="Loading workspace…" />
        </Screen>
      );
    }
    if (me.errorStatus === 401 && status.setup_mode) {
      return (
        <Screen>
          <SetupTokenPrompt onSaved={reload} />
        </Screen>
      );
    }
    // The workspace this tab had opened is gone: offer the way back.
    const gone = selected !== "" && me.errorStatus === 404;
    return (
      <Screen>
        <div className="flex flex-col items-center">
          <ErrorState
            message={
              gone
                ? "This workspace no longer exists."
                : me.errorStatus === null
                  ? "The server could not be reached."
                  : me.error
            }
            onRetry={gone ? undefined : reload}
          />
          {selected !== "" ? (
            <button
              type="button"
              className="btn-ghost"
              onClick={() => {
                setSelectedWorkspace(null);
                window.location.assign("/app");
              }}
            >
              Back to my workspace
            </button>
          ) : null}
        </div>
      </Screen>
    );
  }

  if (me.data.must_change_password || me.data.mfa_setup_required) {
    return <AccountRequired me={me.data} onDone={reload} />;
  }

  // In setup mode there is no account: the default workspace is "own".
  const own = status.user?.workspace?.id ?? 1;
  const rank = RANK[me.data.role as Role] ?? 0;
  const session: Session = {
    me: me.data,
    can: (role) => rank >= RANK[role],
    visiting: selected !== "" && me.data.workspace.id !== own,
    reload,
  };

  return (
    <SessionContext.Provider value={session}>{children}</SessionContext.Provider>
  );
}
