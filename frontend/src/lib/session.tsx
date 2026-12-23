import { createContext, useContext, type ReactNode } from "react";
import { ErrorState, Spinner } from "../components/ui";
import {
  api,
  getSelectedWorkspace,
  setSelectedWorkspace,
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

export function SessionProvider({ children }: { children: ReactNode }) {
  const me = useAsync(() => api.me(), []);

  if (!me.data) {
    // If the session cannot load (the workspace this tab had opened was
    // deleted, the server is down) the person gets a way out.
    const selected = getSelectedWorkspace() !== "";
    return (
      <div className="flex min-h-full items-center justify-center bg-ink-950 p-8">
        {me.error ? (
          <ErrorState
            message={
              selected
                ? "This workspace could not be opened. It may have been deleted."
                : me.error
            }
            onRetry={() => {
              if (selected) {
                setSelectedWorkspace(null);
                window.location.assign("/app");
              } else {
                me.reload();
              }
            }}
          />
        ) : (
          <Spinner label="Loading workspace…" />
        )}
      </div>
    );
  }

  const rank = RANK[me.data.role as Role] ?? 0;
  const session: Session = {
    me: me.data,
    can: (role) => rank >= RANK[role],
    visiting: getSelectedWorkspace() !== "",
    reload: me.reload,
  };

  return (
    <SessionContext.Provider value={session}>{children}</SessionContext.Provider>
  );
}
