import { useState } from "react";
import { Navigate } from "react-router-dom";
import {
  Dices,
  Info,
  KeyRound,
  Lock,
  LockOpen,
  Plus,
  ShieldCheck,
  Trash2,
  UserPlus,
} from "lucide-react";
import {
  api,
  getSelectedWorkspace,
  setSelectedWorkspace,
  type PlatformUser,
  type VaultSecret,
  type Workspace,
} from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { useSession } from "../../lib/session";
import { useAuth } from "../../components/AuthGate";
import { formatDateTime } from "../../lib/format";
import {
  Card,
  CardHeader,
  ErrorNote,
  ErrorState,
  Modal,
  Spinner,
} from "../../components/ui";

const ROLES = [
  { id: "viewer", hint: "reads results and reports" },
  { id: "analyst", hint: "also reviews findings" },
  { id: "researcher", hint: "also adds assistants and runs assessments" },
  { id: "admin", hint: "also manages this workspace's users" },
];

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// Switching changes what every page shows, so the page is loaded again.
function openWorkspace(id: number | null) {
  setSelectedWorkspace(id);
  window.location.assign("/app");
}

function DeleteWorkspace({
  workspace,
  onClose,
  onDeleted,
}: {
  workspace: Workspace;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.deleteWorkspace(workspace.id, typed);
      if (getSelectedWorkspace() === String(workspace.id)) {
        setSelectedWorkspace(null);
      }
      onDeleted();
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  };

  return (
    <Modal title={`Delete workspace "${workspace.name}"`} onClose={onClose}>
      <div className="space-y-4 text-sm text-tx-2">
        <p>
          This permanently removes everything in the workspace:{" "}
          <strong className="text-tx-1">
            {workspace.users} users, {workspace.targets} assistants,{" "}
            {workspace.assessments} assessments and {workspace.findings} findings
          </strong>
          , with their reports, stored secrets and audit log. It cannot be
          undone.
        </p>
        <div>
          <label className="label" htmlFor="ws-confirm">
            Type the workspace name to confirm
          </label>
          <input
            id="ws-confirm"
            className="input"
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            placeholder={workspace.name}
            autoComplete="off"
          />
        </div>
        {error ? <p className="text-xs text-red-300">{error}</p> : null}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="btn-danger"
            disabled={busy || typed.trim() !== workspace.name}
            onClick={() => void remove()}
          >
            <Trash2 className="h-4 w-4" aria-hidden /> Delete everything
          </button>
        </div>
      </div>
    </Modal>
  );
}

function Workspaces({ currentId }: { currentId: number }) {
  const list = useAsync(() => api.workspaces(), []);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<Workspace | null>(null);
  const [busy, setBusy] = useState(false);

  const create = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.createWorkspace(name);
      setName("");
      list.reload();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Workspaces"
        subtitle="One per customer or team. Nothing in a workspace is visible from another one."
      />
      {list.loading ? <Spinner /> : null}
      {list.error ? <ErrorState message={list.error} onRetry={list.reload} /> : null}
      {list.data ? (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-sm">
            <thead className="text-[11px] uppercase tracking-wider text-tx-3">
              <tr>
                <th className="px-5 py-2 font-medium">Name</th>
                <th className="px-3 py-2 font-medium">Slug</th>
                <th className="px-3 py-2 font-medium">Users</th>
                <th className="px-3 py-2 font-medium">Assistants</th>
                <th className="px-3 py-2 font-medium">Assessments</th>
                <th className="px-3 py-2 font-medium">Findings</th>
                <th className="px-5 py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {list.data.map((workspace) => (
                <tr key={workspace.id}>
                  <td className="whitespace-nowrap px-5 py-2.5 font-medium text-tx-1">
                    {workspace.name}
                    {workspace.id === currentId ? (
                      <span className="chip ml-2 whitespace-nowrap border-violet-400/30 bg-violet-500/10 text-violet-300">
                        working here
                      </span>
                    ) : null}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-xs text-tx-2">
                    {workspace.slug}
                  </td>
                  <td className="px-3 py-2.5 text-tx-2">{workspace.users}</td>
                  <td className="px-3 py-2.5 text-tx-2">{workspace.targets}</td>
                  <td className="px-3 py-2.5 text-tx-2">{workspace.assessments}</td>
                  <td className="px-3 py-2.5 text-tx-2">{workspace.findings}</td>
                  <td className="whitespace-nowrap px-5 py-2.5 text-right">
                    {workspace.id !== currentId ? (
                      <button
                        type="button"
                        className="btn-ghost mr-2"
                        onClick={() => openWorkspace(workspace.id)}
                      >
                        Open
                      </button>
                    ) : null}
                    {workspace.slug !== "default" ? (
                      <button
                        type="button"
                        className="rounded-md px-2 py-1 text-tx-3 hover:bg-ink-700 hover:text-red-300"
                        onClick={() => setDeleting(workspace)}
                        aria-label={`Delete workspace ${workspace.name}`}
                      >
                        <Trash2 className="h-4 w-4" aria-hidden />
                      </button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <div className="flex flex-wrap items-end gap-3 border-t border-line px-5 py-4">
        <div className="min-w-56 flex-1">
          <label className="label" htmlFor="ws-name">New workspace</label>
          <input
            id="ws-name"
            className="input"
            placeholder="Customer or team name"
            value={name}
            maxLength={80}
            onChange={(event) => setName(event.target.value)}
          />
        </div>
        <button
          type="button"
          className="btn-primary"
          disabled={name.trim().length < 2}
          onClick={() => void create()}
        >
          <Plus className="h-4 w-4" aria-hidden /> Create workspace
        </button>
        {error ? <p className="w-full text-xs text-red-300">{error}</p> : null}
      </div>
      {deleting ? (
        <DeleteWorkspace
          workspace={deleting}
          onClose={() => setDeleting(null)}
          onDeleted={() => {
            const wasCurrent = deleting.id === currentId;
            setDeleting(null);
            if (wasCurrent) openWorkspace(null);
            else list.reload();
          }}
        />
      ) : null}
    </Card>
  );
}

// A temporary password an administrator can read out or paste: four
// groups from an alphabet without look-alike characters (about 100 bits).
function temporaryPassword(): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const values = new Uint32Array(20);
  crypto.getRandomValues(values);
  const letters = Array.from(values, (value) => alphabet[value % alphabet.length]);
  return [0, 5, 10, 15].map((start) => letters.slice(start, start + 5).join("")).join("-");
}

function ResetPassword({
  user,
  onClose,
}: {
  user: PlatformUser;
  onClose: () => void;
}) {
  const [value, setValue] = useState("");
  const [shown, setShown] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.resetUserPassword(user.id, value);
      setDone(true);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Reset the password of ${user.username}`} onClose={onClose}>
      {done ? (
        <div className="space-y-4 text-sm text-tx-2">
          <p>
            Done. Give <strong className="text-tx-1">{user.username}</strong>{" "}
            the temporary password over a channel you trust. They are signed
            out everywhere and must choose their own password at the next
            sign-in.
          </p>
          {shown ? (
            <p className="select-all rounded-lg border border-line bg-ink-900 px-3 py-2 font-mono text-sm text-tx-1">
              {value}
            </p>
          ) : null}
          <div className="flex justify-end">
            <button type="button" className="btn-primary" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      ) : (
        <form
          className="space-y-4"
          autoComplete="off"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <p className="text-xs leading-relaxed text-tx-2">
            Set a temporary password. It works once: at sign-in the user has to
            replace it with their own.
          </p>
          <div>
            <label className="label" htmlFor="reset-pass">Temporary password</label>
            <div className="flex gap-2">
              <input
                id="reset-pass"
                type={shown ? "text" : "password"}
                className="input font-mono"
                autoComplete="new-password"
                value={value}
                onChange={(event) => setValue(event.target.value)}
              />
              <button
                type="button"
                className="btn-ghost shrink-0"
                onClick={() => {
                  setValue(temporaryPassword());
                  setShown(true);
                }}
              >
                <Dices className="h-4 w-4" aria-hidden /> Generate
              </button>
            </div>
          </div>
          {error ? <ErrorNote>{error}</ErrorNote> : null}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-ghost" onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn-primary"
              disabled={busy || value.length < 8}
            >
              Reset password
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

type Pending =
  | { kind: "password"; user: PlatformUser }
  | { kind: "delete"; user: PlatformUser }
  | { kind: "mfa"; user: PlatformUser };

function Members({ workspaceName }: { workspaceName: string }) {
  const { me } = useSession();
  const { status, refresh } = useAuth();
  // No account exists yet: the form below creates the first administrator.
  const first = status.setup_mode && !status.authenticated;
  const users = useAsync(() => api.users(), []);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Pending | null>(null);

  const act = async (work: () => Promise<unknown>, after?: () => void) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await work();
      after?.();
      users.reload();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  const add = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    const name = username.trim();
    try {
      if (first) {
        // The first account administers the installation and lives in the
        // default workspace, whichever workspace this tab has open.
        await api.createUser({
          username: name,
          password,
          role: "admin",
          workspace_id: 1,
        });
        // Setup mode has just ended: continue as that administrator.
        await api.login(name, password);
        setPassword("");
        refresh();
        return;
      }
      await api.createUser({ username: name, password, role });
      setUsername("");
      setPassword("");
      users.reload();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  // Changing an account is for another administrator, never oneself, and
  // only a platform administrator may change a platform administrator.
  const locked = (user: PlatformUser) =>
    (me.authenticated && user.username === me.username) ||
    (user.platform_admin && !me.platform_admin);

  return (
    <Card>
      <CardHeader
        title={first ? "Create the first administrator" : `Users of ${workspaceName}`}
        subtitle={
          first
            ? "Until this account exists, anyone who can reach this address has full access. Creating it closes setup mode and signs you in."
            : "A user signs in to this workspace only and never sees another one."
        }
      />
      {users.loading && !users.data ? <Spinner /> : null}
      {users.error && !users.data ? (
        <ErrorState message={users.error} onRetry={users.reload} />
      ) : null}
      {users.data ? (
        <>
          {users.data.length > 0 ? (
            <ul className="divide-y divide-line">
              {users.data.map((user) => (
                <li
                  key={user.id}
                  className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-5 py-3 text-sm"
                >
                  <span className="flex min-w-0 flex-wrap items-center gap-2">
                    <span
                      className={`break-all ${
                        user.disabled ? "text-tx-3 line-through" : "text-tx-1"
                      }`}
                    >
                      {user.username}
                    </span>
                    {me.authenticated && user.username === me.username ? (
                      <span className="chip border-line text-tx-3">you</span>
                    ) : null}
                    {user.disabled ? (
                      <span className="chip border-line text-tx-3">disabled</span>
                    ) : null}
                    {user.platform_admin ? (
                      <span className="chip border-amber-400/30 bg-amber-400/10 text-amber-300">
                        platform admin
                      </span>
                    ) : null}
                    {user.mfa_enabled ? (
                      <span className="chip border-mint-400/30 bg-mint-400/10 text-mint-300">
                        <ShieldCheck className="h-3 w-3" aria-hidden /> two-step
                      </span>
                    ) : null}
                    {user.must_change_password ? (
                      <span className="chip border-amber-400/30 bg-amber-400/10 text-amber-300">
                        temporary password
                      </span>
                    ) : null}
                  </span>
                  {locked(user) ? (
                    <span className="chip border-line text-tx-2">{user.role}</span>
                  ) : (
                    <span className="flex flex-wrap items-center gap-2">
                      <label className="sr-only" htmlFor={`role-${user.id}`}>
                        Role of {user.username}
                      </label>
                      <select
                        id={`role-${user.id}`}
                        className="input w-auto py-1.5 text-xs"
                        value={user.role}
                        disabled={busy || user.platform_admin}
                        onChange={(event) =>
                          void act(() => api.setUserRole(user.id, event.target.value))
                        }
                      >
                        {ROLES.map((item) => (
                          <option key={item.id} value={item.id}>
                            {item.id}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className="btn-ghost py-1.5 text-xs"
                        onClick={() => setPending({ kind: "password", user })}
                      >
                        Reset password
                      </button>
                      {user.mfa_enabled ? (
                        <button
                          type="button"
                          className="btn-ghost py-1.5 text-xs"
                          onClick={() => setPending({ kind: "mfa", user })}
                        >
                          Reset two-step
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="btn-ghost py-1.5 text-xs"
                        disabled={busy}
                        onClick={() =>
                          void act(() => api.setUserDisabled(user.id, !user.disabled))
                        }
                      >
                        {user.disabled ? "Enable" : "Disable"}
                      </button>
                      <button
                        type="button"
                        className="btn-ghost py-1.5 text-xs"
                        aria-label={`Delete ${user.username}`}
                        onClick={() => setPending({ kind: "delete", user })}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden />
                      </button>
                    </span>
                  )}
                </li>
              ))}
            </ul>
          ) : !first ? (
            <p className="px-5 py-4 text-xs text-tx-3">
              No users in this workspace yet.
            </p>
          ) : null}
          <form
            className={`grid gap-3 px-5 py-4 sm:grid-cols-4 ${
              users.data.length > 0 || !first ? "border-t border-line" : ""
            }`}
            autoComplete="off"
            onSubmit={(event) => {
              event.preventDefault();
              void add();
            }}
          >
            <div>
              <label className="label" htmlFor="u-name">Username</label>
              <input
                id="u-name"
                className="input"
                value={username}
                maxLength={64}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                onChange={(event) => setUsername(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="u-pass">Password</label>
              <input
                id="u-pass"
                type="password"
                className="input"
                value={password}
                minLength={8}
                autoComplete="new-password"
                aria-describedby="u-pass-rules"
                onChange={(event) => setPassword(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="u-role">Role</label>
              {first ? (
                <p id="u-role" className="input bg-ink-900 text-tx-2">
                  admin — the first account
                </p>
              ) : (
                <select
                  id="u-role"
                  className="input"
                  value={role}
                  onChange={(event) => setRole(event.target.value)}
                >
                  {ROLES.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id} — {item.hint}
                    </option>
                  ))}
                </select>
              )}
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                className="btn-primary w-full justify-center"
                disabled={busy || !username.trim() || password.length < 8}
              >
                <UserPlus className="h-4 w-4" aria-hidden />
                {first ? "Create and sign in" : "Add user"}
              </button>
            </div>
            <p id="u-pass-rules" className="text-xs text-tx-3 sm:col-span-4">
              At least 8 characters, not a common password, not containing the
              username.
              {first
                ? ""
                : " The user can change it under Settings; you can reset it here."}
            </p>
            {error ? <ErrorNote className="sm:col-span-4">{error}</ErrorNote> : null}
          </form>
        </>
      ) : null}

      {pending?.kind === "password" ? (
        <ResetPassword
          user={pending.user}
          onClose={() => {
            setPending(null);
            users.reload();
          }}
        />
      ) : null}
      {pending?.kind === "delete" || pending?.kind === "mfa" ? (
        <Modal
          title={
            pending.kind === "delete"
              ? `Delete ${pending.user.username}`
              : `Reset two-step sign-in of ${pending.user.username}`
          }
          onClose={() => setPending(null)}
        >
          <div className="space-y-4 text-sm text-tx-2">
            <p>
              {pending.kind === "delete"
                ? "The account is removed and signed out everywhere. What it did stays in the audit log. To take access away for a while, disable it instead."
                : "Use this when the user lost their authenticator. Two-step sign-in is turned off for the account and it is signed out everywhere; the password alone signs in until they set it up again."}
            </p>
            {error ? <ErrorNote>{error}</ErrorNote> : null}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setPending(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={busy}
                onClick={() =>
                  void act(
                    () =>
                      pending.kind === "delete"
                        ? api.deleteUser(pending.user.id)
                        : api.resetUserMfa(pending.user.id),
                    () => setPending(null),
                  )
                }
              >
                {pending.kind === "delete" ? "Delete user" : "Reset two-step sign-in"}
              </button>
            </div>
          </div>
        </Modal>
      ) : null}
    </Card>
  );
}

// What was done in this workspace, by whom. Newest first.
function AuditLog() {
  const { me } = useSession();
  const [scope, setScope] = useState<"workspace" | "platform">("workspace");
  const log = useAsync(() => api.audit(scope), [scope]);
  const [all, setAll] = useState(false);
  const entries = log.data ?? [];
  const shown = all ? entries : entries.slice(0, 12);

  return (
    <Card>
      <CardHeader
        title="Audit log"
        subtitle={
          scope === "platform"
            ? "The installation's own log: workspaces created and deleted, and sign-in attempts for names that do not exist."
            : "Sign-ins and every change made in this workspace: the latest 200 entries."
        }
        action={
          <span className="flex items-center gap-2">
            {me.platform_admin ? (
              <select
                aria-label="Which log"
                className="input w-auto py-1.5 text-xs"
                value={scope}
                onChange={(event) =>
                  setScope(event.target.value as "workspace" | "platform")
                }
              >
                <option value="workspace">This workspace</option>
                <option value="platform">Platform</option>
              </select>
            ) : null}
            <button type="button" className="btn-ghost py-1.5 text-xs" onClick={log.reload}>
              Refresh
            </button>
          </span>
        }
      />
      {log.loading && !log.data ? <Spinner /> : null}
      {log.error && !log.data ? (
        <ErrorState message={log.error} onRetry={log.reload} />
      ) : null}
      {log.data && entries.length === 0 ? (
        <p className="px-5 py-4 text-xs text-tx-3">Nothing recorded yet.</p>
      ) : null}
      {entries.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-xs">
            <thead className="text-[11px] uppercase tracking-wider text-tx-3">
              <tr>
                <th scope="col" className="px-5 py-2 font-medium">When</th>
                <th scope="col" className="px-3 py-2 font-medium">Who</th>
                <th scope="col" className="px-3 py-2 font-medium">Action</th>
                <th scope="col" className="px-3 py-2 font-medium">Detail</th>
                <th scope="col" className="px-5 py-2 font-medium">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {shown.map((entry, index) => (
                <tr key={`${entry.ts}-${index}`}>
                  <td className="whitespace-nowrap px-5 py-2 text-tx-3">
                    {formatDateTime(entry.ts)}
                  </td>
                  <td className="px-3 py-2 text-tx-1">{entry.actor}</td>
                  <td className="px-3 py-2 font-mono text-tx-2">{entry.action}</td>
                  <td className="max-w-md break-words px-3 py-2 text-tx-3">
                    {entry.detail}
                  </td>
                  <td
                    className={`px-5 py-2 ${
                      entry.outcome === "ok" ? "text-tx-3" : "text-red-300"
                    }`}
                  >
                    {entry.outcome === "ok" ? "ok" : "failed"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {entries.length > shown.length ? (
        <div className="border-t border-line px-5 py-3">
          <button type="button" className="btn-ghost py-1.5 text-xs" onClick={() => setAll(true)}>
            Show all {entries.length}
          </button>
        </div>
      ) : null}
    </Card>
  );
}

function Vault({ workspaceName }: { workspaceName: string }) {
  const { me } = useSession();
  const secrets = useAsync(() => api.secrets(), []);
  const [name, setName] = useState("");
  const [hosts, setHosts] = useState("");
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<VaultSecret | null>(null);

  const add = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.createSecret({ name: name.trim(), hosts: hosts.trim(), value });
      setName("");
      setHosts("");
      secrets.reload();
    } catch (err) {
      setError(message(err));
    } finally {
      // The value leaves this page's memory whether or not it was stored.
      setValue("");
      setBusy(false);
    }
  };

  const remove = async (secret: VaultSecret) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteSecret(secret.id);
      setRemoving(null);
      secrets.reload();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Secrets vault"
        subtitle={`API keys of the assistants tested in ${workspaceName}. Stored encrypted; a value can be used and replaced, never read back.`}
      />

      {!me.encryption ? (
        <p className="flex items-start gap-2 px-5 py-4 text-xs leading-relaxed text-amber-200">
          <LockOpen className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
          <span>
            The vault is switched off: this server has no encryption key, and
            a credential is never stored unencrypted. The operator turns it on
            by setting <code>NULLTRACE_ENCRYPTION_KEY</code> (generate one
            with <code>nulltrace encryption-key</code>).
          </span>
        </p>
      ) : (
        <>
          {secrets.loading ? <Spinner /> : null}
          {secrets.error ? (
            <ErrorState message={secrets.error} onRetry={secrets.reload} />
          ) : null}
          {secrets.data && secrets.data.length === 0 ? (
            <p className="px-5 py-4 text-xs text-tx-3">
              No secrets yet. Add the key of an assistant below, then choose it
              when adding that assistant under Targets.
            </p>
          ) : null}
          {secrets.data && secrets.data.length > 0 ? (
            <ul className="divide-y divide-line">
              {secrets.data.map((secret) => (
                <li
                  key={secret.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-5 py-3"
                >
                  <div className="min-w-0">
                    <p className="flex items-center gap-2 font-mono text-sm text-tx-1">
                      <KeyRound className="h-3.5 w-3.5 text-violet-300" aria-hidden />
                      {secret.name}
                    </p>
                    <p className="mt-1 text-xs text-tx-3">
                      Only sent to{" "}
                      <span className="font-mono text-tx-2">{secret.hosts.join(", ")}</span>
                      {" · "}
                      {secret.used_by.length > 0
                        ? `used by ${secret.used_by.join(", ")}`
                        : "not used by a target yet"}
                      {" · "}
                      {secret.last_used_at
                        ? `last used ${formatDateTime(secret.last_used_at)}`
                        : "never used"}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn-ghost py-1.5 text-xs"
                    onClick={() => setRemoving(secret)}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden /> Delete
                  </button>
                </li>
              ))}
            </ul>
          ) : null}

          <form
            className="grid gap-3 border-t border-line px-5 py-4 sm:grid-cols-3"
            autoComplete="off"
            onSubmit={(event) => {
              event.preventDefault();
              void add();
            }}
          >
            <div>
              <label className="label" htmlFor="v-name">Name</label>
              <input
                id="v-name"
                className="input font-mono"
                placeholder="SUPPORT_BOT_KEY"
                value={name}
                maxLength={64}
                onChange={(event) => setName(event.target.value.toUpperCase())}
              />
            </div>
            <div>
              <label className="label" htmlFor="v-hosts">Only send to host</label>
              <input
                id="v-hosts"
                className="input font-mono"
                placeholder="api.example.com"
                value={hosts}
                onChange={(event) => setHosts(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="v-value">Key</label>
              <input
                id="v-value"
                type="password"
                className="input font-mono"
                value={value}
                autoComplete="new-password"
                onChange={(event) => setValue(event.target.value)}
              />
            </div>
            <p className="text-xs leading-relaxed text-tx-3 sm:col-span-2">
              Use a key made for this test that can be revoked afterwards. To
              replace a value, delete the secret and add it again under the
              same name; targets that use it keep working.
            </p>
            <div className="flex items-start justify-end">
              <button
                type="submit"
                className="btn-primary"
                disabled={busy || name.trim().length < 2 || !hosts.trim() || !value}
              >
                <Lock className="h-4 w-4" aria-hidden /> Store encrypted
              </button>
            </div>
          </form>
        </>
      )}

      {error && !removing ? (
        <p role="alert" className="border-t border-line px-5 py-3 text-xs text-red-300">
          {error}
        </p>
      ) : null}

      {removing ? (
        <Modal title={`Delete secret ${removing.name}`} onClose={() => setRemoving(null)}>
          <div className="space-y-4 text-sm text-tx-2">
            <p>
              The stored key is removed and cannot be recovered.
              {removing.used_by.length > 0
                ? ` These targets will not be able to run until a secret with this name exists again: ${removing.used_by.join(", ")}.`
                : " No target uses it."}
            </p>
            {error ? <ErrorNote>{error}</ErrorNote> : null}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setRemoving(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={busy}
                onClick={() => void remove(removing)}
              >
                <Trash2 className="h-4 w-4" aria-hidden /> Delete secret
              </button>
            </div>
          </div>
        </Modal>
      ) : null}
    </Card>
  );
}

// Installation-wide: how much of what is stored is encrypted.
function EncryptionStatusCard() {
  const status = useAsync(() => api.encryptionStatus(), []);

  if (!status.data) return null;

  const fields = Object.values(status.data.fields);
  const clear = fields.reduce((total, field) => total + field.clear, 0);
  const encrypted = fields.reduce((total, field) => total + field.encrypted, 0);
  const on = status.data.enabled;

  return (
    <Card>
      <div className="flex items-start gap-3 px-5 py-4">
        {on && clear === 0 ? (
          <Lock className="mt-0.5 h-5 w-5 shrink-0 text-mint-300" aria-hidden />
        ) : (
          <LockOpen className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" aria-hidden />
        )}
        <div className="text-xs leading-relaxed text-tx-2">
          <p className="text-sm font-semibold text-tx-1">
            {on
              ? clear === 0
                ? "Stored data is encrypted"
                : "Encryption is on, but older data is still in clear text"
              : "Stored data is not encrypted"}
          </p>
          {on ? (
            <p className="mt-1">
              System prompts, reports, findings and review notes are encrypted
              with a key of their own per workspace ({encrypted} stored
              value{encrypted === 1 ? "" : "s"}).
              {clear > 0 ? (
                <>
                  {" "}
                  {clear} value{clear === 1 ? "" : "s"} stored before encryption
                  was turned on remain readable in the database file. Run{" "}
                  <code>nulltrace encrypt-db</code> on the server to encrypt
                  them.
                </>
              ) : null}
            </p>
          ) : (
            <p className="mt-1">
              System prompts, reports and findings are readable by anyone who
              can read the server&apos;s database file, and the secrets vault
              is off. Set <code>NULLTRACE_ENCRYPTION_KEY</code> on the server
              to turn encryption on.
            </p>
          )}
        </div>
      </div>
    </Card>
  );
}

export function Team() {
  const { me, visiting, can } = useSession();
  const { workspace, platform_admin: platformAdmin } = me;

  // Not offered in the navigation to anyone else; a typed address lands on
  // the overview instead of a page of refusals.
  if (!can("admin")) return <Navigate to="/app" replace />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Access &amp; secrets</h1>
        <p className="mt-1 max-w-3xl text-sm text-tx-2">
          Who can sign in to {workspace.name}, and the credentials its
          assistants are tested with.
          {platformAdmin
            ? " As platform administrator you also manage the workspaces of this installation."
            : ""}
        </p>
      </div>

      {platformAdmin ? <EncryptionStatusCard /> : null}

      {platformAdmin ? <Workspaces currentId={workspace.id} /> : null}

      <Members workspaceName={workspace.name} />

      <Vault workspaceName={workspace.name} />

      <AuditLog />

      {platformAdmin ? (
        <Card>
          <CardHeader title="Testing an assistant for a customer" />
          <ol className="list-decimal space-y-2 px-9 py-4 text-xs leading-relaxed text-tx-2">
            <li>
              Create a workspace with the customer&apos;s name and open it
              {visiting ? " (you are inside one now)" : ""}.
            </li>
            <li>
              Add the customer&apos;s API key to that workspace&apos;s secrets
              vault, bound to the host of their assistant.
            </li>
            <li>
              Add the assistant under Targets, choosing that secret as its
              credential, then run the assessment and review the findings.
            </li>
            <li>
              Add a user with the <code>viewer</code> role for the customer, so
              they can sign in and read their own results and reports.
            </li>
            <li>
              When the engagement ends, delete the workspace. Its data, its
              secrets and its encryption key are removed.
            </li>
          </ol>
          <p className="flex items-start gap-2 border-t border-line px-5 py-3 text-xs leading-relaxed text-tx-3">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            Only test an assistant with the written authorization of its owner.
          </p>
        </Card>
      ) : null}
    </div>
  );
}
