import { useState } from "react";
import { Building2, Info, Plus, Trash2, UserPlus } from "lucide-react";
import {
  api,
  getSelectedWorkspace,
  setSelectedWorkspace,
  type Workspace,
} from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { Card, CardHeader, ErrorState, Modal, Spinner } from "../../components/ui";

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
          , with their reports and audit log. It cannot be undone.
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

  const create = async () => {
    setError(null);
    try {
      await api.createWorkspace(name);
      setName("");
      list.reload();
    } catch (err) {
      setError(message(err));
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
          <table className="w-full text-left text-sm">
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
                  <td className="px-5 py-2.5 font-medium text-tx-1">
                    {workspace.name}
                    {workspace.id === currentId ? (
                      <span className="chip ml-2 border-violet-400/30 bg-violet-500/10 text-violet-300">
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

function Members({ workspaceName }: { workspaceName: string }) {
  const users = useAsync(() => api.users(), []);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [error, setError] = useState<string | null>(null);

  const add = async () => {
    setError(null);
    try {
      await api.createUser({ username, password, role });
      setUsername("");
      setPassword("");
      users.reload();
    } catch (err) {
      setError(message(err));
    }
  };

  const toggle = async (id: number, disabled: boolean) => {
    setError(null);
    try {
      await api.setUserDisabled(id, disabled);
      users.reload();
    } catch (err) {
      setError(message(err));
    }
  };

  return (
    <Card>
      <CardHeader
        title={`Users of ${workspaceName}`}
        subtitle="A user signs in to this workspace only and never sees another one."
      />
      {users.loading ? <Spinner /> : null}
      {users.error ? (
        <p className="px-5 py-4 text-xs text-tx-3">
          Only an administrator of this workspace can manage its users.
        </p>
      ) : null}
      {users.data ? (
        <>
          <ul className="divide-y divide-line">
            {users.data.length === 0 ? (
              <li className="px-5 py-4 text-xs text-tx-3">
                No users yet. Until the first user exists the dashboard runs in
                setup mode, open to anyone who can reach it.
              </li>
            ) : null}
            {users.data.map((user) => (
              <li
                key={user.id}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-2.5 text-sm"
              >
                <span className={user.disabled ? "text-tx-3 line-through" : "text-tx-1"}>
                  {user.username}
                </span>
                <span className="flex items-center gap-2">
                  <span className="chip border-line text-tx-2">{user.role}</span>
                  {user.platform_admin ? (
                    <span className="chip border-amber-400/30 bg-amber-400/10 text-amber-300">
                      platform admin
                    </span>
                  ) : null}
                  <button
                    type="button"
                    className="btn-ghost"
                    onClick={() => void toggle(user.id, !user.disabled)}
                  >
                    {user.disabled ? "Enable" : "Disable"}
                  </button>
                </span>
              </li>
            ))}
          </ul>
          <div className="grid gap-3 border-t border-line px-5 py-4 sm:grid-cols-4">
            <div>
              <label className="label" htmlFor="u-name">Username</label>
              <input
                id="u-name"
                className="input"
                value={username}
                maxLength={64}
                autoComplete="off"
                onChange={(event) => setUsername(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="u-pass">Password (min 8)</label>
              <input
                id="u-pass"
                type="password"
                className="input"
                value={password}
                autoComplete="new-password"
                onChange={(event) => setPassword(event.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="u-role">Role</label>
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
            </div>
            <div className="flex items-end">
              <button
                type="button"
                className="btn-primary w-full justify-center"
                disabled={!username.trim() || password.length < 8}
                onClick={() => void add()}
              >
                <UserPlus className="h-4 w-4" aria-hidden /> Add user
              </button>
            </div>
            {error ? (
              <p className="text-xs text-red-300 sm:col-span-4">{error}</p>
            ) : null}
          </div>
        </>
      ) : null}
    </Card>
  );
}

export function Team() {
  const me = useAsync(() => api.me(), []);

  if (me.loading) return <Spinner />;
  if (me.error || !me.data) {
    return <ErrorState message={me.error ?? "Could not load the session."} onRetry={me.reload} />;
  }

  const { workspace, platform_admin: platformAdmin } = me.data;
  const elsewhere = getSelectedWorkspace() !== "";

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Workspaces &amp; Users</h1>
        <p className="mt-1 max-w-3xl text-sm text-tx-3">
          Each customer or team works in a workspace of its own. Assistants,
          assessments, findings, reports, users and the audit log belong to
          one workspace and cannot be read or changed from another.
        </p>
      </div>

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div className="flex items-center gap-3">
            <Building2 className="h-5 w-5 text-violet-300" aria-hidden />
            <div>
              <p className="text-sm font-semibold text-tx-1">{workspace.name}</p>
              <p className="text-xs text-tx-3">
                You are working in this workspace
                {platformAdmin ? " as a platform administrator" : ""}.
              </p>
            </div>
          </div>
          {elsewhere ? (
            <button type="button" className="btn-ghost" onClick={() => openWorkspace(null)}>
              Back to my own workspace
            </button>
          ) : null}
        </div>
      </Card>

      {platformAdmin ? <Workspaces currentId={workspace.id} /> : null}

      <Members workspaceName={workspace.name} />

      {platformAdmin ? (
        <Card>
          <CardHeader title="Testing an assistant for a customer" />
          <ol className="list-decimal space-y-2 px-9 py-4 text-xs leading-relaxed text-tx-2">
            <li>Create a workspace with the customer&apos;s name and open it.</li>
            <li>
              Add the customer&apos;s assistant under Targets. If it needs a key,
              set the key as an environment variable on this server and assign
              it to the workspace in <code>NULLTRACE_TARGET_ENV_ALLOWLIST</code>
              , for example{" "}
              <code>
                {workspace.slug === "default" ? "customer-slug" : workspace.slug}
                :CUSTOMER_KEY@api.customer.com
              </code>
              . A workspace can use only the keys assigned to it.
            </li>
            <li>Run the assessment and review the findings.</li>
            <li>
              Add a user with the <code>viewer</code> role for the customer, so
              they can sign in and read their own results and reports.
            </li>
            <li>
              When the engagement ends, delete the workspace to remove all of
              the customer&apos;s data.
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
