# Workspaces: testing assistants for customers and teams

A workspace is a separate area of one NullTrace AI installation. Use one
per customer, or one per team. Assistants (targets), assessments,
findings, reports, users and the audit log each belong to exactly one
workspace. A user signs in to one workspace and cannot read or change
anything in another.

This page describes what the separation does, how to run an engagement
for a customer, and what it does not do.

## Who can do what

| | Scope | Can |
| --- | --- | --- |
| **Platform administrator** | the whole installation | create and delete workspaces, work inside any workspace, create users anywhere, see everything |
| **Workspace admin** | one workspace | manage that workspace's users, read its audit log, plus everything below |
| **Researcher** | one workspace | register assistants and run assessments |
| **Analyst** | one workspace | review findings (confirm, reject, ask for a retest) |
| **Viewer** | one workspace | read results and download reports |

The first administrator of an installation is a platform administrator.
An installation that existed before workspaces keeps all its data in the
workspace called **Default**, and its existing administrators become
platform administrators.

A request for something in another workspace is answered `404`, the same
as for something that does not exist, so ids cannot be probed.

## Running an engagement for a customer

In the dashboard, under **Access & Secrets**:

1. **Create a workspace** with the customer's name and **open** it. A
   banner on every page says which workspace you are working in.
2. **Store the customer's API key** in that workspace's secrets vault,
   bound to the host of their assistant (needs an encryption key on the
   server, see [ENCRYPTION.md](ENCRYPTION.md)). Without the vault, the
   key is set as an environment variable on the server and assigned to
   the workspace (next section).
3. **Register the customer's assistant** under Targets, choosing that
   secret as its credential.
4. **Run the assessment** and review the findings.
5. **Add a user for the customer**, normally with the `viewer` role
   (`analyst` if they should review findings themselves). They sign in
   and see only their own workspace.
6. **When the engagement ends, delete the workspace.** This removes its
   users, assistants, assessments, findings, secrets, audit log and
   encryption key. The name has to be typed to confirm, and it cannot be
   undone.

The same from the command line:

```bash
nulltrace workspace-add "Acme Corp"          # prints the slug: acme-corp
nulltrace user-add --username acme-reader --role viewer --workspace acme-corp
nulltrace workspace-list
```

Over the API a platform administrator names the workspace to work in
with the `X-Workspace-Id` header. The header is refused (`403`) from
anyone else.

Only test an assistant with the written authorization of its owner; see
[ETHICS_AND_AUTHORIZATION.md](ETHICS_AND_AUTHORIZATION.md).

## Credentials per workspace

The secrets vault ([ENCRYPTION.md](ENCRYPTION.md)) is the simpler way: a
secret belongs to the workspace it was stored in. The rest of this section
is about credentials given as environment variables on the server.

A target names an environment variable; the server sends that variable's
value to the target's endpoint. On an installation with several
customers, one customer must not be able to name another customer's
variable. `NULLTRACE_TARGET_ENV_ALLOWLIST` therefore assigns variables to
workspaces:

```bash
# slug:NAME@host   -> only that workspace, only that host
NULLTRACE_TARGET_ENV_ALLOWLIST=acme-corp:ACME_KEY@api.acme.example,globex:GLOBEX_KEY@*.globex.example
ACME_KEY=...        # the customer's key, set on the server
GLOBEX_KEY=...
```

- A workspace other than Default can use **only** the variables assigned
  to it. With nothing assigned it can use none; targets that need no key
  still work.
- An entry without a slug (`OPENAI_API_KEY@api.openai.com`) belongs to
  the Default workspace only.
- Always add the host. A name without a host can be sent to any endpoint
  a user of that workspace registers.
- The assignment is checked when a target is registered and again each
  time an assessment starts, so removing an entry takes effect at once.
- Each workspace is told only the names assigned to it.

## What the separation does not do

Read this before putting more than one customer on an installation.

- **It is enforced by the application, in one database.** Every query is
  filtered by workspace and this is covered by tests
  (`tests/test_workspaces.py`), but all workspaces share one SQLite file
  and one server process. It has had no independent security review. A
  customer who needs hard separation should get an installation of their
  own.
- **Encryption at rest is off until the operator sets a key.** With
  `NULLTRACE_ENCRYPTION_KEY` set, system prompts, reports, findings and
  vault secrets are encrypted with a key per workspace; names, endpoints
  and other metadata are not. Without it everything is clear text in the
  database file. See [ENCRYPTION.md](ENCRYPTION.md).
- **The platform administrator and the server operator see everything.**
  The separation is between customers, not between a customer and you.
- **Storing a key needs the workspace admin role.** A customer can enter
  their own key in the vault only if you give them that role, which also
  lets them register targets and run assessments. Otherwise the operator
  enters it. Either way, ask for a key that is limited to the test and
  revoked afterwards.
- **Give customers the viewer or analyst role.** A researcher can
  register targets, including `http://localhost` endpoints on the
  NullTrace server itself (see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)).
- **Usernames are unique across the installation.** Creating a user
  whose name is taken in another workspace is refused, which tells a
  workspace admin that the name exists somewhere.
- **Deleting a workspace deletes its rows** and overwrites them in the
  database file. Copies in backups, in downloaded reports and in server
  logs are not touched; with encryption on, a backup's copy of the
  workspace stays readable to whoever has both the backup and the key.
- **Shared, read-only material is not per workspace:** the security
  modules, the Demo Lab targets and the AI CVE catalogue.
- A workspace may run two assessments against real assistants at a time
  (`NULLTRACE_MAX_RUNNING_PER_WORKSPACE`). There are no other
  per-workspace quotas and no usage accounting.
- Deleting a workspace is refused when it would leave the installation
  without an enabled platform administrator.
