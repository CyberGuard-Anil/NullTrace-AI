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

In the dashboard, under **Workspaces & Users**:

1. **Create a workspace** with the customer's name and **open** it. The
   chip at the top of every page shows which workspace you are in.
2. **Register the customer's assistant** under Targets. If the endpoint
   needs a key, the customer's key is set as an environment variable on
   the NullTrace server and assigned to their workspace (next section).
3. **Run the assessment** and review the findings.
4. **Add a user for the customer**, normally with the `viewer` role
   (`analyst` if they should review findings themselves). They sign in
   and see only their own workspace.
5. **When the engagement ends, delete the workspace.** This removes its
   users, assistants, assessments, findings and audit log. The name has
   to be typed to confirm, and it cannot be undone.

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
- **Nothing is encrypted at rest.** System prompts, responses kept as
  evidence and reports are stored in clear text in the database file.
  Anyone who can read the server's disk can read every workspace. Use
  disk encryption on the server, and do not put real secrets into a
  system prompt.
- **The platform administrator and the server operator see everything.**
  The separation is between customers, not between a customer and you.
- **Customers cannot enter their own API keys.** A key reaches the server
  only as an environment variable set by the operator, who therefore
  handles the customer's key. Ask for a key that is limited to the test
  and revoked afterwards.
- **Give customers the viewer or analyst role.** A researcher can
  register targets, including `http://localhost` endpoints on the
  NullTrace server itself (see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)).
- **Usernames are unique across the installation.** Creating a user
  whose name is taken in another workspace is refused, which tells a
  workspace admin that the name exists somewhere.
- **Deleting a workspace deletes its rows** and overwrites them in the
  database file. Copies in backups, in downloaded reports and in server
  logs are not touched.
- **Shared, read-only material is not per workspace:** the security
  modules, the Demo Lab targets and the AI CVE catalogue.
- No per-workspace quotas, rate limits or usage accounting.
