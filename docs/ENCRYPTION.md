# Encryption and the secrets vault

NullTrace AI can encrypt the customer data it stores and keep target API
keys in an encrypted vault. Both are **off until the operator sets an
encryption key**. This page says what is protected, what is not, and how
to run it.

## Turning it on

```bash
nulltrace encryption-key          # prints a new 256-bit key
export NULLTRACE_ENCRYPTION_KEY=<that key>
nulltrace serve
```

From then on everything new is stored encrypted and the vault is
available. To encrypt what an existing installation already stored:

```bash
# stop the server, back up the database file, then:
nulltrace encrypt-db
```

`encrypt-db` is safe to run again, and compacts the database file so the
replaced clear text does not stay behind in it. Platform administrators
see the state under **Access & Secrets**, and at `GET /api/encryption`.

**Keep the key separate from the database, and keep a copy.** A database
without its key cannot be read by anyone, including you: there is no
recovery. A key stored beside the database protects nothing.

The server refuses to start when the key is malformed, when the database
holds encrypted data and no key is set, or when the key is not the one
the database was encrypted with. It never falls back to storing in clear.

## What is encrypted

AES-256-GCM. Every workspace has a random data key of its own, stored in
the database wrapped by the master key (envelope encryption). Each value
is bound to the record and workspace it belongs to, so a value copied onto
another record or into another workspace does not decrypt.

| Stored | Encrypted |
| --- | --- |
| Target definition: system prompt, declared markers | yes |
| Assessment report: every probe sent and response received | yes |
| Findings with their evidence | yes |
| Review notes on findings | yes |
| Vault secrets (target API keys) | yes, always |

**Not encrypted:** target names, endpoint URLs and model names; finding
titles, severities, categories and review status; assessment ids, times
and error messages; usernames; the audit log. These are what the
dashboard filters and counts by. Passwords are not encrypted but hashed
(scrypt), and session tokens are stored only as hashes.

Reports written by the command line (`nulltrace assess --output`) are
ordinary files and are not encrypted.

## The secrets vault

A workspace admin stores the API key of an assistant under **Access &
Secrets**: a name, the host it may be sent to, and the value. A target
then names the secret instead of an environment variable.

- The value is encrypted with the workspace's key before it is stored.
- **No endpoint returns it.** It can be used, deleted and replaced, not
  read back. To replace a value, delete the secret and add it again under
  the same name; targets that use it keep working.
- **It is bound to a host** (`api.example.com`, several hosts, or
  `*.example.com`). A target on any other host is refused, when the target
  is registered and again each time an assessment starts. The hosts are
  part of what the encryption authenticates, so changing them in the
  database file makes the secret unreadable instead of sendable elsewhere.
  (Secrets stored by version 0.6.0 were not sealed this way; they are
  re-sealed automatically the first time 0.7.0 starts with the key.)
- A target that uses a vault secret is given that one value and does not
  read the server's environment.
- It belongs to one workspace. Another workspace cannot list, use or
  delete it, and can have a different secret of the same name.
- Storing and deleting are recorded in the audit log by name only. The
  value is redacted from evidence, reports and error messages like any
  other credential.
- Deleting a workspace removes its secrets and its data key.

Ask the owner of the assistant for a key made for the test, limited to
what the test needs, and revoke it afterwards.

Without an encryption key the vault is off and refuses to store anything.
Credentials can still be given as environment variables on the server
(see [WORKSPACES.md](WORKSPACES.md)).

## Changing the key

```bash
# stop the server
export NULLTRACE_ENCRYPTION_KEY_OLD=<current key>
export NULLTRACE_ENCRYPTION_KEY=<new key from 'nulltrace encryption-key'>
nulltrace rotate-encryption-key
unset NULLTRACE_ENCRYPTION_KEY_OLD
# start the server with the new key
```

Only the per-workspace keys are re-wrapped; stored data is not rewritten,
so this is fast and either completes or changes nothing. Backups made
before the change still need the old key.

## What this protects against, and what it does not

It protects the **database file**: a stolen backup, a copied disk, or a
database read by someone who does not hold the key shows no system
prompt, no evidence, no report and no API key.

It does **not** protect against:

- **Someone who controls the running server.** The key is in the server's
  environment and memory, and data is decrypted there to be shown. The
  operator and platform administrators can read everything.
- **A signed-in user reading what their role allows.** Encryption is
  about storage; access is decided by workspaces and roles.
- **An unencrypted connection.** A secret typed into the dashboard
  travels to the server over whatever connection the deployment provides.
  Serve the dashboard over HTTPS.
- **The metadata listed above**, which stays readable in the file.

Other limits:

- The key is one environment variable. There is no integration with a key
  management service or hardware module.
- The implementation uses the `cryptography` package's AES-GCM and has
  had an internal review only, no independent one.
- A vault secret exists in the server's memory in clear while an
  assessment that uses it runs.
