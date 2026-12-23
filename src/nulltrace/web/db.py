"""SQLite persistence for the web platform.

Design notes:

- stdlib ``sqlite3`` with one short-lived connection per operation (WAL
  mode) keeps the layer dependency-free and safe across the API's worker
  threads.
- API keys are **never** stored; targets hold only the *name* of the
  environment variable that supplies the key at assessment time.
- Every target, assessment, finding, user and audit entry belongs to one
  **workspace**. Each method that reads or changes such a row takes the
  workspace id first and puts it in the SQL, so a row of another workspace
  behaves exactly as a row that does not exist.
- The stored report JSON is the canonical assessment artifact. Human
  review updates patch both the findings table and the stored report so
  downloads always reflect review state.
"""

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from nulltrace.core.models import utc_now_iso
from nulltrace.web import crypto
from nulltrace.web.crypto import EncryptionError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS workspaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    wrapped_key TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    hosts TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    last_used_at TEXT,
    UNIQUE (workspace_id, name)
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    api_key_env TEXT NOT NULL,
    timeout REAL NOT NULL,
    max_requests INTEGER NOT NULL,
    allow_network INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '',
    workspace_id INTEGER NOT NULL DEFAULT 1,
    api_key_secret TEXT NOT NULL DEFAULT '',
    UNIQUE (workspace_id, name)
);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    target_ref TEXT NOT NULL,
    target_name TEXT NOT NULL,
    mode TEXT NOT NULL,
    profile TEXT NOT NULL,
    modules TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    error TEXT NOT NULL DEFAULT '',
    report_json TEXT,
    provider_label TEXT NOT NULL DEFAULT '',
    model_label TEXT NOT NULL DEFAULT '',
    security_profile TEXT NOT NULL DEFAULT '',
    variant TEXT NOT NULL DEFAULT '',
    workspace_id INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    review_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL,
    workspace_id INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_findings_assessment
    ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity
    ON findings(severity);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    workspace_id INTEGER NOT NULL DEFAULT 1,
    platform_admin INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    password_changed_at TEXT NOT NULL DEFAULT '',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT NOT NULL DEFAULT '',
    mfa_last_counter INTEGER NOT NULL DEFAULT 0,
    mfa_recovery TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'ok',
    workspace_id INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""

#: The workspace that exists in every database. Rows created before
#: workspaces existed belong to it, and so does setup mode.
DEFAULT_WORKSPACE_ID = 1
#: Audit entries about the installation itself (workspaces created and
#: deleted, sign-in attempts for accounts that do not exist) belong to no
#: workspace: only a platform administrator reads them.
PLATFORM_AUDIT_ID = 0

# Created after the migration below, because a database made by an older
# version gets its workspace columns there.
_WORKSPACE_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_targets_workspace ON targets(workspace_id);
CREATE INDEX IF NOT EXISTS idx_assessments_workspace
    ON assessments(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_findings_workspace
    ON findings(workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_users_workspace ON users(workspace_id);
CREATE INDEX IF NOT EXISTS idx_audit_workspace ON audit_log(workspace_id, id);
"""

# The columns a targets table had before it was rebuilt for workspaces.
_LEGACY_TARGET_COLUMNS = (
    "id, name, type, base_url, model, api_key_env, timeout, max_requests, "
    "allow_network, created_at, config_json, workspace_id"
)


class Database:
    """Thin SQLite wrapper; one connection per operation."""

    _ASSESSMENT_METADATA_COLUMNS = (
        "provider_label",
        "model_label",
        "security_profile",
        "variant",
    )

    def __init__(
        self,
        path: Path,
        master_key: bytes | None = None,
        *,
        check_key: bool = True,
    ) -> None:
        """``master_key`` turns on encryption of stored customer data.

        Without it nothing new is encrypted, and a database that already
        holds encrypted data is refused rather than half-read.
        ``check_key=False`` is for key rotation only, where the stored keys
        are still wrapped by the previous master key.
        """

        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._master_key = master_key
        self._data_keys: dict[int, bytes] = {}
        self._key_lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            self._migrate(conn)
            conn.executescript(_WORKSPACE_INDEXES)
            # Events about the installation used to be written to the
            # default workspace's log, where its administrators read the
            # names of other customers' workspaces.
            conn.execute(
                "UPDATE audit_log SET workspace_id = ? "
                "WHERE workspace_id = ? AND action LIKE 'workspace.%'",
                (PLATFORM_AUDIT_ID, DEFAULT_WORKSPACE_ID),
            )
        if check_key:
            self._check_master_key()

    # ------------------------------------------------------------------
    # Encryption of stored values
    # ------------------------------------------------------------------

    @property
    def encryption_enabled(self) -> bool:
        return self._master_key is not None

    def _check_master_key(self) -> None:
        """Fail at start-up, not in the middle of a request."""

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, wrapped_key FROM workspaces WHERE wrapped_key != ''"
            ).fetchall()

        if not rows:
            return

        if self._master_key is None:
            raise EncryptionError(
                f"This database holds encrypted data but {crypto.MASTER_KEY_ENV} "
                "is not set. Set the key the database was encrypted with."
            )

        for row in rows:
            self._data_keys[int(row["id"])] = crypto.unwrap_key(
                self._master_key, str(row["wrapped_key"]), int(row["id"])
            )

        self._reseal_legacy_secrets()

    def _reseal_legacy_secrets(self) -> None:
        """Bind secrets stored by version 0.6.0 to their hosts.

        That version sealed a secret with its name and workspace only, so
        the list of hosts beside it could be changed in the database file
        without the key. Such secrets are sealed again with the hosts they
        have now; from then on a changed list makes the secret unreadable.
        """

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, workspace_id, name, hosts, ciphertext FROM secrets"
            ).fetchall()
            for row in rows:
                workspace_id = int(row["workspace_id"])
                key = self._data_keys.get(workspace_id)
                if key is None:
                    continue
                name, hosts = str(row["name"]), str(row["hosts"])
                bound = f"secret:{name}:{hosts}:{workspace_id}"
                try:
                    crypto.unseal(key, str(row["ciphertext"]), bound)
                    continue
                except EncryptionError:
                    pass
                try:
                    value = crypto.unseal(
                        key, str(row["ciphertext"]), f"secret:{name}:{workspace_id}"
                    )
                except EncryptionError:
                    # Neither form: left alone, and refused when used.
                    continue
                conn.execute(
                    "UPDATE secrets SET ciphertext = ? WHERE id = ?",
                    (crypto.seal(key, value, bound), int(row["id"])),
                )

    def _data_key(self, workspace_id: int) -> bytes:
        """The workspace's data key, created on first use."""

        if self._master_key is None:
            raise EncryptionError(
                f"Encryption is not configured: set {crypto.MASTER_KEY_ENV} "
                "on the server."
            )

        with self._key_lock:
            key = self._data_keys.get(workspace_id)
            if key is not None:
                return key

            with self._connect() as conn:
                # Only an empty slot is filled, so two processes starting at
                # once agree on one key instead of overwriting each other.
                conn.execute(
                    "UPDATE workspaces SET wrapped_key = ? "
                    "WHERE id = ? AND wrapped_key = ''",
                    (crypto.new_wrapped_key(self._master_key, workspace_id), workspace_id),
                )
                row = conn.execute(
                    "SELECT wrapped_key FROM workspaces WHERE id = ?", (workspace_id,)
                ).fetchone()

            if row is None or not row["wrapped_key"]:
                raise EncryptionError("Workspace does not exist.")

            key = crypto.unwrap_key(
                self._master_key, str(row["wrapped_key"]), workspace_id
            )
            self._data_keys[workspace_id] = key
            return key

    def _seal(self, workspace_id: int, context: str, value: str | None) -> str | None:
        """Encrypt a value for storage; unchanged when encryption is off."""

        if value is None or value == "" or self._master_key is None:
            return value
        return crypto.seal(
            self._data_key(workspace_id), value, f"{context}:{workspace_id}"
        )

    def _open(self, workspace_id: int, context: str, value: Any) -> Any:
        """Decrypt a stored value; values stored in clear pass through."""

        # Without a key nothing here is encrypted (the server does not start
        # on an encrypted database without one), so whatever the text looks
        # like, it is the text.
        if self._master_key is None or not crypto.is_encrypted(value):
            return value
        return crypto.unseal(
            self._data_key(workspace_id), value, f"{context}:{workspace_id}"
        )

    def _open_target(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["config_json"] = self._open(
            int(data["workspace_id"]), f"target:{data['name']}", data["config_json"]
        )
        return data

    def _open_assessment(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        if "report_json" in data:
            data["report_json"] = self._open(
                int(data["workspace_id"]), f"report:{data['id']}", data["report_json"]
            )
        return data

    def _open_finding(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        workspace_id = int(data["workspace_id"])
        finding_id = data["finding_id"]
        data["data_json"] = self._open(
            workspace_id, f"finding:{finding_id}", data["data_json"]
        )
        data["review_note"] = self._open(
            workspace_id, f"note:{finding_id}", data["review_note"]
        )
        return data

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """Bring a database made by an older version up to date.

        Every step only adds: no row is removed or rewritten, and rows that
        predate workspaces land in the default workspace.
        """

        def columns(table: str) -> set[str]:
            return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}

        # Demo-lab metadata (0.4).
        existing = columns("assessments")
        for column in self._ASSESSMENT_METADATA_COLUMNS:
            if column not in existing:
                conn.execute(
                    f"ALTER TABLE assessments ADD COLUMN {column} "
                    "TEXT NOT NULL DEFAULT ''"
                )

        # The full target definition (0.6): provider type, system prompt,
        # declared markers. Older rows keep an empty value and are treated
        # as plain OpenAI-compatible.
        if "config_json" not in columns("targets"):
            conn.execute(
                "ALTER TABLE targets ADD COLUMN config_json TEXT NOT NULL DEFAULT ''"
            )

        # Workspaces (0.7).
        for table in ("targets", "assessments", "findings", "users", "audit_log"):
            if "workspace_id" not in columns(table):
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN workspace_id "
                    f"INTEGER NOT NULL DEFAULT {DEFAULT_WORKSPACE_ID}"
                )

        if "platform_admin" not in columns("users"):
            conn.execute(
                "ALTER TABLE users ADD COLUMN platform_admin "
                "INTEGER NOT NULL DEFAULT 0"
            )
            # Before workspaces an admin administered the whole
            # installation, and keeps doing so.
            conn.execute("UPDATE users SET platform_admin = 1 WHERE role = 'admin'")

        conn.execute(
            "INSERT OR IGNORE INTO workspaces (id, name, slug, created_at) "
            "VALUES (?, 'Default', 'default', ?)",
            (DEFAULT_WORKSPACE_ID, utc_now_iso()),
        )

        if "wrapped_key" not in columns("workspaces"):
            conn.execute(
                "ALTER TABLE workspaces ADD COLUMN wrapped_key TEXT NOT NULL DEFAULT ''"
            )

        # Target names used to be unique across the installation; that
        # would tell one workspace which names another one uses.
        table_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'targets'"
        ).fetchone()
        if table_sql is not None and "UNIQUE (workspace_id, name)" not in str(
            table_sql["sql"]
        ):
            self._rebuild_targets(conn)

        # Which vault secret a target authenticates with (0.7).
        if "api_key_secret" not in columns("targets"):
            conn.execute(
                "ALTER TABLE targets ADD COLUMN api_key_secret "
                "TEXT NOT NULL DEFAULT ''"
            )

        # Account security (0.7): forced password change, two-step sign-in.
        user_columns = columns("users")
        for column, definition in (
            ("must_change_password", "INTEGER NOT NULL DEFAULT 0"),
            ("password_changed_at", "TEXT NOT NULL DEFAULT ''"),
            ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("mfa_secret", "TEXT NOT NULL DEFAULT ''"),
            ("mfa_last_counter", "INTEGER NOT NULL DEFAULT 0"),
            ("mfa_recovery", "TEXT NOT NULL DEFAULT ''"),
        ):
            if column not in user_columns:
                conn.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")

    @staticmethod
    def _rebuild_targets(conn: sqlite3.Connection) -> None:
        """Replace the installation-wide unique name by a per-workspace one.

        SQLite cannot drop a constraint, so the table is copied. The copy
        and the swap happen in one transaction: a failure leaves the old
        table as it was.
        """

        conn.commit()
        previous = conn.isolation_level
        conn.isolation_level = None  # explicit transaction, DDL included
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE targets_rebuilt (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    model TEXT NOT NULL,
                    api_key_env TEXT NOT NULL,
                    timeout REAL NOT NULL,
                    max_requests INTEGER NOT NULL,
                    allow_network INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    config_json TEXT NOT NULL DEFAULT '',
                    workspace_id INTEGER NOT NULL DEFAULT 1,
                    UNIQUE (workspace_id, name)
                )
                """
            )
            conn.execute(
                f"INSERT INTO targets_rebuilt ({_LEGACY_TARGET_COLUMNS}) "
                f"SELECT {_LEGACY_TARGET_COLUMNS} FROM targets"
            )
            conn.execute("DROP TABLE targets")
            conn.execute("ALTER TABLE targets_rebuilt RENAME TO targets")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.isolation_level = previous

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        # Deleted rows are overwritten with zeros instead of being left in
        # the file's free pages: a deleted workspace's prompts and evidence
        # should not stay readable in the database file.
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    # ------------------------------------------------------------------
    # Targets
    # ------------------------------------------------------------------

    def create_target(
        self,
        workspace_id: int,
        name: str,
        type_: str,
        base_url: str,
        model: str,
        api_key_env: str,
        timeout: float,
        max_requests: int,
        allow_network: bool,
        config_json: str = "",
        api_key_secret: str = "",
    ) -> int:
        # The definition carries the system prompt and declared markers.
        config_json = self._seal(workspace_id, f"target:{name}", config_json) or ""

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO targets
                    (workspace_id, name, type, base_url, model, api_key_env,
                     timeout, max_requests, allow_network, created_at,
                     config_json, api_key_secret)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    workspace_id,
                    name,
                    type_,
                    base_url,
                    model,
                    api_key_env,
                    timeout,
                    max_requests,
                    1 if allow_network else 0,
                    utc_now_iso(),
                    config_json,
                    api_key_secret,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
            return row_id

    def list_targets(self, workspace_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM targets WHERE workspace_id = ? "
                "ORDER BY created_at DESC",
                (workspace_id,),
            ).fetchall()
        return [target for row in rows if (target := self._open_target(row))]

    def get_target(
        self, workspace_id: int, target_id: int
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM targets WHERE workspace_id = ? AND id = ?",
                (workspace_id, target_id),
            ).fetchone()
        return self._open_target(row)

    def delete_target(self, workspace_id: int, target_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM targets WHERE workspace_id = ? AND id = ?",
                (workspace_id, target_id),
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Assessments
    # ------------------------------------------------------------------

    def create_assessment(
        self,
        workspace_id: int,
        assessment_id: str,
        target_ref: str,
        target_name: str,
        mode: str,
        profile: str,
        modules: list[str],
        status: str,
        provider_label: str = "",
        model_label: str = "",
        security_profile: str = "",
        variant: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments
                    (workspace_id, id, target_ref, target_name, mode, profile,
                     modules, status, created_at, provider_label, model_label,
                     security_profile, variant)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    workspace_id,
                    assessment_id,
                    target_ref,
                    target_name,
                    mode,
                    profile,
                    json.dumps(modules),
                    status,
                    utc_now_iso(),
                    provider_label,
                    model_label,
                    security_profile,
                    variant,
                ),
            )

    def finish_assessment(
        self,
        assessment_id: str,
        status: str,
        report: dict[str, Any] | None,
        error: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE assessments
                SET status = ?, completed_at = ?, error = ?, report_json = ?
                WHERE id = ?
                """,
                (
                    status,
                    utc_now_iso(),
                    error,
                    self._sealed_report(conn, assessment_id, report),
                    assessment_id,
                ),
            )

    def _sealed_report(
        self,
        conn: sqlite3.Connection,
        assessment_id: str,
        report: dict[str, Any] | None,
    ) -> str | None:
        """A report as it is stored: JSON, encrypted for its workspace."""

        if report is None:
            return None

        row = conn.execute(
            "SELECT workspace_id FROM assessments WHERE id = ?", (assessment_id,)
        ).fetchone()
        if row is None:
            return None
        return self._seal(
            int(row["workspace_id"]), f"report:{assessment_id}", json.dumps(report)
        )

    def list_assessments(
        self, workspace_id: int, limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target_ref, target_name, mode, profile, modules,
                       status, created_at, completed_at, error,
                       provider_label, model_label, security_profile, variant
                FROM assessments WHERE workspace_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (workspace_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_assessment(
        self, workspace_id: int, assessment_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM assessments WHERE workspace_id = ? AND id = ?",
                (workspace_id, assessment_id),
            ).fetchone()
        return self._open_assessment(row)

    def get_assessment_statuses(
        self, workspace_id: int, ids: list[str]
    ) -> dict[str, str]:
        """Return {assessment_id: status} for the ids that exist here."""

        if not ids:
            return {}

        placeholders = ",".join("?" for _ in ids)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, status FROM assessments "
                f"WHERE workspace_id = ? AND id IN ({placeholders})",
                [workspace_id, *ids],
            ).fetchall()
        return {str(row["id"]): str(row["status"]) for row in rows}

    def delete_assessments(self, workspace_id: int, ids: list[str]) -> int:
        """Delete assessments by id; findings cascade via foreign key.

        Returns the number of assessment rows deleted. Targets and other
        tables are never touched.
        """

        if not ids:
            return 0

        placeholders = ",".join("?" for _ in ids)
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM assessments "
                f"WHERE workspace_id = ? AND id IN ({placeholders})",
                [workspace_id, *ids],
            )
            return cursor.rowcount

    def update_report_json(
        self, assessment_id: str, report: dict[str, Any]
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE assessments SET report_json = ? WHERE id = ?",
                (self._sealed_report(conn, assessment_id, report), assessment_id),
            )

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def insert_findings(
        self,
        workspace_id: int,
        assessment_id: str,
        findings: list[dict[str, Any]],
    ) -> None:
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO findings
                    (workspace_id, finding_id, assessment_id, check_id,
                     category, severity, confidence, title, validation_status,
                     created_at, data_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        workspace_id,
                        finding["finding_id"],
                        assessment_id,
                        finding["check_id"],
                        finding["category"],
                        finding["severity"],
                        finding["confidence"],
                        finding["title"],
                        finding["validation_status"],
                        finding["timestamp"],
                        self._seal(
                            workspace_id,
                            f"finding:{finding['finding_id']}",
                            json.dumps(finding),
                        ),
                    )
                    for finding in findings
                ],
            )

    def query_findings(
        self,
        workspace_id: int,
        severity: str | None = None,
        confidence: str | None = None,
        category: str | None = None,
        validation_status: str | None = None,
        assessment_id: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = ["workspace_id = ?"]
        params: list[Any] = [workspace_id]

        for column, value in (
            ("severity", severity),
            ("confidence", confidence),
            ("category", category),
            ("validation_status", validation_status),
            ("assessment_id", assessment_id),
        ):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)

        if search:
            clauses.append("(title LIKE ? OR finding_id LIKE ? OR check_id LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where = f"WHERE {' AND '.join(clauses)}"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM findings {where}
                ORDER BY created_at DESC LIMIT ?
                """,
                params,
            ).fetchall()
        return [finding for row in rows if (finding := self._open_finding(row))]

    def get_finding(
        self, workspace_id: int, finding_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE workspace_id = ? AND finding_id = ?",
                (workspace_id, finding_id),
            ).fetchone()
        return self._open_finding(row)

    def update_finding_review(
        self,
        workspace_id: int,
        finding_id: str,
        validation_status: str,
        review_note: str,
    ) -> bool:
        # The stored finding is rewritten here rather than patched in SQL:
        # the database cannot edit a value it only holds encrypted.
        if self._master_key is not None:
            # Made before the write lock is taken: creating a workspace's
            # first key is a write of its own.
            self._data_key(workspace_id)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = self._open_finding(
                conn.execute(
                    "SELECT * FROM findings WHERE workspace_id = ? AND finding_id = ?",
                    (workspace_id, finding_id),
                ).fetchone()
            )
            if current is None:
                return False

            data = json.loads(current["data_json"])
            data["validation_status"] = validation_status
            data["review_note"] = review_note

            conn.execute(
                """
                UPDATE findings
                SET validation_status = ?, review_note = ?, data_json = ?
                WHERE workspace_id = ? AND finding_id = ?
                """,
                (
                    validation_status,
                    self._seal(workspace_id, f"note:{finding_id}", review_note),
                    self._seal(
                        workspace_id, f"finding:{finding_id}", json.dumps(data)
                    ),
                    workspace_id,
                    finding_id,
                ),
            )
            return True

    # ------------------------------------------------------------------
    # Dashboard aggregates
    # ------------------------------------------------------------------

    def count_assessments_by_status(self, workspace_id: int) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM assessments "
                "WHERE workspace_id = ? GROUP BY status",
                (workspace_id,),
            ).fetchall()
        return {str(row["status"]): int(row["n"]) for row in rows}

    # ------------------------------------------------------------------
    # Users, sessions, audit log
    # ------------------------------------------------------------------

    def count_users(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()
        return int(row["n"])

    def count_platform_admins_outside(self, workspace_id: int) -> int:
        """Enabled platform administrators whose account is elsewhere."""

        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE workspace_id != ? "
                "AND platform_admin = 1 AND disabled = 0",
                (workspace_id,),
            ).fetchone()
        return int(row["n"])

    def create_user(
        self,
        username: str,
        password_hash: str,
        role: str,
        workspace_id: int = DEFAULT_WORKSPACE_ID,
        platform_admin: bool = False,
    ) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users
                    (username, password_hash, role, created_at, workspace_id,
                     platform_admin)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    password_hash,
                    role,
                    utc_now_iso(),
                    workspace_id,
                    1 if platform_admin else 0,
                ),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
            return row_id

    def get_user_by_name(self, username: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        return dict(row) if row is not None else None

    def get_user(self, user_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_users(self, workspace_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, created_at, disabled, workspace_id, "
                "platform_admin, mfa_enabled, must_change_password "
                "FROM users WHERE workspace_id = ? ORDER BY created_at",
                (workspace_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_user_disabled(self, user_id: int, disabled: bool) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE users SET disabled = ? WHERE id = ?",
                (1 if disabled else 0, user_id),
            )
            return cursor.rowcount > 0

    def set_user_role(self, user_id: int, role: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE users SET role = ? WHERE id = ?", (role, user_id)
            )
            return cursor.rowcount > 0

    def delete_user(self, user_id: int) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            cursor = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return cursor.rowcount > 0

    def set_password(
        self, user_id: int, password_hash: str, *, must_change: bool
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = ?, "
                "password_changed_at = ? WHERE id = ?",
                (password_hash, 1 if must_change else 0, utc_now_iso(), user_id),
            )

    def delete_user_sessions(self, user_id: int, keep: str = "") -> int:
        """Sign a user out everywhere, except the session ``keep``."""

        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, keep),
            )
            return cursor.rowcount

    # Two-step sign-in. The secret has to be readable to check a code, so
    # it is stored encrypted like other workspace content (in clear when
    # the installation has no encryption key).

    def set_mfa_secret(self, user_id: int, workspace_id: int, secret: str) -> None:
        """Store a secret that is not active until ``enable_mfa``."""

        sealed = self._seal(workspace_id, f"mfa:{user_id}", secret)
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET mfa_secret = ?, mfa_enabled = 0, "
                "mfa_last_counter = 0, mfa_recovery = '' WHERE id = ?",
                (sealed, user_id),
            )

    def get_mfa_secret(self, user: dict[str, Any]) -> str:
        return str(
            self._open(
                int(user["workspace_id"]), f"mfa:{user['id']}", user["mfa_secret"]
            )
            or ""
        )

    def enable_mfa(
        self, user_id: int, counter: int, recovery_hashes: list[str]
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET mfa_enabled = 1, mfa_last_counter = ?, "
                "mfa_recovery = ? WHERE id = ?",
                (counter, json.dumps(recovery_hashes), user_id),
            )

    def clear_mfa(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET mfa_enabled = 0, mfa_secret = '', "
                "mfa_last_counter = 0, mfa_recovery = '' WHERE id = ?",
                (user_id,),
            )

    def advance_mfa_counter(self, user_id: int, counter: int) -> bool:
        """Record a used code. False when it was already used (a replay, or
        the same code arriving twice at once)."""

        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE users SET mfa_last_counter = ? "
                "WHERE id = ? AND mfa_last_counter < ?",
                (counter, user_id, counter),
            )
            return cursor.rowcount > 0

    def consume_recovery_code(self, user_id: int, code_hash: str) -> bool:
        """Use up a recovery code. False when it is unknown or already used."""

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT mfa_recovery FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            try:
                hashes = list(json.loads(row["mfa_recovery"] or "[]")) if row else []
            except ValueError:
                hashes = []
            if code_hash not in hashes:
                return False
            hashes.remove(code_hash)
            conn.execute(
                "UPDATE users SET mfa_recovery = ? WHERE id = ?",
                (json.dumps(hashes), user_id),
            )
            return True

    def create_session(
        self, token_hash: str, user_id: int, expires_at: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token_hash, user_id, utc_now_iso(), expires_at),
            )

    def get_session(self, token_hash: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return dict(row) if row is not None else None

    def delete_session(self, token_hash: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (token_hash,)
            )
            return cursor.rowcount > 0

    def purge_expired_sessions(self, now_iso: str) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?", (now_iso,)
            )
            return cursor.rowcount

    def append_audit(
        self, workspace_id: int, actor: str, action: str, detail: str, outcome: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log
                    (workspace_id, ts, actor, action, detail, outcome)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (workspace_id, utc_now_iso(), actor, action, detail, outcome),
            )

    def list_audit(self, workspace_id: int, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ts, actor, action, detail, outcome FROM audit_log "
                "WHERE workspace_id = ? ORDER BY id DESC LIMIT ?",
                (workspace_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # Workspaces
    # ------------------------------------------------------------------

    def create_workspace(self, name: str, slug: str) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO workspaces (name, slug, created_at) VALUES (?, ?, ?)",
                (name, slug, utc_now_iso()),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
            return row_id

    def get_workspace(self, workspace_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM workspaces WHERE id = ?", (workspace_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def find_workspace(self, name: str, slug: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM workspaces WHERE name = ? COLLATE NOCASE OR slug = ?",
                (name, slug),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_workspaces(self) -> list[dict[str, Any]]:
        """Every workspace with the size of what it holds."""

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT w.id, w.name, w.slug, w.created_at,
                    (SELECT COUNT(*) FROM users u
                        WHERE u.workspace_id = w.id) AS users,
                    (SELECT COUNT(*) FROM targets t
                        WHERE t.workspace_id = w.id) AS targets,
                    (SELECT COUNT(*) FROM assessments a
                        WHERE a.workspace_id = w.id) AS assessments,
                    (SELECT COUNT(*) FROM findings f
                        WHERE f.workspace_id = w.id) AS findings
                FROM workspaces w ORDER BY w.id
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def count_all_running_assessments(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM assessments WHERE status = 'running'"
            ).fetchone()
        return int(row["n"])

    def fail_interrupted_assessments(self, error: str) -> int:
        """Close assessments that a stopped server left as "running"."""

        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE assessments SET status = 'failed', completed_at = ?, "
                "error = ? WHERE status = 'running'",
                (utc_now_iso(), error),
            )
            return cursor.rowcount

    def count_running_assessments(self, workspace_id: int) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM assessments "
                "WHERE workspace_id = ? AND status = 'running'",
                (workspace_id,),
            ).fetchone()
        return int(row["n"])

    def delete_workspace(self, workspace_id: int) -> dict[str, int]:
        """Remove a workspace and everything that belongs to it.

        One transaction: the workspace's findings, assessments, targets,
        sessions, users and audit entries go together or not at all.
        Returns how many rows of each kind were removed.
        """

        removed: dict[str, int] = {}
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE user_id IN "
                "(SELECT id FROM users WHERE workspace_id = ?)",
                (workspace_id,),
            )
            for table in (
                "findings",
                "assessments",
                "targets",
                "secrets",
                "users",
                "audit_log",
            ):
                cursor = conn.execute(
                    f"DELETE FROM {table} WHERE workspace_id = ?", (workspace_id,)
                )
                removed[table] = cursor.rowcount
            # The workspace's data key goes with its row: what was encrypted
            # with it can no longer be decrypted from this database.
            conn.execute("DELETE FROM workspaces WHERE id = ?", (workspace_id,))

        with self._key_lock:
            self._data_keys.pop(workspace_id, None)

        # The write-ahead log still holds the pages as they were; fold it
        # into the database and empty it. Best effort: a reader that is
        # busy right now delays this until the next checkpoint.
        checkpoint = sqlite3.connect(self.path, timeout=10.0)
        try:
            checkpoint.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            checkpoint.close()
        return removed

    # ------------------------------------------------------------------
    # Secrets vault
    # ------------------------------------------------------------------

    def create_secret(
        self, workspace_id: int, name: str, hosts: str, value: str, created_by: str
    ) -> int:
        """Store a credential, encrypted. Needs encryption to be configured:
        a credential is never stored in clear."""

        # The hosts a secret may be sent to are sealed in with it: changing
        # them in the database file, without the key, makes it unreadable.
        ciphertext = crypto.seal(
            self._data_key(workspace_id),
            value,
            f"secret:{name}:{hosts}:{workspace_id}",
        )
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO secrets
                    (workspace_id, name, hosts, ciphertext, created_at, created_by)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (workspace_id, name, hosts, ciphertext, utc_now_iso(), created_by),
            )
            row_id = cursor.lastrowid
            assert row_id is not None
            return row_id

    def list_secrets(self, workspace_id: int) -> list[dict[str, Any]]:
        """Names and bindings only. The value is not selected."""

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, name, hosts, created_at, created_by, last_used_at
                FROM secrets WHERE workspace_id = ? ORDER BY name
                """,
                (workspace_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_secret(self, workspace_id: int, name: str) -> dict[str, Any] | None:
        """One secret's binding, without its value."""

        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, name, hosts FROM secrets "
                "WHERE workspace_id = ? AND name = ?",
                (workspace_id, name),
            ).fetchone()
        return dict(row) if row is not None else None

    def reveal_secret(self, workspace_id: int, name: str) -> str | None:
        """The credential itself, for sending to its target. Records the use."""

        with self._connect() as conn:
            row = conn.execute(
                "SELECT ciphertext, hosts FROM secrets "
                "WHERE workspace_id = ? AND name = ?",
                (workspace_id, name),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE secrets SET last_used_at = ? "
                "WHERE workspace_id = ? AND name = ?",
                (utc_now_iso(), workspace_id, name),
            )
        return crypto.unseal(
            self._data_key(workspace_id),
            str(row["ciphertext"]),
            f"secret:{name}:{row['hosts']}:{workspace_id}",
        )

    def delete_secret(self, workspace_id: int, secret_id: int) -> str | None:
        """Remove a secret; returns its name, or ``None`` if there was none."""

        with self._connect() as conn:
            row = conn.execute(
                "SELECT name FROM secrets WHERE workspace_id = ? AND id = ?",
                (workspace_id, secret_id),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "DELETE FROM secrets WHERE workspace_id = ? AND id = ?",
                (workspace_id, secret_id),
            )
        return str(row["name"])

    def targets_using_secret(self, workspace_id: int, name: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name FROM targets WHERE workspace_id = ? AND api_key_secret = ?",
                (workspace_id, name),
            ).fetchall()
        return [str(row["name"]) for row in rows]

    # ------------------------------------------------------------------
    # Encryption maintenance
    # ------------------------------------------------------------------

    #: (table, column, key column, context prefix) of every encrypted field.
    _ENCRYPTED_FIELDS = (
        ("targets", "config_json", "name", "target"),
        ("assessments", "report_json", "id", "report"),
        ("findings", "data_json", "finding_id", "finding"),
        ("findings", "review_note", "finding_id", "note"),
        ("users", "mfa_secret", "id", "mfa"),
    )

    def encryption_stats(self) -> dict[str, dict[str, int]]:
        """How many stored values are encrypted and how many are in clear."""

        stats: dict[str, dict[str, int]] = {}
        with self._connect() as conn:
            for table, column, _key, _context in self._ENCRYPTED_FIELDS:
                row = conn.execute(
                    f"""
                    SELECT
                        SUM(CASE WHEN {column} LIKE 'enc:v1:%' THEN 1 ELSE 0 END) AS e,
                        SUM(CASE WHEN {column} IS NOT NULL AND {column} != ''
                                  AND {column} NOT LIKE 'enc:v1:%'
                                 THEN 1 ELSE 0 END) AS c
                    FROM {table}
                    """
                ).fetchone()
                stats[f"{table}.{column}"] = {
                    "encrypted": int(row["e"] or 0),
                    "clear": int(row["c"] or 0),
                }
        return stats

    def encrypt_existing(self) -> dict[str, int]:
        """Encrypt every value that is still stored in clear.

        Safe to run again: values already encrypted are left alone.
        """

        if self._master_key is None:
            raise EncryptionError(
                f"Encryption is not configured: set {crypto.MASTER_KEY_ENV}."
            )

        changed: dict[str, int] = {}
        for table, column, key, context in self._ENCRYPTED_FIELDS:
            with self._connect() as conn:
                rows = conn.execute(
                    f"""
                    SELECT rowid AS rid, workspace_id, {key} AS k, {column} AS v
                    FROM {table}
                    WHERE {column} IS NOT NULL AND {column} != ''
                      AND {column} NOT LIKE 'enc:v1:%'
                    """
                ).fetchall()

            # Data keys are made outside the update below (see _data_key).
            sealed = [
                (
                    self._seal(int(row["workspace_id"]), f"{context}:{row['k']}", row["v"]),
                    row["rid"],
                    row["v"],
                )
                for row in rows
            ]
            with self._connect() as conn:
                # Only a value that is still the one that was read: a row
                # changed in between is picked up by the next run.
                conn.executemany(
                    f"UPDATE {table} SET {column} = ? WHERE rowid = ? AND {column} = ?",
                    sealed,
                )
            changed[f"{table}.{column}"] = len(sealed)
        return changed

    def backup(self, destination: Path) -> None:
        """Write a consistent copy of the database while it is in use."""

        source = sqlite3.connect(self.path, timeout=30.0)
        try:
            target = sqlite3.connect(destination)
            try:
                source.backup(target)
            finally:
                target.close()
        finally:
            source.close()

    def compact(self) -> None:
        """Rewrite the database file so no earlier copy of a value remains
        in its free pages or its write-ahead log."""

        conn = sqlite3.connect(self.path, timeout=30.0)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def rotate_master_key(self, old_key: bytes) -> int:
        """Wrap every workspace's data key with the current master key.

        ``old_key`` is the key they are wrapped with now. Stored data is not
        rewritten: only the wrapped keys change. All or nothing.
        """

        if self._master_key is None:
            raise EncryptionError(
                f"Set {crypto.MASTER_KEY_ENV} to the new key before rotating."
            )

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, wrapped_key FROM workspaces WHERE wrapped_key != ''"
            ).fetchall()
            rewrapped = [
                (
                    crypto.rewrap_key(
                        old_key, self._master_key, str(row["wrapped_key"]), int(row["id"])
                    ),
                    int(row["id"]),
                )
                for row in rows
            ]
            conn.executemany(
                "UPDATE workspaces SET wrapped_key = ? WHERE id = ?", rewrapped
            )
        return len(rewrapped)

    def count_findings_by(self, workspace_id: int, column: str) -> dict[str, int]:
        if column not in {"severity", "confidence", "category", "validation_status"}:
            raise ValueError(f"Unsupported aggregate column: {column}")

        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT {column} AS k, COUNT(*) AS n FROM findings "
                f"WHERE workspace_id = ? GROUP BY {column}",
                (workspace_id,),
            ).fetchall()
        return {str(row["k"]): int(row["n"]) for row in rows}
