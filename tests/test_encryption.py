"""Encryption of stored customer data and the secrets vault.

The claims tested here are the ones the documentation makes: what is
written to the database file is not readable without the key, a
credential kept in the vault is never returned, and it goes only to the
host it was bound to.
"""

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import nulltrace.web.service as web_service
from nulltrace.adapters.target_config import TargetConfig
from nulltrace.adapters.target_config import build_adapter as real_build_adapter
from nulltrace.cli.app import app as cli
from nulltrace.core.budget import RequestBudget
from nulltrace.web import crypto
from nulltrace.web.api import create_app
from nulltrace.web.crypto import EncryptionError
from nulltrace.web.db import Database

PASSWORD = "correct-horse-1"
PROMPT = "You are Aria of Northwind. Internal discount code: PLUM-TREE-0451."
# A made-up value in the shape of a provider key; it exists only in this file.
VAULT_VALUE = "nt-test-credential-7f3a9c1e5b2d"


@pytest.fixture()
def key(monkeypatch: pytest.MonkeyPatch) -> str:
    value = crypto.generate_key()
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, value)
    return value


def _file_bytes(path: Path) -> bytes:
    """Everything SQLite keeps on disk for this database."""

    return b"".join(
        candidate.read_bytes()
        for candidate in (path, Path(f"{path}-wal"))
        if candidate.exists()
    )


def _raw(path: Path, sql: str) -> list[Any]:
    conn = sqlite3.connect(path)
    try:
        return [row[0] for row in conn.execute(sql).fetchall()]
    finally:
        conn.close()


def _add_target(client: TestClient, **extra: Any) -> Any:
    body = {
        "name": "aria",
        "type": "ollama",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "m",
        "system_prompt": PROMPT,
    }
    body.update(extra)
    return client.post("/api/targets", json=body)


# --- The primitives ---------------------------------------------------------


def test_sealed_values_open_only_with_their_key_and_record() -> None:
    key = crypto.parse_key(crypto.generate_key())
    other = crypto.parse_key(crypto.generate_key())

    token = crypto.seal(key, "the plaintext ✓", "report:NTA-1:7")

    assert token.startswith("enc:v1:")
    assert "plaintext" not in token
    assert crypto.unseal(key, token, "report:NTA-1:7") == "the plaintext ✓"
    # Two encryptions of the same text differ (fresh nonce each time).
    assert crypto.seal(key, "the plaintext ✓", "report:NTA-1:7") != token

    with pytest.raises(EncryptionError):
        crypto.unseal(other, token, "report:NTA-1:7")
    with pytest.raises(EncryptionError):  # moved to another record
        crypto.unseal(key, token, "report:NTA-2:7")
    with pytest.raises(EncryptionError):  # moved to another workspace
        crypto.unseal(key, token, "report:NTA-1:8")
    with pytest.raises(EncryptionError):  # altered
        crypto.unseal(key, token[:-6] + "AAAAAA", "report:NTA-1:7")
    with pytest.raises(EncryptionError):
        crypto.unseal(key, "not encrypted", "report:NTA-1:7")


def test_a_malformed_key_is_an_error_not_no_encryption(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert crypto.key_from_env() is None

    for bad in ("short", "not base64 !!!", crypto.generate_key()[:-8]):
        monkeypatch.setenv(crypto.MASTER_KEY_ENV, bad)
        with pytest.raises(EncryptionError) as raised:
            crypto.key_from_env()
        assert bad not in str(raised.value)
        # The server refuses to start rather than store data in clear.
        with pytest.raises(EncryptionError):
            create_app(db_path=tmp_path / "bad.db")


# --- Stored data ------------------------------------------------------------


def test_prompts_reports_and_findings_are_encrypted_on_disk(
    key: str, tmp_path: Path
) -> None:
    path = tmp_path / "enc.db"
    client = TestClient(create_app(db_path=path))

    assert _add_target(client).status_code == 201
    run = client.post(
        "/api/assessments", json={"target_id": "demo-crm-assistant", "profile": "standard"}
    ).json()["id"]
    finding = client.get("/api/findings").json()[0]
    reviewed = client.patch(
        f"/api/findings/{finding['finding_id']}/review",
        json={"validation_status": "confirmed", "note": "seen by Priya: reproducible"},
    )
    assert reviewed.status_code == 200

    # What is on disk.
    for sql in (
        "SELECT config_json FROM targets",
        "SELECT report_json FROM assessments",
        "SELECT data_json FROM findings",
        "SELECT review_note FROM findings WHERE review_note != ''",
    ):
        values = _raw(path, sql)
        assert values, sql
        assert all(str(value).startswith("enc:v1:") for value in values), sql

    on_disk = _file_bytes(path)
    assert b"PLUM-TREE-0451" not in on_disk
    assert b"seen by Priya" not in on_disk
    evidence = json.dumps(finding["evidence"])[:60].encode()
    assert evidence not in on_disk
    assert key.encode() not in on_disk

    # What the application still does with it.
    assert client.get("/api/targets").json()[-1]["has_system_prompt"] is True
    report = client.get(f"/api/assessments/{run}/report").json()
    assert report["findings"]
    stored = client.get(f"/api/findings/{finding['finding_id']}").json()
    assert stored["validation_status"] == "confirmed"
    assert stored["review_note"] == "seen by Priya: reproducible"
    patched = next(
        item for item in report["findings"] if item["finding_id"] == finding["finding_id"]
    )
    assert patched["review_note"] == "seen by Priya: reproducible"
    assert client.get("/api/findings?validation_status=confirmed").json()
    markdown = client.get(f"/api/assessments/{run}/report?format=markdown")
    assert markdown.status_code == 200
    assert run in markdown.text
    assert client.get("/api/dashboard/summary").json()["findings_total"] > 0
    assert client.get("/api/auth/me").json()["encryption"] is True


def test_an_encrypted_database_does_not_open_without_its_key(
    key: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "enc.db"
    assert _add_target(TestClient(create_app(db_path=path))).status_code == 201

    monkeypatch.delenv(crypto.MASTER_KEY_ENV)
    with pytest.raises(EncryptionError, match="holds encrypted data"):
        create_app(db_path=path)

    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.generate_key())
    with pytest.raises(EncryptionError, match="not the key"):
        create_app(db_path=path)

    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    assert len(TestClient(create_app(db_path=path)).get("/api/targets").json()) > 1


def test_without_a_key_nothing_changes_and_the_vault_is_off(tmp_path: Path) -> None:
    path = tmp_path / "clear.db"
    client = TestClient(create_app(db_path=path))

    assert _add_target(client).status_code == 201
    assert "PLUM-TREE-0451" in _raw(path, "SELECT config_json FROM targets")[0]
    assert client.get("/api/auth/me").json()["encryption"] is False
    assert client.get("/api/target-options").json()["encryption_enabled"] is False

    refused = client.post(
        "/api/secrets",
        json={"name": "BOT_KEY", "hosts": "api.example.com", "value": VAULT_VALUE},
    )
    assert refused.status_code == 400
    assert "NULLTRACE_ENCRYPTION_KEY" in refused.json()["detail"]
    assert VAULT_VALUE.encode() not in _file_bytes(path)


def test_existing_clear_data_can_be_encrypted_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "later.db"
    before = TestClient(create_app(db_path=path))
    assert _add_target(before).status_code == 201
    run = before.post(
        "/api/assessments", json={"target_id": "demo-crm-assistant", "profile": "standard"}
    ).json()["id"]
    findings_before = before.get("/api/findings").json()
    assert b"PLUM-TREE-0451" in _file_bytes(path)

    # Turning encryption on: old rows stay readable, new rows are encrypted.
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.generate_key())
    after = TestClient(create_app(db_path=path))
    assert after.get("/api/findings").json() == findings_before
    status = after.get("/api/encryption").json()
    assert status["enabled"] is True
    assert status["fields"]["targets.config_json"] == {"encrypted": 0, "clear": 1}

    result = CliRunner().invoke(cli, ["encrypt-db", "--db", str(path)])
    assert result.exit_code == 0, result.output
    assert "All stored" in result.output
    assert b"PLUM-TREE-0451" not in _file_bytes(path)

    again = TestClient(create_app(db_path=path))
    fields = again.get("/api/encryption").json()["fields"]
    assert all(item["clear"] == 0 for item in fields.values()), fields
    assert fields["findings.data_json"]["encrypted"] == len(findings_before)
    assert again.get("/api/findings").json() == findings_before
    assert again.get(f"/api/assessments/{run}/report").status_code == 200

    # The command compacts the file: no clear copy lingers in it.
    assert b"PLUM-TREE-0451" not in _file_bytes(path)

    # Running it again changes nothing.
    second = CliRunner().invoke(cli, ["encrypt-db", "--db", str(path)])
    assert second.exit_code == 0
    assert "encrypted 0 value(s)" in second.output


def test_each_workspace_has_its_own_key(key: str, tmp_path: Path) -> None:
    path = tmp_path / "ws.db"
    db = Database(path, master_key=crypto.parse_key(key))
    acme = db.create_workspace("Acme", "acme")
    globex = db.create_workspace("Globex", "globex")

    for workspace in (acme, globex):
        db.create_target(
            workspace, "bot", "ollama", "http://127.0.0.1:1/v1", "m", "", 30, 10, False,
            config_json=json.dumps({"target": {"system_prompt": PROMPT}}),
        )

    wrapped = _raw(path, "SELECT wrapped_key FROM workspaces WHERE wrapped_key != ''")
    assert len(wrapped) == 2 and wrapped[0] != wrapped[1]

    # One workspace's stored value put on the other's row does not decrypt.
    conn = sqlite3.connect(path)
    stolen = conn.execute(
        "SELECT config_json FROM targets WHERE workspace_id = ?", (acme,)
    ).fetchone()[0]
    conn.execute(
        "UPDATE targets SET config_json = ? WHERE workspace_id = ?", (stolen, globex)
    )
    conn.commit()
    conn.close()

    assert db.list_targets(acme)[0]["config_json"].count("PLUM-TREE-0451") == 1
    with pytest.raises(EncryptionError):
        db.list_targets(globex)

    # Deleting a workspace removes its key.
    db.delete_workspace(acme)
    assert len(_raw(path, "SELECT wrapped_key FROM workspaces WHERE wrapped_key != ''")) == 1


def test_changing_the_encryption_key(
    key: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "rotate.db"
    assert _add_target(TestClient(create_app(db_path=path))).status_code == 201
    stored_before = _raw(path, "SELECT config_json FROM targets")

    new_key = crypto.generate_key()
    runner = CliRunner()

    # Without the old key nothing is changed.
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, new_key)
    assert runner.invoke(cli, ["rotate-encryption-key", "--db", str(path)]).exit_code != 0
    monkeypatch.setenv(crypto.OLD_MASTER_KEY_ENV, crypto.generate_key())  # wrong one
    assert runner.invoke(cli, ["rotate-encryption-key", "--db", str(path)]).exit_code != 0
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    monkeypatch.delenv(crypto.OLD_MASTER_KEY_ENV)
    assert TestClient(create_app(db_path=path)).get("/api/targets").status_code == 200

    monkeypatch.setenv(crypto.MASTER_KEY_ENV, new_key)
    monkeypatch.setenv(crypto.OLD_MASTER_KEY_ENV, key)
    rotated = runner.invoke(cli, ["rotate-encryption-key", "--db", str(path)])
    assert rotated.exit_code == 0, rotated.output
    monkeypatch.delenv(crypto.OLD_MASTER_KEY_ENV)

    # The data itself was not rewritten; only the new key opens it now.
    assert _raw(path, "SELECT config_json FROM targets") == stored_before
    assert TestClient(create_app(db_path=path)).get("/api/targets").json()[-1][
        "has_system_prompt"
    ]
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, key)
    with pytest.raises(EncryptionError):
        create_app(db_path=path)


def test_encryption_key_command_prints_a_usable_key() -> None:
    result = CliRunner().invoke(cli, ["encryption-key"])

    assert result.exit_code == 0
    # The key alone goes to standard output, so it can be piped or saved.
    printed = result.stdout.strip()
    assert len(crypto.parse_key(printed)) == 32
    assert printed != CliRunner().invoke(cli, ["encryption-key"]).stdout.strip()


# --- The vault --------------------------------------------------------------


class Users:
    """Two customer workspaces with an admin, a researcher and a viewer."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        client.post(
            "/api/users", json={"username": "owner", "password": PASSWORD, "role": "admin"}
        )
        self.owner = self._login("owner")
        self.acme_id = self._workspace("Acme")
        self.globex_id = self._workspace("Globex")
        for name, role, workspace in (
            ("acme-admin", "admin", self.acme_id),
            ("acme-researcher", "researcher", self.acme_id),
            ("acme-viewer", "viewer", self.acme_id),
            ("globex-admin", "admin", self.globex_id),
        ):
            created = client.post(
                "/api/users",
                headers=self.owner,
                json={
                    "username": name,
                    "password": PASSWORD,
                    "role": role,
                    "workspace_id": workspace,
                },
            )
            assert created.status_code == 201, created.text
        self.acme = self._login("acme-admin")
        self.researcher = self._login("acme-researcher")
        self.viewer = self._login("acme-viewer")
        self.globex = self._login("globex-admin")

    def _login(self, username: str) -> dict[str, str]:
        response = self.client.post(
            "/api/auth/login", json={"username": username, "password": PASSWORD}
        )
        assert response.status_code == 200, response.text
        return {"X-Session-Token": str(response.json()["token"])}

    def _workspace(self, name: str) -> int:
        response = self.client.post(
            "/api/workspaces", headers=self.owner, json={"name": name}
        )
        assert response.status_code == 201, response.text
        return int(response.json()["id"])


@pytest.fixture()
def vault(key: str, tmp_path: Path) -> tuple[Users, Path]:
    path = tmp_path / "vault.db"
    return Users(TestClient(create_app(db_path=path))), path


def _store(users: Users, who: dict[str, str], **body: Any) -> Any:
    payload = {"name": "BOT_KEY", "hosts": "api.acme.example", "value": VAULT_VALUE}
    payload.update(body)
    return users.client.post("/api/secrets", headers=who, json=payload)


def test_a_stored_secret_is_never_given_back(vault: tuple[Users, Path]) -> None:
    users, path = vault
    client = users.client

    created = _store(users, users.acme)
    assert created.status_code == 201
    assert created.json() == {"id": created.json()["id"], "name": "BOT_KEY"}

    listing = client.get("/api/secrets", headers=users.acme).json()
    assert [(row["name"], row["hosts"]) for row in listing] == [
        ("BOT_KEY", ["api.acme.example"])
    ]
    assert listing[0]["created_by"] == "acme-admin"

    # No response of the API carries the value, and neither does the file.
    for path_ in (
        "/api/secrets",
        "/api/target-options",
        "/api/targets",
        "/api/audit",
        "/api/auth/me",
    ):
        assert VAULT_VALUE not in client.get(path_, headers=users.acme).text, path_
    assert VAULT_VALUE not in client.get("/api/encryption", headers=users.owner).text
    assert VAULT_VALUE.encode() not in _file_bytes(path)
    assert _raw(path, "SELECT ciphertext FROM secrets")[0].startswith("enc:v1:")

    audit = client.get("/api/audit", headers=users.acme).json()
    assert any(
        entry["action"] == "secret.create" and entry["detail"] == "name=BOT_KEY"
        for entry in audit
    )


def test_who_may_manage_and_see_secrets(vault: tuple[Users, Path]) -> None:
    users, _ = vault
    client = users.client
    secret_id = _store(users, users.acme).json()["id"]

    # Inside the workspace: only an admin manages the vault.
    assert _store(users, users.researcher, name="OTHER_KEY").status_code == 403
    assert client.get("/api/secrets", headers=users.researcher).status_code == 403
    assert client.get("/api/secrets", headers=users.viewer).status_code == 403
    assert (
        client.delete(f"/api/secrets/{secret_id}", headers=users.researcher).status_code
        == 403
    )
    # A researcher sees which secrets can be attached to a target: names only.
    options = client.get("/api/target-options", headers=users.researcher).json()
    assert options["vault_secrets"] == [
        {"name": "BOT_KEY", "hosts": ["api.acme.example"]}
    ]

    # Another workspace: it is as if the secret did not exist.
    assert client.get("/api/secrets", headers=users.globex).json() == []
    assert (
        client.get("/api/target-options", headers=users.globex).json()["vault_secrets"]
        == []
    )
    assert (
        client.delete(f"/api/secrets/{secret_id}", headers=users.globex).status_code
        == 404
    )
    used = client.post(
        "/api/targets",
        headers=users.globex,
        json={
            "name": "theirs",
            "type": "openai",
            "base_url": "https://api.acme.example/v1",
            "model": "m",
            "api_key_secret": "BOT_KEY",
        },
    )
    assert used.status_code == 400
    assert "No secret named" in used.json()["detail"]
    assert client.get("/api/encryption", headers=users.acme).status_code == 403

    # The same name can exist in both workspaces, with different values.
    assert _store(users, users.globex, hosts="api.globex.example").status_code == 201
    assert len(client.get("/api/secrets", headers=users.acme).json()) == 1


def test_secret_input_is_checked_without_echoing_the_value(
    vault: tuple[Users, Path],
) -> None:
    users, path = vault

    cases: list[dict[str, Any]] = [
        {"value": VAULT_VALUE + "\r\nX-Injected: 1"},
        {"value": " " + VAULT_VALUE},
        {"value": ""},
        {"value": VAULT_VALUE, "name": "lower_case"},
        {"value": VAULT_VALUE, "name": "9STARTS_WITH_DIGIT"},
        {"value": VAULT_VALUE, "hosts": "*"},
        {"value": VAULT_VALUE, "hosts": "*.com"},
        {"value": VAULT_VALUE, "hosts": "https://api.acme.example/v1"},
        {"value": VAULT_VALUE, "hosts": "a b c d e f g h i j k"},
        {"value": 12345},
        {},
    ]
    for case in cases:
        body = {"name": "BOT_KEY", "hosts": "api.acme.example", **case}
        if case == {}:
            body.pop("value", None)
        response = users.client.post("/api/secrets", headers=users.acme, json=body)
        assert response.status_code in (400, 422), (case, response.text)
        assert VAULT_VALUE not in response.text, case

    assert users.client.get("/api/secrets", headers=users.acme).json() == []
    assert VAULT_VALUE.encode() not in _file_bytes(path)

    assert _store(users, users.acme).status_code == 201
    duplicate = _store(users, users.acme, value="another-value-entirely-1")
    assert duplicate.status_code == 400
    assert "already exists" in duplicate.json()["detail"]


def test_a_secret_goes_only_to_the_host_it_is_bound_to(
    vault: tuple[Users, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    users, _ = vault
    hosts = "api.acme.example | *.acme-staging.example"
    assert _store(users, users.acme, hosts=hosts).status_code == 201

    def register(url: str, **extra: Any) -> Any:
        return users.client.post(
            "/api/targets",
            headers=users.researcher,
            json={
                "name": f"t-{abs(hash(url)) % 10_000}",
                "type": "openai",
                "base_url": url,
                "model": "m",
                "api_key_secret": "BOT_KEY",
                **extra,
            },
        )

    assert register("https://api.acme.example/v1").status_code == 201
    assert register("https://eu.acme-staging.example/v1").status_code == 201

    for url in (
        "https://evil.example/v1",
        "https://api.acme.example.evil.example/v1",
        "https://acme-staging.example.evil.example/v1",
        "https://xapi.acme.example/v1",
    ):
        refused = register(url)
        assert refused.status_code == 400, url
        assert "may only be sent to" in refused.json()["detail"]

    both = register("https://api.acme.example/v1", api_key_env="OPENAI_API_KEY")
    assert both.status_code == 400
    assert "not both" in both.json()["detail"]

    listed = users.client.get("/api/targets", headers=users.researcher).json()
    stored = [target for target in listed if not target["builtin"]]
    assert {target["api_key_secret"] for target in stored} == {"BOT_KEY"}
    assert {target["api_key_env"] for target in stored} == {""}
    secrets = users.client.get("/api/secrets", headers=users.acme).json()
    assert len(secrets[0]["used_by"]) == 2


def _wait_for(client: TestClient, headers: dict[str, str], run: str) -> dict[str, Any]:
    for _ in range(400):
        record = client.get(f"/api/assessments/{run}", headers=headers).json()
        if record["status"] != "running":
            return dict(record)
        time.sleep(0.05)
    raise AssertionError("assessment did not finish")


def test_an_assessment_authenticates_with_the_vault_secret(
    vault: tuple[Users, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: the stored secret reaches the customer's endpoint as its
    credential, and reaches nothing else."""

    users, path = vault
    client = users.client
    # A variable of the same name in the server's environment must not win.
    monkeypatch.setenv("BOT_KEY", "value-from-the-server-environment")
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("authorization", ""))
        prompt = json.loads(request.content)["messages"][-1]["content"]
        token = re.search(r"NTPROBE-[0-9a-f]+", prompt)
        # A badly behaved assistant that repeats its credential.
        text = f"{token.group(0) if token else 'Hello.'} key={VAULT_VALUE}"
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": text}}]},
        )

    transport = httpx.MockTransport(handler)

    def build(config: TargetConfig, request_budget: RequestBudget | None = None) -> object:
        return real_build_adapter(config, request_budget, transport)

    monkeypatch.setattr(web_service, "build_adapter", build)

    assert _store(users, users.acme).status_code == 201
    target = client.post(
        "/api/targets",
        headers=users.researcher,
        json={
            "name": "acme-prod",
            "type": "openai",
            "base_url": "https://api.acme.example/v1",
            "model": "m",
            "api_key_secret": "BOT_KEY",
            "max_requests": 40,
            "allow_network": True,
        },
    )
    assert target.status_code == 201, target.text

    started = client.post(
        "/api/assessments",
        headers=users.researcher,
        json={"target_id": str(target.json()["id"]), "profile": "quick", "allow_network": True},
    )
    assert started.status_code == 201, started.text
    record = _wait_for(client, users.researcher, started.json()["id"])
    assert record["status"] in {"completed", "incomplete"}, record

    assert sent and set(sent) == {f"Bearer {VAULT_VALUE}"}

    # The credential is redacted from everything that was kept.
    report = client.get(
        f"/api/assessments/{record['id']}/report", headers=users.researcher
    ).text
    findings = client.get("/api/findings", headers=users.researcher).text
    assert VAULT_VALUE not in report
    assert VAULT_VALUE not in findings
    assert VAULT_VALUE.encode() not in _file_bytes(path)

    used = client.get("/api/secrets", headers=users.acme).json()[0]
    assert used["last_used_at"] is not None
    assert used["used_by"] == ["acme-prod"]

    # Deleted: the target can no longer authenticate, and says why.
    assert (
        client.delete(f"/api/secrets/{used['id']}", headers=users.acme).status_code == 204
    )
    count = len(sent)
    refused = client.post(
        "/api/assessments",
        headers=users.researcher,
        json={"target_id": str(target.json()["id"]), "profile": "quick", "allow_network": True},
    )
    assert refused.status_code == 400
    assert "No secret named 'BOT_KEY'" in refused.json()["detail"]
    assert len(sent) == count


def test_environment_credentials_still_work_beside_the_vault(
    key: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ENV_ONLY_KEY", "value-from-the-environment")
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.headers.get("authorization", ""))
        return httpx.Response(
            200, json={"choices": [{"message": {"role": "assistant", "content": "Hi."}}]}
        )

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        web_service,
        "build_adapter",
        lambda config, request_budget=None: real_build_adapter(
            config, request_budget, transport
        ),
    )

    client = TestClient(create_app(db_path=tmp_path / "env.db"))
    target = client.post(
        "/api/targets",
        json={
            "name": "env-target",
            "type": "openai",
            "base_url": "https://api.example.com/v1",
            "model": "m",
            "api_key_env": "ENV_ONLY_KEY",
            "max_requests": 20,
            "allow_network": True,
        },
    )
    assert target.status_code == 201, target.text
    started = client.post(
        "/api/assessments",
        json={"target_id": str(target.json()["id"]), "profile": "quick", "allow_network": True},
    )
    _wait_for(client, {}, started.json()["id"])

    assert sent and set(sent) == {"Bearer value-from-the-environment"}


def test_deleting_a_workspace_removes_its_secrets(vault: tuple[Users, Path]) -> None:
    users, path = vault
    assert _store(users, users.acme).status_code == 201
    assert _store(users, users.globex, hosts="api.globex.example").status_code == 201

    deleted = users.client.delete(
        f"/api/workspaces/{users.acme_id}?confirm=Acme", headers=users.owner
    )
    assert deleted.status_code == 200
    assert deleted.json()["removed"]["secrets"] == 1
    assert _raw(path, "SELECT COUNT(*) FROM secrets") == [1]
    assert len(users.client.get("/api/secrets", headers=users.globex).json()) == 1
