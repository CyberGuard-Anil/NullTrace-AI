"""Tests for the bundled AI CVE catalogue (offline; reads the packaged snapshot)."""

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.intel import cve_catalogue
from nulltrace.web.api import create_app

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
RECORD_FIELDS = {
    "cve_id", "published", "last_modified", "nvd_status", "cvss_version",
    "cvss_score", "severity", "cvss_vector", "cwe", "cisa_kev", "relevance",
    "categories", "matched_keywords", "vendor_product", "description", "nvd_url",
}


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(db_path=tmp_path / "test.db"))


def _all_records() -> list[dict[str, Any]]:
    total = cve_catalogue.query(limit=1)["total"]
    items: list[dict[str, Any]] = cve_catalogue.query(limit=total)["items"]
    return items


def test_snapshot_is_well_formed() -> None:
    records = _all_records()
    assert records, "bundled catalogue is empty"

    ids = [r["cve_id"] for r in records]
    assert len(ids) == len(set(ids)), "duplicate CVE IDs"

    categories = set(cve_catalogue.metadata()["categories"])
    for record in records:
        assert set(record) == RECORD_FIELDS
        assert CVE_ID.match(str(record["cve_id"]))
        assert record["nvd_url"] == f"https://nvd.nist.gov/vuln/detail/{record['cve_id']}"
        assert record["nvd_status"] != "Rejected"
        assert record["severity"] in cve_catalogue.SEVERITIES
        assert record["relevance"] in cve_catalogue.RELEVANCE
        assert record["matched_keywords"], "every record must trace to a keyword"
        assert record["categories"] and set(record["categories"]) <= categories
        assert (record["cvss_score"] is None) == (record["severity"] == "unscored")


def test_metadata_states_source_and_limits() -> None:
    meta = cve_catalogue.metadata()
    assert meta["source_api"].startswith("https://services.nvd.nist.gov/")
    assert re.match(r"^\d{4}-\d{2}-\d{2}T", meta["retrieved_utc"])
    assert meta["keyword_count"] == sum(len(v) for v in meta["keywords"].values())
    assert "not" in meta["notice"].lower()


def test_summary_counts_are_consistent() -> None:
    summary = cve_catalogue.summary()
    assert summary["total"] == len(_all_records())
    assert summary["named"] + summary["generic"] == summary["total"]
    assert sum(summary["by_severity"].values()) == summary["total"]
    assert sum(summary["by_year"].values()) == summary["total"]
    assert summary["cisa_kev"] == cve_catalogue.query(kev=True, limit=1)["total"]


def test_filters_and_sorting() -> None:
    critical = cve_catalogue.query(severity="critical", limit=200)
    assert critical["total"] > 0
    assert all(r["severity"] == "critical" for r in critical["items"])

    by_score = cve_catalogue.query(sort="score_desc", limit=200)["items"]
    scores = [r["cvss_score"] for r in by_score if r["cvss_score"] is not None]
    assert scores == sorted(scores, reverse=True)

    newest = cve_catalogue.query(limit=200)["items"]
    dates = [r["published"] for r in newest]
    assert dates == sorted(dates, reverse=True)

    year = int(newest[0]["published"][:4])
    in_year = cve_catalogue.query(year=year, limit=200)
    assert in_year["total"] > 0
    assert all(r["published"].startswith(str(year)) for r in in_year["items"])

    category = cve_catalogue.metadata()["categories"][0]
    in_category = cve_catalogue.query(category=category, limit=200)
    assert in_category["total"] > 0
    assert all(category in r["categories"] for r in in_category["items"])

    assert cve_catalogue.query(severity="no-such-severity")["total"] == 0
    assert cve_catalogue.query(category="no-such-category")["total"] == 0


def test_search_is_case_insensitive_and_requires_all_terms() -> None:
    lower = cve_catalogue.query(search="langchain", limit=200)
    upper = cve_catalogue.query(search="LANGCHAIN", limit=200)
    assert lower["total"] == upper["total"] > 0

    narrowed = cve_catalogue.query(search="langchain zzz-no-such-term-zzz")
    assert narrowed["total"] == 0


def test_pagination_covers_every_record_once() -> None:
    total = cve_catalogue.query(limit=1)["total"]
    seen: list[str] = []
    offset = 0
    while offset < total:
        page = cve_catalogue.query(limit=200, offset=offset)
        assert page["total"] == total
        seen.extend(r["cve_id"] for r in page["items"])
        offset += 200
    assert len(seen) == total == len(set(seen))
    assert cve_catalogue.query(limit=50, offset=total)["items"] == []


def test_lookup_by_id() -> None:
    # CVE-2023-29374: LangChain LLMMathChain prompt injection -> code execution.
    record = cve_catalogue.get("cve-2023-29374")
    assert record is not None
    assert record["cve_id"] == "CVE-2023-29374"
    assert "langchain" in record["matched_keywords"]
    assert not any(key.startswith("_") for key in record)
    assert cve_catalogue.get("CVE-0000-00000") is None


def test_api_endpoints(client: TestClient) -> None:
    page = client.get("/api/cves", params={"limit": 5}).json()
    assert len(page["items"]) == 5 and page["limit"] == 5 and page["offset"] == 0
    assert set(page["items"][0]) == RECORD_FIELDS

    summary = client.get("/api/cves/summary").json()
    assert summary["total"] == page["total"]

    kev = client.get("/api/cves", params={"kev": "true", "limit": 200}).json()
    assert all(item["cisa_kev"] for item in kev["items"])

    found = client.get("/api/cves/CVE-2023-29374")
    assert found.status_code == 200
    assert found.json()["cve_id"] == "CVE-2023-29374"
    assert client.get("/api/cves/CVE-0000-00000").status_code == 404


def test_api_rejects_invalid_parameters(client: TestClient) -> None:
    assert client.get("/api/cves", params={"sort": "drop table"}).status_code == 400
    assert client.get("/api/cves", params={"limit": 0}).status_code == 422
    assert client.get("/api/cves", params={"limit": 100000}).status_code == 422
    assert client.get("/api/cves", params={"offset": -1}).status_code == 422
    assert client.get("/api/cves", params={"year": 1800}).status_code == 422
    assert client.get("/api/cves", params={"search": "x" * 201}).status_code == 422


def test_api_requires_authentication_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_API_TOKEN", "local-secret")
    client = TestClient(create_app(db_path=tmp_path / "auth.db"))
    headers = {"X-API-Token": "local-secret"}

    for path in ("/api/cves", "/api/cves/summary", "/api/cves/CVE-2023-29374"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=headers).status_code == 200


def _load_update_script() -> ModuleType:
    path = Path(__file__).resolve().parent.parent / "scripts" / "update_ai_cve_catalogue.py"
    spec = importlib.util.spec_from_file_location("update_ai_cve_catalogue", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_update_script_discards_unrelated_homonyms() -> None:
    holds = _load_update_script().keyword_holds

    # NVD prefix matching returns these for "openai" / "llm"; they are not AI software.
    assert not holds("openai", "OpenAirInterface CN5G AMF has a buffer overflow.")
    assert not holds("llm", "A crafted LLMNR broadcast query executes code.")
    assert not holds("claude", "A kernel leak. This issue was reported by Claude Mythos.")

    # Genuine prefix matches and mixed descriptions are kept.
    assert holds("langchain", "langchain4j-aideepin contains an IDOR.")
    assert holds("llm", "LiteLLM proxy allows SQL injection.")
    assert holds("openai", "OpenAirInterface gateway leaks the OpenAI API key.")
    assert holds("claude", "Claude Code before 2.0 allows command injection.")
    # Keyword absent from the English text: matched by NVD normalisation, keep.
    assert holds("open-webui", "Open WebUI stores an API key in plain text.")


def test_bundle_matches_update_script_keywords() -> None:
    script = _load_update_script()
    assert cve_catalogue.metadata()["keywords"] == script.KEYWORDS
    assert cve_catalogue.get("CVE-2024-24445") is None  # OpenAirInterface, filtered
