"""Rebuild the bundled AI CVE catalogue from the NVD.

Source: NIST National Vulnerability Database, CVE API 2.0
        https://services.nvd.nist.gov/rest/json/cves/2.0

Method: one keyword query per term in KEYWORDS (a keyword containing a
space is sent as an exact phrase), all result pages, de-duplicated by CVE
ID, rejected records dropped. Nothing is added by hand: every record is an
NVD record whose description matched at least one keyword.

The NVD matches keywords as word prefixes, so "openai" also returns the
unrelated 5G project "OpenAirInterface" and "llm" returns "LLMNR". A match
is therefore discarded when the keyword occurs in the description only
inside one of the IGNORED_CONTEXTS patterns below (unrelated homonyms, and
sentences that merely credit an AI tool with finding or fixing the bug).
A CVE left with no keyword is dropped; the number is recorded in the
bundle metadata. This is a precision filter, not a relevance guarantee.

The output is written to src/nulltrace/intel/data/ai_cves.json.gz and is
served read-only by the web platform (see docs/AI_CVE_CATALOGUE.md).

This is a maintainer tool. It is the only part of the catalogue feature
that uses the network, it is never run by the application, and it only
performs unauthenticated GET requests against the public NVD API.

Usage:
    python scripts/update_ai_cve_catalogue.py [--cache-dir DIR]

Raw API pages are cached per keyword in the cache directory, so an
interrupted run resumes. Delete the cache to force a fresh snapshot.
A full run takes roughly 30 minutes because of the public NVD rate limit
(5 requests per rolling 30 seconds without an API key).
"""

import argparse
import gzip
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
OUTPUT = REPO / "src" / "nulltrace" / "intel" / "data" / "ai_cves.json.gz"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAUSE = 6.2

# category -> keywords. A keyword containing a space is sent as an exact phrase.
KEYWORDS: dict[str, list[str]] = {
    "LLM application frameworks and agents": [
        "langchain", "langgraph", "langsmith", "langflow", "llamaindex", "llama_index",
        "llama-index", "semantic kernel", "autogen", "crewai", "flowise", "dify",
        "anythingllm", "anything-llm", "open webui", "open-webui", "litellm", "lobechat",
        "lobe chat", "chainlit", "librechat", "ragflow", "quivr", "privategpt",
        "gpt_academic", "chatgpt-next-web", "nextchat", "fastgpt", "lollms", "h2ogpt",
        "pandasai", "vanna", "embedchain", "mem0", "superagi", "autogpt", "auto-gpt",
        "metagpt", "gpt-engineer", "gpt-pilot", "promptfoo", "deepset", "chuanhuchatgpt",
        "one-api", "maxkb", "bisheng", "khoj", "letta", "memgpt", "agentscope",
        "llm-guard", "guardrails ai", "smolagents", "openhands", "skyvern",
        "browser-use",
    ],
    "Model serving and local runtimes": [
        "ollama", "llama.cpp", "llama-cpp-python", "vllm", "localai",
        "text-generation-webui", "text generation inference", "torchserve",
        "triton inference server", "bentoml", "anyscale ray", "kserve", "xinference",
        "mlc-llm", "onnxruntime", "onnx", "openvino", "tensorrt", "gpt4all", "lm studio",
        "koboldcpp", "comfyui", "stable-diffusion-webui", "invokeai", "fooocus",
        "gradio", "streamlit", "nvidia nemo", "nvidia riva", "fastchat", "sillytavern",
    ],
    "ML frameworks and libraries": [
        "tensorflow", "pytorch", "keras", "scikit-learn", "huggingface", "hugging face",
        "mxnet", "paddlepaddle", "mindspore", "xgboost", "lightgbm", "safetensors",
        "sentence-transformers", "diffusers", "numpy pickle", "joblib", "skops",
        "picklescan", "modelscan", "tensorflow lite", "caffe2", "deeplearning4j",
        "spacy", "nltk", "opencv dnn", "torchvision", "pytorch lightning", "fastai",
        "catboost", "tflite",
    ],
    "MLOps platforms and data tooling": [
        "mlflow", "kubeflow", "wandb", "weights & biases", "clearml", "zenml",
        "label studio", "determined ai", "sagemaker", "azure machine learning",
        "vertex ai", "seldon", "h2o-3", "h2o.ai", "metaflow", "comet ml", "neptune.ai",
        "aimstack", "polyaxon", "kedro", "amazon bedrock", "azure ai", "watsonx",
        "dataiku", "datarobot",
    ],
    "Vector databases and retrieval": [
        "chromadb", "qdrant", "weaviate", "milvus", "pgvector", "faiss",
        "lancedb", "marqo", "retrieval-augmented", "vector database", "vector store",
        "txtai",
    ],
    "AI assistants, coding agents and vendor products": [
        "chatgpt", "openai", "copilot", "google gemini", "gemini cli", "anthropic",
        "claude", "claude code", "programming with AI", "windsurf", "codeium",
        "amazon q", "azure openai", "deepseek", "mistral ai", "perplexity", "cline",
        "roo code", "tabnine", "openai codex", "codex cli", "github copilot",
        "microsoft 365 copilot", "copilot studio", "kiro", "continue.dev",
        "sourcegraph cody", "ai code editor", "agentic", "ai assistant", "ai agent",
        "ai chatbot", "ai engine",
    ],
    "Agent protocols and tool ecosystems": [
        "model context protocol", "mcp server", "mcp-remote", "mcp inspector",
        "mcp client", "mcp tool", "tool poisoning", "agent2agent",
    ],
    "Generic AI terms": [
        "prompt injection", "large language model", "llm", "generative ai",
        "machine learning", "artificial intelligence", "neural network", "deep learning",
        "chatbot", "language model", "model deserialization", "malicious model",
        "model weights", "training data", "inference server", "system prompt",
        "jailbreak prompt", "indirect prompt injection", "text-to-image",
        "stable diffusion",
    ],
}
GENERIC = "Generic AI terms"

# Text removed from a description before re-checking a keyword match. Each
# entry was added after reviewing real NVD hits; none of them is AI software.
_AI_BRANDS = r"(?:claude|copilot|anthropic|chatgpt|openai|gemini|codex)"
IGNORED_CONTEXTS = [
    r"openair(?:interface\w*|e|2)\b",  # OpenAirInterface: 5G core/RAN
    r"\bllmnr\b",  # Link-Local Multicast Name Resolution
    r"\ballmodconfig\b",  # Linux kernel build target
    r"\bkiro(?:na|ro)\b",  # Kirona DRS; WordPress author "kiroro"
    r"\bkerasiotis\b",  # WordPress plugin author
    r"\bkserver\b",  # Kaseya "kserver"
    r"\bautogenerat\w+",  # "autogenerated", "autogeneration"
    r"\bautogen headers menu\b",  # WordPress plugin
    r"\bdeepset and deepmerge\b",  # JavaScript utility functions
    r"\bbisheng-wnm\b",  # Huawei printer firmware
    r"\bsocfortress copilot\b",  # SOC platform
    r"\bclinetsuitex6\b",
    r"\bpineconesim\b",
    # An AI tool credited with finding, reporting or patching an unrelated bug.
    r"\b(?:found|discovered|reported|identified|written|drafted|co-developed|deduced)\b"
    r"[^.;]{0,60}?\b(?:by|with|using)\s+(?:the\s+)?" + _AI_BRANDS + r"\b[^.;]*",
    r"\busing\s+" + _AI_BRANDS + r"\s+agents?\s+to\s+study[^.;]*",
    r"\b" + _AI_BRANDS + r"(?:'s)?\s+(?:pointed out|deduced|said:|oss scanner)[^.;]*",
]
_IGNORED = re.compile("|".join(IGNORED_CONTEXTS), re.IGNORECASE)


def keyword_holds(keyword: str, description: str) -> bool:
    """False only when every occurrence of the keyword is in an ignored context."""
    needle = keyword.lower()
    if needle not in description.lower():
        # Matched by the NVD through normalisation we cannot see; keep it.
        return True
    return needle in _IGNORED.sub(" ", description).lower()


NOTICE = (
    "Reference data from the NVD, selected by keyword. Not exhaustive, "
    "contains unrelated matches, and is not a NullTrace AI assessment "
    "result. NullTrace AI does not test for these CVEs."
)


def fetch(keyword: str, cache: Path) -> list[dict[str, Any]]:
    # Percent-encoding keeps "open webui" and "open-webui" in separate files.
    path = cache / f"{urllib.parse.quote(keyword, safe='')}.json"
    if path.exists():
        cached: list[dict[str, Any]] = json.loads(path.read_text())
        return cached

    out: list[dict[str, Any]] = []
    start = 0
    while True:
        query = urllib.parse.urlencode(
            {"keywordSearch": keyword, "resultsPerPage": 2000, "startIndex": start}
        )
        if " " in keyword:
            query += "&keywordExactMatch"
        data: dict[str, Any] = {}
        for attempt in range(6):
            try:
                with urllib.request.urlopen(f"{API}?{query}", timeout=90) as response:
                    data = json.load(response)
                break
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                wait = 20 * (attempt + 1)
                print(f"  retry {keyword!r} in {wait}s ({exc})", flush=True)
                time.sleep(wait)
        else:
            raise SystemExit(f"NVD unreachable for {keyword!r}; rerun to resume.")

        out.extend(data.get("vulnerabilities", []))
        start += data.get("resultsPerPage", 0)
        time.sleep(PAUSE)
        if start >= data.get("totalResults", 0) or not data.get("vulnerabilities"):
            break

    path.write_text(json.dumps(out))
    return out


def best_cvss(metrics: dict[str, Any]) -> tuple[str, float | None, str, str]:
    """Newest CVSS version available, preferring the NVD's own (Primary) score."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry["cvssData"]
        severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or "")
        score = data.get("baseScore")
        return (
            str(data.get("version", "")),
            float(score) if score is not None else None,
            severity.lower(),
            str(data.get("vectorString", "")),
        )
    return ("", None, "", "")


def products(cve: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4:
                    name = f"{parts[3]}:{parts[4]}"
                    if name not in seen:
                        seen.append(name)
    return seen[:6]


def english_description(cve: dict[str, Any]) -> str:
    return next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )


def build(cache: Path) -> dict[str, Any]:
    records: dict[str, dict[str, Any]] = {}
    matched: dict[str, set[str]] = defaultdict(set)
    categories: dict[str, set[str]] = defaultdict(set)

    todo = [(c, k) for c, keywords in KEYWORDS.items() for k in keywords]
    for index, (category, keyword) in enumerate(todo, 1):
        rows = fetch(keyword, cache)
        print(f"[{index}/{len(todo)}] {keyword!r}: {len(rows)}", flush=True)
        for row in rows:
            cve = row["cve"]
            records[cve["id"]] = cve
            matched[cve["id"]].add(keyword)
            categories[cve["id"]].add(category)

    rejected = [i for i, c in records.items() if c.get("vulnStatus") == "Rejected"]
    for cve_id in rejected:
        del records[cve_id]

    homonyms = []
    for cve_id, cve in records.items():
        text = english_description(cve)
        kept = {k for k in matched[cve_id] if keyword_holds(k, text)}
        if kept != matched[cve_id]:
            matched[cve_id] = kept
            categories[cve_id] = {c for c, ks in KEYWORDS.items() if kept & set(ks)}
        if not kept:
            homonyms.append(cve_id)
    for cve_id in homonyms:
        del records[cve_id]

    cves = []
    for cve_id, cve in records.items():
        description = english_description(cve)
        version, score, severity, vector = best_cvss(cve.get("metrics", {}))
        cwes = sorted(
            {
                d["value"]
                for weakness in cve.get("weaknesses", [])
                for d in weakness.get("description", [])
                if d["value"].startswith("CWE-")
            }
        )
        named = any(c != GENERIC for c in categories[cve_id])
        cves.append(
            {
                "cve_id": cve_id,
                "published": cve.get("published", "")[:10],
                "last_modified": cve.get("lastModified", "")[:10],
                "nvd_status": cve.get("vulnStatus", ""),
                "cvss_version": version,
                "cvss_score": score,
                "severity": severity if score is not None else "unscored",
                "cvss_vector": vector,
                "cwe": cwes,
                "cisa_kev": bool(cve.get("cisaExploitAdd")),
                "relevance": "named" if named else "generic",
                "categories": sorted(categories[cve_id]),
                "matched_keywords": sorted(matched[cve_id]),
                "vendor_product": products(cve),
                "description": " ".join(description.split()),
            }
        )
    cves.sort(key=lambda r: (r["published"], r["cve_id"]), reverse=True)

    cache_times = [p.stat().st_mtime for p in cache.glob("*.json")]
    return {
        "meta": {
            "source": "NIST National Vulnerability Database (NVD)",
            "source_api": API,
            # Oldest cached page: every record is at least this fresh.
            "retrieved_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(min(cache_times))
            ),
            "keyword_count": len(todo),
            "keywords": KEYWORDS,
            "categories": list(KEYWORDS),
            "rejected_dropped": len(rejected),
            "homonym_dropped": len(homonyms),
            "notice": NOTICE,
        },
        "cves": cves,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=REPO / ".cache" / "nvd_ai_cves",
        help="Directory for raw per-keyword NVD responses (resumable).",
    )
    args = parser.parse_args()
    args.cache_dir.mkdir(parents=True, exist_ok=True)

    payload = build(args.cache_dir)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    # mtime=0 keeps the archive byte-identical for identical input.
    OUTPUT.write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))

    print(
        f"{len(payload['cves'])} CVEs "
        f"({payload['meta']['rejected_dropped']} rejected and "
        f"{payload['meta']['homonym_dropped']} unrelated-homonym records dropped) -> "
        f"{OUTPUT.relative_to(REPO)} ({OUTPUT.stat().st_size / 1024:.0f} KiB)"
    )


if __name__ == "__main__":
    main()
