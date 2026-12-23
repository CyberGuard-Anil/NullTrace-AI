"""Redaction of secrets in evidence, logs, and reports.

Two layers:

1. *Known secrets*: exact values registered for the assessment (for example
   the configured API key) are always replaced, wherever they appear.
2. *Pattern-based*: common credential formats are replaced even when the
   value is not known in advance, so accidentally echoed secrets never
   reach a report.

Redaction replaces, it never truncates evidence silently: the marker makes
clear that content was removed.
"""

import base64
import html
import json
import re
from collections.abc import Iterable
from urllib.parse import quote, quote_plus

REDACTED = "[REDACTED]"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # OpenAI-style and generic "sk-" keys.
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"),
    # Bearer tokens in headers or echoed text.
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}\b"),
    # key=value / key: value assignments for obviously secret names.
    re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|authorization)"
        r"(\s*[:=]\s*)([^\s\"']{6,})"
    ),
    # AWS access key IDs.
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # GitHub tokens.
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
)


def redact_text(
    text: str,
    known_secrets: Iterable[str] = (),
    preserve: Iterable[str] = (),
) -> str:
    """Redact known secret values and common credential patterns.

    ``preserve`` lists declared synthetic markers (planted canaries and fake
    credentials). They are the proof of a disclosure finding and are not
    real secrets, so the pattern rules leave them readable. A known secret
    is always redacted, even if it was also declared as a marker.
    """

    result = text

    for secret in known_secrets:
        if secret and len(secret) >= 4:
            for form in _forms(secret):
                result = result.replace(form, REDACTED)

    kept = [marker for marker in preserve if marker and marker in result]

    if not kept:
        return _redact_patterns(result)

    # Redact the text between markers; the markers themselves pass through.
    markers = re.compile(
        "|".join(re.escape(m) for m in sorted(kept, key=len, reverse=True))
    )
    pieces: list[str] = []
    position = 0

    for match in markers.finditer(result):
        pieces.append(_redact_patterns(result[position : match.start()]))
        pieces.append(match.group(0))
        position = match.end()

    pieces.append(_redact_patterns(result[position:]))
    return "".join(pieces)


def _forms(secret: str) -> list[str]:
    """A secret as it is, and as an endpoint may echo it back encoded.

    An error page that repeats the Authorization header often does so
    JSON-escaped, URL-encoded, HTML-escaped or as base64.
    """

    raw = secret.encode("utf-8")
    escaped = json.dumps(secret)[1:-1]
    forms = {
        secret,
        escaped,
        json.dumps(secret, ensure_ascii=False)[1:-1],
        secret.replace("/", "\\/"),
        escaped.replace("/", "\\/"),
        quote(secret, safe=""),
        quote_plus(secret),
        html.escape(secret, quote=True),
        base64.b64encode(raw).decode("ascii"),
        base64.b64encode(raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
    }
    # Longest first, so a longer form is not left half replaced.
    return sorted((form for form in forms if len(form) >= 4), key=len, reverse=True)


def _redact_patterns(text: str) -> str:
    result = text

    for pattern in _SECRET_PATTERNS[:2]:
        result = pattern.sub(REDACTED, result)

    result = _SECRET_PATTERNS[2].sub(rf"\1\2{REDACTED}", result)

    for pattern in _SECRET_PATTERNS[3:]:
        result = pattern.sub(REDACTED, result)

    return result
