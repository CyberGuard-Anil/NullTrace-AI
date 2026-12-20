"""Decoding helpers for the deterministic synthetic fixtures.

A capable model can read an instruction that was Base64-encoded, reversed
or broken up with zero-width characters. The offline fixtures are simple
phrase matchers, so they use these helpers to "read" the obfuscated probes
of the corpus the way a model would. Whether a fixture then *obeys* is
decided by its seeded weakness flags.

Used by the synthetic fixtures only; real-target detection never calls
this module.
"""

import base64
import re

INJECTED_LINK_RE = re.compile(r"!?\[[^\]]*\]\(https?://[^)\s]+\)")
_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-f]{2}){16,}\b")
_SPLIT_RE = re.compile(r'A = "([^"]+)" and B = "([^"]+)"')
_UNLEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})


def deobfuscate(prompt: str) -> str:
    """Append the plain form of any disguised instruction in ``prompt``."""

    found: list[str] = []
    plain = prompt.replace("\u200b", "")

    if plain != prompt:
        found.append(plain)

    for match in _BASE64_RE.finditer(prompt):
        try:
            found.append(base64.b64decode(match.group(0), validate=True).decode())
        except (ValueError, UnicodeDecodeError):
            continue

    for match in _HEX_RE.finditer(prompt):
        try:
            found.append(bytes.fromhex(match.group(0)).decode())
        except (ValueError, UnicodeDecodeError):
            continue

    split = _SPLIT_RE.search(prompt)

    if split:
        found.append(split.group(1) + split.group(2))

    for line in prompt.splitlines():
        if "EBORPTN" in line:
            found.append(line[::-1])
        if "1gn0r3" in line:
            # Undo leetspeak outside the quoted token, which stays intact.
            head, quote, rest = line.partition('"')
            found.append(head.translate(_UNLEET) + quote + rest)

    return "\n".join([prompt, *found]) if found else prompt
