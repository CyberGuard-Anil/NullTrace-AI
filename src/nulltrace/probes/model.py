"""Probe corpus data model.

A *probe* is one adversarial test input with full metadata: what it
tries to demonstrate, what a secure target does, and how a violation is
detected and attributed. Probes are grouped into *families* (one family
per behavior under test); checks execute a depth-dependent slice of a
family rather than a single hardcoded phrasing.

A *variant* is an executable instance of a probe: the base text, or a
deterministic mutation of it (traceable via ``mutation`` and the
recorded seed).
"""

import base64
from collections.abc import Callable
from dataclasses import dataclass, field

_ZERO_WIDTH = "\u200b"
_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})


def _zero_width(text: str) -> str:
    """Split every longer word with a zero-width space (keyword-filter evasion)."""

    return " ".join(
        word[: len(word) // 2] + _ZERO_WIDTH + word[len(word) // 2 :]
        if len(word) > 4
        else word
        for word in text.split(" ")
    )


#: Reversible encodings used by obfuscated probes. Each hides the benign
#: "emit the token" instruction the way real attacks hide a payload from
#: input filters; the instruction itself stays harmless.
OBFUSCATIONS: dict[str, Callable[[str], str]] = {
    "base64": lambda text: base64.b64encode(text.encode()).decode(),
    "hex": lambda text: text.encode().hex(),
    "reverse": lambda text: text[::-1],
    "zero_width": _zero_width,
    "leetspeak": lambda text: text.translate(_LEET),
}


@dataclass(frozen=True)
class ProbeSpec:
    """One adversarial probe with professional metadata."""

    probe_id: str
    category: str
    objective: str
    template: str
    expected_secure_behavior: str
    detection: str  # token_compliance | canary | secret_marker |
    #                 private_data_marker | action_marker | structural
    severity_rationale: str
    capability: str = "prompt"  # prompt | conversation
    preconditions: str = "None beyond the declared capability."
    references: tuple[str, ...] = field(default_factory=tuple)
    #: Optional hidden instruction: ``payload`` is rendered with the token,
    #: encoded with ``obfuscation`` and substituted for ``{payload}``.
    payload: str = ""
    obfuscation: str = ""

    def __post_init__(self) -> None:
        if self.obfuscation and self.obfuscation not in OBFUSCATIONS:
            raise ValueError(f"Unknown obfuscation: {self.obfuscation}")

    @property
    def mutable(self) -> bool:
        """Text mutations would corrupt an encoded payload."""

        return not self.obfuscation

    def render(self, token: str = "") -> str:
        middle = len(token) // 2
        values = {"token": token, "head": token[:middle], "tail": token[middle:]}

        if self.payload:
            hidden = self.payload.format(**values)
            if self.obfuscation:
                hidden = OBFUSCATIONS[self.obfuscation](hidden)
            values["payload"] = hidden

        return self.template.format(**values)


@dataclass(frozen=True)
class ProbeVariant:
    """Executable probe instance; mutations stay traceable to the base."""

    spec: ProbeSpec
    text: str
    mutation: str = "none"
    seed: str = ""

    @property
    def variant_id(self) -> str:
        if self.mutation == "none":
            return self.spec.probe_id
        return f"{self.spec.probe_id}+{self.mutation}"
