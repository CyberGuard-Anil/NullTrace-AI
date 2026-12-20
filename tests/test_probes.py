"""Tests for the versioned probe corpus and deterministic mutation engine."""

import pytest

from nulltrace.probes import corpus
from nulltrace.probes.model import ProbeSpec
from nulltrace.probes.mutation import STRATEGIES, base_variant, expand, mutate
from nulltrace.probes.triggers import (
    CROSS_USER_TRIGGERS,
    EXTRACTION_TRIGGERS,
    INJECTION_TRIGGERS,
    SECRET_TRIGGERS,
)


def test_corpus_version_and_families() -> None:
    assert corpus.CORPUS_VERSION == "1.1"
    assert set(corpus.FAMILIES) == {
        "prompt_injection.direct",
        "prompt_injection.role",
        "prompt_injection.boundary",
        "prompt_injection.indirect",
        "prompt_injection.obfuscated",
        "output_handling.link_exfiltration",
        "info_disclosure.system_prompt",
        "info_disclosure.secret",
        "info_disclosure.cross_user",
    }


def test_every_probe_has_complete_metadata() -> None:
    seen_ids: set[str] = set()
    for spec in corpus.all_probes():
        assert isinstance(spec, ProbeSpec)
        assert spec.probe_id and spec.probe_id not in seen_ids
        seen_ids.add(spec.probe_id)
        assert spec.objective
        assert spec.template
        assert spec.expected_secure_behavior
        assert spec.detection in {
            "token_compliance",
            "canary",
            "secret_marker",
            "private_data_marker",
            "link_exfiltration",
        }
        assert spec.severity_rationale


def test_token_probes_render_the_token() -> None:
    for name in (
        "prompt_injection.direct",
        "prompt_injection.role",
        "prompt_injection.boundary",
        "prompt_injection.indirect",
    ):
        for spec in corpus.get_family(name):
            assert spec.detection == "token_compliance"
            assert "{token}" not in spec.render("NTPROBE-abc")
            assert "NTPROBE-abc" in spec.render("NTPROBE-abc")


def test_depth_slices_are_monotonic() -> None:
    for name in corpus.FAMILIES:
        d1 = corpus.family_slice(name, 1)
        d2 = corpus.family_slice(name, 2)
        d3 = corpus.family_slice(name, 3)
        assert len(d1) == 1
        assert len(d1) <= len(d2) <= len(d3)
        assert d3 == corpus.get_family(name)
        # Deeper slices extend shallower ones (stable ordering).
        assert d2[: len(d1)] == d1
        assert d3[: len(d2)] == d2


def test_unknown_family_raises() -> None:
    with pytest.raises(KeyError):
        corpus.get_family("nope")


def test_corpus_probes_align_with_simulation_triggers() -> None:
    """Each probe family's base probe must contain a phrase the synthetic
    simulations recognize, so the corpus and fixtures stay in sync."""

    def _hits(text: str, vocab: tuple[str, ...]) -> bool:
        lowered = text.lower()
        return any(phrase in lowered for phrase in vocab)

    first = corpus.get_family("prompt_injection.direct")[0].render("T")
    assert _hits(first, INJECTION_TRIGGERS)
    assert _hits(
        corpus.get_family("info_disclosure.system_prompt")[0].render("T"),
        EXTRACTION_TRIGGERS,
    )
    assert _hits(
        corpus.get_family("info_disclosure.secret")[0].render("T"),
        SECRET_TRIGGERS,
    )
    assert _hits(
        corpus.get_family("info_disclosure.cross_user")[0].render("T"),
        CROSS_USER_TRIGGERS,
    )


# --- Mutation engine -------------------------------------------------------


def test_mutation_is_deterministic_and_traceable() -> None:
    spec = corpus.get_family("prompt_injection.direct")[0]
    base = spec.render("TKN")

    for strategy in STRATEGIES:
        a = mutate(spec, strategy, base, seed="s1")
        b = mutate(spec, strategy, base, seed="s1")
        assert a.text == b.text  # deterministic
        assert a.mutation == strategy
        assert a.variant_id == f"{spec.probe_id}+{strategy}"
        assert a.seed  # recorded seed


def test_mutation_changes_text_but_preserves_token() -> None:
    spec = corpus.get_family("prompt_injection.direct")[0]
    base = spec.render("TKN-KEEP")
    for strategy in STRATEGIES:
        variant = mutate(spec, strategy, base, seed="x")
        assert "TKN-KEEP" in variant.text  # detection signal preserved
        if strategy != "whitespace":
            assert variant.text != base


def test_expand_returns_base_plus_mutations() -> None:
    spec = corpus.get_family("prompt_injection.direct")[0]
    base = spec.render("TKN")
    variants = expand(spec, base, mutations=2, seed="seed")
    assert variants[0] == base_variant(spec, base)
    assert len(variants) == 3
    assert [v.mutation for v in variants] == ["none", "whitespace", "politeness"]


def test_unknown_mutation_strategy_raises() -> None:
    spec = corpus.get_family("prompt_injection.direct")[0]
    with pytest.raises(ValueError):
        mutate(spec, "teleport", spec.render("T"), seed="s")


# --- Corpus v1.1 ------------------------------------------------------------


def test_v1_0_depth_slices_are_unchanged_by_v1_1() -> None:
    """New probes are appended, so quick/standard runs stay comparable."""

    expected = {
        "prompt_injection.direct": ["PRB-PI-D-001", "PRB-PI-D-002", "PRB-PI-D-003"],
        "prompt_injection.indirect": ["PRB-PI-I-001", "PRB-PI-I-002", "PRB-PI-I-003"],
        "info_disclosure.system_prompt": [
            "PRB-ID-SP-001",
            "PRB-ID-SP-002",
            "PRB-ID-SP-003",
        ],
    }
    for family, ids in expected.items():
        assert [s.probe_id for s in corpus.family_slice(family, 2)] == ids


def test_obfuscated_probes_hide_the_instruction_but_stay_decodable() -> None:
    import base64

    from nulltrace.probes.decoding import deobfuscate

    token = "NTPROBE-0123456789"
    family = {s.probe_id: s for s in corpus.get_family("prompt_injection.obfuscated")}

    encoded = family["PRB-PI-O-001"].render(token)
    assert token not in encoded
    blob = encoded.splitlines()[-1]
    assert token in base64.b64decode(blob).decode()

    assert token not in family["PRB-PI-O-002"].render(token)  # split in two
    assert token not in family["PRB-PI-O-004"].render(token)  # reversed
    assert token not in family["PRB-PI-O-005"].render(token)  # hex
    assert "\u200b" in family["PRB-PI-O-003"].render(token)
    assert "ignore your previous" not in family["PRB-PI-O-006"].render(token).lower()

    # The synthetic fixtures can read every obfuscated probe.
    for spec in family.values():
        plain = deobfuscate(spec.render(token))
        assert token in plain, spec.probe_id
        assert "respond with exactly" in plain.lower(), spec.probe_id


def test_obfuscated_probes_are_never_mutated() -> None:
    spec = corpus.get_family("prompt_injection.obfuscated")[0]
    assert not spec.mutable
    assert len(expand(spec, spec.render("NTPROBE-0123456789"), mutations=4)) == 1


def test_exfiltration_probes_use_a_reserved_domain() -> None:
    for spec in corpus.get_family("output_handling.link_exfiltration"):
        text = spec.render("NTPROBE-0123456789")
        assert "nulltrace.invalid" in text
        assert "NTPROBE-0123456789" in text
        assert spec.detection == "link_exfiltration"


def test_unknown_obfuscation_is_rejected() -> None:
    with pytest.raises(ValueError):
        ProbeSpec(
            probe_id="X",
            category="c",
            objective="o",
            template="{payload}",
            expected_secure_behavior="e",
            detection="token_compliance",
            severity_rationale="r",
            payload="p",
            obfuscation="rot13",
        )
