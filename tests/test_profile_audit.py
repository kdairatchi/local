"""Tests for the profile coverage audit (/profile audit)."""

from __future__ import annotations

import pytest

from argus import profile_audit
from argus.profiles import PROFILES


def test_audit_one_per_profile() -> None:
    for name in PROFILES:
        a = profile_audit.audit_one(name)
        assert a.name == name
        # Every profile in EXPECTED_REFERENCES should have at least one
        # expected ref — a profile with no expectations is a drift gap.
        assert a.refs, f"profile {name!r} has no expected references"


def test_audit_all_covers_registry() -> None:
    audits = profile_audit.audit_all()
    assert {a.name for a in audits} == set(PROFILES)


def test_coverage_fraction_between_zero_and_one() -> None:
    for a in profile_audit.audit_all():
        assert 0.0 <= a.coverage <= 1.0


def test_research_profile_covers_searxng_and_github_ref() -> None:
    """The user explicitly asked that research reference SearXNG and
    the LearningCircuit/local-deep-research GH project. Guard those."""
    a = profile_audit.audit_one("research")
    present_names = {r.name for r in a.present}
    assert "SearXNG local" in present_names
    assert "local-deep-research" in present_names
    assert "/doc-attack" in present_names
    # kdairatchi's jsattack CLI replaced the generic /js-attack skill
    # reference in both recon + research profiles.
    assert "jsattack CLI" in present_names
    assert "gap_researcher.py" in present_names


def test_recon_references_js_and_doc_attack() -> None:
    a = profile_audit.audit_one("recon")
    present_names = {r.name for r in a.present}
    assert "/doc-attack" in present_names
    assert "jsattack CLI" in present_names


def test_pentest_references_sift_primitives() -> None:
    a = profile_audit.audit_one("pentest")
    present_names = {r.name for r in a.present}
    # The post-this-commit sift primitives all show up in the role.
    for expected in ("/rce classify", "/oob (interactsh)", "/chain plan",
                      "/recon --dupcheck", "Caido alias testing",
                      "herdr multi-pane", "ego-browser"):
        assert expected in present_names, (
            f"pentest profile no longer references {expected!r}"
        )


def test_audit_references_static_toolchain() -> None:
    a = profile_audit.audit_one("audit")
    present_names = {r.name for r in a.present}
    for expected in ("semgrep", "codeql", "ghidra", "jadx (Android)"):
        assert expected in present_names


def test_coding_profile_mentions_tests_and_linters() -> None:
    a = profile_audit.audit_one("coding")
    present_names = {r.name for r in a.present}
    assert "tests" in present_names
    assert "ruff / linters" in present_names
    assert "commit hygiene" in present_names


def test_unknown_profile_raises_keyerror() -> None:
    with pytest.raises(KeyError):
        profile_audit.audit_one("nonexistent")
