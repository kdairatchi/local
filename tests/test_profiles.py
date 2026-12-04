"""Tests for the role-preset profiles (coding / pentest / recon /
research / audit)."""

from __future__ import annotations

import pytest

from argus import profiles


def test_profiles_registry_has_five_entries() -> None:
    assert set(profiles.PROFILES) == {
        "coding", "pentest", "recon", "research", "audit",
    }


def test_get_profile_known() -> None:
    assert profiles.get_profile("recon").name == "recon"
    assert profiles.get_profile("research").name == "research"
    assert profiles.get_profile("audit").name == "audit"


def test_get_profile_unknown_raises() -> None:
    with pytest.raises(ValueError) as exc:
        profiles.get_profile("nonexistent")
    assert "unknown profile" in str(exc.value).lower()
    # The error message should enumerate the available profiles so the
    # operator sees the fix — regression guard against a terse error.
    for name in ("coding", "pentest", "recon", "research", "audit"):
        assert name in str(exc.value)


def test_recon_role_forbids_probing() -> None:
    p = profiles.get_profile("recon")
    role = p.role.lower()
    focus = p.focus.lower()
    # The point of the recon profile is exactly this constraint — if
    # these words disappear, the profile has drifted into pentest.
    assert "surface mapping only" in role
    assert "do not exploit" in role
    # The focus must forbid probing in some phrasing. Accept any of
    # the common wordings used across focus revisions.
    assert any(phrase in focus for phrase in (
        "no fuzzing", "no payloads", "no payload fuzzer",
        "no payload fuzzing", "never run exploits",
    ))


def test_research_profile_signals_depth() -> None:
    p = profiles.get_profile("research")
    assert p.effort == "high"
    low = (p.role + p.focus).lower()
    # Research-specific vocab that the operator relies on being present.
    assert "research" in low
    assert "patch" in low or "variant" in low
    assert "cve" in low or "advisor" in low


def test_audit_profile_is_read_only_static() -> None:
    p = profiles.get_profile("audit")
    low = (p.role + p.focus).lower()
    assert "no network traffic" in low or "no live traffic" in low
    assert "sink" in low and "source" in low  # sink-on-source phrasing


def test_pentest_profile_role_unchanged() -> None:
    """Regression guard: the pentest profile text drives the
    coverage-nudge gate in agent.py — if the role text changes
    accidentally the gate could fire in the wrong profile."""
    p = profiles.get_profile("pentest")
    assert "AUTHORIZED security engagement" in p.role
    assert p.effort == "medium"


def test_each_profile_has_a_focus() -> None:
    for name, p in profiles.PROFILES.items():
        assert p.focus.strip(), f"profile {name!r} has empty focus"


def test_recon_profile_recommends_low_effort() -> None:
    assert profiles.get_profile("recon").effort == "low"


def test_research_and_audit_recommend_high_effort() -> None:
    assert profiles.get_profile("research").effort == "high"
    assert profiles.get_profile("audit").effort == "high"
