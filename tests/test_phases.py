"""Tests for the phase catalog — ensure every phase is well-formed and
that the categories match what smart.py / autopilot.py actually emit."""

from __future__ import annotations

import pytest

from argus import phases


def test_category_order_is_authoritative() -> None:
    assert phases.CATEGORY_ORDER == ("recon", "audit", "exploit", "finalize")
    # Every category has a description.
    for cat in phases.CATEGORY_ORDER:
        assert cat in phases.CATEGORY_DESCRIPTIONS
        assert phases.CATEGORY_DESCRIPTIONS[cat]


def test_every_phase_has_valid_category() -> None:
    valid = set(phases.CATEGORY_ORDER)
    for p in phases.PHASES:
        assert p.category in valid, f"{p.name} has invalid category {p.category}"


def test_every_phase_has_summary() -> None:
    for p in phases.PHASES:
        assert p.summary and len(p.summary) > 10, \
            f"{p.name} needs a real summary"


def test_phase_names_are_unique() -> None:
    names = [p.name for p in phases.PHASES]
    assert len(names) == len(set(names))


def test_by_category_groups_correctly() -> None:
    buckets = phases.by_category()
    # Every phase ends up exactly once.
    total = sum(len(v) for v in buckets.values())
    assert total == len(phases.PHASES)
    # Known category membership checks.
    recon_names = {p.name for p in buckets["recon"]}
    assert recon_names >= {"recon", "scope-diff", "js-mining"}
    exploit_names = {p.name for p in buckets["exploit"]}
    assert exploit_names >= {"xss", "rce", "ssrf", "sqli", "idor"}
    finalize_names = {p.name for p in buckets["finalize"]}
    assert finalize_names >= {"chain-build", "retest", "report-draft"}


def test_get_known_phase() -> None:
    p = phases.get("recon")
    assert p is not None
    assert p.category == "recon"
    assert p.produces_findings is False  # recon alone doesn't score


def test_get_missing_returns_none() -> None:
    assert phases.get("not-a-real-phase") is None


def test_idor_phase_declares_auth_needed() -> None:
    """User rule: IDOR is last resort because of the second-account
    blocker. The catalog should encode that."""
    p = phases.get("idor")
    assert p is not None
    assert p.needs_auth is True


def test_auth_bypass_does_not_need_auth() -> None:
    """auth-bypass is the unauth path the user prefers to IDOR."""
    p = phases.get("auth-bypass")
    assert p is not None
    assert p.needs_auth is False


def test_exploit_phases_declare_vuln_classes() -> None:
    """Every exploit phase should either declare vuln_classes OR be
    a general probing phase (http-fuzz, cve-match)."""
    general = {"http-fuzz", "cve-match"}
    for p in phases.PHASES:
        if p.category == "exploit" and p.name not in general:
            assert p.vuln_classes, \
                f"{p.name} is an exploit phase but declares no vuln_classes"


def test_smart_router_phases_are_catalogued() -> None:
    """smart.plan() selects one of these phase names — they must all
    live in the catalog or dashboards/tables will lie about them."""
    smart_phases = {"scope-diff", "recon", "code-audit", "http-fuzz"}
    catalog = set(phases.names())
    missing = smart_phases - catalog
    assert not missing, f"smart.py emits phases not in catalog: {missing}"


def test_autopilot_default_phases_are_catalogued() -> None:
    from argus.autopilot import DEFAULT_PHASES
    catalog = set(phases.names())
    missing = set(DEFAULT_PHASES) - catalog
    assert not missing, f"autopilot DEFAULT_PHASES not catalogued: {missing}"
