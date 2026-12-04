"""Tests for the /tools inventory + phase-mapping audit."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import tool_audit, phases


@pytest.fixture
def fake_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(tool_audit, "TOOLS_ROOT", tmp_path / "tools")
    return tmp_path / "tools"


def test_audit_missing_returns_flag(fake_tools: Path) -> None:
    a = tool_audit.audit()
    assert a.missing is True


def test_audit_scans_and_maps_known_tools(fake_tools: Path) -> None:
    fake_tools.mkdir()
    for name in ("SQLMap", "XSStrike", "SubOver", "Corsy", "SecLists",
                  "mystery-new-tool"):
        (fake_tools / name).mkdir()
    a = tool_audit.audit()
    by_name = {t.name: t for t in a.tools}
    assert by_name["SQLMap"].phase == "sqli"
    assert by_name["XSStrike"].phase == "xss"
    assert by_name["SubOver"].phase == "subdomain-takeover"
    assert by_name["Corsy"].phase == "cors-misconfig"
    assert by_name["SecLists"].phase == "wordlist"
    assert by_name["mystery-new-tool"].phase == "unmapped"


def test_hidden_entries_skipped(fake_tools: Path) -> None:
    fake_tools.mkdir()
    (fake_tools / ".empryo").mkdir()
    (fake_tools / "SQLMap").mkdir()
    a = tool_audit.audit()
    assert len(a.tools) == 1
    assert a.tools[0].name == "SQLMap"


def test_by_phase_groups(fake_tools: Path) -> None:
    fake_tools.mkdir()
    for name in ("Arjun", "Bolt", "x8"):
        (fake_tools / name).mkdir()
    a = tool_audit.audit()
    buckets = a.by_phase
    assert set(buckets.keys()) == {"http-fuzz"}
    assert len(buckets["http-fuzz"]) == 3


def test_unmapped_property(fake_tools: Path) -> None:
    fake_tools.mkdir()
    (fake_tools / "SQLMap").mkdir()         # mapped
    (fake_tools / "weird-newcomer").mkdir() # unmapped
    a = tool_audit.audit()
    unmapped = a.unmapped
    assert len(unmapped) == 1
    assert unmapped[0].name == "weird-newcomer"


# -- contract tests between tool_audit and phases catalog ------------------


def test_every_mapped_phase_is_in_catalog_or_meta_bucket() -> None:
    """Every phase referenced by _MAPPING must either be in the phases
    catalog or be one of the documented meta buckets. A typo in
    _MAPPING would otherwise silently route a tool into nowhere."""
    # mobile and payload are now first-class exploit phases
    # (mobile-app, payload-gen) — they no longer need meta buckets.
    meta_buckets = {"meta", "wordlist", "mapped", "unknown"}
    catalog = set(phases.names())
    for name, phase in tool_audit._MAPPING.items():
        assert phase in catalog or phase in meta_buckets, (
            f"_MAPPING routes {name!r} to {phase!r} which is neither "
            "a catalog phase nor a documented meta bucket"
        )


def test_new_phases_all_appear_in_mapping() -> None:
    """The 4 phases added alongside tool_audit (subdomain-takeover,
    cors-misconfig, cloud-bucket, secret-mining) must have at least
    one tool mapped — otherwise the catalog grew without reason."""
    needed = {"subdomain-takeover", "cors-misconfig", "cloud-bucket",
               "secret-mining"}
    mapped = set(tool_audit._MAPPING.values())
    missing = needed - mapped
    assert not missing, f"new phases with no tools mapped: {missing}"
