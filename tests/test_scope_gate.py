"""Tests for the deterministic scope gate (/scope check).

The audit flagged this as the most important truth gap: active
operations SHOULD go through a deterministic in/out/unknown verdict,
not a prompt-text advisory.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import scope_gate


@pytest.fixture
def targets_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(scope_gate, "TARGETS_ROOT", tmp_path)
    return tmp_path


# -- scope.json path -------------------------------------------------------


def test_no_scope_recorded_when_both_files_missing(
    targets_root: Path,
) -> None:
    r = scope_gate.check(["api.example.com"], "mystery")
    assert r.scope_file is None
    assert len(r.host_verdicts) == 1
    assert r.host_verdicts[0].status == "no_scope_recorded"


def test_scope_json_exact_match(targets_root: Path) -> None:
    (targets_root / "mapbox" / "scope").mkdir(parents=True)
    (targets_root / "mapbox" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "api.mapbox.com"}],
            "out_of_scope": [],
        })
    )
    r = scope_gate.check(["api.mapbox.com"], "mapbox")
    assert r.host_verdicts[0].status == "in_scope"
    assert r.host_verdicts[0].matched_pattern == "api.mapbox.com"
    assert r.host_verdicts[0].source == "scope.json"


def test_scope_json_wildcard_match(targets_root: Path) -> None:
    (targets_root / "mapbox" / "scope").mkdir(parents=True)
    (targets_root / "mapbox" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "*.mapbox.com"}],
            "out_of_scope": [],
        })
    )
    r = scope_gate.check(
        ["api.mapbox.com", "x.y.mapbox.com", "mapbox.com", "evil.com"],
        "mapbox",
    )
    statuses = {v.host: v.status for v in r.host_verdicts}
    assert statuses["api.mapbox.com"] == "in_scope"
    assert statuses["x.y.mapbox.com"] == "in_scope"
    # Wildcard explicitly does NOT match the apex — that's correct
    # per most bug-bounty programs' scope semantics.
    assert statuses["mapbox.com"] == "unknown"
    assert statuses["evil.com"] == "unknown"


def test_out_of_scope_wins_over_in_scope(targets_root: Path) -> None:
    """When both lists match the same host, out-of-scope wins."""
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "*.example.com"}],
            "out_of_scope": [{"identifier": "legal.example.com"}],
        })
    )
    r = scope_gate.check(["legal.example.com"], "h")
    assert r.host_verdicts[0].status == "out_of_scope"


def test_unknown_when_no_pattern_matches(targets_root: Path) -> None:
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "api.example.com"}],
            "out_of_scope": [],
        })
    )
    r = scope_gate.check(["other.example.com"], "h")
    assert r.host_verdicts[0].status == "unknown"
    assert r.host_verdicts[0].matched_pattern == ""


def test_scope_json_handles_url_patterns(targets_root: Path) -> None:
    """Patterns like 'https://api.example.com/v1' should normalize
    to 'api.example.com'."""
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "https://api.example.com/v1"}],
            "out_of_scope": [],
        })
    )
    r = scope_gate.check(["api.example.com"], "h")
    assert r.host_verdicts[0].status == "in_scope"


def test_malformed_scope_json_falls_back_to_no_scope(
    targets_root: Path,
) -> None:
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text("{[not-json")
    r = scope_gate.check(["x.com"], "h")
    assert r.host_verdicts[0].status == "no_scope_recorded"


# -- SCOPE.md fallback path ------------------------------------------------


def test_scope_md_fallback_when_json_absent(targets_root: Path) -> None:
    (targets_root / "h").mkdir(parents=True)
    (targets_root / "h" / "SCOPE.md").write_text(
        "# Scope\n\n"
        "<!-- csv-import:in-scope -->\n"
        "- `api.example.com`\n"
        "- `*.example.com`\n"
        "<!-- /csv-import:in-scope -->\n"
        "\n"
        "<!-- csv-import:out-of-scope -->\n"
        "- `legal.example.com`\n"
        "<!-- /csv-import:out-of-scope -->\n"
    )
    r = scope_gate.check(
        ["api.example.com", "legal.example.com", "other.com"], "h",
    )
    statuses = {v.host: v.status for v in r.host_verdicts}
    assert statuses["api.example.com"] == "in_scope"
    assert statuses["legal.example.com"] == "out_of_scope"
    assert statuses["other.com"] == "unknown"
    # Source tag must distinguish SCOPE.md from scope.json.
    for v in r.host_verdicts:
        assert v.source == "SCOPE.md"


# -- bbcli heading-style SCOPE.md -----------------------------------------


def test_scope_md_bbcli_heading_style(targets_root: Path) -> None:
    """bbcli's scope_sync.py fill writes SCOPE.md with `## In-scope`
    heading sections, not the csv-import markers. The gate must parse
    both formats so existing bbcli targets work without a re-import."""
    (targets_root / "essity").mkdir(parents=True)
    (targets_root / "essity" / "SCOPE.md").write_text("""# SCOPE — essity

## Program
- **Handle:** essity

## In-scope

### DOMAIN
- `api.essity.com` · eligible
- `docs.essity.com` · eligible

### APPLE_STORE
- `https://apps.apple.com/us/app/x/id1234` · eligible

## Out-of-scope

### DOMAIN
- `legal.essity.com` · not eligible

## Notes
""")
    r = scope_gate.check(
        ["api.essity.com", "legal.essity.com", "unknown.essity.com"],
        "essity",
    )
    statuses = {v.host: v.status for v in r.host_verdicts}
    assert statuses["api.essity.com"] == "in_scope"
    assert statuses["legal.essity.com"] == "out_of_scope"
    assert statuses["unknown.essity.com"] == "unknown"


def test_scope_md_marker_style_wins_when_both_present(
    targets_root: Path,
) -> None:
    """When both csv-import markers AND heading sections exist, the
    markers win — they're the more specific signal."""
    (targets_root / "h").mkdir(parents=True)
    (targets_root / "h" / "SCOPE.md").write_text(
        "<!-- csv-import:in-scope -->\n"
        "- `marker.example.com`\n"
        "<!-- /csv-import:in-scope -->\n"
        "\n"
        "## In-scope\n"
        "- `heading.example.com`\n"
    )
    r = scope_gate.check(
        ["marker.example.com", "heading.example.com"], "h",
    )
    statuses = {v.host: v.status for v in r.host_verdicts}
    assert statuses["marker.example.com"] == "in_scope"
    # heading.example.com isn't in the marker block → unknown.
    assert statuses["heading.example.com"] == "unknown"


# -- GateResult convenience properties -------------------------------------


def test_gate_result_summary_aggregates(targets_root: Path) -> None:
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "ok.com"}],
            "out_of_scope": [{"identifier": "bad.com"}],
        })
    )
    r = scope_gate.check(["ok.com", "bad.com", "mystery.com"], "h")
    assert r.any_out_of_scope is True
    assert r.any_unknown is True
    assert r.all_in_scope is False
    assert "in_scope=1" in r.summary
    assert "out_of_scope=1" in r.summary
    assert "unknown=1" in r.summary


def test_gate_result_all_in_scope(targets_root: Path) -> None:
    (targets_root / "h" / "scope").mkdir(parents=True)
    (targets_root / "h" / "scope" / "scope.json").write_text(
        json.dumps({
            "in_scope": [{"identifier": "*.example.com"}],
            "out_of_scope": [],
        })
    )
    r = scope_gate.check(["a.example.com", "b.example.com"], "h")
    assert r.all_in_scope is True
    assert r.any_unknown is False


# -- extract_hosts -----------------------------------------------------------


def test_extract_hosts_from_simple_url() -> None:
    hosts = scope_gate.extract_hosts("curl https://api.example.com/v1/users")
    assert hosts == ["api.example.com"]


def test_extract_hosts_dedups_and_lowercases() -> None:
    cmd = "curl https://API.example.com -X POST https://api.example.com/v2"
    hosts = scope_gate.extract_hosts(cmd)
    assert hosts == ["api.example.com"]


def test_extract_hosts_ignores_non_tld_dots() -> None:
    # "foo.bar" alone is still a host by this heuristic (TLD >= 2 chars).
    # IPs like 127.0.0.1 are NOT matched because the final component
    # must be alpha.
    assert scope_gate.extract_hosts("127.0.0.1") == []
    assert scope_gate.extract_hosts("curl http://ok.com/") == ["ok.com"]


def test_extract_hosts_handles_multiple() -> None:
    hosts = scope_gate.extract_hosts(
        "nuclei -u https://a.example.com -u b.example.com "
        "-H 'Referer: c.example.com'"
    )
    assert set(hosts) == {"a.example.com", "b.example.com", "c.example.com"}
