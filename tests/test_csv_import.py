"""Tests for the /csv scope importer — HackerOne-shape CSV round-trip."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import csv_import


H1_CSV = """Identifier,Asset Type,Instruction,Eligible for Bounty,Eligible for Submission,Max Severity,System Tags,Created At,Updated At
api.essity.com,URL,Core API,true,true,critical,,2024-01-01,2024-01-01
*.essity.com,WILDCARD,Everything,true,true,high,,2024-01-01,2024-01-01
campus.hm.essity.com,URL,VDP only no bounty,false,true,medium,,2024-01-01,2024-01-01
legacy.essity.com,URL,Retired — do not test,false,false,,,2024-01-01,2024-01-01
"""


@pytest.fixture
def h1_export(tmp_path: Path) -> Path:
    p = tmp_path / "scopes_for_essity_at_2026-12-03_23_46_42_UTC.csv"
    p.write_text(H1_CSV, encoding="utf-8")
    return p


def test_detect_handle_from_h1_filename(h1_export: Path) -> None:
    assert csv_import.detect_handle(h1_export) == "essity"


def test_detect_handle_variants(tmp_path: Path) -> None:
    # Bugcrowd-ish and generic patterns both resolve.
    assert csv_import.detect_handle(tmp_path / "mapbox-scope.csv") == "mapbox"
    assert csv_import.detect_handle(tmp_path / "patchstack_targets.csv") == "patchstack"
    # Garbage names at a path with no `targets/<h>/` return None.
    assert csv_import.detect_handle(tmp_path / "randomfile.csv") is None


def test_detect_handle_from_parent_dir(tmp_path: Path) -> None:
    """A generic filename under targets/<handle>/ infers from the dir."""
    tdir = tmp_path / "claude-bug-bounty" / "targets" / "essity"
    tdir.mkdir(parents=True)
    scope = tdir / "scope.csv"
    scope.write_text("identifier\nhttps://essity.com\n")
    assert csv_import.detect_handle(scope) == "essity"


def test_detect_handle_parent_dir_rejects_invalid(tmp_path: Path) -> None:
    """Parent dir fallback should not accept a clearly garbage dir name."""
    tdir = tmp_path / "targets" / "has spaces and bad chars!"
    tdir.mkdir(parents=True)
    f = tdir / "scope.csv"
    f.write_text("identifier\n")
    assert csv_import.detect_handle(f) is None


def test_parse_classifies_h1_export(h1_export: Path) -> None:
    imp = csv_import.parse_scope_csv(h1_export)
    assert imp.handle == "essity"
    # api.essity.com + *.essity.com are eligible → in-scope.
    in_ids = [e.identifier for e in imp.in_scope]
    assert "api.essity.com" in in_ids
    assert "*.essity.com" in in_ids
    # campus.hm.essity.com is submit-eligible but not bounty — still in-scope
    # for sift's purposes (marked [vdp-only] in the render).
    assert "campus.hm.essity.com" in in_ids
    campus = next(e for e in imp.in_scope if e.identifier == "campus.hm.essity.com")
    assert campus.bounty is False
    # legacy.essity.com is submit-ineligible → out-of-scope.
    out_ids = [e.identifier for e in imp.out_of_scope]
    assert "legacy.essity.com" in out_ids


def test_round_trip_preserves_human_sections(tmp_path: Path, h1_export: Path) -> None:
    targets_root = tmp_path / "targets"
    tdir = targets_root / "essity"
    tdir.mkdir(parents=True)
    hand_written = (
        "# essity — Scope Reference\n\n"
        "**Verified:** 2024-01-01\n\n"
        "## Testing Rules\n"
        "- No automated scanners on login endpoints\n"
        "- Rate limit requests to 1/s\n"
        "\n"
        "## Rewards\n"
        "- $500 – $5000\n"
    )
    (tdir / "SCOPE.md").write_text(hand_written, encoding="utf-8")

    imp = csv_import.parse_scope_csv(h1_export)
    path, created = csv_import.write_scope_md(imp, targets_root)
    assert created is False
    text = path.read_text(encoding="utf-8")

    # Human sections preserved verbatim.
    assert "## Testing Rules" in text
    assert "No automated scanners on login endpoints" in text
    assert "## Rewards" in text
    assert "$500 – $5000" in text
    # CSV-managed blocks present and populated.
    assert "<!-- csv-import:in-scope -->" in text
    assert "<!-- csv-import:out-of-scope -->" in text
    assert "api.essity.com" in text
    assert "legacy.essity.com" in text
    assert "[vdp-only]" in text  # campus.hm marker
    # Verified stamp refreshed (not frozen at 2024-01-01).
    assert "**Verified:** 2024-01-01" not in text


def test_round_trip_is_idempotent(tmp_path: Path, h1_export: Path) -> None:
    targets_root = tmp_path / "targets"
    imp = csv_import.parse_scope_csv(h1_export)
    p1, created1 = csv_import.write_scope_md(imp, targets_root)
    assert created1 is True
    # Snapshot, re-import, compare — only Verified line may differ (same day,
    # so even that should match).
    first = p1.read_text(encoding="utf-8")
    p2, created2 = csv_import.write_scope_md(imp, targets_root)
    assert created2 is False
    second = p2.read_text(encoding="utf-8")
    assert first == second


def test_scope_json_written(tmp_path: Path, h1_export: Path) -> None:
    targets_root = tmp_path / "targets"
    imp = csv_import.parse_scope_csv(h1_export)
    out = csv_import.write_scope_json(imp, targets_root)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["handle"] == "essity"
    assert len(data["in_scope"]) == 3
    assert len(data["out_of_scope"]) == 1
    assert data["out_of_scope"][0]["id"] == "legacy.essity.com"


def test_semicolon_dialect_sniffed(tmp_path: Path) -> None:
    # Some EU CSV exports use ; as the delimiter.
    p = tmp_path / "scopes_for_mapbox_at_2026-12-03_000000_UTC.csv"
    p.write_text(
        "Identifier;Asset Type;Eligible for Submission;Eligible for Bounty\n"
        "api.mapbox.com;URL;true;true\n"
        "legacy.mapbox.com;URL;false;false\n",
        encoding="utf-8",
    )
    imp = csv_import.parse_scope_csv(p)
    assert imp.handle == "mapbox"
    assert [e.identifier for e in imp.in_scope] == ["api.mapbox.com"]
    assert [e.identifier for e in imp.out_of_scope] == ["legacy.mapbox.com"]


def test_flat_csv_without_eligibility_column_defaults_to_unknown(
    tmp_path: Path,
) -> None:
    # SAFETY REGRESSION: a plain scope list with no eligibility column
    # used to auto-promote every row to in-scope. The honest-audit
    # review flagged this: a pentest workflow must not infer scope
    # admission from an absent column. Every row should land in the
    # unknown bucket, requiring the operator to confirm eligibility
    # before active operations.
    p = tmp_path / "mapbox-scope.csv"
    p.write_text(
        "target\napi.mapbox.com\n*.mapbox.com\nmaps.mapbox.com\n",
        encoding="utf-8",
    )
    imp = csv_import.parse_scope_csv(p)
    assert imp.handle == "mapbox"
    assert not imp.in_scope
    assert not imp.out_of_scope
    assert len(imp.unknown) == 3
    # eligible stays None (tri-state) for these rows.
    assert all(e.eligible is None for e in imp.unknown)
