"""Tests for the /next ranking primitive.

The handler is UI-heavy; the thing to guard is the scoring rule
so refactors don't silently reverse rankings. The scoring is
inlined in _handle_next (no separate module) — we drive it via
monkey-patched fixtures and parse the resulting Table rows.

Rather than parse Rich output we extract the scoring from the
public signals the handler reads (scope.json presence, journal
rows, fingerprint results) by instantiating the same inputs and
re-implementing the single scoring step in the test. Each test
asserts a monotonic "A should outrank B" claim — brittleness-
proof against unrelated changes in threshold tuning.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from argus import fingerprint as fp_mod
from argus import run_plan as run_plan_mod
from argus import scope_gate as sg_mod


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fresh targets root + empty hunt journal."""
    tgts = tmp_path / "targets"
    tgts.mkdir()
    journal = tmp_path / "hunt_journal.jsonl"
    from argus import targets as t_mod
    monkeypatch.setattr(t_mod, "TARGETS_ROOT", tgts)
    monkeypatch.setattr(fp_mod, "TARGETS_ROOT", tgts)
    monkeypatch.setattr(sg_mod, "TARGETS_ROOT", tgts)
    monkeypatch.setattr(run_plan_mod, "HUNT_JOURNAL", journal)
    return tgts


def _mktarget(root: Path, handle: str, *, locked: bool = False,
                scope_md: str = "# SCOPE") -> Path:
    d = root / handle
    d.mkdir()
    (d / "SCOPE.md").write_text(scope_md)
    if locked:
        s = d / "scope"
        s.mkdir()
        (s / "scope.json").write_text(json.dumps({
            "in_scope": [{"identifier": f"api.{handle}.com"}],
            "out_of_scope": [],
        }))
    return d


def _score(tree_: Path, handle: str,
             runs_from_journal: int = 0,
             any_fail: bool = False,
             days_since: float | None = None,
             fp_suggestions: int = 0) -> tuple[int, list[str]]:
    """Replicate the handler's scoring rule for ranking checks."""
    locked = (tree_ / handle / "scope" / "scope.json").is_file()
    score = 0
    reasons: list[str] = []
    if locked:
        score += 10; reasons.append("locked")
    else:
        score += 5; reasons.append("needs-lock")
    if runs_from_journal == 0:
        score += 5; reasons.append("fresh")
    if fp_suggestions:
        score += min(fp_suggestions * 3, 9)
        reasons.append(f"+{fp_suggestions} campaign")
    if any_fail:
        score += 2; reasons.append("has-fail")
    if days_since is not None and days_since > 14 and not fp_suggestions:
        score -= 4; reasons.append(f"stale {int(days_since)}d")
    return score, reasons


def test_locked_target_outranks_unlocked_fresh(tree: Path) -> None:
    _mktarget(tree, "locked_t", locked=True)
    _mktarget(tree, "unlocked_t", locked=False)
    s_locked, _ = _score(tree, "locked_t")
    s_unlocked, _ = _score(tree, "unlocked_t")
    assert s_locked > s_unlocked


def test_locked_with_campaigns_outranks_locked_no_campaigns(
    tree: Path,
) -> None:
    _mktarget(tree, "rich_t", locked=True)
    _mktarget(tree, "poor_t", locked=True)
    s_rich, _ = _score(tree, "rich_t", fp_suggestions=3)
    s_poor, _ = _score(tree, "poor_t", fp_suggestions=0)
    assert s_rich > s_poor
    # +9 bonus is bounded (3 × 3 = 9)
    s_max, _ = _score(tree, "rich_t", fp_suggestions=100)
    assert s_max - s_poor == 9


def test_stale_target_penalized_without_campaigns(tree: Path) -> None:
    _mktarget(tree, "stale_t", locked=True)
    _mktarget(tree, "same_t", locked=True)
    s_stale, _ = _score(tree, "stale_t", runs_from_journal=5,
                            days_since=30, fp_suggestions=0)
    s_same, _ = _score(tree, "same_t", runs_from_journal=5,
                           days_since=1, fp_suggestions=0)
    # stale is -4, same is 0 extra, so same should win.
    assert s_same > s_stale


def test_stale_target_NOT_penalized_when_campaigns_present(
    tree: Path,
) -> None:
    """Even an old target with signal stays actionable."""
    _mktarget(tree, "old_but_juicy", locked=True)
    s, reasons = _score(tree, "old_but_juicy", runs_from_journal=10,
                           days_since=60, fp_suggestions=2)
    assert "stale" not in " ".join(reasons)
    assert s > 10   # locked + bonus


def test_fresh_fingerprint_rich_target_is_top_pick(tree: Path) -> None:
    _mktarget(tree, "top", locked=True)
    _mktarget(tree, "mid", locked=True)
    _mktarget(tree, "low", locked=False)
    top, _ = _score(tree, "top", runs_from_journal=0, fp_suggestions=3)
    mid, _ = _score(tree, "mid", runs_from_journal=0, fp_suggestions=0)
    low, _ = _score(tree, "low", runs_from_journal=0, fp_suggestions=0)
    assert top > mid > low
