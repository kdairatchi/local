"""Tests for the recon snapshot + diff flow — delta-only re-triage."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import recon_diff, recon_summary


@pytest.fixture
def fresh_recon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fresh target with a seeded recon folder — nothing snapshotted yet."""
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(recon_diff, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(recon_diff, "SNAP_ROOT", tmp_path / ".argus" / "recon-snapshots")
    recon = tmp_path / "targets" / "essity" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-xss.txt").write_text("https://a.com/?q=\nhttps://b.com/?q=\n")
    (recon / "gf-rce.txt").write_text("https://a.com/exec\n")
    (recon / "params.txt").write_text("id\ntoken\n")
    (recon / "all.txt").write_text("\n" * 500)  # priority-2, excluded from diff
    return recon


def test_snapshot_copies_every_file(fresh_recon: Path) -> None:
    out = recon_diff.snapshot("essity")
    assert out.exists()
    assert out.is_dir()
    names = {p.name for p in out.iterdir() if p.is_file()}
    assert names == {"gf-xss.txt", "gf-rce.txt", "params.txt", "all.txt"}


def test_snapshot_missing_recon_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(recon_diff, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(recon_diff, "SNAP_ROOT", tmp_path / ".argus" / "recon-snapshots")
    with pytest.raises(FileNotFoundError):
        recon_diff.snapshot("nonexistent")


def test_diff_returns_none_without_snapshot(fresh_recon: Path) -> None:
    assert recon_diff.diff("essity") is None


def test_diff_detects_added_lines(fresh_recon: Path) -> None:
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-xss.txt").write_text(
        "https://a.com/?q=\nhttps://b.com/?q=\nhttps://c.com/?q=\n"
    )
    d = recon_diff.diff("essity")
    assert d is not None
    assert d.empty() is False
    xss = next(fd for fd in d.file_diffs if fd.name == "gf-xss.txt")
    assert xss.added == ["https://c.com/?q="]
    assert xss.removed == []


def test_diff_detects_removed_lines(fresh_recon: Path) -> None:
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-xss.txt").write_text("https://a.com/?q=\n")
    d = recon_diff.diff("essity")
    assert d is not None
    xss = next(fd for fd in d.file_diffs if fd.name == "gf-xss.txt")
    assert xss.added == []
    assert xss.removed == ["https://b.com/?q="]


def test_diff_ignores_priority_2_noise(fresh_recon: Path) -> None:
    """Changes in all.txt (priority-2 raw dump) must NOT appear in the
    diff — it's noisy and defeats the purpose."""
    recon_diff.snapshot("essity")
    (fresh_recon / "all.txt").write_text("\n" * 1000)  # doubled
    d = recon_diff.diff("essity")
    assert d is not None
    names_with_changes = {fd.name for fd in d.file_diffs}
    assert "all.txt" not in names_with_changes


def test_diff_detects_new_files(fresh_recon: Path) -> None:
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-sqli.txt").write_text("https://x.com/?id=1\n")
    d = recon_diff.diff("essity")
    assert d is not None
    assert d.new_files == ["gf-sqli.txt"]


def test_diff_detects_removed_files(fresh_recon: Path) -> None:
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-rce.txt").unlink()
    d = recon_diff.diff("essity")
    assert d is not None
    assert d.removed_files == ["gf-rce.txt"]


def test_diff_empty_when_nothing_changed(fresh_recon: Path) -> None:
    recon_diff.snapshot("essity")
    d = recon_diff.diff("essity")
    assert d is not None
    assert d.empty() is True
    assert d.total_added() == 0
    assert d.total_removed() == 0


def test_diff_uses_latest_snapshot(fresh_recon: Path) -> None:
    """Two snapshots in sequence — diff should compare against the newer."""
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-xss.txt").write_text("https://a.com/?q=\n")  # drop b
    import time as _t
    _t.sleep(1.1)  # distinct second-granular epoch dir name
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-xss.txt").write_text(
        "https://a.com/?q=\nhttps://z.com/?q=\n"
    )
    d = recon_diff.diff("essity")
    assert d is not None
    xss = next(fd for fd in d.file_diffs if fd.name == "gf-xss.txt")
    # Compared against the second snapshot (which had only a), so z is
    # added and b is NOT in removed (b was dropped BEFORE the snapshot).
    assert xss.added == ["https://z.com/?q="]
    assert xss.removed == []


def test_order_insensitive_diff(fresh_recon: Path) -> None:
    """Re-sorting between crawls must not show as added/removed."""
    recon_diff.snapshot("essity")
    (fresh_recon / "gf-xss.txt").write_text(
        "https://b.com/?q=\nhttps://a.com/?q=\n"  # reversed order
    )
    d = recon_diff.diff("essity")
    assert d is not None
    assert d.empty() is True
