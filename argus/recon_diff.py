"""Recon snapshotting + diff — surface the delta between crawls.

When an operator re-runs url_harvest or katana against the same target,
they want to see only what's new: new URLs, new classifier hits, new
JS endpoints. Re-triaging the whole 791-line all.txt is wasteful.

This module:
  snapshot(handle)  → copy every text file under targets/<handle>/recon/
                      into ~/.argus/recon-snapshots/<handle>/<epoch>/
  diff(handle)      → compare current recon/ against the latest snapshot,
                      return added / removed lines per priority-0 and
                      priority-1 file (we don't diff raw dumps like
                      all.txt — too noisy).

Non-destructive — never overwrites the live recon folder.
"""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

from argus.recon_summary import TARGETS_ROOT, summarize


SNAP_ROOT = Path.home() / ".argus" / "recon-snapshots"

# Only diff priority 0 and 1 files — crawl dumps (priority 2) are too
# noisy and diffs there would drown the signal.
_DIFF_MAX_PRIORITY = 1


@dataclass
class FileDiff:
    name: str
    category: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)

    @property
    def net(self) -> int:
        return len(self.added) - len(self.removed)


@dataclass
class ReconDiff:
    handle: str
    baseline_ts: str                      # readable snapshot timestamp
    baseline_epoch: int                   # directory name
    current_ts: str
    file_diffs: list[FileDiff] = field(default_factory=list)
    new_files: list[str] = field(default_factory=list)      # added since snapshot
    removed_files: list[str] = field(default_factory=list)  # dropped since snapshot

    def empty(self) -> bool:
        return (not self.new_files and not self.removed_files
                and all(not (d.added or d.removed) for d in self.file_diffs))

    def total_added(self) -> int:
        return sum(len(d.added) for d in self.file_diffs)

    def total_removed(self) -> int:
        return sum(len(d.removed) for d in self.file_diffs)


def _snap_dir(handle: str) -> Path:
    return SNAP_ROOT / handle


def _latest_snapshot(handle: str) -> Path | None:
    root = _snap_dir(handle)
    if not root.exists():
        return None
    snaps = sorted((p for p in root.iterdir() if p.is_dir()),
                    key=lambda p: p.name)
    return snaps[-1] if snaps else None


def snapshot(handle: str) -> Path:
    """Copy every top-level file from recon/ into a new timestamped
    snapshot dir. Returns the snapshot path. Raises FileNotFoundError
    if the recon folder is missing."""
    handle = handle.strip().lower()
    recon = TARGETS_ROOT / handle / "recon"
    if not recon.exists() or not recon.is_dir():
        raise FileNotFoundError(f"No recon folder: {recon}")
    ts = int(time.time())
    out = _snap_dir(handle) / str(ts)
    out.mkdir(parents=True, exist_ok=True)
    for p in sorted(recon.iterdir()):
        if p.is_file():
            shutil.copy2(p, out / p.name)
    return out


def _read_lines(path: Path) -> set[str]:
    """Normalized line set — stripped, empty lines dropped. Gives
    order-insensitive diff that's robust to re-sorting between crawls."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return {line.strip() for line in text.splitlines() if line.strip()}


def diff(handle: str) -> ReconDiff | None:
    """Compare current recon/ against the latest snapshot. Returns None
    if there is no snapshot yet (caller should prompt /recon snapshot)."""
    handle = handle.strip().lower()
    baseline = _latest_snapshot(handle)
    if baseline is None:
        return None
    current = summarize(handle)
    if current.missing:
        return None

    baseline_files = {p.name: p for p in baseline.iterdir() if p.is_file()}
    current_files = {f.name: f for f in current.files}

    new_names = sorted(set(current_files) - set(baseline_files))
    removed_names = sorted(set(baseline_files) - set(current_files))

    file_diffs: list[FileDiff] = []
    for name in sorted(set(baseline_files) & set(current_files)):
        current_file = current_files[name]
        if current_file.priority > _DIFF_MAX_PRIORITY:
            continue
        old = _read_lines(baseline_files[name])
        new = _read_lines(current_file.path)
        added = sorted(new - old)
        removed = sorted(old - new)
        if added or removed:
            file_diffs.append(FileDiff(name=name,
                                        category=current_file.category,
                                        added=added, removed=removed))

    try:
        epoch = int(baseline.name)
        baseline_ts = time.strftime("%Y-%m-%d %H:%M:%S",
                                     time.localtime(epoch))
    except ValueError:
        epoch = 0
        baseline_ts = baseline.name
    return ReconDiff(
        handle=handle,
        baseline_ts=baseline_ts,
        baseline_epoch=epoch,
        current_ts=time.strftime("%Y-%m-%d %H:%M:%S"),
        file_diffs=file_diffs,
        new_files=new_names,
        removed_files=removed_names,
    )
