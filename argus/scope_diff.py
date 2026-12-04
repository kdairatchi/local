"""Scope snapshotting + diff — catches silent scope changes.

A bounty program can quietly drop a path from scope and leave an
unaware hunter writing a report they won't be paid for. This module
takes a snapshot of ~/claude-bug-bounty/targets/<handle>/scope/scope.json
every time the handle is touched; `scope_diff(handle)` compares the
current file against the latest snapshot and returns the added /
removed entries. A snapshot is a timestamped copy under
~/.argus/scope-snapshots/<handle>/<epoch>.json.

Non-destructive — never overwrites the live scope file.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path


SNAP_ROOT = Path.home() / ".argus" / "scope-snapshots"
BBCLI_TARGETS = Path.home() / "claude-bug-bounty" / "targets"


@dataclass
class ScopeDiff:
    handle: str
    added_in: list[str] = field(default_factory=list)      # new in-scope rules
    removed_in: list[str] = field(default_factory=list)    # dropped in-scope rules
    added_out: list[str] = field(default_factory=list)     # new out-of-scope
    removed_out: list[str] = field(default_factory=list)   # dropped out-of-scope
    baseline_ts: str = ""
    current_ts: str = ""

    def empty(self) -> bool:
        return not (self.added_in or self.removed_in
                    or self.added_out or self.removed_out)

    def summary(self) -> str:
        if self.empty():
            return f"{self.handle}: no scope changes since {self.baseline_ts}"
        parts = []
        if self.added_in:
            parts.append(f"+{len(self.added_in)} in-scope")
        if self.removed_in:
            parts.append(f"-{len(self.removed_in)} in-scope")
        if self.added_out:
            parts.append(f"+{len(self.added_out)} out-of-scope")
        if self.removed_out:
            parts.append(f"-{len(self.removed_out)} out-of-scope")
        return f"{self.handle}: " + " · ".join(parts)


def _live_scope_path(handle: str) -> Path:
    return BBCLI_TARGETS / handle.lower() / "scope" / "scope.json"


def _snapshot_dir(handle: str) -> Path:
    return SNAP_ROOT / handle.lower()


def _extract_rules(scope: dict) -> tuple[list[str], list[str]]:
    """Given a scope.json payload, return (in_scope_identifiers,
    out_of_scope_identifiers). The parser is permissive: tries the
    common shapes bbcli emits, falls back to empty lists."""
    in_: list[str] = []
    out: list[str] = []
    for key in ("in_scope", "inScope", "targets"):
        v = scope.get(key)
        if isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    in_.append(item)
                elif isinstance(item, dict):
                    in_.append(item.get("asset_identifier")
                               or item.get("identifier")
                               or item.get("target") or json.dumps(item))
    for key in ("out_of_scope", "outOfScope", "exclusions"):
        v = scope.get(key)
        if isinstance(v, list):
            for item in v:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, dict):
                    out.append(item.get("asset_identifier")
                               or item.get("identifier")
                               or item.get("target") or json.dumps(item))
    return in_, out


def snapshot(handle: str) -> Path | None:
    """Copy the live scope.json into the snapshot dir, stamped with the
    current epoch. Returns the written path, or None if no live scope
    exists for the handle."""
    live = _live_scope_path(handle)
    if not live.exists():
        return None
    dst = _snapshot_dir(handle)
    dst.mkdir(parents=True, exist_ok=True)
    out = dst / f"{int(time.time())}.json"
    try:
        out.write_bytes(live.read_bytes())
    except OSError:
        return None
    return out


def latest_snapshot(handle: str) -> Path | None:
    d = _snapshot_dir(handle)
    if not d.exists():
        return None
    snaps = sorted(d.glob("*.json"))
    return snaps[-1] if snaps else None


def diff(handle: str) -> ScopeDiff:
    """Compare the live scope against the newest snapshot. If no
    snapshot exists, writes one and returns an empty diff (first-run)."""
    current = _live_scope_path(handle)
    if not current.exists():
        return ScopeDiff(handle=handle, baseline_ts="(no live scope.json)")
    latest = latest_snapshot(handle)
    if latest is None:
        snapshot(handle)
        return ScopeDiff(handle=handle, baseline_ts="(first snapshot taken)")
    try:
        prev = json.loads(latest.read_text())
        now = json.loads(current.read_text())
    except (OSError, json.JSONDecodeError) as e:
        return ScopeDiff(handle=handle, baseline_ts=f"(read error: {e})")
    prev_in, prev_out = _extract_rules(prev)
    now_in, now_out = _extract_rules(now)
    added_in = [x for x in now_in if x not in prev_in]
    removed_in = [x for x in prev_in if x not in now_in]
    added_out = [x for x in now_out if x not in prev_out]
    removed_out = [x for x in prev_out if x not in now_out]
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                           time.gmtime(int(latest.stem)))
    return ScopeDiff(
        handle=handle,
        added_in=added_in, removed_in=removed_in,
        added_out=added_out, removed_out=removed_out,
        baseline_ts=stamp,
        current_ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )
