"""Undo journal for tool-driven file mutations.

Every time write_file or edit_file runs via the tool dispatch, this
module captures the pre-state to ~/.argus/undo/<session>/<N>.bak and
appends an UndoEntry to an in-process stack. `/revert` pops the stack
and restores the backup.

Why bound to tool dispatch, not Agent.run_turn: a single turn can issue
several tool calls, and the operator usually wants per-call undo
granularity (the last edit, not the last turn).

Scope: file mutations only. Journal appends, cronlord registrations,
and bbcli side-effects are out of scope — those are external systems
with their own undo surfaces (journal gc keeps a timestamped backup;
cronlord has delete_job; bbcli has its own history).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path


UNDO_ROOT = Path.home() / ".argus" / "undo"


@dataclass
class UndoEntry:
    seq: int                   # position in this session's undo stack
    tool: str                  # 'write_file' | 'edit_file'
    path: Path                 # file that was mutated
    backup_path: Path          # where the pre-state is saved
    existed_before: bool       # new file vs overwrite
    ts: float = field(default_factory=time.time)


class UndoJournal:
    """One per session. `capture()` runs before the tool mutation;
    `pop()` returns the latest entry and clears its backup after restore."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.root = UNDO_ROOT / session_id
        self.stack: list[UndoEntry] = []

    def capture(self, tool: str, path: Path) -> UndoEntry | None:
        """Save the pre-state. Returns None on unexpected IO failure —
        the caller must still run the mutation; undo is best-effort."""
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            seq = len(self.stack)
            backup_path = self.root / f"{seq:04d}.bak"
            existed = path.exists()
            if existed:
                backup_path.write_bytes(path.read_bytes())
            else:
                # Record "file didn't exist" by the absence of the .bak.
                backup_path.touch()
                (self.root / f"{seq:04d}.absent").touch()
            entry = UndoEntry(seq=seq, tool=tool, path=path,
                               backup_path=backup_path,
                               existed_before=existed)
            self.stack.append(entry)
            return entry
        except OSError:
            return None

    def pop_and_restore(self) -> UndoEntry | None:
        """Restore the top-of-stack. Returns the entry for the UI to
        describe. None if the stack is empty."""
        if not self.stack:
            return None
        entry = self.stack.pop()
        try:
            if entry.existed_before:
                entry.path.write_bytes(entry.backup_path.read_bytes())
            else:
                # File was newly created by the mutation — undoing means
                # removing it, not restoring an empty version.
                if entry.path.exists():
                    entry.path.unlink()
            # Clean the backup files after a successful restore.
            try:
                entry.backup_path.unlink()
                marker = self.root / f"{entry.seq:04d}.absent"
                if marker.exists():
                    marker.unlink()
            except OSError:
                pass
        except OSError:
            # Put it back on the stack so a second /revert can retry.
            self.stack.append(entry)
            raise
        return entry

    def summary(self) -> list[str]:
        """One line per pending undo, newest first."""
        lines = []
        for e in reversed(self.stack):
            action = "created" if not e.existed_before else "wrote"
            lines.append(f"  #{e.seq:04d}  {e.tool:11}  {action} {e.path}")
        return lines

    def clear(self) -> None:
        """Drop the stack and remove backups. Called on session close."""
        self.stack = []
        if self.root.exists():
            for p in self.root.iterdir():
                try:
                    p.unlink()
                except OSError:
                    pass
            try:
                self.root.rmdir()
            except OSError:
                pass
