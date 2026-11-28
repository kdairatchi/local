"""Persistent sessions: conversation state saved as JSON under ~/.argus/sessions.

A resumed session keeps its original (frozen) system prompt, so the prompt
prefix is identical to before. If the server was started with
--slot-save-path, the KV cache is also saved per session and restored on
resume, which skips re-reading the whole history.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

VERSION = 1


@dataclass
class SessionInfo:
    id: str
    title: str
    cwd: str
    updated: float
    messages: int
    tokens: int


def new_session_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)


def kv_filename(session_id: str) -> str:
    return f"argus-{session_id}.bin"


class SessionStore:
    def __init__(self, root: Path):
        self.root = root

    def path(self, sid: str) -> Path:
        return self.root / f"{sid}.json"

    def save(self, data: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        data = {**data, "version": VERSION, "updated": time.time()}
        tmp = self.path(data["id"]).with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False))
        os.replace(tmp, self.path(data["id"]))

    def load(self, sid: str) -> dict:
        return json.loads(self.path(sid).read_text())

    def delete(self, sid: str) -> None:
        self.path(sid).unlink(missing_ok=True)

    def list(self, cwd: str | None = None) -> list[SessionInfo]:
        out = []
        for f in self.root.glob("*.json") if self.root.is_dir() else []:
            try:
                d = json.loads(f.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            if cwd is not None and d.get("cwd") != cwd:
                continue
            out.append(SessionInfo(d["id"], d.get("title") or "(untitled)", d.get("cwd", ""),
                                   d.get("updated", 0), len(d.get("messages", [])),
                                   d.get("server_tokens", 0)))
        return sorted(out, key=lambda s: s.updated, reverse=True)

    def resolve(self, ref: str, cwd: str | None = None) -> str | None:
        """Session id from an exact id, an id prefix, or a 1-based index into list(cwd)."""
        sessions = self.list(cwd)
        if ref.isdigit() and 1 <= int(ref) <= len(sessions) and len(ref) < 4:
            return sessions[int(ref) - 1].id
        matches = [s.id for s in self.list() if s.id.startswith(ref)]
        return matches[0] if len(matches) == 1 else None


def prune_kv(kv_dir: Path, keep: int) -> None:
    """Delete all but the newest `keep` saved KV caches (they can be hundreds of MB)."""
    if not kv_dir.is_dir():
        return
    files = sorted(kv_dir.glob("argus-*.bin"), key=lambda f: f.stat().st_mtime, reverse=True)
    for f in files[keep:]:
        f.unlink(missing_ok=True)
