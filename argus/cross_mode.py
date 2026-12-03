"""Cross-mode ring buffer — surfaces bbcli-mode command output to ai mode.

The two REPL modes share a session but keep their outputs on different
rails: bbcli-mode prints subprocess output to the terminal, ai-mode talks
to the LLM. Without this module, the ai agent in /ai never sees what the
human just ran in /bbcli — it loses context across the mode flip.

A small bounded ring (default 25 entries, 4 KiB each) records every
bbcli-mode command + its captured output. The /ai agent can inject the
last N via /ai see-bbcli [N] or a cross_mode() tool call. Eviction is
FIFO; the buffer is an in-process list, not a file, so it clears on exit.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field


MAX_ENTRIES = 25
MAX_BYTES_PER_ENTRY = 4 * 1024


@dataclass
class BbcliEntry:
    ts: float
    cmd: list[str]      # argv as the user typed it (e.g. ['brain','hunt','mapbox'])
    output: str         # stdout+stderr, truncated to MAX_BYTES_PER_ENTRY
    exit_code: int


_BUFFER: deque[BbcliEntry] = deque(maxlen=MAX_ENTRIES)


def record(cmd: list[str], output: str, exit_code: int) -> None:
    """Called from __main__._run_bbcli after every bbcli-mode invocation."""
    if len(output) > MAX_BYTES_PER_ENTRY:
        output = output[:MAX_BYTES_PER_ENTRY] + "\n…[truncated]"
    _BUFFER.append(BbcliEntry(
        ts=time.time(),
        cmd=list(cmd),
        output=output,
        exit_code=exit_code,
    ))


def recent(n: int = 5) -> list[BbcliEntry]:
    """Return the most recent N entries, newest last (chronological)."""
    if n <= 0:
        return []
    return list(_BUFFER)[-n:]


def format_for_ai(n: int = 5) -> str:
    """Render the last N bbcli invocations as a compact block suitable for
    injection into the ai agent's conversation. Empty if the buffer is empty.
    """
    entries = recent(n)
    if not entries:
        return ""
    lines = [f"## Recent bbcli-mode commands (last {len(entries)} in this session)"]
    for e in entries:
        age = int(time.time() - e.ts)
        argv = "bbcli " + " ".join(e.cmd)
        exit_bit = "" if e.exit_code == 0 else f" (exit {e.exit_code})"
        lines.append(f"\n$ {argv}   # {age}s ago{exit_bit}")
        # Keep tails short — the LLM only needs the signal, not the spam.
        tail = e.output.strip().splitlines()
        if len(tail) > 20:
            tail = tail[:4] + ["…"] + tail[-15:]
        lines.append("\n".join(tail))
    return "\n".join(lines)


def clear() -> None:
    _BUFFER.clear()
