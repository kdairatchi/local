"""bbcli_last_output tool — lets the ai agent read what the human just ran
in bbcli-mode this session.

The two REPL modes share a session but normally keep their outputs
separate: when the human runs `brain hunt mapbox` in bbcli-mode, the ai
agent has no idea that happened. A pilot ending or a dedup check the
human just ran is highly relevant context the model would otherwise
miss.

This tool reads the in-process ring in argus.cross_mode (bounded at
25 entries × 4 KiB) and renders the last N for the model.
"""

from __future__ import annotations

from argus import cross_mode
from argus.tools.registry import ToolContext, ToolError, tool


@tool("bbcli_last_output",
      "Return the last N bbcli-mode commands this session with their "
      "captured output. Use when the human refers to something they "
      "ran outside this ai conversation (e.g. 'what did that hunt "
      "find?', 'did the dedup clear?', 'is the pilot done?'). The "
      "buffer is bounded (25 entries × 4 KiB each) and lives only "
      "for this session. Returns a short note when empty.",
      {"n": {"type": "integer",
             "description": "How many recent commands to return. Default 5; max 25."}},
      [])
def bbcli_last_output(ctx: ToolContext, n: int = 5) -> str:
    if not isinstance(n, int):
        raise ToolError("n must be an integer")
    n = max(1, min(int(n), 25))
    block = cross_mode.format_for_ai(n)
    if not block:
        return "(no bbcli-mode output has been captured in this session yet)"
    return block
