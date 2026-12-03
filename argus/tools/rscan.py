"""rscan tool — direct access to the recon scanner from the ai agent.

Why this exists even though bbcli already wraps rscan:
  - A /auto pilot's recon phase calls `bbcli brain hunt --phase recon`, which
    orchestrates rscan + other scanners. That's good for the pilot loop.
  - A conversational ai-mode session often just wants "run rscan over this
    one host and tell me what's open" without spinning the brain engine or
    writing a journal entry. One subprocess, result back.

Resolution order mirrors bbcli.py:
  RSCAN_BIN env → `rscan` on PATH → `python3 ~/claude-bug-bounty/tools/rscan.py`

No shell=True; args is a list of strings; scope is checked by rscan itself
when a target is in a configured scope file — this tool is a transport.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


def _resolve_argv() -> list[str]:
    env = os.environ.get("RSCAN_BIN")
    if env and Path(env).exists():
        return [env]
    on_path = shutil.which("rscan")
    if on_path:
        return [on_path]
    fallback = Path.home() / "claude-bug-bounty" / "tools" / "rscan.py"
    if fallback.exists():
        return ["python3", str(fallback)]
    raise ToolError(
        "rscan not found — set RSCAN_BIN, put rscan on PATH, "
        "or place it at ~/claude-bug-bounty/tools/rscan.py"
    )


@tool("rscan",
      "Run the recon scanner against one target. Returns stdout+stderr "
      "(truncated to 16 KiB) and the exit code. Common first arg: a host "
      "like `example.com`, or `--help` to see supported flags on this "
      "install. Timeout is 120s by default; pass a smaller `timeout_s` "
      "to bound a quick probe. The scanner honors its own scope rules. "
      "Resolves rscan from RSCAN_BIN → PATH → ~/claude-bug-bounty/tools/rscan.py fallback.",
      {"args": {"type": "array",
                "items": {"type": "string"},
                "description": "argv tokens passed to rscan, in order. "
                               "Example: ['example.com', '--ports', '80,443,8080']"},
       "timeout_s": {"type": "number",
                     "description": "Kill the scan after this many seconds. Default 120."}},
      ["args"])
def rscan(ctx: ToolContext, args: list[str], timeout_s: float = 120.0) -> str:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ToolError("args must be a list of strings")
    argv = _resolve_argv() + args
    try:
        p = subprocess.run(
            argv, capture_output=True, text=True,
            timeout=float(timeout_s), check=False,
        )
    except subprocess.TimeoutExpired:
        raise ToolError(f"rscan timed out after {timeout_s}s")
    out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    if len(out) > 16 * 1024:
        out = out[:16 * 1024] + "\n…[truncated at 16 KiB]"
    return f"exit={p.returncode}\n\n{out}"
