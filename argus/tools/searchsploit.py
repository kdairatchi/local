"""searchsploit tool — ExploitDB offline search from the ai agent.

Why: when vulnx surfaces a CVE, the follow-up question is "is there a
public exploit?" searchsploit answers it against the local ExploitDB
mirror without hitting the network.

Modes (matching searchsploit flags):
  search       — freeform term search; multiple terms AND together
  cve          — lookup exploits for a specific CVE
  path         — show the file path of EDB-ID N (so the model can read it)
  examine      — print an exploit's source (by EDB-ID)

Resolution: /usr/bin/searchsploit usually, or SEARCHSPLOIT_BIN.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


KNOWN_MODES = ("search", "cve", "path", "examine")


def _resolve_bin() -> str:
    env = os.environ.get("SEARCHSPLOIT_BIN", "").strip()
    if env and Path(env).exists():
        return env
    which = shutil.which("searchsploit")
    if which:
        return which
    raise ToolError(
        "searchsploit not found — install via `apt install exploitdb` "
        "or set SEARCHSPLOIT_BIN."
    )


@tool("searchsploit",
      "Offline ExploitDB search. Follow-up to a CVE: is there a public "
      "PoC? Returns JSON rows (-j). Modes: "
      "`search <terms>` — freeform AND search · "
      "`cve <CVE-YYYY-NNNNN>` — exploits by CVE · "
      "`path <edb-id>` — absolute path of a specific EDB record "
      "(so you can read the source) · "
      "`examine <edb-id>` — print the exploit source directly.",
      {"mode": {"type": "string",
                "description": "One of: " + ", ".join(KNOWN_MODES)},
       "query": {"type": "string",
                 "description": "search: space-separated terms. "
                                "cve: CVE id. "
                                "path/examine: numeric EDB id."},
       "timeout_s": {"type": "number",
                     "description": "Kill after this many seconds. Default 15."}},
      ["mode", "query"])
def searchsploit(ctx: ToolContext, mode: str, query: str,
                  timeout_s: float = 15.0) -> str:
    if mode not in KNOWN_MODES:
        raise ToolError(f"mode must be one of {KNOWN_MODES}, got {mode!r}")
    binary = _resolve_bin()
    import shlex as _shlex
    if mode == "cve":
        argv = [binary, "--cve", query, "-j"]
    elif mode == "path":
        argv = [binary, "-p", query, "-j"]
    elif mode == "examine":
        argv = [binary, "-x", query]
    else:  # search
        argv = [binary, *(_shlex.split(query)), "-j"]
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                            timeout=float(timeout_s), check=False)
    except subprocess.TimeoutExpired:
        raise ToolError(f"searchsploit timed out after {timeout_s}s")
    if p.returncode != 0:
        return f"exit={p.returncode}\n[stderr]\n{p.stderr[-800:]}"
    out = p.stdout or "(no results)"
    if len(out) > 16 * 1024:
        out = out[:16 * 1024] + "\n…[truncated at 16 KiB]"
    return out
