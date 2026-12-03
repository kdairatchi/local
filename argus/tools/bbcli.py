"""bbcli tool — gives the AI agent first-class access to the bug-bounty
workspace CLI (scope checks, journal, dedup, the bbcli brain multi-runtime
engine) without routing through the generic `bash` tool.

Resolution order for the executable mirrors __main__.bbcli_argv():
  BBCLI_BIN env → `bbcli` on PATH → python3 ~/claude-bug-bounty/tools/bbcli.py

Shell injection is impossible: we never pass shell=True, and `args` is a
list of string tokens the model provides — each becomes one argv entry.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


# Known top-level subcommands. The list is permissive — the model gets a
# clear error if it names one that bbcli doesn't actually have — but it
# keeps the tool description short and documents what the engine exposes.
KNOWN_SUBCOMMANDS = (
    "brain",      # the multi-runtime hunt engine (hunt/consensus/divergence/journal/…)
    "scope",      # scope checks against the current target's scope.json
    "journal",    # legacy v1 journal commands
    "dedup",      # finding dedup against the reports DB
    "campaign",   # per-program hunt campaign dispatch
    "run",        # the pre-existing runner surface
    "report",     # report-DB queries
    "intel",      # pre-hunt intel (reports-db + programs-db lookups)
    "target",     # target picker / scorer
    "payout",     # payout analytics
    "mcp",        # MCP registrar / bridge status
)


def _bbcli_argv() -> list[str] | None:
    env = os.environ.get("BBCLI_BIN", "").strip()
    if env:
        return shlex.split(env)
    on_path = shutil.which("bbcli")
    if on_path:
        return [on_path]
    fallback = Path("~/claude-bug-bounty/tools/bbcli.py").expanduser()
    if fallback.exists():
        return [sys.executable, str(fallback)]
    return None


def _format(stdout: str, stderr: str, returncode: int) -> str:
    parts = []
    if stdout.strip():
        parts.append(stdout.rstrip())
    if stderr.strip():
        parts.append("[stderr]\n" + stderr.rstrip())
    parts.append(f"[exit code {returncode}]")
    return "\n".join(parts)


@tool("bbcli",
      "Run a bbcli subcommand against the local bug-bounty workspace. "
      "Use this instead of `bash` for anything the workspace CLI covers: "
      "`brain hunt|consensus|divergence|journal` for the multi-runtime engine, "
      "`scope` for in-scope checks, `dedup` to check a lead against the reports DB, "
      "`target` to pick what to hunt, `intel` for pre-hunt intel, "
      "`payout` for ROI. Example: subcommand='brain', args=['hunt','mapbox','--phase','code-audit']. "
      "Known subcommands: " + ", ".join(KNOWN_SUBCOMMANDS) + ". "
      "The tool resolves bbcli from BBCLI_BIN → PATH → the ~/claude-bug-bounty/tools/bbcli.py fallback.",
      {"subcommand": {"type": "string",
                      "description": "First-level bbcli subcommand, e.g. 'brain' or 'scope'. "
                                     "Pass an empty string to run `bbcli --help`."},
       "args": {"type": "array",
                "items": {"type": "string"},
                "description": "Further argv tokens for the subcommand. "
                               "Each token is passed as one argv entry — no shell parsing, "
                               "no injection. Example: ['hunt','mapbox','--budget','900']."},
       "timeout": {"type": "integer",
                   "description": "Seconds before the call is killed. Default: the "
                                  "agent's bash_timeout (usually 120)."}},
      ["subcommand"])
def bbcli(ctx: ToolContext, subcommand: str, args: list[str] | None = None,
          timeout: int | None = None) -> str:
    argv = _bbcli_argv()
    if argv is None:
        raise ToolError("bbcli not found. Set BBCLI_BIN, add bbcli to PATH, "
                        "or install at ~/claude-bug-bounty/tools/bbcli.py")
    sub = (subcommand or "").strip()
    if sub and sub not in KNOWN_SUBCOMMANDS:
        # Not fatal — bbcli may have new subcommands — but tell the model so
        # it does not keep retrying a hallucinated name.
        raise ToolError(f"unknown bbcli subcommand {sub!r}. "
                        f"Known: {', '.join(KNOWN_SUBCOMMANDS)}. "
                        "Pass subcommand='' + args=['--help'] to see the live list.")
    full = argv + ([sub] if sub else []) + list(args or [])
    timeout = timeout or getattr(ctx.cfg, "bash_timeout", 120)
    try:
        proc = subprocess.run(
            full,
            capture_output=True, text=True, timeout=timeout,
            # bbcli reads its own config; keep the env clean of pager hooks.
            env={**os.environ, "PAGER": "cat", "GIT_PAGER": "cat"},
            check=False,
        )
    except FileNotFoundError:
        raise ToolError(f"could not execute {full[0]!r}")
    except subprocess.TimeoutExpired as e:
        return _format(e.stdout or "", (e.stderr or "") + f"\n[killed: exceeded {timeout}s]", -1)
    return _format(proc.stdout, proc.stderr, proc.returncode)
