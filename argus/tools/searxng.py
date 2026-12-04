"""searxng tool — wraps ~/claude-bug-bounty/tools/searxng_lookup.py so the
ai agent can do intel searches without opening a terminal.

Four modes (matching searxng_lookup.py):
  intel      — freeform recon search
  cve        — CVE lookup by product + optional version
  disclosed  — disclosed reports / public write-ups by vendor
  subs       — search-engine subdomain harvest for a domain

Returns the raw JSON stream (one object per hit, score-ordered) so the
model can filter / summarize. Non-zero exit returns the stderr tail.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


KNOWN_MODES = ("intel", "cve", "disclosed", "subs")


def _resolve_argv() -> list[str]:
    env = os.environ.get("SEARXNG_BIN", "").strip()
    if env and Path(env).exists():
        return [env]
    on_path = shutil.which("searxng-lookup")
    if on_path:
        return [on_path]
    fallback = Path.home() / "claude-bug-bounty" / "tools" / "searxng_lookup.py"
    if fallback.exists():
        return [sys.executable, str(fallback)]
    raise ToolError(
        "searxng_lookup.py not found — set SEARXNG_BIN or place it at "
        "~/claude-bug-bounty/tools/searxng_lookup.py. SearXNG itself "
        "must be running (default http://localhost:8888)."
    )


@tool("searxng",
      "Local SearXNG intel lookup. Cheaper than recon — a 'picked-over' "
      "verdict here saves hours. Four modes: "
      "`intel` freeform recon query · "
      "`cve <product> [version]` known CVE lookup · "
      "`disclosed <vendor>` HackerOne/Bugcrowd/writeup search · "
      "`subs <domain>` search-engine subdomain harvest. "
      "Returns JSON (one object per hit, score-ordered). "
      "Requires SearXNG running (default http://localhost:8888, "
      "override with SEARXNG_BASE_URL).",
      {"mode": {"type": "string",
                "description": "One of: " + ", ".join(KNOWN_MODES)},
       "query": {"type": "string",
                 "description": "mode=intel: the search string. "
                                "mode=cve: product (space + version optional). "
                                "mode=disclosed: vendor name. "
                                "mode=subs: domain."},
       "timeout_s": {"type": "number",
                     "description": "Kill after this many seconds. Default 30."}},
      ["mode", "query"])
def searxng(ctx: ToolContext, mode: str, query: str,
            timeout_s: float = 30.0) -> str:
    if mode not in KNOWN_MODES:
        raise ToolError(f"mode must be one of {KNOWN_MODES}, got {mode!r}")
    import shlex as _shlex
    argv = _resolve_argv() + [mode] + _shlex.split(query)
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                            timeout=float(timeout_s), check=False)
    except subprocess.TimeoutExpired:
        raise ToolError(f"searxng timed out after {timeout_s}s "
                         f"(is SearXNG running? check SEARXNG_BASE_URL)")
    if p.returncode != 0:
        return f"exit={p.returncode}\n[stderr]\n{p.stderr[-800:]}"
    out = p.stdout or "(no results)"
    if len(out) > 16 * 1024:
        out = out[:16 * 1024] + "\n…[truncated at 16 KiB]"
    return out
