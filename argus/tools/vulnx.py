"""vulnx tool — ProjectDiscovery vuln intel from the ai agent.

vulnx is the "swiss army knife for vulnerability intelligence" from
ProjectDiscovery. It answers "what's known about CVE-2024-XXXX" or
"any public vulns for product X" faster than scraping the NVD.

Modes:
  search   — freeform vuln search, filters supported (vendor, product, year)
  analyze  — group a search's results by field (useful for CVE class mix)
  info     — single-CVE deep-detail (CVSS, references, affected versions)
  filters  — show available search filters (metadata only)

Resolution:
  1. VULNX_BIN env var
  2. `vulnx` on PATH
  3. $HOME/go/bin/vulnx (the default install path)

Requires `vulnx auth` to have been run — will surface the auth error
intact when it hits.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


KNOWN_MODES = ("search", "analyze", "info", "filters")


def _resolve_bin() -> str:
    env = os.environ.get("VULNX_BIN", "").strip()
    if env and Path(env).exists():
        return env
    which = shutil.which("vulnx")
    if which:
        return which
    fallback = Path.home() / "go" / "bin" / "vulnx"
    if fallback.exists():
        return str(fallback)
    raise ToolError(
        "vulnx binary not found — install via `go install "
        "github.com/projectdiscovery/vulnx/cmd/vulnx@latest` or set VULNX_BIN."
    )


def _check_auth(binary: str, timeout_s: float = 3.0) -> str | None:
    """Return a user-facing hint if vulnx auth isn't set up, else None.

    Checks the healthcheck subcommand — fast and doesn't make a real
    query. A missing PDCP key is the #1 confusing failure for a new
    vulnx user, so we surface it with a one-liner fix rather than
    letting the model wade through stderr.
    """
    try:
        p = subprocess.run([binary, "healthcheck"],
                            capture_output=True, text=True,
                            timeout=timeout_s, check=False)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None   # health check unreachable; let the real call fail naturally
    blob = (p.stdout + p.stderr).lower()
    if "pdcp_api_key" in blob and ("missing" in blob or "not set" in blob):
        return ("vulnx needs a PDCP API key. Fix in one line: "
                "`vulnx auth <key>` — get the key at cloud.projectdiscovery.io")
    if "unauthenticated" in blob or "auth failed" in blob:
        return ("vulnx auth failed — your PDCP key is invalid or expired. "
                "Rerun `vulnx auth <key>`.")
    return None


@tool("vulnx",
      "ProjectDiscovery vuln intel. Faster than NVD scraping; returns "
      "structured JSON. Modes: "
      "`search <query>` — freeform vuln search · "
      "`info <cve-id>` — single-CVE deep-detail · "
      "`analyze <field> <query>` — group results by field (e.g. vendor, "
      "severity) · "
      "`filters` — list supported filter keys. Requires `vulnx auth` run "
      "once with a PDCP API key.",
      {"mode": {"type": "string",
                "description": "One of: " + ", ".join(KNOWN_MODES)},
       "query": {"type": "string",
                 "description": "search: query string. "
                                "info: CVE id (CVE-YYYY-NNNNN). "
                                "analyze: '<field> <query>'. "
                                "filters: ignored."},
       "timeout_s": {"type": "number",
                     "description": "Kill after this many seconds. Default 30."}},
      ["mode", "query"])
def vulnx(ctx: ToolContext, mode: str, query: str,
          timeout_s: float = 30.0) -> str:
    if mode not in KNOWN_MODES:
        raise ToolError(f"mode must be one of {KNOWN_MODES}, got {mode!r}")
    binary = _resolve_bin()
    # Fast auth probe once at module scope per session so we don't
    # pay for a health check on every call. First call finds the
    # problem and surfaces a clean fix line; subsequent calls skip.
    if not getattr(vulnx, "_auth_probed", False):
        hint = _check_auth(binary)
        vulnx._auth_probed = True
        if hint:
            raise ToolError(hint)
    import shlex as _shlex
    if mode == "filters":
        argv = [binary, "filters"]
    elif mode == "info":
        argv = [binary, "info", query, "-j"]
    elif mode == "analyze":
        parts = _shlex.split(query)
        if len(parts) < 2:
            raise ToolError(
                "analyze needs '<field> <query>' — e.g. 'vendor apache rce'")
        field, *rest = parts
        argv = [binary, "analyze", "--field", field, "--query", " ".join(rest), "-j"]
    else:  # search
        argv = [binary, "search", "-q", query, "-j"]
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                            timeout=float(timeout_s), check=False)
    except subprocess.TimeoutExpired:
        raise ToolError(f"vulnx timed out after {timeout_s}s")
    if p.returncode != 0:
        return f"exit={p.returncode}\n[stderr]\n{p.stderr[-1500:]}"
    out = p.stdout or "(no results)"
    if len(out) > 32 * 1024:
        out = out[:32 * 1024] + "\n…[truncated at 32 KiB]"
    return out
