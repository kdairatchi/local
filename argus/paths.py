"""Sift-owned writable paths.

Sift must not write under ~/claude-bug-bounty/targets/<slug>/ — that
directory is bbcli-owned and shared. Sift's own tool outputs, run
logs, and bootstrapped files live under ~/.argus/runs/<handle>/
so bbcli's workspace stays clean and single-ownership.

What sift still READS from targets/<h>/:
  - SCOPE.md, scope/scope.json  (authoritative scope)
  - recon/live-hosts.txt, recon/urls.txt, recon/urls-params.txt
  - findings/*                  (whatever bbcli-invoked tools wrote)

What sift WRITES to ~/.argus/runs/<h>/:
  - nuclei*.jsonl, dalfox.json  (sift-dispatched tool outputs)
  - commix/, sqlmap/, ffuf/     (tool output dirs)
  - logs/<ts>/<step>.log         (per-step captured stdout/stderr)
  - apks.txt                    (mobile asset bootstrap, when needed)
"""

from __future__ import annotations

from pathlib import Path


SIFT_HOME = Path.home() / ".argus"
RUNS_ROOT = SIFT_HOME / "runs"


def runs_root(handle: str) -> Path:
    """Where sift writes for `handle`. Created on demand."""
    p = RUNS_ROOT / handle
    p.mkdir(parents=True, exist_ok=True)
    return p


def logs_root(handle: str, timestamp: str) -> Path:
    """Where /run tees per-step logs for `handle` at `timestamp`."""
    p = runs_root(handle) / "logs" / timestamp
    p.mkdir(parents=True, exist_ok=True)
    return p
