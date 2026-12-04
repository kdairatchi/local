"""Smart engine — route a hunt to the right bbcli brain invocation
from the handle's current state instead of asking the operator.

Decision tree:

  1. Scope diff shows recent change → `brain hunt <h> --phase scope-diff`
  2. No evidence ever recorded for this handle → `--phase recon`
  3. Retro says "try_next": first class → `--phase <class>`
  4. Retro's dead classes dominate → `--phase code-audit` (cheap, quiet)
  5. Fallback: `--phase http-fuzz` (the bbcli default)

Runtime pick:
  - If ARGUS_BACKEND is llama-local (fast), use `--runtime llama`
  - If LM Studio reachable, use `--runtime lmstudio`
  - Else `--runtime claude` (remote)

The router itself does NOT run bbcli — it returns the argv so the
caller can show it, dry-run it, or pass it to hooks before dispatch.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Plan:
    handle: str
    phase: str
    runtime: str
    rationale: str
    argv: list[str]


def _has_scope_drift(handle: str) -> bool:
    try:
        from argus.scope_diff import diff
        d = diff(handle)
        return bool(d.added_in or d.removed_in or d.added_out or d.removed_out)
    except Exception:
        return False


def _has_evidence(handle: str) -> bool:
    try:
        from argus import evidence
        return any(evidence.list_for_handle(handle))
    except Exception:
        return False


def _try_next_class(handle: str) -> tuple[str | None, list[str]]:
    """Return (first try_next, all dead classes) from the retro.
    First element None when retro cold / empty."""
    try:
        from argus.retro import compute
        r = compute(handle)
        tn = list(r.try_next)
        dead = [c.vuln_class for c in r.dead]
        return (tn[0] if tn else None), dead
    except Exception:
        return None, []


def _pick_runtime() -> str:
    """Prefer the cheapest reachable backend."""
    import httpx
    try:
        with httpx.Client(timeout=1.2) as c:
            r = c.get("http://localhost:8010")
            if r.status_code < 500:
                return "llama"
    except Exception:
        pass
    try:
        with httpx.Client(timeout=1.2) as c:
            r = c.get("http://localhost:1234/v1/models")
            if r.status_code < 500:
                return "lmstudio"
    except Exception:
        pass
    return "claude"


def plan(handle: str, override_phase: str | None = None,
         override_runtime: str | None = None) -> Plan:
    """Decide what `bbcli brain hunt` call fits this handle right now."""
    runtime = override_runtime or _pick_runtime()

    if override_phase:
        phase, rationale = override_phase, "operator override"
    elif _has_scope_drift(handle):
        phase = "scope-diff"
        rationale = "scope diff shows recent change — exercise changed surface first"
    elif not _has_evidence(handle):
        phase = "recon"
        rationale = "no evidence for this handle — start with recon"
    else:
        try_next, dead = _try_next_class(handle)
        if try_next:
            phase = try_next
            rationale = f"retro try_next[0] = {try_next}"
        elif dead and len(dead) >= 3:
            phase = "code-audit"
            rationale = f"{len(dead)} dead classes in retro — switch to quiet code-audit"
        else:
            phase = "http-fuzz"
            rationale = "no strong signal; default http-fuzz"

    argv = ["bbcli", "brain", "hunt", handle,
            "--phase", phase, "--runtime", runtime]
    return Plan(handle=handle, phase=phase, runtime=runtime,
                rationale=rationale, argv=argv)
