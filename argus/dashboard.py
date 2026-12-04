"""Dashboard — one-screen view across every handle argus has touched.

Pulls from four sources:
  1. shared v2 journal     — findings, techniques, outcomes per handle
  2. ~/.argus/evidence/    — evidence buckets per handle
  3. scope-diff snapshots  — baseline + drift
  4. target_picker + retro — score + what to try next

Renders a Rich-based table of handles, each row showing:
  handle · wins · attempts · sev-mix · evidence · scope-drift · next
Plus a header strip with aggregate stats and a footer with the top
3 try-next techniques across handles.

Read-only. Does not write to the journal or create buckets.
"""

from __future__ import annotations

import calendar
import json
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path


SHARED_JOURNAL = Path.home() / ".claude-bug-bounty" / "hunt_journal.jsonl"


@dataclass
class HandleRow:
    handle: str
    attempts: int = 0
    wins: int = 0
    last_ts: float = 0.0
    sev_mix: Counter = field(default_factory=Counter)   # Counter of {sev: n}
    vuln_classes: Counter = field(default_factory=Counter)
    evidence_buckets: int = 0
    scope_snapshots: int = 0
    try_next: list[str] = field(default_factory=list)
    score: float = 0.0


@dataclass
class DashboardData:
    rows: list[HandleRow]
    aggregate_wins: int = 0
    aggregate_attempts: int = 0
    aggregate_evidence: int = 0
    last_activity_ts: float = 0.0
    top_techniques: list[tuple[str, int]] = field(default_factory=list)


def _parse_ts(iso: str) -> float:
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return 0.0


def _load_journal(path: Path | None = None) -> list[dict]:
    path = path or SHARED_JOURNAL
    if not path.exists():
        return []
    rows: list[dict] = []
    for ln in path.read_text(errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            rows.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return rows


def _evidence_counts(root: Path | None = None) -> dict[str, int]:
    from argus import evidence
    root = root or evidence.EVIDENCE_ROOT
    out: dict[str, int] = {}
    if not root.exists():
        return out
    for hroot in root.iterdir():
        if not hroot.is_dir():
            continue
        n = sum(1 for b in hroot.iterdir() if b.is_dir())
        out[hroot.name] = n
    return out


# Module-level so tests can monkeypatch this, same pattern as
# SHARED_JOURNAL and the evidence module's EVIDENCE_ROOT.
SNAPSHOT_ROOT = Path.home() / ".argus" / "scope-snapshots"


def _snapshot_counts() -> dict[str, int]:
    root = SNAPSHOT_ROOT
    out: dict[str, int] = {}
    if not root.exists():
        return out
    for hroot in root.iterdir():
        if not hroot.is_dir():
            continue
        out[hroot.name] = sum(1 for p in hroot.glob("*.json"))
    return out


def collect() -> DashboardData:
    """Walk every source and return the consolidated view."""
    rows_by_handle: dict[str, HandleRow] = {}
    tech_counts: Counter = Counter()
    last_activity = 0.0

    for row in _load_journal():
        handle = row.get("target", "") or row.get("handle", "")
        if not handle:
            continue
        hr = rows_by_handle.setdefault(handle, HandleRow(handle=handle))
        hr.attempts += 1
        ts = _parse_ts(row.get("ts", ""))
        if ts > hr.last_ts:
            hr.last_ts = ts
        if ts > last_activity:
            last_activity = ts
        if row.get("action") == "finding":
            hr.wins += 1
            sev = (row.get("severity") or "").lower() or "unknown"
            hr.sev_mix[sev] += 1
            vc = row.get("vuln_class") or ""
            if vc:
                hr.vuln_classes[vc] += 1
        tech = row.get("technique") or ""
        if tech:
            tech_counts[tech] += 1

    for handle, n in _evidence_counts().items():
        rows_by_handle.setdefault(handle, HandleRow(handle=handle)).evidence_buckets = n
    for handle, n in _snapshot_counts().items():
        rows_by_handle.setdefault(handle, HandleRow(handle=handle)).scope_snapshots = n

    # Enrich with picker score + try_next (cheap on cold journal).
    try:
        from argus.target_picker import rank
        ranked = {r.handle: r for r in rank()}
    except Exception:
        ranked = {}
    for hr in rows_by_handle.values():
        pr = ranked.get(hr.handle)
        if pr is not None:
            hr.score = pr.score
    try:
        from argus.retro import compute as retro_compute
        for hr in rows_by_handle.values():
            if hr.attempts == 0:
                continue
            try:
                r = retro_compute(hr.handle)
                hr.try_next = list(r.try_next)[:3]
            except Exception:
                pass
    except Exception:
        pass

    rows = sorted(rows_by_handle.values(),
                  key=lambda r: (r.wins, r.score, r.last_ts),
                  reverse=True)
    return DashboardData(
        rows=rows,
        aggregate_wins=sum(r.wins for r in rows),
        aggregate_attempts=sum(r.attempts for r in rows),
        aggregate_evidence=sum(r.evidence_buckets for r in rows),
        last_activity_ts=last_activity,
        top_techniques=tech_counts.most_common(3),
    )


def _fmt_age(ts: float, now: float | None = None) -> str:
    if not ts:
        return "—"
    now = now if now is not None else time.time()
    delta = max(0, int(now - ts))
    if delta < 60: return f"{delta}s"
    if delta < 3600: return f"{delta // 60}m"
    if delta < 86400: return f"{delta // 3600}h"
    return f"{delta // 86400}d"


def _fmt_sev_mix(c: Counter) -> str:
    """Compact string like "H2 M1 L0"."""
    if not c:
        return "—"
    order = ["critical", "high", "medium", "low", "info", "unknown"]
    letters = {"critical": "C", "high": "H", "medium": "M",
                "low": "L", "info": "I", "unknown": "?"}
    parts: list[str] = []
    for k in order:
        if c.get(k, 0):
            parts.append(f"{letters[k]}{c[k]}")
    return " ".join(parts) or "—"
