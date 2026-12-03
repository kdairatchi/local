"""Auto-override feedback — mine the journal to see which stack-routing
overrides pay off, and expose a verdict argus can surface via /digest.

The pilot logs `action=runtime-override, matched_token=<tok>, runtime=<x>`
right before each phase that was overridden. If a medium+ finding for the
same (target, phase) appears within the finding-attribution window below,
we credit the override. Otherwise it counts as a miss.

A verdict is "pays" when win_rate >= 0.5 on at least 3 observations,
"not-helpful" when win_rate < 0.25 on at least 3 observations,
"insufficient data" otherwise.

The intent is to spot entries in stack_routing.STACK_OVERRIDES that are
not actually helping, so STACK_OVERRIDES can be trimmed on evidence
rather than guess.
"""

from __future__ import annotations

import calendar
import json
import time
from dataclasses import dataclass, field
from pathlib import Path


SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()

# Any finding within this window after the override that matches the same
# (target, phase) counts as attributed to the override. 2h is generous —
# a pilot phase rarely runs longer — but not so wide that unrelated later
# findings get credited.
ATTRIBUTION_WINDOW_S = 7200

MIN_OBS = 3
PAYS_RATE = 0.5
HURTS_RATE = 0.25


@dataclass
class OverrideStat:
    matched_token: str
    runtime: str
    phase: str
    observations: int = 0
    wins: int = 0
    targets: set[str] = field(default_factory=set)

    @property
    def win_rate(self) -> float:
        return self.wins / self.observations if self.observations else 0.0

    @property
    def verdict(self) -> str:
        if self.observations < MIN_OBS:
            return "insufficient data"
        if self.win_rate >= PAYS_RATE:
            return "pays"
        if self.win_rate < HURTS_RATE:
            return "not-helpful"
        return "neutral"


def _parse_ts(iso: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


def _load_entries() -> list[dict]:
    if not SHARED_JOURNAL.exists():
        return []
    out: list[dict] = []
    try:
        with SHARED_JOURNAL.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass
    return out


def analyze() -> list[OverrideStat]:
    """Return one OverrideStat per (matched_token, runtime, phase) tuple seen
    in runtime-override entries. Sorted by verdict (pays first) then by
    observations desc."""
    entries = _load_entries()

    # Collect findings by (target, phase, ts) — we only need (target → sorted ts list)
    # and (target → class-sev) to attribute later.
    findings_by_target: dict[str, list[tuple[float, str, str]]] = {}
    for e in entries:
        sev = str(e.get("severity", "")).lower()
        if sev not in ("medium", "high", "critical"):
            continue
        vc = str(e.get("vuln_class", "")).strip()
        if not vc:
            continue
        ts = _parse_ts(str(e.get("ts", "")))
        if ts is None:
            continue
        target = str(e.get("target", "")).lower()
        findings_by_target.setdefault(target, []).append((ts, sev, vc))

    buckets: dict[tuple[str, str, str], OverrideStat] = {}
    for e in entries:
        if str(e.get("action", "")) != "runtime-override":
            continue
        target = str(e.get("target", "")).lower()
        token = str(e.get("matched_token", ""))
        runtime = str(e.get("runtime", ""))
        phase = str(e.get("technique", "auto:?")).split(":", 1)[-1]
        if not token or not runtime:
            continue
        ts = _parse_ts(str(e.get("ts", "")))
        if ts is None:
            continue
        key = (token, runtime, phase)
        stat = buckets.setdefault(key, OverrideStat(matched_token=token, runtime=runtime, phase=phase))
        stat.observations += 1
        stat.targets.add(target)
        # Credit if any medium+ finding for this target fell inside the window.
        window_end = ts + ATTRIBUTION_WINDOW_S
        for f_ts, _sev, _vc in findings_by_target.get(target, ()):
            if ts <= f_ts <= window_end:
                stat.wins += 1
                break

    order = {"pays": 0, "neutral": 1, "insufficient data": 2, "not-helpful": 3}
    return sorted(buckets.values(),
                  key=lambda s: (order[s.verdict], -s.observations))


def recommended_removals(stats: list[OverrideStat] | None = None) -> list[tuple[str, str]]:
    """Return a list of (matched_token, phase) tuples that look worth
    dropping from stack_routing.STACK_OVERRIDES — the evidence says they
    are not helping. Used by /digest's end-of-run advisory; nothing in
    STACK_OVERRIDES is actually mutated here."""
    stats = stats if stats is not None else analyze()
    return [(s.matched_token, s.phase) for s in stats if s.verdict == "not-helpful"]
