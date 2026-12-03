"""Learning retro — at pilot-end, mine the journal to answer three questions:

  1. What worked        (classes that hit medium+ in the last N days)
  2. What didn't work   (classes that died: >=3 entries, no win)
  3. What to try next   (classes never attempted / cold for >14d /
                         flagged dup-risk by bbcli dedup if available)

The output is both a terminal summary and a journal entry
(action=retro, technique=retro:<target>, source=argus-autopilot) so the
leaderboard can show it and future pilots can consume it.

No LLM involved — this is pattern-mining over structured journal rows.
The "what to try next" set is intentionally small and grounded in
evidence: a vuln class we have never probed on this target, OR one
that has not been probed in 14+ days (long enough for the app to have
shipped new features worth re-probing).
"""

from __future__ import annotations

import calendar
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()
LOOKBACK_DAYS = 30
STALE_HOURS = 14 * 24
WIN_SEVERITIES = {"medium", "high", "critical"}

# Canonical class list — we do not score any class higher than any other;
# the retro just needs a baseline of "classes worth considering" for the
# "what to try next" computation. Classes we hit end up in this list
# automatically from journal data, so the baseline only affects cold starts.
BASELINE_CLASSES = (
    "rce", "ssrf", "ssti", "sqli", "xss", "idor",
    "oauth", "race", "deser", "xxe", "lfi", "cors",
    "proto-pollution", "ws", "graphql", "cache-poison",
)


@dataclass
class ClassStat:
    vuln_class: str
    attempts: int = 0
    wins: int = 0
    last_ts: float = 0.0
    severities: list[str] = field(default_factory=list)
    is_dead: bool = False


@dataclass
class Retro:
    target: str
    worked: list[ClassStat]
    dead: list[ClassStat]
    try_next: list[str]
    dupes: list[str]
    phase_errors: list[tuple[str, int]]  # (phase, count)
    total_attempts: int
    total_wins: int

    def summary(self) -> str:
        w = ", ".join(c.vuln_class for c in self.worked) or "(none)"
        d = ", ".join(c.vuln_class for c in self.dead) or "(none)"
        n = ", ".join(self.try_next) or "(none)"
        e = ", ".join(f"{p}×{c}" for p, c in self.phase_errors) or "(none)"
        return (f"target={self.target} wins={self.total_wins}/{self.total_attempts}  "
                f"worked=[{w}]  dead=[{d}]  try-next=[{n}]  errors=[{e}]")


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


def _dupes_from_bbcli(target: str) -> list[str]:
    """Best-effort: ask bbcli dedup what classes already have a report. If the
    subcommand isn't available or returns non-zero, just return []."""
    argv = _bbcli_argv()
    if not argv:
        return []
    for cmd in [argv + ["dedup", "classes", "--target", target, "--json"],
                argv + ["dedup", "check", "--target", target, "--json"]]:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=20, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            continue
        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError:
            continue
        if isinstance(data, list):
            out = [str(x).lower() for x in data if isinstance(x, (str, int))]
            if out:
                return sorted(set(out))
        if isinstance(data, dict) and isinstance(data.get("classes"), list):
            return sorted({str(x).lower() for x in data["classes"]})
    return []


def compute(target: str) -> Retro:
    """Build the retro for the given target from journal + (optional) dedup data."""
    now = time.time()
    cutoff = now - LOOKBACK_DAYS * 86400

    classes: dict[str, ClassStat] = {}
    phase_err: dict[str, int] = {}
    total_attempts = total_wins = 0

    for e in _load_entries():
        if str(e.get("target", "")).lower() != target.lower():
            continue
        ts = _parse_ts(str(e.get("ts", "")))
        if ts is None or ts < cutoff:
            continue
        action = str(e.get("action", ""))
        # Phase failures
        if action == "phase-end" and e.get("result") == "failed":
            phase = str(e.get("technique", "auto:?")).split(":", 1)[-1]
            phase_err[phase] = phase_err.get(phase, 0) + 1
            continue
        vc = str(e.get("vuln_class", "")).lower()
        sev = str(e.get("severity", "")).lower()
        if not vc:
            continue
        stat = classes.setdefault(vc, ClassStat(vuln_class=vc))
        stat.attempts += 1
        total_attempts += 1
        stat.last_ts = max(stat.last_ts, ts)
        if sev:
            stat.severities.append(sev)
        if sev in WIN_SEVERITIES:
            stat.wins += 1
            total_wins += 1

    # Dead-end classification matches autopilot.dead_end_classes.
    for stat in classes.values():
        if stat.attempts >= 3 and stat.wins == 0:
            stat.is_dead = True

    worked = sorted([c for c in classes.values() if c.wins > 0],
                    key=lambda c: (c.wins, -c.last_ts), reverse=True)
    dead = sorted([c for c in classes.values() if c.is_dead],
                  key=lambda c: c.attempts, reverse=True)

    # Dupes
    dupes = _dupes_from_bbcli(target)

    # Try-next: classes we haven't attempted at all, or that are stale,
    # excluding dead and dup classes.
    attempted = set(classes)
    dead_names = {c.vuln_class for c in dead}
    dup_names = set(dupes)
    candidates: list[str] = []
    for c in BASELINE_CLASSES:
        if c in dead_names or c in dup_names:
            continue
        stat = classes.get(c)
        if stat is None:
            candidates.append(c)
            continue
        if (now - stat.last_ts) >= STALE_HOURS * 3600 and stat.wins == 0:
            candidates.append(c)
    # Keep this short; the picker eats more than three usually means noise.
    try_next = candidates[:5]

    phase_errors = sorted(phase_err.items(), key=lambda x: x[1], reverse=True)

    return Retro(target=target, worked=worked, dead=dead, try_next=try_next,
                 dupes=dupes, phase_errors=phase_errors,
                 total_attempts=total_attempts, total_wins=total_wins)


def append_journal(r: Retro) -> None:
    """Best-effort journal mirror — never raises."""
    try:
        SHARED_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "schema_version": 2,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": r.target,
            "action": "retro",
            "result": "generated",
            "technique": f"retro:{r.target}",
            "source": "argus-autopilot",
            "worked": [c.vuln_class for c in r.worked],
            "dead": [c.vuln_class for c in r.dead],
            "try_next": r.try_next,
            "dupes": r.dupes,
            "phase_errors": [f"{p}×{c}" for p, c in r.phase_errors],
            "total_attempts": r.total_attempts,
            "total_wins": r.total_wins,
        }
        with SHARED_JOURNAL.open("a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass
