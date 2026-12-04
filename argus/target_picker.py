"""Non-biased target picker — ranks handles off real journal evidence,
not a static class-preference list.

Score = normalized blend of three signals pulled from the shared v2 journal
(~/.claude-bug-bounty/hunt_journal.jsonl):

  payout_rate    recent findings of severity >= medium per hour of pilot time
                 (drives the picker toward where we actually earn)
  freshness      time since the last probe (not since last win — a cold target
                 is worth revisiting; a target hunted yesterday with no result
                 is exactly what we should NOT revisit)
  dead_penalty   count of (target, vuln_class) pairs flagged dead_end — subtracts
                 from score, so targets with many closed classes drop

No static vuln-class preferences, no "SSRF is better than XSS" weighting. The
map is: what the data says paid, recently, per hour of my time.

Fallback: if the journal is empty for everyone, we defer to whatever
`bbcli target recommend` prints — cold starts still get a reasonable list.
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
from dataclasses import dataclass
from pathlib import Path


SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()

WINDOW_DAYS = 30
SEV_WEIGHT = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5,
              "informational": 0.0}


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


@dataclass
class TargetScore:
    handle: str
    score: float
    payout_rate: float   # weighted finding units per hour of pilot time
    freshness_h: float   # hours since last probe (big = cold = fresh to revisit)
    dead_classes: int
    wins: int
    reason: str

    def to_row(self) -> list[str]:
        return [
            self.handle,
            f"{self.score:.2f}",
            f"{self.payout_rate:.2f}",
            f"{self.freshness_h:.0f}h",
            str(self.dead_classes),
            str(self.wins),
            self.reason,
        ]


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


def _parse_ts(iso: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


import re

# Handles that reach this function are supposed to be short slugs like
# `mapbox`, `arena-net`, `patchstack.com`. Anything with braces, quotes,
# equals signs, newlines, URL schemes, JSON delimiters, or stretching
# past 64 chars is a bad write upstream — drop it instead of surfacing
# it as a hunt target. "local" is a legit sentinel used by the pilot-
# less /finding default, so it is filtered elsewhere, not here.
_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _is_sane_handle(h: str) -> bool:
    if not h or h == "local":
        return False
    return bool(_HANDLE_RE.match(h))


def rank() -> list[TargetScore]:
    """Return handles ranked by score (desc). Empty list if the journal is
    empty and we cannot read bbcli target recommend either."""
    entries = _load_entries()
    now = time.time()
    cutoff = now - WINDOW_DAYS * 86400

    # Group by target.
    by_target: dict[str, list[dict]] = {}
    for e in entries:
        tgt = str(e.get("target", "")).strip().lower()
        if not _is_sane_handle(tgt):
            # Journal has some rows where the pilot or an upstream tool
            # mistakenly wrote a GraphQL query, a URL param, or JSON
            # payload as `target=`. Drop those from ranking — they
            # pollute /pick and /digest with lines like
            # `{"query":"{__typename}"}`.
            continue
        ts = _parse_ts(str(e.get("ts", "")))
        if ts is None or ts < cutoff:
            continue
        by_target.setdefault(tgt, []).append(e)

    if not by_target:
        return _fallback_from_bbcli()

    scored: list[TargetScore] = []
    for handle, rows in by_target.items():
        # pilot-level duration: sum of pilot-end duration_s entries.
        pilot_hours = sum(
            float(r.get("duration_s", 0) or 0) / 3600.0
            for r in rows if r.get("action") == "pilot-end"
        )
        # Weighted findings: non-pilot entries with explicit severity.
        wins = 0
        weight = 0.0
        last_probe = 0.0
        dead_bucket: dict[str, list[tuple[float, str]]] = {}
        for r in rows:
            ts = _parse_ts(str(r.get("ts", ""))) or 0.0
            last_probe = max(last_probe, ts)
            sev = str(r.get("severity", "")).lower()
            vc = str(r.get("vuln_class", "")).lower()
            if sev in ("medium", "high", "critical"):
                wins += 1
            weight += SEV_WEIGHT.get(sev, 0.0)
            if vc:
                dead_bucket.setdefault(vc, []).append((ts, sev))

        # Dead-class count — same rule as autopilot.dead_end_classes.
        dead_classes = sum(
            1 for vc, hits in dead_bucket.items()
            if len(hits) >= 3 and not any(s in ("medium", "high", "critical") for _, s in hits)
        )

        hours_denominator = max(pilot_hours, 0.25)  # don't divide by near-zero
        payout_rate = weight / hours_denominator
        freshness_h = max(0.0, (now - last_probe) / 3600.0) if last_probe else WINDOW_DAYS * 24.0

        # Score: payout_rate dominates, freshness nudges a stale target up,
        # dead-class count subtracts (not multiplies — a target with 1 dead
        # class is still worth hunting other classes on).
        # Weights chosen so a 2-finding/hour target beats a cold target by a
        # clear margin, but a cold target still outranks a hot-but-exhausted one.
        score = payout_rate * 10.0 + min(freshness_h / 24.0, 7.0) - dead_classes * 1.5

        reason_parts = []
        if payout_rate > 0:
            reason_parts.append(f"${payout_rate:.1f}/hr")
        if freshness_h > 48:
            reason_parts.append("cold")
        elif freshness_h < 2:
            reason_parts.append("hot")
        if dead_classes:
            reason_parts.append(f"{dead_classes}-dead-class")
        if wins == 0:
            reason_parts.append("no-wins")
        reason = ", ".join(reason_parts) or "weak signal"

        scored.append(TargetScore(
            handle=handle, score=score, payout_rate=payout_rate,
            freshness_h=freshness_h, dead_classes=dead_classes, wins=wins,
            reason=reason,
        ))
    scored.sort(key=lambda s: s.score, reverse=True)
    return scored


def _fallback_from_bbcli() -> list[TargetScore]:
    """Cold start — no journal entries yet. Ask bbcli for its list."""
    argv = _bbcli_argv()
    if not argv:
        return []
    for cmd in [argv + ["target", "recommend", "--limit", "10", "--brain-aware", "--json"],
                argv + ["target", "recommend", "--limit", "10"]]:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            continue
        # JSON path — one list of dicts with 'handle' or 'target' keys.
        try:
            data = json.loads(r.stdout)
            if isinstance(data, list):
                out = []
                for item in data[:10]:
                    if not isinstance(item, dict):
                        continue
                    h = item.get("handle") or item.get("target") or item.get("name")
                    if h:
                        out.append(TargetScore(
                            handle=str(h).lower(), score=0.0, payout_rate=0.0,
                            freshness_h=WINDOW_DAYS * 24.0, dead_classes=0, wins=0,
                            reason="cold start (bbcli rec)",
                        ))
                if out:
                    return out
        except json.JSONDecodeError:
            pass
        # Plain-text path — one handle per line, skip blanks and comments.
        lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
        if lines:
            return [TargetScore(
                handle=ln.split()[0].lower(), score=0.0, payout_rate=0.0,
                freshness_h=WINDOW_DAYS * 24.0, dead_classes=0, wins=0,
                reason="cold start (bbcli rec)",
            ) for ln in lines[:10]]
    return []
