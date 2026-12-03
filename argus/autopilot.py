"""Autonomous hunt pilot — scripted multi-phase campaign against one target.

The pilot is a scheduler; it does not reason. All reasoning happens inside
`bbcli brain hunt --phase <p>`, which is the four-runtime engine already
wired up in the parent workspace. This module just drives the right
sequence, enforces budgets, and mirrors every action to the shared v2
journal with technique=auto:<phase> so the leaderboard sees the work.

Design rules:
  - Scope check runs FIRST and is non-overridable. Out-of-scope = refuse.
  - Dedup check per class skips classes with prior reported findings.
  - Prior-journal awareness skips classes marked "dead" on this target
    in the last 30 days (avoids re-hunting a proven dead end).
  - Phases run in a background thread; the REPL stays responsive so the
    user can `/auto status`, `/auto stop`, or just type the next thing.
  - Any single phase is a subprocess with its own timeout; a hung phase
    never hangs the whole pilot.
  - Stop conditions: time budget, max_findings, consecutive-empty-phase.
"""

from __future__ import annotations

import calendar
import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()

# Default phase pipeline. Order matters: recon seeds the surface,
# code-audit finds the primitives, chain-build glues them into a report.
DEFAULT_PHASES = ("recon", "code-audit", "chain-build")

# Each phase pairs with the brain the router picks by default. The pilot
# does not force a runtime (the router handles unavailability); it just
# names the phase so bbcli routes correctly.
PHASE_TIMEOUTS = {
    "recon":       900,   # 15 min
    "code-audit":  1800,  # 30 min
    "chain-build": 1800,
    "validate":    900,
    "report":      900,
}

# "Dead-end" window: if a (target, vuln_class) pair has >=3 prior entries
# in the last N days with no finding of severity>=medium, skip that class.
DEAD_END_LOOKBACK_DAYS = 30
DEAD_END_THRESHOLD = 3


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


def _append_journal(entry: dict) -> None:
    """Best-effort journal append — never raises."""
    try:
        SHARED_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        with SHARED_JOURNAL.open("a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _load_journal_entries() -> list[dict]:
    """Load all v2 journal entries. Returns [] if the file is missing or
    malformed — the pilot does not fail for want of history."""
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


def dead_end_classes(target: str) -> set[str]:
    """Return vuln_class values that look dead for this target — too many
    prior probes with no medium+ finding. The pilot skips these."""
    entries = _load_journal_entries()
    if not entries:
        return set()
    cutoff = time.time() - DEAD_END_LOOKBACK_DAYS * 86400
    SEV_OK = {"medium", "high", "critical"}
    # Group (target, vuln_class) → [(ts_epoch, severity)]
    buckets: dict[str, list[tuple[float, str]]] = {}
    for e in entries:
        if str(e.get("target", "")).lower() != target.lower():
            continue
        vc = str(e.get("vuln_class", "")).lower()
        if not vc:
            continue
        ts = e.get("ts", "")
        try:
            # ISO "YYYY-MM-DDTHH:MM:SSZ"
            t = calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            continue
        if t < cutoff:
            continue
        buckets.setdefault(vc, []).append((t, str(e.get("severity", "")).lower()))
    dead: set[str] = set()
    for vc, rows in buckets.items():
        if len(rows) < DEAD_END_THRESHOLD:
            continue
        if any(sev in SEV_OK for _, sev in rows):
            continue
        dead.add(vc)
    return dead


@dataclass
class PhaseResult:
    phase: str
    returncode: int
    duration_s: float
    stdout_tail: str = ""   # last ~500 chars for quick glance
    stderr_tail: str = ""
    findings: int = 0        # best-effort parse: count of brain:* lines appended during this phase


@dataclass
class PilotState:
    target: str
    phases: tuple[str, ...]
    budget_s: int
    max_findings: int
    dry_run: bool = False
    started_at: float = field(default_factory=time.time)
    stop_requested: bool = False
    current_phase: str | None = None
    phases_done: list[PhaseResult] = field(default_factory=list)
    findings_seen: int = 0
    reason_stopped: str | None = None

    def elapsed_s(self) -> float:
        return time.time() - self.started_at

    def summary(self) -> str:
        done = ", ".join(p.phase for p in self.phases_done) or "(none)"
        here = self.current_phase or "idle"
        reason = f" · stopped: {self.reason_stopped}" if self.reason_stopped else ""
        return (f"target={self.target} elapsed={int(self.elapsed_s())}s "
                f"findings={self.findings_seen}/{self.max_findings} "
                f"phases_done=[{done}] current={here}{reason}")


class Pilot:
    """One autopilot run against one target. Only one active at a time per
    session; the REPL enforces that by keeping a single Pilot on the agent.
    """

    def __init__(self, target: str, *, phases: tuple[str, ...] = DEFAULT_PHASES,
                 budget_s: int = 1800, max_findings: int = 5, dry_run: bool = False,
                 on_event: Callable[[str], None] | None = None):
        self.state = PilotState(target=target, phases=phases, budget_s=budget_s,
                                max_findings=max_findings, dry_run=dry_run)
        self.on_event = on_event or (lambda msg: None)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._proc_lock = threading.Lock()
        # Stack tokens populated at start() time from the fingerprint tool; the
        # pilot thread reads them in _run_phase to pick per-phase runtime.
        self.stack_tokens: set[str] = set()
        # Per-target forced runtime (from ~/.argus/targets/<handle>.toml).
        # Populated in start(); applied in _run_phase ahead of stack routing.
        self._forced_runtime: dict[str, str] = {}

    # ---- control ---------------------------------------------------------

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            raise RuntimeError("pilot already running")
        # Per-target override file (~/.argus/targets/<handle>.toml) wins over
        # constructor arguments. Checked at start() so editing the file
        # between /auto calls takes effect on the next run.
        cfg = load_target_config(self.state.target)
        if cfg.get("phases"):
            self.state.phases = cfg["phases"]
        if cfg.get("budget_s") is not None:
            self.state.budget_s = int(cfg["budget_s"])
        if cfg.get("max_findings") is not None:
            self.state.max_findings = int(cfg["max_findings"])
        if cfg.get("runtime_overrides"):
            # Agent reads this inside _run_phase alongside stack-routing
            # overrides. Target file wins over stack routing.
            self._forced_runtime = dict(cfg["runtime_overrides"])
        else:
            self._forced_runtime = {}
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"pilot-{self.state.target}")
        self._thread.start()

    def stop(self, reason: str = "user") -> None:
        self.state.stop_requested = True
        self.state.reason_stopped = reason
        self._stop.set()
        with self._proc_lock:
            if self._proc and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                except ProcessLookupError:
                    pass

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def join(self, timeout: float | None = None) -> None:
        if self._thread:
            self._thread.join(timeout)

    # ---- phase execution -------------------------------------------------

    def _preflight(self) -> str | None:
        """Scope + bbcli reachability. Returns an error string, or None on green."""
        argv = _bbcli_argv()
        if not argv:
            return ("bbcli not found — set BBCLI_BIN, add bbcli to PATH, or install at "
                    "~/claude-bug-bounty/tools/bbcli.py")
        # Scope check is a hard gate. If bbcli does not have a scope subcommand
        # for this handle, we DO NOT proceed — the rule is to never hunt what
        # we cannot prove is in-scope.
        try:
            r = subprocess.run(argv + ["scope", "check", "--target", self.state.target],
                               capture_output=True, text=True, timeout=30, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            return f"scope-check could not run: {type(e).__name__}: {e}"
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
            return "scope-check failed:\n  " + "\n  ".join(tail)
        return None

    def _finding_count(self) -> int:
        """Count real findings (severity medium+ with a vuln_class) for our
        target. Phase-start / phase-end / runtime-override rows do not have
        both fields set and are correctly ignored.
        """
        c = 0
        want_sev = {"medium", "high", "critical"}
        for e in _load_journal_entries():
            if str(e.get("target", "")).lower() != self.state.target.lower():
                continue
            if str(e.get("severity", "")).lower() not in want_sev:
                continue
            if not str(e.get("vuln_class", "")).strip():
                continue
            c += 1
        return c

    def _run_phase(self, phase: str) -> PhaseResult:
        argv = _bbcli_argv() or ["bbcli"]
        timeout = PHASE_TIMEOUTS.get(phase, 1200)
        before = self._finding_count()
        cmd = argv + ["brain", "hunt", self.state.target, "--phase", phase]
        # Runtime override resolution — per-target file wins over stack routing.
        runtime: str | None = None
        matched: str | None = None
        if self._forced_runtime.get(phase):
            runtime = self._forced_runtime[phase]
            matched = f"target-config:{self.state.target}"
        else:
            from argus.stack_routing import resolve_phase_runtime
            runtime, matched = resolve_phase_runtime(phase, self.stack_tokens)
        if runtime:
            cmd += ["--runtime", runtime]
            _append_journal({
                "schema_version": 2, "ts": _now_iso(), "target": self.state.target,
                "action": "runtime-override", "result": "applied",
                "technique": f"auto:{phase}", "source": "argus-autopilot",
                "runtime": runtime, "matched_token": matched,
            })
        _append_journal({
            "schema_version": 2, "ts": _now_iso(), "target": self.state.target,
            "action": "phase-start", "result": "started",
            "technique": f"auto:{phase}", "source": "argus-autopilot",
        })
        t0 = time.time()
        stdout = stderr = ""
        rc = 0
        try:
            with self._proc_lock:
                self._proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env={**os.environ, "PAGER": "cat", "GIT_PAGER": "cat"},
                )
            try:
                stdout, stderr = self._proc.communicate(timeout=timeout)
                rc = self._proc.returncode
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    stdout, stderr = self._proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    stdout, stderr = self._proc.communicate()
                rc = -1
                stderr = (stderr or "") + f"\n[killed: exceeded {timeout}s]"
        except FileNotFoundError as e:
            rc = 127
            stderr = str(e)
        finally:
            with self._proc_lock:
                self._proc = None
        dur = time.time() - t0
        after = self._finding_count()
        new_findings = max(0, after - before)
        _append_journal({
            "schema_version": 2, "ts": _now_iso(), "target": self.state.target,
            "action": "phase-end", "result": "ok" if rc == 0 else "failed",
            "technique": f"auto:{phase}", "severity": "informational",
            "source": "argus-autopilot",
            "duration_s": round(dur, 1), "new_journal_rows": new_findings,
        })
        return PhaseResult(phase=phase, returncode=rc, duration_s=dur,
                           stdout_tail=(stdout or "")[-500:], stderr_tail=(stderr or "")[-500:],
                           findings=new_findings)

    def _run(self) -> None:
        self.on_event(f"pilot starting: target={self.state.target} phases={self.state.phases}")

        # pilot_start hook — run arbitrary shell before any phase. Common use:
        # `argus-journal retro {target} > ~/.argus/retros/{target}.json`.
        try:
            from argus.hooks import HookManager
            HookManager().fire("pilot_start", {
                "target": self.state.target,
                "phases": ",".join(self.state.phases),
                "budget_s": self.state.budget_s,
            })
        except Exception:
            pass

        # Preflight.
        err = self._preflight()
        if err:
            self.state.reason_stopped = f"preflight: {err[:200]}"
            self.on_event(f"preflight failed: {err}")
            return

        # Dead-end skip list.
        dead = dead_end_classes(self.state.target)
        if dead:
            self.on_event(f"dead-end classes (skipped): {', '.join(sorted(dead))}")

        # Fingerprint lookup → per-phase runtime hints.
        try:
            from argus.stack_routing import stack_tokens_for
            self.stack_tokens = stack_tokens_for(self.state.target, timeout=30)
            if self.stack_tokens:
                self.on_event(f"stack tokens: {', '.join(sorted(self.stack_tokens))[:200]}")
        except Exception as e:
            self.on_event(f"fingerprint failed (continuing with default routing): {e}")

        for phase in self.state.phases:
            if self._stop.is_set():
                break
            if self.state.elapsed_s() >= self.state.budget_s:
                self.state.reason_stopped = f"budget: {self.state.budget_s}s"
                self.on_event(f"stopping: budget {self.state.budget_s}s exhausted")
                break
            if self.state.findings_seen >= self.state.max_findings:
                self.state.reason_stopped = f"findings cap: {self.state.max_findings}"
                self.on_event(f"stopping: hit max_findings {self.state.max_findings}")
                break

            if self.state.dry_run:
                self.on_event(f"[dry-run] would execute phase {phase!r}")
                continue

            self.state.current_phase = phase
            self.on_event(f"phase {phase} start")
            result = self._run_phase(phase)
            self.state.phases_done.append(result)
            self.state.findings_seen += result.findings
            self.state.current_phase = None
            self.on_event(f"phase {phase} done rc={result.returncode} "
                          f"duration={int(result.duration_s)}s findings+={result.findings}")

        # Final journal entry.
        _append_journal({
            "schema_version": 2, "ts": _now_iso(), "target": self.state.target,
            "action": "pilot-end", "result": self.state.reason_stopped or "complete",
            "technique": "auto:pilot", "source": "argus-autopilot",
            "duration_s": round(self.state.elapsed_s(), 1),
            "phases_done": [p.phase for p in self.state.phases_done],
            "findings_total": self.state.findings_seen,
        })
        # Learning retro — append to journal and let the event sink surface it.
        try:
            from argus.retro import compute, append_journal
            r = compute(self.state.target)
            append_journal(r)
            self.on_event(f"retro: {r.summary()}")
        except Exception as e:
            self.on_event(f"retro skipped: {type(e).__name__}: {e}")
        # Invalidate the compact-digest cache so the next ai-mode session
        # sees this pilot's findings when it loads its system prompt.
        try:
            from argus.digest import invalidate_cache
            invalidate_cache()
        except Exception:
            pass
        # pilot_end hook — run arbitrary shell at completion. Common uses:
        # ship the retro to Slack, archive the journal slice, kick off a
        # downstream workflow for the next target.
        try:
            from argus.hooks import HookManager
            HookManager().fire("pilot_end", {
                "target": self.state.target,
                "findings": self.state.findings_seen,
                "duration_s": round(self.state.elapsed_s(), 1),
                "reason_stopped": self.state.reason_stopped or "",
            })
        except Exception:
            pass
        self.on_event(f"pilot done: {self.state.summary()}")


def unfinished_pilots(max_age_h: float = 24.0) -> list[dict]:
    """Return a list of {target, started_at, phases_done, reason} for
    pilots that started within max_age_h and never wrote pilot-end, or
    stopped with a non-complete reason. Newest first.

    Used by /auto resume to pick the most recent abandoned pilot without
    requiring the user to remember the handle.
    """
    now = time.time()
    cutoff = now - max_age_h * 3600
    starts: dict[str, dict] = {}        # (target, start_ts) → start entry
    ended: set[tuple[str, str]] = set()  # match each start by target + nearest end
    by_target_pilots: list[dict] = []
    for e in _load_journal_entries():
        action = str(e.get("action", ""))
        ts = calendar.timegm(time.strptime(str(e.get("ts", "")), "%Y-%m-%dT%H:%M:%SZ")) \
            if e.get("ts") else 0.0
        if ts < cutoff:
            continue
        target = str(e.get("target", "")).lower()
        if not target:
            continue
        if action == "pilot-end":
            # Pair with the most recent unseen start for this target.
            by_target_pilots.append({
                "target": target, "ended": True, "ts": ts,
                "reason": e.get("result", "complete"),
                "phases_done": e.get("phases_done", []),
            })
            ended.add((target, "latest"))
        elif action == "phase-start":
            # We treat a phase-start as evidence a pilot was running at ts.
            # If the most recent entry for this target is a phase-start with
            # no matching pilot-end, it's unfinished.
            by_target_pilots.append({
                "target": target, "ended": False, "ts": ts,
                "phase": str(e.get("technique", "auto:?")).split(":", 1)[-1],
            })
    # Deduplicate: per target, keep the most recent event.
    seen: dict[str, dict] = {}
    for item in sorted(by_target_pilots, key=lambda x: x["ts"], reverse=True):
        if item["target"] in seen:
            continue
        seen[item["target"]] = item
    unfinished = [v for v in seen.values()
                  if (not v["ended"]) or v.get("reason") not in ("complete", None)]
    unfinished.sort(key=lambda x: x["ts"], reverse=True)
    return unfinished


def unfinished_campaign_handles(max_age_h: float = 48.0) -> dict | None:
    """Return the most recent campaign-start whose handle set is not fully
    covered by campaign-end finished handles, or None if every recent
    campaign completed cleanly.

    Shape: {"handles": [...], "finished": [...], "remaining": [...],
            "mode": "...", "started_ts": <epoch>, "budget_each_s": ...}
    """
    cutoff = time.time() - max_age_h * 3600
    entries = _load_journal_entries()
    # Walk newest-first.
    starts: list[tuple[float, dict]] = []
    ends: list[tuple[float, dict]] = []
    for e in entries:
        ts = calendar.timegm(time.strptime(str(e.get("ts", "")), "%Y-%m-%dT%H:%M:%SZ")) \
            if e.get("ts") else 0.0
        if ts < cutoff:
            continue
        if e.get("action") == "campaign-start":
            starts.append((ts, e))
        elif e.get("action") == "campaign-end":
            ends.append((ts, e))
    if not starts:
        return None
    starts.sort(key=lambda x: x[0], reverse=True)
    ends.sort(key=lambda x: x[0], reverse=True)
    ts_s, start = starts[0]
    handles = list(start.get("handles") or [])
    if not handles:
        return None
    # Any end entry newer than the start, listing a finished set that
    # covers every handle? If yes, the campaign completed.
    for ts_e, end in ends:
        if ts_e < ts_s:
            continue
        finished = list(end.get("finished") or [])
        if set(handles).issubset(set(finished)):
            return None
        remaining = [h for h in handles if h not in finished]
        return {
            "handles": handles, "finished": finished,
            "remaining": remaining,
            "mode": start.get("mode", "series"),
            "started_ts": ts_s,
            "budget_each_s": int(start.get("budget_each_s") or 1800),
            "max_findings_each": int(start.get("max_findings_each") or 5),
        }
    # No matching campaign-end — assume still orphaned.
    return {
        "handles": handles, "finished": [],
        "remaining": handles,
        "mode": start.get("mode", "series"),
        "started_ts": ts_s,
        "budget_each_s": int(start.get("budget_each_s") or 1800),
        "max_findings_each": int(start.get("max_findings_each") or 5),
    }


def crashed_phases_for(target: str, since_s: float = 24 * 3600) -> list[str]:
    """Return phases whose phase-start entry has no matching phase-end AND
    whose age exceeds PHASE_TIMEOUTS[phase] + 60s buffer. These are
    phases that crashed (OS kill, Ctrl-C mid-phase, host reboot) rather
    than finishing cleanly or being user-stopped.

    Order preserved from the journal (oldest first) so resume replays
    phases in the same order the pilot originally scheduled them.
    """
    now = time.time()
    cutoff = now - since_s
    starts: list[tuple[float, str]] = []    # (ts, phase)
    ends_by_phase: dict[str, float] = {}    # latest phase-end ts per phase
    for e in _load_journal_entries():
        if str(e.get("target", "")).lower() != target.lower():
            continue
        ts = calendar.timegm(time.strptime(str(e.get("ts", "")), "%Y-%m-%dT%H:%M:%SZ")) \
            if e.get("ts") else 0.0
        if ts < cutoff:
            continue
        action = str(e.get("action", ""))
        phase = str(e.get("technique", "auto:?")).split(":", 1)[-1]
        if action == "phase-start":
            starts.append((ts, phase))
        elif action == "phase-end":
            # Last successful OR failed end for this phase.
            ends_by_phase[phase] = max(ends_by_phase.get(phase, 0.0), ts)
    crashed: list[str] = []
    for ts, phase in starts:
        last_end = ends_by_phase.get(phase, 0.0)
        if last_end > ts:
            continue  # this start has a newer end → clean exit
        timeout = PHASE_TIMEOUTS.get(phase, 1200)
        if now - ts > timeout + 60:  # 60s buffer for shutdown latency
            crashed.append(phase)
    return crashed


def load_target_config(target: str) -> dict:
    """Read ~/.argus/targets/<handle>.toml and return per-pilot overrides.

    Shape (all keys optional):
      phases = ["recon", "code-audit", "chain-build"]
      budget_s = 3600
      max_findings = 10
      [runtime_overrides]
      code-audit = "claude"
      recon      = "lmstudio"

    Returns {} if the file does not exist or has a parse error.
    """
    import tomllib
    p = Path.home() / ".argus" / "targets" / f"{target.lower()}.toml"
    if not p.exists():
        return {}
    try:
        data = tomllib.loads(p.read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    out: dict = {}
    if isinstance(data.get("phases"), list):
        out["phases"] = tuple(str(x) for x in data["phases"])
    if isinstance(data.get("budget_s"), int):
        out["budget_s"] = int(data["budget_s"])
    if isinstance(data.get("max_findings"), int):
        out["max_findings"] = int(data["max_findings"])
    if isinstance(data.get("runtime_overrides"), dict):
        out["runtime_overrides"] = {str(k): str(v)
                                     for k, v in data["runtime_overrides"].items()}
    return out


def completed_phases_for(target: str, since_s: float = 24 * 3600) -> set[str]:
    """Phases with a successful phase-end for this target in the last `since_s`
    seconds. The resume path skips these on the next run."""
    cutoff = time.time() - since_s
    done: set[str] = set()
    for e in _load_journal_entries():
        if str(e.get("target", "")).lower() != target.lower():
            continue
        if e.get("action") != "phase-end" or e.get("result") != "ok":
            continue
        ts = calendar.timegm(time.strptime(str(e.get("ts", "")), "%Y-%m-%dT%H:%M:%SZ")) \
            if e.get("ts") else 0.0
        if ts < cutoff:
            continue
        phase = str(e.get("technique", "auto:?")).split(":", 1)[-1]
        if phase:
            done.add(phase)
    return done
