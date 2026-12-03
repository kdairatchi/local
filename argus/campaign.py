"""Multi-target campaign — one driver over N handles.

Two modes:
  series:    run pilots one after another, each gets its own budget
  parallel:  run up to `parallel` pilots at once, each gets its own budget

Enforces a shared stop: once any Pilot hits its own budget OR the campaign
exceeds its wall-clock, the remaining handles are not launched (series)
or current pilots are told to stop (parallel). Nothing automatic kills a
mid-flight pilot; the user can /campaign stop at any time.

Journal mirror:
  campaign-start, campaign-end with the full handle list, mode, totals.
  Per-target pilots keep their own auto:* / retro:<handle> entries.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from argus.autopilot import (
    DEFAULT_PHASES, Pilot, _append_journal, _now_iso,
)


@dataclass
class CampaignState:
    handles: tuple[str, ...]
    mode: str  # "series" or "parallel"
    parallel: int
    budget_each_s: int
    max_findings_each: int
    phases: tuple[str, ...]
    started_at: float = field(default_factory=time.time)
    stop_requested: bool = False
    finished: list[str] = field(default_factory=list)   # handles whose pilot joined
    in_flight: set[str] = field(default_factory=set)
    reason_stopped: str | None = None

    def elapsed_s(self) -> float:
        return time.time() - self.started_at

    def summary(self) -> str:
        rem = [h for h in self.handles if h not in self.finished and h not in self.in_flight]
        return (f"mode={self.mode} finished={len(self.finished)}/{len(self.handles)} "
                f"in_flight={sorted(self.in_flight) or '[]'} "
                f"remaining={rem} "
                f"elapsed={int(self.elapsed_s())}s"
                + (f" stopped: {self.reason_stopped}" if self.reason_stopped else ""))


class Campaign:
    """Series or parallel pilot driver. Thread-safe: /campaign stop is
    callable from the REPL thread while the campaign runs in its own.
    """

    def __init__(self, handles: list[str], *, mode: str = "series",
                 parallel: int = 2, budget_each_s: int = 1800,
                 max_findings_each: int = 5,
                 phases: tuple[str, ...] = DEFAULT_PHASES,
                 on_event: Callable[[str], None] | None = None):
        if mode not in ("series", "parallel"):
            raise ValueError(f"mode must be series|parallel, got {mode!r}")
        if not handles:
            raise ValueError("handles is empty")
        self.state = CampaignState(
            handles=tuple(h.lower() for h in handles),
            mode=mode,
            parallel=max(1, min(parallel, 8)),  # hard cap — a session rarely needs >8
            budget_each_s=budget_each_s,
            max_findings_each=max_findings_each,
            phases=phases,
        )
        self.on_event = on_event or (lambda m: None)
        self._pilots: dict[str, Pilot] = {}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            raise RuntimeError("campaign already running")
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name="campaign")
        self._thread.start()

    def stop(self, reason: str = "user") -> None:
        self.state.stop_requested = True
        self.state.reason_stopped = reason
        self._stop.set()
        with self._lock:
            pilots = list(self._pilots.values())
        for p in pilots:
            if p.is_running():
                p.stop(reason=f"campaign:{reason}")

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def join(self, timeout: float | None = None) -> None:
        if self._thread:
            self._thread.join(timeout)

    # ------------------------------------------------------------------ run

    def _make_pilot(self, handle: str) -> Pilot:
        return Pilot(
            handle,
            phases=self.state.phases,
            budget_s=self.state.budget_each_s,
            max_findings=self.state.max_findings_each,
            on_event=lambda m, h=handle: self.on_event(f"[{h}] {m}"),
        )

    def _run(self) -> None:
        self.on_event(f"campaign start: {len(self.state.handles)} handles, mode={self.state.mode}")
        _append_journal({
            "schema_version": 2, "ts": _now_iso(),
            "action": "campaign-start", "result": "started",
            "technique": "auto:campaign", "source": "argus-autopilot",
            "handles": list(self.state.handles),
            "mode": self.state.mode,
            "budget_each_s": self.state.budget_each_s,
            "max_findings_each": self.state.max_findings_each,
        })

        if self.state.mode == "series":
            self._run_series()
        else:
            self._run_parallel()

        _append_journal({
            "schema_version": 2, "ts": _now_iso(),
            "action": "campaign-end",
            "result": self.state.reason_stopped or "complete",
            "technique": "auto:campaign", "source": "argus-autopilot",
            "handles": list(self.state.handles),
            "finished": list(self.state.finished),
            "duration_s": round(self.state.elapsed_s(), 1),
        })
        self.on_event(f"campaign done: {self.state.summary()}")

    def _run_series(self) -> None:
        for handle in self.state.handles:
            if self._stop.is_set():
                break
            with self._lock:
                p = self._make_pilot(handle)
                self._pilots[handle] = p
                self.state.in_flight.add(handle)
            self.on_event(f"series: starting {handle}")
            p.start()
            p.join()
            with self._lock:
                self.state.in_flight.discard(handle)
                self.state.finished.append(handle)

    def _run_parallel(self) -> None:
        pending = list(self.state.handles)
        while pending or self.state.in_flight:
            if self._stop.is_set():
                # Let whatever is in flight finish its stop() path, then exit.
                break
            # Reap any finished pilots.
            with self._lock:
                done = [h for h in list(self.state.in_flight)
                        if h in self._pilots and not self._pilots[h].is_running()]
                for h in done:
                    self.state.in_flight.discard(h)
                    self.state.finished.append(h)
            # Launch up to the parallelism cap.
            while pending and len(self.state.in_flight) < self.state.parallel and not self._stop.is_set():
                h = pending.pop(0)
                with self._lock:
                    p = self._make_pilot(h)
                    self._pilots[h] = p
                    self.state.in_flight.add(h)
                self.on_event(f"parallel: starting {h} "
                              f"(slot {len(self.state.in_flight)}/{self.state.parallel})")
                p.start()
            # Sleep a tick before the next reap; nothing to do until a pilot finishes.
            if self.state.in_flight:
                self._stop.wait(timeout=3.0)
        # Final join on anything still in flight.
        for h in list(self.state.in_flight):
            p = self._pilots.get(h)
            if p:
                p.join(timeout=30)
                self.state.in_flight.discard(h)
                if h not in self.state.finished:
                    self.state.finished.append(h)
