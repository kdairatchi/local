"""Journal garbage collection.

The shared v2 journal at ~/.claude-bug-bounty/hunt_journal.jsonl grows
monotonically — every probe, every retro, every phase-start/end, every
override lands there. The picker + digest + retro all scan it end-to-end
on every call, so after a few months of hunting the computation cost
becomes noticeable and the "last 30 days" windows start pulling junk.

GC rules (strict defaults; opt-in to relax):
  - Drop entries older than `before_days` (default 90).
  - **Never** drop a medium+ severity finding, no matter how old. Those
    are historical wins that still matter for the picker's dead-class
    computation on long-dormant targets.
  - Keep at least the last N entries per target (default 20), so even a
    very old target with sparse recent activity keeps some context.
  - Dry-run shows exactly what would be dropped/kept.
  - A `.bak` file beside the journal is always written before truncation.

Nothing here touches the pilot's or the agent's in-memory state — the
pilot re-reads the journal on every scan.
"""

from __future__ import annotations

import calendar
import json
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

# Reuse the picker's sanity regex so gc and the live filter agree on
# what "garbage" means. Keeping the authority in one place.
from argus.target_picker import _is_sane_handle


SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()

KEEP_SEVERITIES = {"medium", "high", "critical"}


@dataclass
class GCResult:
    scanned: int
    kept: int
    dropped: int
    reason_counts: dict[str, int]  # bucket → count dropped
    backup_path: Path | None
    dry_run: bool

    def summary(self) -> str:
        pcts = ", ".join(f"{k}:{v}" for k, v in self.reason_counts.items()) or "—"
        tag = "[dry-run] " if self.dry_run else ""
        return (f"{tag}scanned={self.scanned} kept={self.kept} dropped={self.dropped} "
                f"({pcts})")


def _parse_ts(iso: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


@dataclass
class CheckIssue:
    line_no: int
    kind: str      # "malformed-json" | "schema-mismatch" | "missing-ts"
                   # | "future-ts" | "prehistoric-ts"
    detail: str


@dataclass
class CheckResult:
    scanned: int
    issues: list[CheckIssue]

    @property
    def clean(self) -> bool:
        return not self.issues

    def summary(self) -> str:
        if self.clean:
            return f"scanned={self.scanned} · clean"
        counts: dict[str, int] = {}
        for i in self.issues:
            counts[i.kind] = counts.get(i.kind, 0) + 1
        bits = ", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))
        return f"scanned={self.scanned} · issues={len(self.issues)} ({bits})"


def check(journal_path: Path | None = None,
          future_tolerance_s: int = 60) -> CheckResult:
    """Non-destructive scan for malformed rows, missing/impossible timestamps,
    and schema-version mismatches. Does not rewrite anything.

    future_tolerance_s: a timestamp that far in the future is still ok (clock
    skew between host + a remote worker is normal). Beyond that, flag it.
    """
    jpath = journal_path or SHARED_JOURNAL
    if not jpath.exists():
        return CheckResult(scanned=0, issues=[])
    now = time.time()
    issues: list[CheckIssue] = []
    scanned = 0
    with jpath.open() as f:
        for line_no, raw in enumerate(f, start=1):
            raw = raw.rstrip("\n")
            if not raw.strip():
                continue
            scanned += 1
            try:
                e = json.loads(raw)
            except json.JSONDecodeError as err:
                issues.append(CheckIssue(line_no=line_no, kind="malformed-json",
                                          detail=f"{err.msg} at pos {err.pos}"))
                continue
            if not isinstance(e, dict):
                issues.append(CheckIssue(line_no=line_no, kind="malformed-json",
                                          detail="top-level is not an object"))
                continue
            sv = e.get("schema_version")
            if sv != 2:
                issues.append(CheckIssue(line_no=line_no, kind="schema-mismatch",
                                          detail=f"schema_version={sv!r}"))
            ts_raw = e.get("ts")
            if not ts_raw:
                issues.append(CheckIssue(line_no=line_no, kind="missing-ts",
                                          detail="ts missing or empty"))
                continue
            ts = _parse_ts(str(ts_raw))
            if ts is None:
                issues.append(CheckIssue(line_no=line_no, kind="missing-ts",
                                          detail=f"ts={ts_raw!r} not parseable"))
                continue
            if ts - now > future_tolerance_s:
                issues.append(CheckIssue(line_no=line_no, kind="future-ts",
                                          detail=f"ts={ts_raw!r} is "
                                                 f"{int(ts - now)}s in the future"))
            elif ts < 946684800:  # 2000-01-01 UTC — any journal entry before
                                   # that is clock-dead-battery territory.
                issues.append(CheckIssue(line_no=line_no, kind="prehistoric-ts",
                                          detail=f"ts={ts_raw!r} is before 2000"))
    return CheckResult(scanned=scanned, issues=issues)


def run(
    *,
    before_days: int = 90,
    keep_per_target: int = 20,
    dry_run: bool = False,
    drop_garbage_handles: bool = True,
    journal_path: Path | None = None,
) -> GCResult:
    """Scan and rewrite the journal. Returns what happened.

    before_days: drop entries older than this (unless kept by rule below)
    keep_per_target: always retain at least the last N entries per target,
                     counted after medium+ wins are already preserved
    drop_garbage_handles: drop entries whose `target` field is not a
                     sane handle (e.g. JSON blobs or query strings written
                     by an upstream tool). These rows poll /pick and
                     /digest with lines like `'{"query":"..."}'`. On by
                     default; disable only if you want to preserve
                     corrupt rows for forensic review.
    """
    jpath = journal_path or SHARED_JOURNAL
    if not jpath.exists():
        return GCResult(scanned=0, kept=0, dropped=0,
                        reason_counts={}, backup_path=None, dry_run=dry_run)

    cutoff = time.time() - before_days * 86400
    scanned = 0
    entries: list[tuple[float | None, dict, str]] = []  # (ts, entry, raw_line)
    with jpath.open() as f:
        for raw in f:
            raw = raw.rstrip("\n")
            if not raw.strip():
                continue
            scanned += 1
            try:
                e = json.loads(raw)
            except json.JSONDecodeError:
                # Keep malformed lines — we don't know enough to drop them,
                # and JSONL readers downstream skip them silently.
                entries.append((None, {}, raw))
                continue
            ts = _parse_ts(str(e.get("ts", "")))
            entries.append((ts, e, raw))

    # First pass: mark entries kept by hard rules (medium+ wins; malformed).
    kept_idx: set[int] = set()
    reason_counts: dict[str, int] = {}
    # Rows the garbage-handle filter says to drop, tracked separately so
    # the later per-target "keep tail" pass can't rescue them.
    garbage_idx: set[int] = set()

    def mark(i: int) -> None:
        kept_idx.add(i)

    for i, (ts, e, raw) in enumerate(entries):
        if not e:  # malformed JSON
            mark(i); continue
        # Garbage-handle filter runs first — a row whose target is a JSON
        # blob or query string is corrupt data. We don't try to recover
        # it, no matter what severity it claims (we don't know which
        # target the "finding" was actually on).
        if drop_garbage_handles:
            tgt = str(e.get("target", "")).strip().lower()
            # Allow "local" + empty: the pilot-less /finding default is
            # legit, not a garbage handle. target_picker filters it
            # elsewhere by name.
            if tgt and tgt != "local" and not _is_sane_handle(tgt):
                garbage_idx.add(i)
                continue
        sev = str(e.get("severity", "")).lower()
        vc = str(e.get("vuln_class", "")).strip()
        if sev in KEEP_SEVERITIES and vc:
            mark(i); continue
        if ts is None:
            mark(i); continue
        if ts >= cutoff:
            mark(i); continue

    # Second pass: keep the last `keep_per_target` entries per target among
    # those not already kept. Walk from newest to oldest. Garbage rows
    # are never rescued here — their target field is meaningless.
    by_target: dict[str, list[int]] = {}
    for i, (ts, e, _raw) in enumerate(entries):
        if not e or i in garbage_idx:
            continue
        tgt = str(e.get("target", "")).lower() or "__global__"
        by_target.setdefault(tgt, []).append(i)
    for tgt, idxs in by_target.items():
        # sorted by file order ~ time order; take tail per-target
        tail = idxs[-keep_per_target:]
        for i in tail:
            mark(i)

    # Compute what was dropped.
    output_lines: list[str] = []
    dropped = 0
    for i, (ts, e, raw) in enumerate(entries):
        if i in kept_idx:
            output_lines.append(raw)
        else:
            dropped += 1
            # Classify why it was dropped for the summary.
            if i in garbage_idx:
                reason_counts["garbage-handle"] = \
                    reason_counts.get("garbage-handle", 0) + 1
            elif ts is not None:
                age_days = (time.time() - ts) / 86400
                if age_days >= before_days:
                    reason_counts["aged-out"] = reason_counts.get("aged-out", 0) + 1
                else:
                    reason_counts["other"] = reason_counts.get("other", 0) + 1
            else:
                reason_counts["other"] = reason_counts.get("other", 0) + 1

    backup = None
    if not dry_run and dropped > 0:
        backup = jpath.with_suffix(jpath.suffix + f".bak.{int(time.time())}")
        try:
            shutil.copy2(jpath, backup)
        except OSError as e:
            # If backup fails, do NOT proceed with destructive truncation.
            raise RuntimeError(f"backup to {backup} failed: {e}")
        tmp = jpath.with_suffix(jpath.suffix + ".new")
        try:
            tmp.write_text("\n".join(output_lines) + ("\n" if output_lines else ""))
            tmp.replace(jpath)
        except OSError as e:
            # Clean up partial write; original is still there.
            try:
                tmp.unlink()
            except OSError:
                pass
            raise RuntimeError(f"rewrite failed: {e}")

    return GCResult(
        scanned=scanned, kept=len(kept_idx), dropped=dropped,
        reason_counts=reason_counts,
        backup_path=backup, dry_run=dry_run,
    )
