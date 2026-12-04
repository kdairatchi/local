"""Argus workflow runner — a tiny DSL for reproducible hunt pipelines.

Motivation:
  /auto flag combos get long and don't live anywhere durable. A workflow
  file is one phase per line, checked into whatever the user wants, and
  rerunnable. Example:

      # morning.wf  — run every weekday at 8am via CronLord
      rscan mapbox.com --ports 80,443
      brain hunt mapbox --phase code-audit --runtime claude
      retro mapbox
      report mapbox --out /tmp/mapbox-$DATE.md

  Variables: $DATE expands to YYYY-MM-DD; $EPOCH to unix time.
  Comments: lines starting with # are ignored; blank lines too.
  Continuation: trailing \\ joins to the next line (rare but handy).

Steps map to one of four kinds:
  bbcli <subcommand> <args...>       run bbcli (same as bbcli-mode input)
  rscan <args...>                    direct rscan via argus.tools.rscan resolver
  retro <handle>                     compute + print retro summary
  report <handle> [--out path]       stdout + optional file write

Exit behavior:
  - stop-on-error by default; pass --continue-on-error to keep going.
  - each step's exit code is journal-logged as technique=workflow:<kind>
    so retros can see the workflow's attempts the same way they see
    pilot attempts.
"""

from __future__ import annotations

import datetime
import json
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


SHARED_JOURNAL = Path.home() / ".claude-bug-bounty" / "hunt_journal.jsonl"

# Where user workflows live + starter pack shipped with the wheel.
WORKFLOWS_DIR = Path.home() / ".argus" / "workflows"
STARTERS_DIR = Path(__file__).parent / "workflows_starter"


def install_starters(target: Path | None = None) -> int:
    """Copy every .wf in STARTERS_DIR into `target` (default
    WORKFLOWS_DIR), skipping files that already exist. Returns the
    number copied. Safe to run repeatedly — never overwrites edits.

    Also writes a one-page README.md that explains `$1` positional
    expansion (first positional arg to /workflow) so an operator
    doesn't have to reverse-engineer it from the templates."""
    target = target or WORKFLOWS_DIR
    target.mkdir(parents=True, exist_ok=True)
    copied = 0
    if not STARTERS_DIR.exists():
        return 0
    for src in STARTERS_DIR.glob("*.wf"):
        dst = target / src.name
        if dst.exists():
            continue
        try:
            dst.write_text(src.read_text())
            copied += 1
        except OSError:
            continue
    # README (install once; leave it alone afterwards).
    readme = target / "README.md"
    if not readme.exists():
        readme.write_text(
            "# ~/.argus/workflows\n\n"
            "Each `.wf` file is one step per line — bbcli / rscan / retro /\n"
            "report — with shell-style expansion:\n\n"
            "- `$1` …`$N` — positional args passed after the workflow path.\n"
            "- `$DATE` — today in YYYY-MM-DD.\n"
            "- `$EPOCH` — unix time.\n\n"
            "Run one:\n\n"
            "    /workflow ~/.argus/workflows/morning.wf mapbox.com\n\n"
            "That expands `$1` to `mapbox.com` throughout the file. Stock\n"
            "starters all take one handle as `$1`.\n"
        )
        copied += 1
    return copied


@dataclass
class Step:
    line_no: int
    raw: str
    kind: str        # 'bbcli' | 'rscan' | 'retro' | 'report'
    args: list[str]


@dataclass
class StepResult:
    step: Step
    exit_code: int
    duration_s: float
    output_tail: str = ""


@dataclass
class WorkflowResult:
    path: Path
    steps_run: list[StepResult] = field(default_factory=list)
    stopped_on_error: bool = False

    def summary(self) -> str:
        ok = sum(1 for s in self.steps_run if s.exit_code == 0)
        bad = len(self.steps_run) - ok
        tag = " · stopped on error" if self.stopped_on_error else ""
        return f"steps={len(self.steps_run)} ok={ok} fail={bad}{tag}"


def _expand(raw: str, vars_: dict[str, str]) -> str:
    out = raw
    for k, v in vars_.items():
        out = out.replace(f"${k}", v)
    return out


def parse(path: Path, vars_: dict[str, str] | None = None) -> list[Step]:
    """Parse a workflow file into a list of Steps. Raises SyntaxError for
    an unknown kind so the runner can refuse upfront."""
    vars_ = dict(vars_ or {})
    vars_.setdefault("DATE", datetime.date.today().isoformat())
    vars_.setdefault("EPOCH", str(int(time.time())))
    steps: list[Step] = []
    # Join continuation lines first.
    raw = path.read_text().splitlines()
    joined: list[tuple[int, str]] = []
    buf: list[str] = []
    start: int | None = None
    for i, line in enumerate(raw, start=1):
        line = line.rstrip()
        if not buf:
            start = i
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        joined.append((start or i, "".join(buf)))
        buf = []
        start = None
    if buf:
        joined.append((start or len(raw), "".join(buf)))

    for line_no, line in joined:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = _expand(line, vars_)
        tokens = shlex.split(line)
        if not tokens:
            continue
        kind, rest = tokens[0], tokens[1:]
        if kind not in ("bbcli", "rscan", "retro", "report"):
            raise SyntaxError(
                f"{path}:{line_no}: unknown step kind {kind!r} "
                f"(expected bbcli|rscan|retro|report)"
            )
        steps.append(Step(line_no=line_no, raw=line, kind=kind, args=rest))
    return steps


def _append_journal(entry: dict) -> None:
    try:
        SHARED_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        with SHARED_JOURNAL.open("a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass  # journal write is best-effort; a workflow step must not fail
               # just because the journal is unavailable.


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _run_bbcli(step: Step) -> tuple[int, str]:
    """Reuses the same resolver as the bbcli tool."""
    from argus.tools.bbcli import _bbcli_argv
    argv = _bbcli_argv()
    if argv is None:
        return 2, "bbcli not found"
    argv = argv + step.args
    p = subprocess.run(argv, capture_output=True, text=True, check=False,
                       timeout=1800)
    out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    return p.returncode, out[-4096:]


def _run_rscan(step: Step) -> tuple[int, str]:
    from argus.tools.rscan import _resolve_argv as _rscan_argv
    try:
        argv = _rscan_argv()
    except Exception as e:
        return 2, f"rscan not found: {e}"
    argv = argv + step.args
    p = subprocess.run(argv, capture_output=True, text=True, check=False,
                       timeout=600)
    out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
    return p.returncode, out[-4096:]


def _run_retro(step: Step) -> tuple[int, str]:
    if not step.args:
        return 2, "retro: handle required"
    from argus.retro import compute
    r = compute(step.args[0])
    return 0, r.summary()


def _run_report(step: Step) -> tuple[int, str]:
    if not step.args:
        return 2, "report: handle required"
    handle = step.args[0]
    out_path: Path | None = None
    i = 1
    while i < len(step.args):
        if step.args[i] == "--out" and i + 1 < len(step.args):
            out_path = Path(step.args[i + 1]).expanduser()
            i += 2
            continue
        i += 1
    # Delegate the actual report text to bbcli brain hunt --phase report.
    from argus.tools.bbcli import _bbcli_argv
    argv = _bbcli_argv()
    if argv is None:
        return 2, "bbcli not found"
    argv = argv + ["brain", "hunt", handle, "--phase", "report"]
    p = subprocess.run(argv, capture_output=True, text=True, check=False,
                       timeout=600)
    body = p.stdout or ""
    # Append retro methodology (same shape _format_retro_section writes).
    try:
        from argus.retro import compute
        r = compute(handle)
        body = body.rstrip() + "\n\n## Hunt methodology\n\n" + r.summary() + "\n"
    except Exception:
        pass
    if out_path:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(body)
            return p.returncode, f"wrote {out_path} ({len(body):,} bytes)"
        except OSError as e:
            return 2, f"could not write {out_path}: {e}"
    return p.returncode, body[-2048:]


RUNNERS = {
    "bbcli": _run_bbcli,
    "rscan": _run_rscan,
    "retro": _run_retro,
    "report": _run_report,
}


def run(path: Path, continue_on_error: bool = False,
        on_event=None) -> WorkflowResult:
    """Execute a workflow file. `on_event(msg)` optional progress hook."""
    _emit = on_event or (lambda msg: None)
    steps = parse(path)
    result = WorkflowResult(path=path)
    for step in steps:
        _emit(f"step {step.line_no} [{step.kind}] {' '.join(step.args)[:60]}")
        started = time.time()
        try:
            exit_code, out_tail = RUNNERS[step.kind](step)
        except subprocess.TimeoutExpired:
            exit_code, out_tail = 124, "timed out"
        except Exception as e:
            exit_code, out_tail = 1, f"{type(e).__name__}: {e}"
        duration = time.time() - started
        result.steps_run.append(StepResult(step=step, exit_code=exit_code,
                                            duration_s=duration,
                                            output_tail=out_tail))
        _append_journal({
            "schema_version": 2, "ts": _now_iso(),
            "target": _target_hint(step),
            "action": "workflow-step", "technique": f"workflow:{step.kind}",
            "result": "ok" if exit_code == 0 else "fail",
            "exit_code": exit_code, "duration_s": round(duration, 2),
            "source": "argus-workflow", "workflow_path": str(path),
        })
        _emit(f"  exit={exit_code} dur={duration:.1f}s")
        if exit_code != 0 and not continue_on_error:
            result.stopped_on_error = True
            break
    return result


def _target_hint(step: Step) -> str:
    """Best-effort: the first positional arg of a step is usually the handle."""
    if step.kind in ("retro", "report") and step.args:
        return step.args[0]
    if step.kind == "bbcli" and len(step.args) >= 2 and step.args[0] == "hunt":
        return step.args[1]
    if step.kind == "bbcli" and len(step.args) >= 3 and step.args[0] == "brain":
        return step.args[2] if len(step.args) >= 3 else ""
    if step.kind == "rscan" and step.args:
        # strip leading flags to find the first positional
        for a in step.args:
            if not a.startswith("-"):
                return a
    return ""
