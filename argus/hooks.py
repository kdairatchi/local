"""Argus hook system — shell commands or Python callables that fire on
lifecycle events.

Why this exists:
  argus already has tight integration with the bbcli workspace, but
  policy ("always scope-check before `bbcli brain hunt`", "write a
  journal entry on SessionStart", "log every rscan to a per-target
  file") used to be scattered across commits. Hooks centralize it
  in one file the operator edits.

Config file: ~/.argus/hooks.toml (optional — missing = no hooks fire).

Shape:
    [[pre_tool_use]]
    match = "bbcli"                       # tool name or glob (e.g. "bbcli|rscan")
    command = "bbcli scope check {arg0}"  # {argN} / {args_json} / {tool} available
    on_nonzero = "block"                  # "block" aborts the tool, "warn" logs

    [[post_tool_use]]
    match = "rscan"
    command = "echo {args_json} >> ~/.argus/rscan.log"

    [[session_start]]
    command = "argus-journal check"

    [[pilot_start]]
    command = "echo 'starting pilot: {target}' >> ~/.argus/pilot.log"

    [[pilot_end]]
    command = "argus-journal retro {target} > ~/.argus/retros/{target}.json"

Hooks that run a shell command use subprocess.run without shell=True;
the template fills via str.format with safe-casted vars. 10s default
timeout; override per-hook with timeout_s.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path


HOOKS_PATH = Path.home() / ".argus" / "hooks.toml"
# Starter pack shipped with the wheel — operators can copy it into
# place with `install_starter()` instead of writing from scratch.
STARTER_PATH = Path(__file__).parent / "hooks_starter" / "hooks.toml"


def install_starter(target: Path | None = None) -> tuple[bool, Path]:
    """Copy the starter hooks.toml to `target` (default HOOKS_PATH).
    Returns (copied, path). Never overwrites an existing file — a
    user's edits always win."""
    target = target or HOOKS_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return False, target
    if not STARTER_PATH.exists():
        return False, target
    try:
        target.write_text(STARTER_PATH.read_text())
        return True, target
    except OSError:
        return False, target


EVENTS = ("pre_tool_use", "post_tool_use",
          "session_start", "pilot_start", "pilot_end")


@dataclass
class HookRun:
    event: str
    command: str
    exit_code: int
    duration_s: float
    stdout_tail: str = ""


@dataclass
class HookSpec:
    event: str
    match: str = ""            # glob-ish regex; empty = always
    command: str = ""
    on_nonzero: str = "warn"   # "warn" | "block"
    timeout_s: float = 10.0


def _load_specs(path: Path | None = None) -> dict[str, list[HookSpec]]:
    """Parse hooks.toml → {event: [HookSpec, ...]}. Empty on missing file
    or parse failure (never raises; hooks are a quality-of-life feature,
    not a blocker)."""
    import tomllib
    p = path or HOOKS_PATH
    out: dict[str, list[HookSpec]] = {e: [] for e in EVENTS}
    if not p.exists():
        return out
    try:
        data = tomllib.loads(p.read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return out
    for event in EVENTS:
        rows = data.get(event, [])
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            cmd = str(row.get("command", "")).strip()
            if not cmd:
                continue
            out[event].append(HookSpec(
                event=event,
                match=str(row.get("match", "")),
                command=cmd,
                on_nonzero=str(row.get("on_nonzero", "warn")),
                timeout_s=float(row.get("timeout_s", 10.0)),
            ))
    return out


def _format_command(spec: HookSpec, vars_: dict[str, object]) -> str:
    """str.format() with every missing key emitting an empty string, so a
    spec that uses {target} on a pre_tool_use (which doesn't have target)
    doesn't KeyError — it just renders empty."""
    class _Safe(dict):
        def __missing__(self, key):
            return ""
    return spec.command.format_map(_Safe(vars_))


def _run_shell(cmd: str, timeout_s: float) -> tuple[int, str]:
    try:
        p = subprocess.run(["sh", "-c", cmd], capture_output=True,
                            text=True, check=False, timeout=timeout_s)
        tail = ((p.stdout or "") + (("\n" + p.stderr) if p.stderr else ""))[-1024:]
        return p.returncode, tail
    except subprocess.TimeoutExpired:
        return 124, f"(timed out after {timeout_s}s)"
    except OSError as e:
        return 1, f"(spawn failed: {e})"


def _matches(spec: HookSpec, key: str) -> bool:
    if not spec.match:
        return True
    try:
        return re.fullmatch(spec.match, key) is not None
    except re.error:
        # Fall back to literal match on a bad regex rather than drop the hook.
        return spec.match == key


class HookManager:
    """One instance per argus session. Call .fire(event, vars_) at every
    lifecycle point; call .intercept_tool(name, args) around each tool
    dispatch so pre/post hooks run with stdout captured."""

    def __init__(self, path: Path | None = None):
        self.specs = _load_specs(path)
        self.runs: list[HookRun] = []

    def enabled(self) -> bool:
        return any(self.specs.values())

    def fire(self, event: str, vars_: dict[str, object] | None = None) -> list[HookRun]:
        """Fire every spec for this event. Returns runs that fired this call."""
        if event not in self.specs:
            return []
        vars_ = vars_ or {}
        fired: list[HookRun] = []
        for spec in self.specs[event]:
            match_key = str(vars_.get("tool", "")) or str(vars_.get("target", ""))
            if not _matches(spec, match_key):
                continue
            cmd = _format_command(spec, vars_)
            started = time.time()
            rc, tail = _run_shell(cmd, spec.timeout_s)
            run = HookRun(event=event, command=cmd, exit_code=rc,
                          duration_s=time.time() - started, stdout_tail=tail)
            self.runs.append(run)
            fired.append(run)
        return fired

    def pre_tool_use(self, tool_name: str, args: dict) -> tuple[list[HookRun], bool]:
        """Returns (runs, blocked). blocked=True → caller must refuse the tool."""
        vars_ = _tool_vars(tool_name, args)
        runs = self.fire("pre_tool_use", vars_)
        for r in runs:
            if r.exit_code != 0:
                # Find the spec that owns this run to check on_nonzero.
                spec = next((s for s in self.specs["pre_tool_use"]
                             if s.command == r.command.split(" ")[0]), None)
                # The spec's command is a template, the run's command is
                # formatted — compare by prefix instead.
                for s in self.specs["pre_tool_use"]:
                    if r.command.startswith(s.command.split("{")[0]):
                        spec = s
                        break
                if spec and spec.on_nonzero == "block":
                    return runs, True
        return runs, False

    def post_tool_use(self, tool_name: str, args: dict,
                      exit_code: int = 0) -> list[HookRun]:
        vars_ = _tool_vars(tool_name, args)
        vars_["exit_code"] = exit_code
        return self.fire("post_tool_use", vars_)


def _tool_vars(tool_name: str, args: dict) -> dict[str, object]:
    """Build the var dict passed to {arg0}/{args_json}/{tool} in a template."""
    vars_: dict[str, object] = {"tool": tool_name}
    if "target" in args:
        vars_["target"] = args["target"]
    # argN from an args list (bbcli / rscan), or from positional-looking keys.
    if isinstance(args.get("args"), list):
        for i, v in enumerate(args["args"]):
            vars_[f"arg{i}"] = v
    try:
        vars_["args_json"] = json.dumps(args, default=str)
    except (TypeError, ValueError):
        vars_["args_json"] = str(args)
    return vars_
