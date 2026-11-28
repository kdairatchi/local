"""Shell tool."""

from __future__ import annotations

import os
import re
import signal
import subprocess

from argus.tools.registry import ToolContext, ToolError, tool

# Edits done through the shell bypass the edit_file/write_file review, and this
# model reaches for python/sed heredocs by habit, so steer it back.
FILE_EDIT_PATTERNS = re.compile(
    r"\bsed\s+(-[a-zA-Z]*\s+)*-i|\bperl\s+-[a-zA-Z]*i|\bcat\s*>|\btee\b")
# Python write calls only count when the command runs Python; other scripts
# (e.g. browser automation in Node) legitimately write output files.
PYTHON_WRITE_PATTERNS = re.compile(
    r"\.write_text\(|\.write\(|open\([^)]*['\"][wa]\+?['\"]")


def looks_like_file_edit(command: str) -> bool:
    if FILE_EDIT_PATTERNS.search(command):
        return True
    return bool(re.search(r"\bpython[0-9.]*\b", command)) and bool(PYTHON_WRITE_PATTERNS.search(command))


def _kill(proc: subprocess.Popen) -> None:
    """Terminate the command's whole process group (own session), then force-kill."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _format(stdout: str, stderr: str, returncode: int) -> str:
    parts = []
    if stdout.strip():
        parts.append(stdout.rstrip())
    if stderr.strip():
        parts.append("[stderr]\n" + stderr.rstrip())
    parts.append(f"[exit code {returncode}]")
    return "\n".join(parts)


@tool("bash",
      "Run a shell command in the working directory (zsh/bash, non-interactive). "
      "Returns stdout, stderr and exit code. Avoid commands that wait for input.",
      {"command": {"type": "string"},
       "timeout": {"type": "integer", "description": "seconds, default from config"}},
      ["command"])
def bash(ctx: ToolContext, command: str, timeout: int | None = None) -> str:
    if looks_like_file_edit(command):
        raise ToolError("this command looks like it edits files. Use edit_file for existing files "
                        "or write_file for new ones, then use bash only to run/test.")
    timeout = timeout or ctx.cfg.bash_timeout
    # start_new_session so the child is a group leader we can kill as a unit, and
    # so a Ctrl-C in the REPL interrupts Python here rather than the child — we
    # then kill the child explicitly, which is clean and predictable.
    proc = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, stdin=subprocess.DEVNULL, start_new_session=True,
                            env={**os.environ, "PAGER": "cat", "GIT_PAGER": "cat"})
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        stdout, stderr = proc.communicate()
        return _format(stdout, f"{stderr}\n[killed: exceeded {timeout}s timeout]", -1)
    except KeyboardInterrupt:
        _kill(proc)
        raise
    return _format(stdout, stderr, proc.returncode)
