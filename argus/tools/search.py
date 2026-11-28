"""Content search: ripgrep when available, Python fallback otherwise."""

from __future__ import annotations

import re
import shutil
import subprocess

from argus.tools.fs import IGNORED_DIRS, resolve
from argus.tools.registry import ToolContext, ToolError, tool

MAX_MATCHES = 300


@tool("grep", "Search file contents with a regex. Returns path:line:text matches.",
      {"pattern": {"type": "string"},
       "path": {"type": "string", "description": "file or directory, defaults to cwd"},
       "glob": {"type": "string", "description": "only files matching this glob, e.g. '*.py'"},
       "ignore_case": {"type": "boolean"}},
      ["pattern"], read_only=True)
def grep(ctx: ToolContext, pattern: str, path: str = ".", glob: str | None = None,
         ignore_case: bool = False) -> str:
    try:
        rx = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as e:
        raise ToolError(f"invalid regex: {e}")
    root = resolve(path)
    if not root.exists():
        raise ToolError(f"{path} does not exist")
    lines = _rg(pattern, root, glob, ignore_case) if shutil.which("rg") else _py(rx, root, glob)
    if not lines:
        return "(no matches)"
    out = lines[:MAX_MATCHES]
    if len(lines) > MAX_MATCHES:
        out.append(f"... ({len(lines) - MAX_MATCHES} more matches; narrow the pattern or path)")
    return "\n".join(out)


def _rg(pattern, root, glob, ignore_case) -> list[str]:
    cmd = ["rg", "--line-number", "--no-heading", "--color=never", "--max-columns=300"]
    if ignore_case:
        cmd.append("-i")
    if glob:
        cmd += ["--glob", glob]
    cmd += ["--", pattern, str(root)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode == 2:
        raise ToolError(proc.stderr.strip()[:500])
    prefix = str(root) + "/"
    return [line.removeprefix(prefix) for line in proc.stdout.splitlines()]


def _py(rx, root, glob) -> list[str]:
    files = [root] if root.is_file() else root.rglob(glob or "*")
    out = []
    for f in files:
        if not f.is_file() or IGNORED_DIRS.intersection(f.parts):
            continue
        try:
            text = f.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        rel = f.name if root.is_file() else f.relative_to(root)
        out += [f"{rel}:{i}:{line[:300]}" for i, line in enumerate(text.splitlines(), 1)
                if rx.search(line)]
        if len(out) > MAX_MATCHES * 2:
            break
    return out
