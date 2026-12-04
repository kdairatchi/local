"""@file / @folder reference expansion.

Opencode-style convenience: a user message containing `@path/to/file`
gets rewritten with the file's contents inlined before being sent to
the model. Keeps the model honest — it sees what the user is talking
about, not just a path.

Rules:
  - Only expand when `@` is at the start of a whitespace-separated
    token AND the next char is a path-safe character.
  - Resolve against cwd; skip (keep literal) if the path does not exist.
  - Hard cap per expansion: 32 KiB. Over cap → inlined truncation note.
  - Total expansion cap per prompt: 128 KiB; past that, further @refs
    are left literal with a note so the user knows why.
  - @folder: list up to 50 files instead of inlining anything.
"""

from __future__ import annotations

import re
from pathlib import Path


AT_RE = re.compile(r"(?<!\w)@([A-Za-z0-9_./~-]+(?:/[A-Za-z0-9_./~-]+)*)")
MAX_BYTES_PER_REF = 32 * 1024
MAX_BYTES_TOTAL = 128 * 1024
MAX_FILES_PER_DIR = 50


def _render_file(path: Path) -> str:
    try:
        raw = path.read_text(errors="replace")
    except OSError as e:
        return f"\n**@{path}** (unreadable: {e})\n"
    truncated = False
    if len(raw.encode("utf-8")) > MAX_BYTES_PER_REF:
        raw = raw[: MAX_BYTES_PER_REF]
        truncated = True
    label = f"\n**@{path}**"
    if truncated:
        label += f" _(truncated to {MAX_BYTES_PER_REF // 1024} KiB)_"
    return f"{label}\n```\n{raw}\n```\n"


def _render_dir(path: Path) -> str:
    try:
        children = sorted(path.iterdir())
    except OSError as e:
        return f"\n**@{path}/** (unreadable: {e})\n"
    lines = [f"\n**@{path}/** ({len(children)} entries)"]
    shown = 0
    for c in children:
        if shown >= MAX_FILES_PER_DIR:
            lines.append(f"- … ({len(children) - shown} more)")
            break
        kind = "/" if c.is_dir() else ""
        lines.append(f"- {c.name}{kind}")
        shown += 1
    return "\n".join(lines) + "\n"


def expand(text: str, cwd: Path | None = None) -> tuple[str, list[Path]]:
    """Return (rewritten text, list of resolved paths that were inlined).

    References that don't resolve are left in place (so a message
    mentioning `@openapi` as a product name doesn't get mangled).
    """
    cwd = cwd or Path.cwd()
    resolved: list[Path] = []
    budget = MAX_BYTES_TOTAL

    def _sub(match: re.Match) -> str:
        nonlocal budget
        raw = match.group(1)
        # Try cwd-relative then absolute-expanded.
        candidates = [cwd / raw, Path(raw).expanduser()]
        p: Path | None = None
        for c in candidates:
            if c.exists():
                p = c.resolve()
                break
        if p is None:
            return match.group(0)  # leave literal
        if budget <= 0:
            return match.group(0) + " _(@-ref skipped: 128 KiB budget exhausted)_"
        if p.is_dir():
            rendered = _render_dir(p)
        else:
            rendered = _render_file(p)
        size = len(rendered.encode("utf-8"))
        if size > budget:
            return match.group(0) + " _(@-ref skipped: exceeds remaining budget)_"
        budget -= size
        resolved.append(p)
        return rendered

    rewritten = AT_RE.sub(_sub, text)
    return rewritten, resolved
