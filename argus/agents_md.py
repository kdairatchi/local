"""AGENTS.md hierarchical autoload.

Reads layered policy files that configure how argus should work in a
given project / workspace, same way Claude Code does with CLAUDE.md.
Walks upward from `cwd` collecting:

  1. ./AGENTS.md                    (project root — most specific)
  2. parent/AGENTS.md               (git-root, likely)
  3. ~/.argus/AGENTS.md             (user-wide defaults)

The concatenated body is appended to the system_prompt_append string at
session start, with each file labeled so the model sees provenance.

File format is plain markdown — no frontmatter required. Max ~8 KiB
per file by default; anything larger is truncated with a note so a
runaway file can't blow the system prompt.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


MAX_BYTES_PER_FILE = 8 * 1024


@dataclass
class AgentsFile:
    path: Path
    body: str
    truncated: bool = False


def _read_with_cap(p: Path, cap: int = MAX_BYTES_PER_FILE) -> AgentsFile:
    try:
        data = p.read_text(errors="replace")
    except OSError:
        return AgentsFile(path=p, body="")
    # Inline @file refs relative to the AGENTS.md file's own dir, so a
    # project policy that says "always consult @scope.md" gets the file
    # contents in the system prompt instead of just the pointer. Capped
    # in at_refs by MAX_BYTES_PER_REF; the overall cap on this file is
    # still MAX_BYTES_PER_FILE.
    try:
        from argus.at_refs import expand as _expand
        data, _resolved = _expand(data, cwd=p.parent)
    except Exception:
        pass
    truncated = False
    if len(data.encode("utf-8")) > cap:
        data = data[: cap]
        truncated = True
    return AgentsFile(path=p, body=data.rstrip(), truncated=truncated)


def discover(cwd: Path | None = None) -> list[AgentsFile]:
    """Walk from cwd upward (stopping at /), collecting every AGENTS.md
    seen. Then append ~/.argus/AGENTS.md if it exists. Project-most-
    specific-first; user-wide last — matching Claude Code's CLAUDE.md
    precedence so the project override wins visually.
    """
    cwd = cwd or Path.cwd()
    out: list[AgentsFile] = []
    seen: set[Path] = set()
    cur: Path | None = cwd.resolve()
    while cur is not None and cur != cur.parent:
        candidate = cur / "AGENTS.md"
        if candidate.exists() and candidate not in seen:
            seen.add(candidate)
            af = _read_with_cap(candidate)
            if af.body:
                out.append(af)
        cur = cur.parent
    home = (Path.home() / ".argus" / "AGENTS.md").resolve()
    if home.exists() and home not in seen:
        af = _read_with_cap(home)
        if af.body:
            out.append(af)
    return out


def render_block(files: list[AgentsFile]) -> str:
    """Render a markdown block suitable for the system prompt. Empty
    string on no files."""
    if not files:
        return ""
    lines = ["## Workspace policy (AGENTS.md)",
             "",
             "Project-specific instructions loaded from the following files, "
             "most specific first. Follow them alongside argus's own "
             "defaults; a project directive wins when they conflict.",
             ""]
    for af in files:
        lines.append(f"### `{af.path}`")
        if af.truncated:
            lines.append("_(truncated to fit system prompt budget)_")
        lines.append("")
        lines.append(af.body)
        lines.append("")
    return "\n".join(lines)
