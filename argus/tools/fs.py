"""File tools: read, write, exact-string edit, list, glob."""

from __future__ import annotations

from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool

MAX_READ_LINES = 2000
IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".argus", ".mypy_cache",
                ".pytest_cache", "dist", "build"}


def resolve(path: str) -> Path:
    p = Path(path).expanduser()
    return p if p.is_absolute() else Path.cwd() / p


@tool("read_file",
      "Read a text file with line numbers. Use offset/limit (1-based lines) for large files.",
      {"path": {"type": "string"},
       "offset": {"type": "integer", "description": "first line to read (1-based)"},
       "limit": {"type": "integer", "description": f"number of lines (max {MAX_READ_LINES})"}},
      ["path"], read_only=True)
def read_file(ctx: ToolContext, path: str, offset: int = 1, limit: int = MAX_READ_LINES) -> str:
    p = resolve(path)
    if not p.is_file():
        raise ToolError(f"{path} is not a file")
    lines = p.read_text(errors="replace").splitlines()
    offset = max(1, offset)
    limit = max(1, min(limit, MAX_READ_LINES))
    chunk = lines[offset - 1: offset - 1 + limit]
    if not chunk:
        return f"(no lines; file has {len(lines)} lines)"
    body = "\n".join(f"{i:>6}\t{line}" for i, line in enumerate(chunk, start=offset))
    end = offset + len(chunk) - 1
    if end < len(lines):
        body += f"\n... ({len(lines) - end} more lines; continue with offset={end + 1})"
    return body


@tool("write_file", "Create or overwrite a file with the given content.",
      {"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"])
def write_file(ctx: ToolContext, path: str, content: str) -> str:
    p = resolve(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    existed = p.exists()
    p.write_text(content)
    return f"{'Overwrote' if existed else 'Created'} {path} ({len(content.splitlines())} lines)"


@tool("edit_file",
      "Replace an exact string in a file. old_string must match exactly (including whitespace) "
      "and be unique unless replace_all is true. Read the file first.",
      {"path": {"type": "string"}, "old_string": {"type": "string"},
       "new_string": {"type": "string"}, "replace_all": {"type": "boolean"}},
      ["path", "old_string", "new_string"])
def edit_file(ctx: ToolContext, path: str, old_string: str, new_string: str,
              replace_all: bool = False) -> str:
    p = resolve(path)
    if not p.is_file():
        raise ToolError(f"{path} is not a file")
    if old_string == new_string:
        raise ToolError("old_string and new_string are identical")
    text = p.read_text()
    count = text.count(old_string)
    if count == 0:
        raise ToolError("old_string not found. Re-read the file and copy the text exactly.")
    if count > 1 and not replace_all:
        raise ToolError(f"old_string appears {count} times; add surrounding context or set replace_all")
    p.write_text(text.replace(old_string, new_string) if replace_all
                 else text.replace(old_string, new_string, 1))
    return f"Edited {path} ({count if replace_all else 1} replacement(s))"


@tool("list_dir", "List entries in a directory (directories end with /).",
      {"path": {"type": "string", "description": "defaults to the working directory"}},
      read_only=True)
def list_dir(ctx: ToolContext, path: str = ".") -> str:
    p = resolve(path)
    if not p.is_dir():
        raise ToolError(f"{path} is not a directory")
    entries = sorted(p.iterdir(), key=lambda e: (not e.is_dir(), e.name))
    return "\n".join(e.name + ("/" if e.is_dir() else "") for e in entries) or "(empty)"


@tool("glob", "Find files by glob pattern, e.g. '**/*.py'. Skips .git, node_modules, venvs.",
      {"pattern": {"type": "string"}, "path": {"type": "string"}}, ["pattern"], read_only=True)
def glob(ctx: ToolContext, pattern: str, path: str = ".") -> str:
    root = resolve(path)
    hits = [m for m in root.glob(pattern)
            if m.is_file() and not IGNORED_DIRS.intersection(m.relative_to(root).parts)]
    hits.sort()
    if not hits:
        return "(no matches)"
    lines = [str(m.relative_to(root)) for m in hits[:500]]
    if len(hits) > 500:
        lines.append(f"... ({len(hits) - 500} more)")
    return "\n".join(lines)
