"""Harness tools: paging stored outputs, loading skills, saving memories."""

from __future__ import annotations

from argus.tools.registry import ToolContext, ToolError, tool


@tool("read_output",
      "Read part of a truncated tool output by its id (shown in the truncation notice). "
      "offset/limit are line numbers.",
      {"id": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}},
      ["id"], read_only=True)
def read_output(ctx: ToolContext, id: str, offset: int = 1, limit: int = 400) -> str:
    text = ctx.outputs.get(id)
    if text is None:
        raise ToolError(f"no stored output with id '{id}'")
    lines = text.splitlines()
    chunk = lines[max(0, offset - 1): offset - 1 + limit]
    end = offset + len(chunk) - 1
    tail = f"\n... ({len(lines) - end} more lines)" if end < len(lines) else ""
    return "\n".join(chunk) + tail


@tool("load_skill",
      "Load a skill's full instructions by name (see the skills list in the system prompt). "
      "Do this before starting a task the skill covers.",
      {"name": {"type": "string"}}, ["name"], read_only=True)
def load_skill(ctx: ToolContext, name: str) -> str:
    skill = ctx.skills.get(name)
    if skill is None:
        raise ToolError(f"no skill '{name}'. Available: {', '.join(ctx.skills.names()) or 'none'}")
    return f"# Skill: {skill.name}\n(base directory: {skill.path.parent})\n\n{skill.body()}"


@tool("remember",
      "Save a durable fact for future sessions (user preferences, project conventions, "
      "decisions). One fact per name; reusing a name overwrites it. Takes effect next session.",
      {"name": {"type": "string", "description": "short kebab-case slug"},
       "description": {"type": "string", "description": "one-line summary for the index"},
       "content": {"type": "string"}},
      ["name", "description", "content"])
def remember(ctx: ToolContext, name: str, description: str, content: str) -> str:
    path = ctx.memory.save(name, description, content)
    return f"Saved memory '{name}' to {path}. It will be in the index from next session."
