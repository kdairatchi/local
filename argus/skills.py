"""Skills: SKILL.md files with name/description frontmatter, loaded on demand."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Minimal `key: value` frontmatter parser (no nested YAML)."""
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    meta = {}
    for line in text[3:end].strip().splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, text[end + 4:].lstrip("\n")


@dataclass
class Skill:
    name: str
    description: str
    path: Path

    def body(self) -> str:
        return parse_frontmatter(self.path.read_text())[1]


class SkillLibrary:
    def __init__(self, dirs: list[Path]):
        self._skills: dict[str, Skill] = {}
        # Earlier dirs win, so project skills override user skills.
        for d in reversed(dirs):
            for f in sorted(d.glob("*/SKILL.md")) if d.is_dir() else []:
                if f.parent.name.startswith("."):
                    continue
                meta, _ = parse_frontmatter(f.read_text())
                name = meta.get("name") or f.parent.name
                self._skills[name] = Skill(name, meta.get("description", ""), f)

    def get(self, name: str) -> Skill | None:
        return self._skills.get(name)

    def names(self) -> list[str]:
        return sorted(self._skills)

    def all(self) -> list[Skill]:
        return [self._skills[n] for n in self.names()]

    def index(self) -> str:
        return "\n".join(f"- {s.name}: {s.description}" for s in self.all())
