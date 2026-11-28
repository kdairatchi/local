"""File-based memory: one fact per file plus a MEMORY.md index."""

from __future__ import annotations

import re
from pathlib import Path

from argus.skills import parse_frontmatter


class Memory:
    def __init__(self, root: Path):
        self.root = root
        self.index_path = root / "MEMORY.md"

    def index(self) -> str:
        return self.index_path.read_text().strip() if self.index_path.exists() else ""

    def save(self, name: str, description: str, content: str) -> Path:
        slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "memory"
        description = " ".join(description.split())
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / f"{slug}.md"
        path.write_text(f"---\nname: {slug}\ndescription: {description}\n---\n\n{content.strip()}\n")
        lines = [l for l in self.index().splitlines() if f"({slug}.md)" not in l]
        lines.append(f"- [{slug}]({slug}.md) — {description}")
        self.index_path.write_text("\n".join(lines) + "\n")
        return path

    def entries(self) -> list[tuple[str, str]]:
        out = []
        for f in sorted(self.root.glob("*.md")) if self.root.is_dir() else []:
            if f.name == "MEMORY.md":
                continue
            meta, _ = parse_frontmatter(f.read_text())
            out.append((meta.get("name", f.stem), meta.get("description", "")))
        return out
