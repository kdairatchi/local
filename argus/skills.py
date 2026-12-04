"""Skills: SKILL.md files with name/description frontmatter, loaded on demand."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse the minimal YAML frontmatter Argus uses.

    Supports single-line values and block scalars (`>`, `>-`, `|`, `|-`),
    which is what agent-style SKILL.md files commonly use for multi-line
    descriptions. Nested mappings are ignored: only top-level keys are read.
    """
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end = next((i for i in range(1, len(lines)) if lines[i].strip() in ("---", "...")), None)
    if end is None:
        return {}, text

    meta: dict[str, str] = {}
    key: str | None = None
    style: str | None = None
    buf: list[str] = []

    def flush() -> None:
        nonlocal key, style, buf
        if key is None:
            return
        if style == "literal":
            value = "\n".join(buf).strip("\n")
        else:
            # Folded block: join lines with spaces, keep paragraph breaks.
            paragraphs: list[str] = []
            current: list[str] = []
            for line in buf:
                if line == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(line.strip())
            if current:
                paragraphs.append(" ".join(current))
            value = "\n".join(paragraphs)
        meta[key] = value
        key, style, buf = None, None, []

    for line in lines[1:end]:
        if key is not None and style is not None and (
            line.startswith(" ") or line.startswith("\t")
        ):
            buf.append(line.strip())
            continue
        if key is not None and style is not None and line.strip() == "":
            buf.append("")
            continue
        if key is not None:
            flush()
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or line.startswith((" ", "\t")):
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if v in (">", ">-", ">+", "|", "|-", "|+"):
            key = k
            style = "literal" if v.startswith("|") else "folded"
            buf = []
        else:
            meta[k] = v.strip().strip('"').strip("'")
    flush()

    body = "\n".join(lines[end + 1:]).lstrip("\n")
    return meta, body


@dataclass
class Skill:
    name: str
    description: str
    path: Path
    source_root: Path | None = None    # the configured dir it was loaded from

    def body(self) -> str:
        return parse_frontmatter(self.path.read_text())[1]


@dataclass
class LoadStat:
    root: Path
    exists: bool
    with_skill_md: int = 0        # subdirs that have a SKILL.md
    loaded: int = 0               # ended up in the final library
    overridden: int = 0           # had SKILL.md but a later-winning dir took the name
    missing_skill_md: list[str] = None  # subdir names without a SKILL.md


class SkillLibrary:
    def __init__(self, dirs: list[Path]):
        self._skills: dict[str, Skill] = {}
        self._stats: list[LoadStat] = []
        # Earlier dirs in `dirs` win, so project skills override user skills.
        # reversed(): process last first, then earlier dirs overwrite.
        # For attribution we also want to know, per dir, how many of its
        # SKILL.mds *ended up* in the library versus got overridden.
        # Pass 1: gather candidates per dir.
        per_dir: list[tuple[Path, list[tuple[str, Path]]]] = []
        for d in dirs:
            stat = LoadStat(root=d, exists=d.is_dir(),
                             missing_skill_md=[])
            candidates: list[tuple[str, Path]] = []
            if stat.exists:
                for sub in sorted(d.iterdir(), key=lambda p: p.name.lower()):
                    if not sub.is_dir() or sub.name.startswith("."):
                        continue
                    f = sub / "SKILL.md"
                    if not f.exists():
                        stat.missing_skill_md.append(sub.name)
                        continue
                    try:
                        meta, _ = parse_frontmatter(f.read_text())
                    except OSError:
                        stat.missing_skill_md.append(sub.name)
                        continue
                    name = meta.get("name") or sub.name
                    candidates.append((name, f))
                    stat.with_skill_md += 1
            per_dir.append((d, candidates))
            self._stats.append(stat)
        # Pass 2: resolve collisions. Earlier dirs win, so walk dirs in
        # order and only insert a name if not already present.
        name_source: dict[str, Path] = {}
        for d, cands in per_dir:
            for name, f in cands:
                if name in name_source:
                    continue  # earlier (winning) dir already took this name
                meta, _ = parse_frontmatter(f.read_text())
                self._skills[name] = Skill(
                    name=name,
                    description=meta.get("description", ""),
                    path=f,
                    source_root=d,
                )
                name_source[name] = d
        # Pass 3: fill in loaded/overridden counts on stats.
        for stat, (d, cands) in zip(self._stats, per_dir):
            loaded_here = sum(1 for n, _ in cands if name_source.get(n) == d)
            stat.loaded = loaded_here
            stat.overridden = stat.with_skill_md - loaded_here

    def get(self, name: str) -> Skill | None:
        return self._skills.get(name)

    def names(self) -> list[str]:
        return sorted(self._skills)

    def all(self) -> list[Skill]:
        return [self._skills[n] for n in self.names()]

    def stats(self) -> list[LoadStat]:
        """Per-source-dir load diagnostics — used by /skills --verbose."""
        return list(self._stats)

    def index(self) -> str:
        return "\n".join(f"- {s.name}: {s.description}" for s in self.all())
