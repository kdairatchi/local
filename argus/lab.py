"""Lab discovery and open — surface the operator's local lab environments.

Looks for `lab`-named directories in ~/ by default (bugbounty-lab101,
gitlab-lab, vercel-zero-lab, labs/, …). Each directory becomes a lab
entry; opening one prints a README snippet, lists any obvious entry
points (docker-compose.yml, Vagrantfile, Makefile, start.sh), and
optionally sets argus's engagement cwd to that lab's root so the
rest of the session treats the lab as the current target.

Deliberately read-only — never starts services or runs scripts.
The operator sees what's there and picks the entry point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


LAB_PARENTS = (Path.home(),)
LAB_NAME_RE = re.compile(r"(^lab$|^labs?$|lab[-_]|[-_]lab$|lab\d|lab\b)", re.IGNORECASE)
ENTRY_POINTS = (
    "docker-compose.yml", "docker-compose.yaml", "compose.yaml",
    "Vagrantfile", "Makefile", "start.sh", "run.sh",
    "pyproject.toml", "package.json", "Taskfile.yml",
    "README.md", "SETUP.md", "LAB.md",
)
# /lab run <name> will launch THESE entry points without a confirmation
# prompt; anything else needs --force. docker-compose/make are safe
# because they typically stand up an isolated container network. A raw
# start.sh is NOT in the allowlist — it could be anything.
SAFE_ENTRY_POINTS = (
    "docker-compose.yml", "docker-compose.yaml", "compose.yaml",
    "Makefile", "Taskfile.yml",
)
# Mapping from entry-point file → the argv to spawn. Keys match
# SAFE_ENTRY_POINTS exactly.
LAUNCH_COMMANDS = {
    "docker-compose.yml": ["docker", "compose", "up", "-d"],
    "docker-compose.yaml": ["docker", "compose", "up", "-d"],
    "compose.yaml": ["docker", "compose", "up", "-d"],
    "Makefile": ["make"],
    "Taskfile.yml": ["task"],
}
# Mirror of LAUNCH_COMMANDS for /lab stop. Only docker-compose has a
# clean teardown we can trust; make and task labs vary too much.
STOP_COMMANDS = {
    "docker-compose.yml": ["docker", "compose", "down"],
    "docker-compose.yaml": ["docker", "compose", "down"],
    "compose.yaml": ["docker", "compose", "down"],
}


def pick_stop(lab: "Lab") -> tuple[str, list[str]] | None:
    """Return (entry, argv) for a clean stop, or None if no teardown
    the operator can rely on is available."""
    for name in SAFE_ENTRY_POINTS:
        if name in STOP_COMMANDS and name in lab.entry_points:
            return name, STOP_COMMANDS[name]
    return None


@dataclass
class Lab:
    name: str
    path: Path
    entry_points: list[str] = field(default_factory=list)
    readme_head: str = ""


def _candidates() -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for parent in LAB_PARENTS:
        if not parent.exists():
            continue
        try:
            for child in sorted(parent.iterdir()):
                if not child.is_dir():
                    continue
                if not LAB_NAME_RE.search(child.name):
                    continue
                if child in seen:
                    continue
                seen.add(child)
                out.append(child)
        except OSError:
            continue
    return out


def _entry_points_for(path: Path) -> list[str]:
    hits: list[str] = []
    for name in ENTRY_POINTS:
        if (path / name).exists():
            hits.append(name)
    return hits


def _readme_head(path: Path, max_lines: int = 20) -> str:
    for name in ("README.md", "SETUP.md", "LAB.md"):
        p = path / name
        if p.exists():
            try:
                lines = p.read_text(errors="replace").splitlines()
                return "\n".join(lines[:max_lines])
            except OSError:
                continue
    return ""


def discover() -> list[Lab]:
    """Return every lab directory found under LAB_PARENTS, with entry
    points and the README head pre-computed. Empty list is a valid
    result (no labs installed)."""
    out: list[Lab] = []
    for path in _candidates():
        out.append(Lab(
            name=path.name,
            path=path,
            entry_points=_entry_points_for(path),
            readme_head=_readme_head(path),
        ))
    return out


def pick_launch(lab: Lab) -> tuple[str, list[str]] | None:
    """Return (entry_point_name, argv) for the first safe entry point
    present in the lab, or None if no safe launcher is available.
    Order matches SAFE_ENTRY_POINTS — docker-compose wins over Makefile."""
    for name in SAFE_ENTRY_POINTS:
        if name in lab.entry_points:
            return name, LAUNCH_COMMANDS[name]
    return None


def find(name_or_prefix: str) -> Lab | None:
    """Resolve a user-typed name against discovered labs. Exact match
    first; else unique prefix match. Returns None on no match or
    ambiguous prefix."""
    labs = discover()
    exact = [l for l in labs if l.name == name_or_prefix]
    if exact:
        return exact[0]
    pref = [l for l in labs
            if l.name.lower().startswith(name_or_prefix.lower())]
    if len(pref) == 1:
        return pref[0]
    return None
