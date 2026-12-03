"""User-authored slash commands.

Drop a markdown file in ~/.argus/commands/<name>.md and `/<name> <args>`
becomes a slash command the REPL knows. The body is a prompt template:
`$ARGS` is replaced with everything after the command name; `$1`, `$2`,
… expand positional tokens.

Frontmatter (YAML-ish — 3 recognized keys, kept small deliberately):

    ---
    name: cvss              # override the filename as the command name
    description: CVSS 3.1 calculator
    mode: ai                # 'ai' | 'bbcli' | 'both' (default: ai)
    ---

    # CVSS 3.1 Quick Score

    Compute a CVSS 3.1 Base score for the vector:

        $ARGS

    Return the vector string, the numerical score, the severity
    rating, and a one-line verdict on triager-acceptability.

Executing /cvss with args `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`:
  - Renders the body with the args substituted.
  - If mode is 'ai' (or 'both' and current mode is ai), runs it as an
    ai-mode turn: body becomes the user message.
  - If mode is 'bbcli' (or 'both' and current mode is bbcli), runs it
    as a bbcli command: the body's first line is treated as the
    bbcli argv (rare; mostly 'ai' makes sense).

Cheap by design — the REPL's existing slash dispatch calls try_run()
once; a cache misses the first turn and hits on every subsequent call.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


COMMANDS_DIR = Path.home() / ".argus" / "commands"
# Starter commands shipped with the wheel — operators can copy them into
# COMMANDS_DIR with `install_starters()` to see real examples instead of
# starting from an empty directory.
STARTERS_DIR = Path(__file__).parent / "commands_starter"


def install_starters(target: Path | None = None) -> int:
    """Copy every .md in STARTERS_DIR into `target` (default COMMANDS_DIR),
    skipping files that already exist. Returns the number copied. Safe to
    run repeatedly — never overwrites a user's edits."""
    target = target or COMMANDS_DIR
    target.mkdir(parents=True, exist_ok=True)
    copied = 0
    if not STARTERS_DIR.exists():
        return 0
    for src in STARTERS_DIR.glob("*.md"):
        dst = target / src.name
        if dst.exists():
            continue
        try:
            dst.write_text(src.read_text())
            copied += 1
        except OSError:
            continue
    return copied


@dataclass
class UserCommand:
    name: str
    description: str
    body: str
    mode: str = "ai"
    source: Path = field(default_factory=lambda: Path("/dev/null"))


def _parse_file(path: Path) -> UserCommand | None:
    """Parse a .md command file. Returns None on an unparseable file."""
    try:
        raw = path.read_text()
    except OSError:
        return None
    name = path.stem
    description = ""
    mode = "ai"
    body = raw
    # Lightweight frontmatter: --- at line 1, --- closes the block.
    lines = raw.splitlines()
    if lines and lines[0].strip() == "---":
        try:
            end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
        except StopIteration:
            end = -1
        if end > 0:
            for ln in lines[1:end]:
                if ":" not in ln:
                    continue
                k, _, v = ln.partition(":")
                k, v = k.strip().lower(), v.strip()
                if k == "name" and v:
                    name = v
                elif k == "description" and v:
                    description = v
                elif k == "mode" and v in ("ai", "bbcli", "both"):
                    mode = v
            body = "\n".join(lines[end + 1:]).lstrip("\n")
    return UserCommand(name=name, description=description, body=body,
                        mode=mode, source=path)


def discover(root: Path | None = None) -> dict[str, UserCommand]:
    """Return every .md in the commands dir, keyed by command name.
    Duplicate names (same `name:` across files) keep the first seen."""
    out: dict[str, UserCommand] = {}
    root = root or COMMANDS_DIR
    if not root.exists():
        return out
    for p in sorted(root.glob("*.md")):
        cmd = _parse_file(p)
        if cmd and cmd.name not in out:
            out[cmd.name] = cmd
    return out


def render(cmd: UserCommand, args: str) -> str:
    """Expand $ARGS / $1 / $2 / … in the command body.

    $ARGS gets the whole trailing string. $N gets the Nth shlex-split
    token (1-indexed). Missing positional tokens render empty.
    """
    import shlex
    try:
        tokens = shlex.split(args) if args else []
    except ValueError:
        tokens = args.split() if args else []
    rendered = cmd.body.replace("$ARGS", args or "")
    # Replace $1 … $9 (and $10+ via greedy — we stop at 9 to keep it simple;
    # a template needing more positionals should use $ARGS).
    for i in range(9, 0, -1):
        rendered = rendered.replace(f"${i}",
                                     tokens[i - 1] if i <= len(tokens) else "")
    return rendered
