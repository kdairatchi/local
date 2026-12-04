"""fzf interactive picker — wraps targets / prompts / phases.

Pipes an existing list through `fzf` so the operator can narrow down
hundreds of entries quickly. Preserves the display format of the
source command: each line is "key\\tdisplay-text", fzf shows the
display text, we return the key.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


FZF_BIN = "fzf"


@dataclass
class PickResult:
    key: str              # the identifier we care about (handle, name, …)
    display: str          # the full display line (for context)


def available() -> bool:
    return shutil.which(FZF_BIN) is not None


def pick(rows: list[tuple[str, str]], *, prompt: str = "pick> ",
         height: str = "40%", multi: bool = False) -> list[PickResult]:
    """Hand `rows` of (key, display_text) to fzf and return what the user
    selected. Empty list on cancel / Esc / no match.

    Raises FileNotFoundError if fzf isn't on PATH — caller should check
    `available()` first and fall back to a non-interactive flow.
    """
    if not available():
        raise FileNotFoundError("fzf not on PATH")
    if not rows:
        return []

    # Serialize as "key\x1fdisplay" — \x1f is unit separator, extremely
    # unlikely to collide with real content.
    SEP = "\x1f"
    stdin_text = "\n".join(f"{k}{SEP}{d}" for k, d in rows)

    argv = [
        FZF_BIN, "--ansi",
        "--prompt", prompt,
        "--height", height,
        "--reverse",
        "--with-nth", "2",       # show only the display column
        "--delimiter", SEP,
        "--tiebreak", "begin",
    ]
    if multi:
        argv.append("--multi")

    try:
        proc = subprocess.run(argv, input=stdin_text, capture_output=True,
                               text=True, timeout=300.0)
    except (subprocess.TimeoutExpired, OSError):
        return []
    if proc.returncode not in (0,):  # 130 = Esc, 1 = no match
        return []
    out: list[PickResult] = []
    for line in proc.stdout.splitlines():
        if SEP not in line:
            continue
        key, display = line.split(SEP, 1)
        out.append(PickResult(key=key.strip(), display=display.strip()))
    return out
