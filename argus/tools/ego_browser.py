"""ego-browser tool — drive the ego lite browser from sift's AI agent.

ego-lite (github.com/citrolabs/ego-lite) is a Chromium-backed browser
harness built for AI agents. The `ego-browser` CLI takes a JavaScript
snippet on stdin and runs it against the live page — one call per
multi-step task, way fewer tool calls than clicking around via a CLI.

Common uses:
  - visit a page + read its text      (page.waitForLoadState + page.info())
  - fill + submit a form              (page.fill + page.click)
  - extract structured data           (page.$$eval for elements)
  - screenshot the current viewport   (page.screenshot)

Resolution:
  1. EGO_BROWSER_BIN env var
  2. `ego-browser` on PATH
  3. $HOME/.local/bin/ego-browser (the default install path)

The model writes the JS snippet; this wrapper spawns `ego-browser`,
pipes the snippet to stdin, and returns stdout. 60s timeout, overridable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from argus.tools.registry import ToolContext, ToolError, tool


def _resolve_bin() -> str:
    env = os.environ.get("EGO_BROWSER_BIN", "").strip()
    if env and Path(env).exists():
        return env
    which = shutil.which("ego-browser")
    if which:
        return which
    fallback = Path.home() / ".local" / "bin" / "ego-browser"
    if fallback.exists():
        return str(fallback)
    raise ToolError(
        "ego-browser not found — install ego lite from ego.app/download or "
        "`npx -y @citrolabs/ego-browser` (installs the binary), then set "
        "EGO_BROWSER_BIN if it lives outside ~/.local/bin."
    )


@tool("ego_browser",
      "Drive the ego lite browser via a JS snippet. The snippet runs "
      "against the live page and has `page` and `console` available "
      "— same API as the ego-browser skill. One call = one full task "
      "(visit + wait + extract + return), not a click-per-call. "
      "Returns the snippet's stdout + stderr. Examples: "
      "`await page.goto('https://example.com'); console.log(await page.info())` "
      "or `await page.fill('#q', 'test'); await page.click('button[type=submit]'); "
      "console.log((await page.info()).title)`. "
      "Pass subcommand='doctor' to run `ego-browser --doctor` instead "
      "(health check — does not need JS).",
      {"js": {"type": "string",
              "description": "JavaScript snippet to run. Use `await` "
                             "freely — it's wrapped in an async IIFE."},
       "subcommand": {"type": "string",
                      "description": "Optional. 'doctor' to run the "
                                      "health check; 'reload' to apply "
                                      "config without restart. Default: "
                                      "runs the JS snippet."},
       "timeout_s": {"type": "number",
                     "description": "Kill after this many seconds. Default 60."}},
      ["js"])
def ego_browser(ctx: ToolContext, js: str = "", subcommand: str = "",
                timeout_s: float = 60.0) -> str:
    binary = _resolve_bin()
    if subcommand == "doctor":
        argv, stdin_text = [binary, "--doctor"], None
    elif subcommand == "reload":
        argv, stdin_text = [binary, "--reload"], None
    elif subcommand:
        raise ToolError(f"Unknown subcommand {subcommand!r} — use "
                         f"'doctor', 'reload', or leave empty.")
    else:
        if not js.strip():
            raise ToolError("js is required (unless subcommand is 'doctor'/'reload').")
        argv, stdin_text = [binary], js
    try:
        p = subprocess.run(argv, input=stdin_text, capture_output=True,
                            text=True, timeout=float(timeout_s), check=False)
    except subprocess.TimeoutExpired:
        raise ToolError(f"ego-browser timed out after {timeout_s}s "
                         "(page probably stuck loading — try again with a "
                         "waitUntil:'domcontentloaded' or higher timeout)")
    out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
    if p.returncode != 0:
        out = f"exit={p.returncode}\n{out}"
    if len(out) > 32 * 1024:
        out = out[:32 * 1024] + "\n…[truncated at 32 KiB]"
    return out
