"""Terminal UI: one live region per model call, rendered with rich."""

from __future__ import annotations

import difflib
import json
import time
from contextlib import contextmanager
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.highlighter import RegexHighlighter
from rich.live import Live
from rich.markdown import Markdown
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.rule import Rule
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from argus.client import ChatResult, Progress
from argus.tools.registry import ToolResult

THEME = Theme({
    "accent": "#c084fc",          # argus violet
    "accent.dim": "#7c5aa6",
    "eye": "#5eead4",             # the watchful teal
    "muted": "grey50",
    "think": "italic grey58",
    "tool": "bold #67e8f9",
    "ok": "#86efac",
    "err": "#fca5a5",
    "warn": "#fcd34d",
    "diff.add": "#86efac",
    "diff.del": "#fca5a5",
    "diff.hunk": "#67e8f9",
    # Inline highlighting of tool output / headers (see ArgusHighlighter).
    "arg.url": "underline #7dd3fc",
    "arg.net": "#f0abfc",          # IP / IP:port — pops in recon output
    "arg.path": "#67e8f9",
    "arg.str": "#86efac",
    "arg.const": "italic #fcd34d",
    "arg.good": "bold #86efac",
    "arg.bad": "bold #fca5a5",
    # Markdown in the model's final answer.
    "markdown.code": "#5eead4",
    "markdown.item.bullet": "#c084fc",
    "markdown.h1": "bold #c084fc",
    "markdown.h2": "bold #c084fc",
    "markdown.link": "underline #7dd3fc",
})


class ArgusHighlighter(RegexHighlighter):
    """Colors the structural bits of command/tool output: URLs, IPs and ports,
    file paths, quoted strings, and common result keywords."""

    base_style = "arg."
    highlights = [
        r"(?P<url>https?://[^\s'\"<>|]+)",
        r"(?P<net>\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b)",
        r"(?P<path>(?:/|\.{1,2}/|~/)[\w./\-]+)",
        r"(?P<str>\"[^\"\n]{0,100}\"|'[^'\n]{0,100}')",
        r"(?P<const>\b(?:true|false|null|None|True|False)\b)",
        r"(?P<good>\b(?:success|succeeded|passed|OK|200|201|204|301|302)\b)",
        r"(?P<bad>\b(?:error|Error|ERROR|fail(?:ed|ure)?|denied|refused|timeout|"
        r"400|401|403|404|406|429|500|502|503)\b)",
    ]


_HL = ArgusHighlighter()


def hl(s: str) -> Text:
    """A highlighted Text for a single line of tool/command output."""
    return _HL(Text(s))

# Measured on the M4 with this model: prompt reading slows as context grows.
# Used for an ETA until the server reports real progress.
MEASURED_PREFILL = [(8_000, 112), (32_000, 79), (64_000, 55)]

TOOL_LABELS = {
    "read_file": ("Read", "path"), "write_file": ("Write", "path"), "edit_file": ("Edit", "path"),
    "list_dir": ("List", "path"), "glob": ("Glob", "pattern"), "grep": ("Grep", "pattern"),
    "bash": ("Bash", "command"), "read_output": ("Output", "id"), "load_skill": ("Skill", "name"),
    "remember": ("Remember", "name"),
}
PREVIEW_LINES = 5
LIVE_TAIL_LINES = 14
# Rolling thinking window: a few lines by default (it collapses after), more when
# expanded via Ctrl+O / show_reasoning.
THINK_WINDOW = 6
THINK_WINDOW_FULL = 20


def prefill_rate(tokens: int) -> float:
    pts = MEASURED_PREFILL
    if tokens <= pts[0][0]:
        return pts[0][1]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if tokens <= x1:
            return y0 + (y1 - y0) * (tokens - x0) / (x1 - x0)
    return pts[-1][1]


def fmt_secs(s: float) -> str:
    if s < 60:
        return f"{s:.0f}s" if s >= 10 else f"{s:.1f}s"
    return f"{int(s // 60)}m {int(s % 60):02d}s"


def fmt_k(n: int) -> str:
    return f"{n / 1000:.1f}k" if n >= 1000 else str(n)


def tool_label(name: str, args: dict) -> tuple[str, str, str]:
    """(label, main argument, extra note) for a tool call header."""
    label, key = TOOL_LABELS.get(name, (name, ""))
    arg = args.get(key, "") if key else ""
    if not isinstance(arg, str):
        arg = json.dumps(arg)
    lines = arg.strip().splitlines()
    first = (lines[0][:120] + (" …" if len(lines) > 1 or len(lines[0]) > 120 else "")) if lines else ""
    note = ""
    if name == "read_file" and "offset" in args:
        note = f"from line {args['offset']}"
    elif name in ("grep", "glob") and args.get("path"):
        note = f"in {args['path']}"
    return label, first, note


def edit_diff(args: dict) -> list[str]:
    """Unified diff of what edit_file would do, computed against the real file."""
    path = Path(args.get("path", "")).expanduser()
    old, new = args.get("old_string", ""), args.get("new_string", "")
    try:
        before = path.read_text()
    except OSError:
        before = None
    if before is None or old not in before:
        a, b = old.splitlines(), new.splitlines()
    else:
        after = (before.replace(old, new) if args.get("replace_all")
                 else before.replace(old, new, 1))
        a, b = before.splitlines(), after.splitlines()
    return [l for l in difflib.unified_diff(a, b, lineterm="", n=2)][2:]


def render_diff(lines: list[str], limit: int = 40) -> Text:
    t = Text()
    for line in lines[:limit]:
        style = ("diff.add" if line.startswith("+") else "diff.del" if line.startswith("-")
                 else "diff.hunk" if line.startswith("@@") else "muted")
        t.append(line + "\n", style=style)
    if len(lines) > limit:
        t.append(f"… {len(lines) - limit} more diff lines\n", style="muted")
    return t


class TerminalUI:
    def __init__(self, console: Console | None = None, show_reasoning: bool = False):
        self.console = console or Console(highlight=False, theme=THEME)
        self.show_reasoning = show_reasoning
        self._live: Live | None = None
        # The most recent finished thinking block, so Ctrl+O can expand it.
        self._last_reasoning = ""
        self._last_think_secs = 0.0
        self._reset_call()
        self.turn_start = 0.0

    # -- live region -----------------------------------------------------------

    def _reset_call(self) -> None:
        self._phase = "waiting"      # waiting | reading | thinking | writing | tool
        self._t0 = time.monotonic()
        self._think_t0 = 0.0
        self._think_secs = 0.0
        self._progress: Progress | None = None
        self._reasoning: list[str] = []
        self._content: list[str] = []
        self._tool_name = ""
        self._ctx = 0
        self._spinner = Spinner("dots", style="accent")

    def _start_live(self) -> None:
        if self._live is None:
            self._live = Live(get_renderable=self._render, console=self.console,
                              refresh_per_second=10, transient=True)
            self._live.start()

    def clear_status(self) -> None:
        if self._live is not None:
            self._live.stop()
            self._live = None

    def _status_line(self, text: str) -> Table:
        grid = Table.grid(padding=(0, 1))
        grid.add_row(self._spinner, Text.from_markup(text))
        return grid

    def _render(self):
        elapsed = time.monotonic() - self._t0
        if self._phase == "waiting":
            return self._status_line(f"[muted]sending ~{fmt_k(self._ctx)} tokens · {fmt_secs(elapsed)}[/]")
        if self._phase == "reading":
            p = self._progress
            todo = max(1, p.total - p.cached)
            done = max(0, p.processed - p.cached)
            rate = done / (p.time_ms / 1000) if done and p.time_ms else prefill_rate(p.total)
            eta = (todo - done) / rate if rate else 0
            grid = Table.grid(padding=(0, 1))
            grid.add_row(self._spinner, Text("reading prompt", style="accent"),
                         ProgressBar(total=todo, completed=done, width=24,
                                     complete_style="accent", finished_style="accent"),
                         Text.from_markup(f"[muted]{done:,}/{todo:,} new · {fmt_k(p.cached)} cached · "
                                          f"{rate:.0f} tok/s · ~{fmt_secs(eta)} left[/]"))
            return grid
        if self._phase == "thinking":
            # Stream thinking line by line in a rolling window; it collapses to a
            # one-liner once done (and Ctrl+O can expand it afterwards).
            text = "".join(self._reasoning)
            n = len(text) // 4
            window = THINK_WINDOW_FULL if self.show_reasoning else THINK_WINDOW
            tail = "\n".join(text.splitlines()[-window:])
            head = self._status_line(f"[accent]✻ thinking[/] [muted]· ~{n} tok · {fmt_secs(elapsed)}[/]")
            if not tail.strip():
                return head
            return Group(head, Padding(Text(tail, style="think"), (0, 0, 0, 4)))
        if self._phase == "writing":
            text = "".join(self._content)
            tail = "\n".join(text.splitlines()[-LIVE_TAIL_LINES:])
            return Group(Padding(Markdown(tail), (0, 0, 0, 2)),
                         self._status_line(f"[muted]writing · {fmt_secs(elapsed)}[/]"))
        if self._phase == "tool":
            return self._status_line(f"[muted]preparing[/] [tool]{escape(self._tool_name)}[/] "
                                     f"[muted]· {fmt_secs(elapsed)}[/]")
        return Text("")

    @contextmanager
    def tool_running(self, name: str):
        """Live spinner with an elapsed timer while a tool runs, so a slow bash
        command (or growing-context model call) never looks frozen."""
        label = TOOL_LABELS.get(name, (name,))[0]
        t0 = time.monotonic()

        def render():
            el = time.monotonic() - t0
            hint = " · Ctrl-C to stop" if el > 2 else ""
            return self._status_line(f"[tool]{label}[/] [muted]running · {fmt_secs(el)}{hint}[/]")

        live = Live(get_renderable=render, console=self.console, refresh_per_second=8,
                    transient=True)
        live.start()
        try:
            yield
        finally:
            live.stop()

    def _flush_reasoning(self) -> None:
        """Collapse the finished thinking block to a one-liner (expand with Ctrl+O),
        or print it in full when expanded mode is on."""
        if not self._reasoning:
            return
        self.clear_status()
        secs = (self._think_secs or time.monotonic() - self._think_t0)
        self._last_reasoning = "".join(self._reasoning).strip()
        self._last_think_secs = secs
        if self.show_reasoning and self._last_reasoning:
            self._print_full_reasoning(self._last_reasoning, secs)
        else:
            self.console.print(f"  [think]✻ thought for {fmt_secs(secs)}[/]"
                               f"[muted]  · ctrl+o to expand[/]")
        self._reasoning = []

    def _print_full_reasoning(self, body: str, secs: float) -> None:
        self.console.print(f"  [think]✻ thought for {fmt_secs(secs)}[/]")
        self.console.print(Padding(Text(body, style="think"), (0, 0, 0, 4)))

    def toggle_reasoning(self) -> bool:
        """Ctrl+O handler: flip expanded-thinking mode and reveal the last thought."""
        self.show_reasoning = not self.show_reasoning
        if self.show_reasoning:
            if self._last_reasoning:
                self.console.print("  [accent]⌄ thinking expanded[/] [muted](shown in full from now on)[/]")
                self._print_full_reasoning(self._last_reasoning, self._last_think_secs)
            else:
                self.console.print("  [muted]thinking will be shown in full.[/]")
        else:
            self.console.print("  [muted]⌃ thinking collapsed (ctrl+o to expand).[/]")
        return self.show_reasoning

    # -- UI protocol: model calls ---------------------------------------------

    def model_start(self, context_tokens: int) -> None:
        self._reset_call()
        self._ctx = context_tokens
        self._start_live()

    def progress(self, p: Progress) -> None:
        if p.total - p.cached > 0 and p.processed < p.total:
            self._progress = p
            self._phase = "reading"

    def reasoning(self, text: str) -> None:
        if self._phase != "thinking":
            self._phase = "thinking"
            self._think_t0 = time.monotonic()
        self._reasoning.append(text)

    def content(self, text: str) -> None:
        if self._phase == "thinking":
            self._think_secs = time.monotonic() - self._think_t0
        if self._reasoning and self._phase != "writing":
            self._flush_reasoning()
            self._start_live()
        self._phase = "writing"
        self._content.append(text)

    def tool_call_start(self, name: str) -> None:
        if self._phase == "thinking":
            self._think_secs = time.monotonic() - self._think_t0
        self._phase = "tool"
        self._tool_name = TOOL_LABELS.get(name, (name,))[0]

    def model_done(self, result: ChatResult, context_tokens: int, limit: int) -> None:
        self.clear_status()
        self._flush_reasoning()
        text = "".join(self._content).strip()
        if text:
            if result.tool_calls:
                self.console.print(Padding(Text(text, style="muted"), (0, 0, 0, 2)))
            else:
                self.console.print(Padding(Markdown(text), (0, 0, 0, 2)))
        t = result.timings
        elapsed = time.monotonic() - self._t0
        self.console.print(
            f"  [muted]{fmt_secs(elapsed)} · read {t.prompt_n:,} new / {fmt_k(t.cache_n)} cached"
            f" · wrote {t.predicted_n:,} @ {t.predicted_per_second:.0f} tok/s[/]")

    # -- UI protocol: tools ---------------------------------------------------

    def tool_start(self, name: str, args: dict) -> None:
        label, arg, note = tool_label(name, args)
        header = Text.assemble(("⏺ ", "accent"), (label + " ", "tool"), hl(arg))
        if note:
            header.append(f"  {note}", style="muted")
        self.console.print(header)
        if name == "edit_file":
            lines = edit_diff(args)
            if lines:
                self.console.print(Padding(render_diff(lines), (0, 0, 0, 4)))
        elif name == "write_file":
            content = args.get("content", "")
            n = len(content.splitlines())
            preview = "\n".join(content.splitlines()[:8])
            self.console.print(Padding(Text(preview + (f"\n… {n - 8} more lines" if n > 8 else ""),
                                            style="diff.add"), (0, 0, 0, 4)))

    def tool_note(self, msg: str) -> None:
        """Side-channel line for hooks and other annotations attached to a
        tool call — same indent as tool output, but marked distinctly."""
        self.console.print(f"    [muted]⚑ {escape(msg)}[/]")

    def tool_done(self, name: str, result: ToolResult) -> None:
        lines = result.text.rstrip().splitlines() or ["(no output)"]
        style = "muted" if result.ok else "err"
        if name in ("edit_file", "write_file") and result.ok:
            self.console.print(f"    [ok]⎿ {escape(lines[0])}[/]")
            return
        if name == "load_skill" and result.ok:
            self.console.print(f"    [muted]⎿ loaded ({len(lines)} lines)[/]")
            return
        for i, line in enumerate(lines[:PREVIEW_LINES]):
            prefix = "⎿ " if i == 0 else "  "
            body = hl(line[:150]) if result.ok else Text(line[:150], style="err")
            self.console.print(Text.assemble(("    ", ""), (prefix, style), body))
        if len(lines) > PREVIEW_LINES:
            self.console.print(f"      [muted]… +{len(lines) - PREVIEW_LINES} lines[/]")

    def notice(self, text: str) -> None:
        self.clear_status()
        self.console.print(f"[warn]● {escape(text)}[/]")

    # -- turns ---------------------------------------------------------------------

    def turn_begin(self) -> None:
        self.turn_start = time.monotonic()
        self.console.print()

    def turn_end(self, context_tokens: int, limit: int, saving: bool = False) -> None:
        pct = min(100, 100 * context_tokens / limit) if limit else 0
        kv = " · saving cache…" if saving else ""
        self.console.print(Rule(
            Text.from_markup(f"[muted]done in {fmt_secs(time.monotonic() - self.turn_start)} · "
                             f"ctx {fmt_k(context_tokens)}/{fmt_k(limit)} ({pct:.0f}%){kv}[/]"),
            style="accent.dim", align="right"))

    # -- permissions ---------------------------------------------------------------

    def ask_permission(self, name: str, args: dict) -> str:
        self.clear_status()
        label = TOOL_LABELS.get(name, (name,))[0]
        if name == "bash":
            self.console.print(Padding(Text("$ " + args.get("command", ""), style="bold"), (0, 0, 0, 4)))
        while True:
            try:
                ans = self.console.input(
                    f"    [warn]Allow {label}?[/] [bold]y[/][muted]es[/] · [bold]a[/][muted]lways[/] · "
                    f"[bold]n[/][muted]o[/] › ").strip().lower()
            except EOFError:
                return "n"
            if ans in ("y", "yes"):
                return "y"
            if ans in ("a", "always"):
                return "a"
            if ans in ("n", "no"):
                return "n"

    # -- banner ------------------------------------------------------------------------

    def banner(self, model: str, n_ctx: int, cwd: str, session: str, extra: list[str]) -> None:
        # sift emblem — a triangular prism that splits light, mirroring the
        # tool's job: split one target's attack surface into usable rays.
        # Upstream Argus emblem lives in docs/ATTRIBUTION.md.
        logo = Text.from_markup(
            "[accent]    ╱╲[/]      [bold accent]S I F T[/]  [muted]· split the surface that pays[/]\n"
            "[accent]   ╱  ╲[/]     [muted]fork of[/] [eye]Argus[/] [muted]by Faiyaz Ahmad[/]\n"
            "[accent]  ╱____╲[/]    [eye underline]github.com/kdairatchi/local[/]")
        info = Table.grid(padding=(0, 1))
        info.add_column(style="muted", justify="right")
        info.add_column()
        info.add_row("model", model)
        info.add_row("context", f"{n_ctx:,} tokens")
        info.add_row("cwd", cwd)
        info.add_row("session", session)
        for row in extra:
            k, _, v = row.partition(":")
            info.add_row(k, Text.from_markup(v.strip()))
        grid = Table.grid(padding=(0, 3))
        grid.add_row(logo, info)
        self.console.print(Panel(grid, box=box.ROUNDED, border_style="accent.dim", padding=(0, 1)))
        self.console.print("  [muted]/help · Enter to send · Esc+Enter newline · Ctrl-O expand thinking · "
                           "Ctrl-C interrupt (2× or `exit` to quit) · Ctrl-D exit[/]")
