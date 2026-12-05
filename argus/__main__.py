"""REPL entry point: `argus` or `python -m argus`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx

from prompt_toolkit import PromptSession
from prompt_toolkit.application import run_in_terminal
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import FileHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.styles import Style
from rich.console import Console
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from argus import __version__
from argus.agent import Agent
from argus.client import LlamaClient, LMStudioClient, ServerError
from argus.config import EFFORT_LEVELS, load_config
from argus.permissions import Permissions
from argus.profiles import PROFILES, get_profile
from argus.ui import THEME, TerminalUI, fmt_k, fmt_secs, prefill_rate

COMMANDS = {
    "help": "show this help",
    "mode": "show or set REPL mode: /mode [ai|bbcli]  (non-slash lines go to the model or to bbcli)",
    "bb": "pass a bbcli command through: /bb brain hunt <handle>  (works in both modes)",
    "ai": "send a one-shot message to the model from bbcli mode: /ai <question>",
    "finding": "record a finding and mirror it to the shared journal: /finding <severity> <vuln_class> <title>",
    "health": "one-screen status: backend + bbcli + journal reachability",
    "doctor": "full environment diagnostic: backend, bbcli, rscan, journal, cronlord, MCP, hooks, slash commands, workflows, skills",
    "model": "model info: /model (show pinned/active) · /model <id> (lmstudio hot-swap only; llama pins at launch)",
    "backend": "swap between local backends mid-session: /backend (show) · /backend llama · /backend lmstudio. Preserves conversation history; refuses if the target isn't reachable.",
    "settings": "show the live config — backend, URL, mode, profile, effort, limits",
    "journal": "tail the shared v2 hunt journal: /journal [-n N] [--class vc] [--target t] [--brain|--argus] · /journal gc [--before Nd] [--keep N] [--dry-run] [--no-drop-garbage] · /journal check",
    "auto": "autonomous hunt pilot: /auto <handle> [...] · /auto status · /auto stop · /auto resume [handle] (replays crashed phases) · /auto retro <handle> · /auto report <handle> [--out path] · /auto config <handle>",
    "pick": "non-biased target picker: /pick [--limit N]  — ranks handles by actual journal evidence (payout/hour, freshness, dead-class count)",
    "campaign": "multi-target autopilot: /campaign h1 h2 h3 [--parallel N] [--budget-each S] [--max-findings-each N] · /campaign status · /campaign stop · /campaign resume · /campaign report [--out path]",
    "digest": "cross-target digest: /digest [--limit N]  — one table over every recently active handle (score, payout/hr, worked/dead/try-next)",
    "prompts": "named prompt templates: /prompts  ·  /prompts show|save|use|delete <name>  ·  /prompts install  — saved attack-methodology prompts with {{var}} templating",
    "phases": "hunt phase catalog: /phases  ·  /phases <name>  ·  /phases --category <cat>  ·  /phases --with-tools  — recon / audit / exploit / finalize with impact-floor + auth signaling; deep view lists ~/tools mapped to the phase",
    "oob": "out-of-band channel for blind SSRF/RCE/XSS: /oob start [--count N]  ·  /oob status  ·  /oob hits [sid]  ·  /oob stop <sid>  — wraps interactsh-client, hits stored at ~/.argus/oob/<sid>/",
    "fzf": "interactive picker (requires fzf): /fzf target | prompt | phase  — pipes the matching list through fzf and runs the deep view on the selection",
    "rce": "classify gf-rce URLs by sub-class: /rce classify <handle> [--probes]  ·  /rce probe <url>  — cgi-cmd-inj / server-eval / command-injection / deserialization / template-inject / ssrf-adjacent, probes substitute a live /oob payload",
    "tools": "two inventories: /tools  (~/tools grouped by phase)  ·  /tools --phase <name>  ·  /tools --unmapped  ·  /tools --bbcli  (~/claude-bug-bounty/tools grouped by function tag — platform-h1, programs-db, scope-mgmt, reports, intel, …)  ·  /tools --bbcli --tag <name>  ·  /tools --bbcli --grep <substring>",
    "jsattack": "kdairatchi's jsattack 2.1+ CLI — JS hunting pipeline: /jsattack all -u <target> · recon · analyze · libs · sourcemaps · secrets · sinks · postmsg · probe · mobile · chain <report.json> · validate · triage · diff · gori",
    "run": "full workflow: /run <handle>  (SMART — auto-picks phases from /fingerprint). Override: --phases a,b,c. Switch LLM in: --mode ai. Preview: --dry-run. Pure tooling by default — no LLM for recon/xss/rce/sqli/ssrf/lfi/cve-match/takeover/cors/cloud-bucket/js-attack.",
    "gaps": "honest list of what sift CAN'T do yet, grouped by severity: /gaps · /gaps important · /gaps moderate · /gaps nit. Each row is a verbatim single-line claim — no paraphrasing, no 'could potentially'.",
    "fingerprint": "tech fingerprint + campaign picker: /fingerprint <handle>. Reads recon output, matches against the tech→phase table (GraphQL/Jenkins/WordPress/Laravel/Node/AWS/OAuth/etc), prints signals + campaigns + a ready-to-paste /run line.",
    "oneliners": "proven bb one-liners: /oneliners · /oneliners <phase> · /oneliners show <id> [<handle>]  (render with target paths substituted) · /oneliners run <id> <handle> --exec  (render + execute in shell). IDs like 'xss/2' are stable across sessions.",
    "multi": "multi-target /run — SMART defaults: /multi <h1> <h2> ...  (auto-picks phases per handle via /fingerprint). Override with --phases or --no-auto. Flags: --mode cli|ai, --dry-run.",
    "history": "recent /run activity from hunt_journal: /history · /history <handle> · /history --limit N. Groups contiguous steps per target into runs, shows target · steps · status mix · elapsed · phases.",
    "next": "what to hunt next, ranked: /next [--limit N]. Reads targets/ + journal + /fingerprint per handle, scores by locked/fresh/campaigns/fail-signal/stale, prints the single-line next command for the top pick.",
    "rerun": "rerun the last /run for a target with the same phases: /rerun <handle> [--mode cli|ai] [--dry-run]. Reads hunt_journal, pulls the phase list from the latest cluster of run-step rows, hands off to /run. Expands batched 'nuclei:a+b+c' back into separate phases.",
    "results": "parse tool outputs from targets/<h>/findings/: /results <handle> [--min-severity high|medium|low] [--limit N]. Reads nuclei/dalfox/ffuf/sqlmap/commix/semgrep outputs, groups by tool, severity-sorts.",
    "arsenal": "arsenal: /arsenal  (launch Go TUI, 200+ cheats, auto-paste selected)  ·  /arsenal html  (open local 310KB field manual in browser)  ·  /arsenal --search <q>  ·  /arsenal --category <c>  ·  /arsenal --where",
    "csv": "import a scope CSV (H1/Bugcrowd/Intigriti): /csv <path> [--handle <h>] [--dry-run]  — writes SCOPE.md + scope/scope.json for the detected handle",
    "recon": "summarize recon/: /recon <handle> [--dupcheck]  ·  /recon snapshot <handle>  ·  /recon diff <handle>  ·  /recon pivot <handle>  — classifier hits sort to top; --dupcheck flags closed classes; snapshot/diff surfaces delta; pivot ranks classes with signal AND no prior report",
    "cron": "schedule argus pilots via CronLord: /cron <handle> <sched> · /cron maintenance · /cron list · /cron run <id> · /cron delete <id> · /cron health",
    "workflow": "run a workflow file: /workflow <path> [--continue-on-error]  — one step per line (bbcli/rscan/retro/report)",
    "mcp": "check the MCP stdio server: /mcp status  — spawns `argus --mcp`, round-trips initialize + tools/list",
    "revert": "roll back the last file-mutating tool call (write_file / edit_file)",
    "commands": "list user-authored slash commands: /commands  ·  /commands install  (copy starter pack)",
    "export": "dump the current session as markdown: /export [--out path] [--with-system-prompt]",
    "share": "write a session dossier into ~/.argus/share and copy its file:// URL to the clipboard",
    "evidence": "PoC evidence bucket: /evidence capture <handle> --name <file> --from last-bbcli [--severity sev] [--vuln-class vc] [--title ...] · /evidence list <handle>",
    "cvss": "CVSS 3.1 Base score — pure-Python calculator: /cvss <vector>",
    "scope": "scope ops: /scope <handle> · /scope diff <handle> · /scope snapshot <handle> · /scope check <handle> <host>…  (deterministic gate: in_scope / out_of_scope / unknown / no_scope_recorded)",
    "intel": "pre-hunt intel surface: /intel <target> [vuln-class]  (bbcli intel + SearXNG CVE follow-up)",
    "dedup": "check a lead against the reports DB: /dedup <handle> [--vuln-class vc]  (passthrough to bbcli)",
    "chain": "chain candidates from a proven finding: /chain <handle> <finding>  (bbcli passthrough) · /chain plan <handle> --from <vuln_class>  (sift planner — cites journal, reports, recon pivot)",
    "replay": "replay a captured request: /replay <request-id>  (passthrough to bbcli)",
    "retest": "re-run a validated finding against the live target: /retest <finding>  (passthrough to bbcli)",
    "lab": "list, inspect, launch, or stop local lab environments: /lab  ·  /lab <name>  ·  /lab run <name> [--dry-run]  ·  /lab stop <name>  (safe-entry allowlist)",
    "import": "drop a HAR from Caido/Burp/DevTools into an evidence bucket: /import <har-path> [--handle H] [--title \"…\"] [--sev H|M|L] [--vc <class>]",
    "target": "scaffold / list / show / lock / dashboard bbcli targets: /target add <handle> [--program <name>] [--platform <plat>]  ·  /target list  ·  /target show <handle>  ·  /target lock <handle>  (freeze SCOPE.md into scope.json so /scope check works)  ·  /target dashboard <handle>  (side-view: scope, recon, evidence, snapshots, journal, jump-points)",
    "recon-run": "TRIGGER recon (not just read it): /recon run <handle> [--mode cli|ai]. DEFAULT --mode cli: runs recon_chain.sh directly, NO LLM. --mode ai: dispatches bbcli brain hunt (LLM). Scope-gated first. Also /recon start | /recon begin.",
    "plan": "plan mode — tool calls return stub results so the model drafts without executing: /plan [on|off]",
    "cost": "transparency meter: tokens, turns, tool calls, elapsed for this session",
    "review": "adversarial self-review of the last assistant turn: /review [additional-focus]",
    "hooks": "lifecycle hooks config: /hooks  ·  /hooks install  — copies starter hooks.toml",
    "capture": "unified finding + evidence + journal capture: /capture <handle> --title \"…\" [--sev H|M|L] [--vc <class>] [--har <path>] [--notes <text>]",
    "search": "friendly searxng wrapper: /search <query>  ·  /search --cve <q>  ·  /search --disclosed <handle>  ·  /search --subs <domain>",
    "dashboard": "one-screen view of every handle: wins, sev-mix, evidence, snapshots, score, try-next",
    "smart": "smart engine router — pick phase+runtime from retro: /smart <handle> [--phase P] [--runtime R] [--run]",
    "new": "start a new session (the current one stays saved)",
    "sessions": "list saved sessions for this folder (/sessions all for every folder)",
    "resume": "resume a session: /resume <number|id>",
    "rename": "rename the current session: /rename <title>",
    "delete": "delete a saved session: /delete <number|id>",
    "profile": f"show or switch role preset ({', '.join(PROFILES)})  ·  /profile audit [<name>]  — shows expected tool/skill references each profile is missing from its role/focus",
    "effort": f"show or set reasoning effort ({', '.join(EFFORT_LEVELS)})",
    "context": "show context usage",
    "compact": "summarize and restart the context now",
    "skills": "list skills grouped by source dir: /skills  ·  /skills --verbose  (surfaces subdirs without SKILL.md)  ·  /skills --source <substring>  — shows ~/.agents/skills, ~/.claude/skills, bundled separately with override counts",
    "memory": "list saved memories",
    "findings": "show the engagement's coverage checklist and findings",
    "report": "write a findings report: /report [path] (default ./argus-report-<id>.md)",
    "reasoning": "expand/collapse the model's thinking (same as Ctrl+O)",
    "quit": "exit (the session is saved)",
}

# Mode-aware categorization for /help. Keys are section titles in display
# order; values are (command_names, description). A command may appear in
# more than one bucket. Anything not listed falls through to "Session".
COMMAND_SECTIONS: list[tuple[str, list[str], str]] = [
    ("Both modes · workspace integration",
     ["bb", "finding", "journal", "pick", "digest", "health"],
     "Workspace surface — bbcli passthrough, shared journal, picker, digest."),
    ("Both modes · autopilot",
     ["auto", "campaign", "cron", "workflow"],
     "Autonomous hunt driver, multi-target campaign, CronLord schedule, workflow files."),
    ("Both modes · introspection",
     ["mcp", "doctor", "commands"],
     "Check the MCP stdio server, the full argus environment, and user slash commands."),
    ("AI mode · tool recovery",
     ["revert", "plan"],
     "Undo the last file-mutating tool call; plan mode stubs tool calls so you can draft without running them."),
    ("AI mode · reflection",
     ["review", "cost"],
     "Adversarial self-review of the last assistant turn; transparency meter for tokens/turns/time."),
    ("Both modes · session export + evidence",
     ["export", "share", "evidence"],
     "Dossier for triagers, local sharing with clipboard copy, PoC evidence bucket."),
    ("Both modes · hunt cycle",
     ["intel", "scope", "csv", "recon", "dedup", "chain", "replay", "retest", "cvss",
      "capture", "import", "search", "smart", "phases", "oob", "rce", "tools",
      "arsenal", "jsattack", "run", "gaps", "fingerprint", "oneliners",
      "multi", "history", "next", "rerun", "results"],
     "Pre-hunt intel, scope ops, dedup/chain/replay/retest, CVSS Base, "
     "one-shot capture + HAR import, SearXNG wrapper, smart engine router."),
    ("Both modes · targets + dashboard",
     ["target", "dashboard", "fzf"],
     "Scaffold ~/claude-bug-bounty/targets/<handle>/ · one-screen or "
     "per-handle view of findings, evidence, scope snapshots, retro."),
    ("Both modes · hooks + starter packs",
     ["hooks", "prompts"],
     "Lifecycle hooks (pre/post tool, session start, pilot start/end), "
     "named prompt templates — see /commands install, /workflow install, "
     "/prompts install for the starter packs."),
    ("Both modes · lab environments",
     ["lab"],
     "Discover, inspect, launch, or stop local lab environments."),
    ("Both modes · settings",
     ["mode", "model", "backend", "settings", "profile", "effort"],
     "Flip between modes, swap model / profile, see live config."),
    ("AI mode only",
     ["compact", "context", "reasoning", "skills", "memory", "findings", "report"],
     "Make sense only when there is an active LLM conversation."),
    ("bbcli mode only",
     ["ai"],
     "/ai asks the model from bbcli mode without flipping modes."),
    ("Session",
     ["new", "sessions", "resume", "rename", "delete", "help", "quit"],
     "Create / load / rename / delete saved sessions."),
]

# Shared v2 journal that bbcli, bbcli-brain, and the leaderboard all read.
# A /finding writes here with technique=argus:<model>, so the leaderboard
# counts argus wins alongside brain-engine probes.
SHARED_JOURNAL = Path("~/.claude-bug-bounty/hunt_journal.jsonl").expanduser()

# Resolution order for the bbcli CLI (see /bb and /health):
#   BBCLI_BIN env var → bbcli on PATH → python3 ~/claude-bug-bounty/tools/bbcli.py
def bbcli_argv() -> list[str] | None:
    env = os.environ.get("BBCLI_BIN", "").strip()
    if env:
        return env.split()
    import shutil
    on_path = shutil.which("bbcli")
    if on_path:
        return [on_path]
    fallback = Path("~/claude-bug-bounty/tools/bbcli.py").expanduser()
    if fallback.exists():
        return [sys.executable, str(fallback)]
    return None


# Qwen3 variant → argus profile. Model names from LM Studio that match one
# of these substrings get auto-routed; "pentest" wins when both match
# (a coder tag is a stronger signal than a generic obliterated/uncensored
# model, but any -coder- in the name beats pentest). The /model command
# honors this, and so does the auto-swap in /health when it first learns
# the active model.
MODEL_PROFILE_RULES = [
    ("coder", "coding"),      # qwen3-coder-* → coding
    ("instruct", "coding"),   # qwen3-instruct-* → coding
    ("obliterated", "pentest"),
    ("uncensored", "pentest"),
    ("abliterated", "pentest"),
]


def profile_for_model(model_id: str) -> str | None:
    """Pick the argus profile best matching an LM Studio model id, or None
    when no rule fires. Caller decides whether to switch (it starts a new
    session) or just display the recommendation."""
    low = (model_id or "").lower()
    for substring, profile in MODEL_PROFILE_RULES:
        if substring in low:
            return profile
    return None

PROMPT_STYLE = Style.from_dict({
    "prompt": "#c084fc bold",
    "bottom-toolbar": "noreverse bg:#1e1b2e #a1a1aa",
    "bottom-toolbar.key": "#c084fc bold",
    "bottom-toolbar.bar": "#c084fc",
    "bottom-toolbar.dim": "#52525b",
})


class SlashCompleter(Completer):
    def get_completions(self, document, complete_event):
        text = document.text_before_cursor
        if text.startswith("/") and " " not in text:
            for cmd, desc in COMMANDS.items():
                if cmd.startswith(text[1:]):
                    yield Completion("/" + cmd, start_position=-len(text), display_meta=desc)


def _print_friendly_error(exc: Exception, agent: "Agent", console: Console) -> None:
    """Translate the most common opaque server errors into a one-liner
    the operator can act on. Falls through to the raw text for anything
    we don't recognize."""
    text = str(exc)
    low = text.lower()
    # LM Studio's "exceed_context_size_error" — the model's n_ctx is
    # smaller than sift's soft_limit, and compaction can't help because
    # even the compacted prompt would exceed it. Tell the operator
    # exactly what to do.
    if "exceed_context_size_error" in text or "exceeds the available context size" in low:
        import re
        tokens = re.search(r"\((\d+) tokens\)\s+exceeds", text)
        ctx = re.search(r"context size \((\d+) tokens\)", text)
        detail = []
        if tokens: detail.append(f"prompt={int(tokens.group(1)):,} tokens")
        if ctx: detail.append(f"model ctx={int(ctx.group(1)):,} tokens")
        console.print(f"  [err]Model context exceeded[/] "
                      f"[muted]({' · '.join(detail) if detail else text[:120]})[/]")
        console.print("  [muted]Fix in order of friction:[/]")
        console.print("    [muted]• raise the model's context in LM Studio (My Models "
                      "→ server config → Context Length)[/]")
        console.print("    [muted]• switch to a longer-ctx model: [accent]/model <id>[/][/]")
        console.print("    [muted]• reset this session:            [accent]/new[/][/]")
        return
    if "Connection refused" in text or "Connection error" in text:
        console.print(f"  [err]Backend disconnected[/] "
                      f"[muted]({agent.cfg.backend} at {agent.cfg.server_url})[/]")
        console.print("  [muted]Check the server, then retry. "
                      "Run [accent]/doctor[/] [muted]to probe.[/]")
        return
    console.print(f"  [err]{type(exc).__name__}: {exc}[/]")


def key_bindings(ui: TerminalUI) -> KeyBindings:
    kb = KeyBindings()

    @kb.add("enter")
    def _(event):
        event.current_buffer.validate_and_handle()

    @kb.add("escape", "enter")
    @kb.add("c-j")
    def _(event):
        event.current_buffer.insert_text("\n")

    @kb.add("c-o")  # expand/collapse the model's thinking (reveals the last one)
    def _(event):
        run_in_terminal(ui.toggle_reasoning)

    return kb


def toolbar(agent: Agent):
    def render():
        c, cfg = agent.conv, agent.cfg
        pct = min(1.0, c.tokens / cfg.soft_limit) if cfg.soft_limit else 0
        filled = round(pct * 10)
        bar = "█" * filled + "░" * (10 - filled)
        title = agent.title or "new session"
        if len(title) > 40:
            title = title[:39] + "…"
        kv = " · <dim>kv saved</dim>" if agent.kv_enabled else ""
        return HTML(
            f" <key>argus</key> · mode <key>{agent.mode}</key> · {_esc(title)} · ctx <bar>{bar}</bar> "
            f"{fmt_k(c.tokens)}/{fmt_k(cfg.soft_limit)} · effort <key>{agent.effort}</key>{kv} ")
    return render


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# -- sessions -----------------------------------------------------------------

def ago(ts: float) -> str:
    s = time.time() - ts
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{int(s // n)}{unit} ago"
    return "just now"


def print_sessions(agent: Agent, console: Console, all_dirs: bool = False) -> list:
    sessions = agent.store.list(None if all_dirs else os.getcwd())
    if not sessions:
        console.print("  [muted]No saved sessions" + ("" if all_dirs else " in this folder") + ".[/]")
        return []
    t = Table(box=None, padding=(0, 2), header_style="muted")
    t.add_column("#", justify="right", style="accent")
    t.add_column("title")
    t.add_column("updated", style="muted")
    t.add_column("msgs", justify="right", style="muted")
    t.add_column("ctx", justify="right", style="muted")
    if all_dirs:
        t.add_column("folder", style="muted")
    for i, s in enumerate(sessions[:20], 1):
        current = " [accent]●[/]" if s.id == agent.session_id else ""
        row = [str(i), Text.from_markup(f"{s.title[:60]}{current}"), ago(s.updated),
               str(s.messages), fmt_k(s.tokens)]
        if all_dirs:
            row.append(s.cwd.replace(str(Path.home()), "~"))
        t.add_row(*row)
    console.print(Padding(t, (0, 0, 0, 2)))
    return sessions


def show_recap(agent: Agent, console: Console) -> None:
    """Print the last exchange so a resumed session has visible context."""
    msgs = [m for m in agent.conv.messages if not m.get("_internal")]
    last_user = next((m for m in reversed(msgs) if m["role"] == "user"), None)
    last_reply = next((m for m in reversed(msgs) if m["role"] == "assistant" and m.get("content")), None)
    if last_user:
        console.print(f"  [accent]❯[/] {last_user['content'][:300]}")
    if last_reply:
        text = last_reply["content"].strip()
        lines = text.splitlines()
        short = "\n".join(lines[:12]) + ("\n\n…" if len(lines) > 12 else "")
        console.print(Padding(Markdown(short), (0, 0, 0, 2)))


def resume_session(agent: Agent, sid: str, console: Console) -> None:
    restored = agent.resume(sid)
    c = agent.conv
    console.print(f"  [ok]Resumed[/] [bold]{agent.title or sid}[/] [muted]· {len(c.messages)} messages · "
                  f"~{fmt_k(c.tokens)} tokens[/]")
    if restored:
        console.print(f"  [muted]KV cache restored ({restored:,} tokens): the next reply starts right away.[/]")
    elif c.tokens > 4000:
        eta = c.tokens / prefill_rate(c.tokens)
        console.print(f"  [warn]The server has to re-read this session's history on the next reply "
                      f"(~{fmt_secs(eta)}).[/] [muted]Start llama-server with --slot-save-path "
                      f"{agent.cfg.kv_dir} to make resume instant.[/]")
    show_recap(agent, console)


def pick_session(agent: Agent, console: Console) -> str | None:
    sessions = print_sessions(agent, console) or print_sessions(agent, console, all_dirs=True)
    if not sessions:
        return None
    try:
        ans = console.input("  [accent]Resume which #?[/] [muted](Enter to cancel)[/] › ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return agent.store.resolve(ans, os.getcwd()) or agent.store.resolve(ans) if ans else None


# -- commands -----------------------------------------------------------------

def _format_retro_section(handle: str, retro) -> str:
    """Build a Markdown block appended to a report. Shows triagers what was
    deliberately explored and what was skipped on this target, so a quiet
    report does not look like a thin one."""
    bullets: list[str] = ["## Hunt methodology", ""]
    bullets.append(f"_Automated hunt over 30 days of journal evidence on `{handle}`._")
    bullets.append("")
    bullets.append(f"- **Attempts:** {retro.total_attempts} probes · "
                   f"**wins (medium+):** {retro.total_wins}")
    if retro.worked:
        worked = ", ".join(f"`{c.vuln_class}`" for c in retro.worked[:8])
        bullets.append(f"- **Classes that landed:** {worked}")
    if retro.dead:
        dead = ", ".join(f"`{c.vuln_class}`" for c in retro.dead[:8])
        bullets.append(f"- **Classes retired (≥3 probes, no medium+ finding):** {dead}")
    if retro.dupes:
        dups = ", ".join(f"`{c}`" for c in retro.dupes[:8])
        bullets.append(f"- **Pre-existing reports (bbcli dedup):** {dups}")
    if retro.try_next:
        tn = ", ".join(f"`{c}`" for c in retro.try_next[:5])
        bullets.append(f"- **Next classes queued (if report is declined):** {tn}")
    if retro.phase_errors:
        errs = ", ".join(f"`{p}` × {c}" for p, c in retro.phase_errors[:5])
        bullets.append(f"- **Engine failures logged:** {errs}")
    bullets.append("")
    bullets.append("<sub>Generated by argus autopilot · "
                   "bbcli brain v2 journal · retro section non-authoritative.</sub>")
    return "\n".join(bullets)


def _handle_campaign(agent: Agent, arg: str, console: Console) -> None:
    """/campaign h1 h2 ...            run pilots in series over the handles
       /campaign h1 h2 --parallel N   up to N concurrent pilots
       /campaign status               current state + per-handle progress
       /campaign stop                 stop the campaign and all its pilots
    Flags: --budget-each S  --max-findings-each N  --phases csv
    """
    import shlex
    from argus.campaign import Campaign
    from argus.autopilot import DEFAULT_PHASES

    tokens = shlex.split(arg) if arg else []
    if not tokens:
        console.print("  [err]Usage: /campaign <h1> <h2> ... [flags]  or  /campaign status|stop[/]")
        return
    head = tokens[0]

    if head == "status":
        c = getattr(agent, "campaign", None)
        if not c:
            console.print("  [muted]No campaign in this session.[/]")
            return
        tag = "[ok]running[/]" if c.is_running() else "[muted]idle[/]"
        console.print(f"  {tag} {c.state.summary()}")
        if c.state.finished:
            console.print(f"  [muted]finished:[/] {', '.join(c.state.finished)}")
        return

    if head == "stop":
        c = getattr(agent, "campaign", None)
        if not c or not c.is_running():
            console.print("  [muted]No campaign running.[/]")
            return
        c.stop(reason="user")
        console.print("  [muted]Stop requested — pilots will stop their current phases.[/]")
        return

    if head == "report":
        # /campaign report [--out path]
        # Rolls up one Markdown file spanning every handle the current
        # (or most recent) campaign finished. Each handle gets its retro
        # section built by _format_retro_section.
        from argus.retro import compute as _retro_compute
        from argus.autopilot import unfinished_campaign_handles
        out_path = None
        i = 1
        while i < len(tokens):
            if tokens[i] == "--out" and i + 1 < len(tokens):
                out_path = Path(tokens[i + 1]).expanduser()
                i += 2; continue
            console.print(f"  [err]Unknown /campaign report flag {tokens[i]!r}[/]")
            return
        c = getattr(agent, "campaign", None)
        if c and c.state.finished:
            handles = list(c.state.finished)
            mode_line = f"_mode={c.state.mode}_ · "
        else:
            info = unfinished_campaign_handles(max_age_h=72)
            if not info:
                console.print("  [muted]No campaign to report on (no recent campaign-start/end in the journal).[/]")
                return
            handles = info["finished"] or info["handles"]
            mode_line = f"_mode={info['mode']}_ · "
        if not handles:
            console.print("  [muted]Campaign has no finished handles yet.[/]")
            return
        import datetime as _dt
        ts = _dt.datetime.now().strftime("%Y-%m-%d")
        out = out_path or Path.cwd() / f"argus-campaign-{ts}.md"
        parts: list[str] = [
            f"# Campaign report — {ts}",
            "",
            f"{mode_line}_handles={len(handles)}_",
            "",
        ]
        # Per-handle retro sections.
        total_wins = total_attempts = 0
        for h in handles:
            try:
                r = _retro_compute(h)
            except Exception:
                continue
            total_wins += r.total_wins
            total_attempts += r.total_attempts
            parts.append(f"## `{h}`")
            parts.append("")
            parts.append(_format_retro_section(h, r)
                         .replace("## Hunt methodology", "### Hunt methodology")
                         .replace("_Automated hunt over 30 days of journal evidence on ",
                                  "_30-day retrospective on "))
            parts.append("")
        parts.insert(3, f"Totals across campaign: **{total_wins}** wins / "
                        f"**{total_attempts}** probes over {len(handles)} handles.")
        body = "\n".join(parts)
        try:
            out.write_text(body)
        except OSError as e:
            console.print(f"  [err]Could not write {out}: {e}[/]")
            return
        console.print(f"  [ok]Campaign report written:[/] {out} "
                      f"[muted]({len(body):,} bytes · {len(handles)} handles · "
                      f"{total_wins}/{total_attempts} wins)[/]")
        return

    if head == "resume":
        from argus.autopilot import unfinished_campaign_handles
        info = unfinished_campaign_handles(max_age_h=48)
        if not info:
            console.print("  [muted]No unfinished campaigns in the last 48h.[/]")
            return
        remaining = info["remaining"]
        if not remaining:
            console.print("  [muted]Last campaign completed cleanly; nothing to resume.[/]")
            return
        existing = getattr(agent, "campaign", None)
        if existing and existing.is_running():
            console.print("  [err]Campaign already running — /campaign stop first.[/]")
            return
        def _event(msg: str) -> None:
            console.print(f"  [muted][campaign][/] {msg}")
        c = Campaign(remaining, mode=info["mode"], parallel=2,
                     budget_each_s=info["budget_each_s"],
                     max_findings_each=info["max_findings_each"],
                     phases=DEFAULT_PHASES, on_event=_event)
        agent.campaign = c
        console.print(f"  [ok]Resuming campaign[/] "
                      f"[muted]({len(remaining)}/{len(info['handles'])} handles left — "
                      f"finished:[/] {', '.join(info['finished']) or 'none'}[muted])[/]")
        console.print(f"  [muted]remaining: {', '.join(remaining)} · mode={info['mode']}[/]")
        c.start()
        return

    # Parse handles up to the first flag.
    handles: list[str] = []
    i = 0
    while i < len(tokens) and not tokens[i].startswith("--"):
        handles.append(tokens[i])
        i += 1
    if not handles:
        console.print("  [err]No handles given.[/]")
        return

    parallel = 1
    mode = "series"
    budget_each = 1800
    max_findings_each = 5
    phases = DEFAULT_PHASES
    while i < len(tokens):
        t = tokens[i]
        if t == "--parallel" and i + 1 < len(tokens):
            parallel = int(tokens[i + 1]); mode = "parallel"
            i += 2; continue
        if t == "--budget-each" and i + 1 < len(tokens):
            budget_each = int(tokens[i + 1]); i += 2; continue
        if t == "--max-findings-each" and i + 1 < len(tokens):
            max_findings_each = int(tokens[i + 1]); i += 2; continue
        if t == "--phases" and i + 1 < len(tokens):
            phases = tuple(x.strip() for x in tokens[i + 1].split(",") if x.strip())
            i += 2; continue
        console.print(f"  [err]Unknown /campaign flag {t!r}[/]")
        return

    existing = getattr(agent, "campaign", None)
    if existing and existing.is_running():
        console.print("  [err]Campaign already running — /campaign stop first.[/]")
        return

    def _event(msg: str) -> None:
        console.print(f"  [muted][campaign][/] {msg}")

    c = Campaign(handles, mode=mode, parallel=parallel,
                 budget_each_s=budget_each,
                 max_findings_each=max_findings_each,
                 phases=phases, on_event=_event)
    agent.campaign = c
    console.print(f"  [ok]Campaign armed:[/] handles=[accent]{','.join(handles)}[/] "
                  f"mode=[accent]{mode}[/]"
                  + (f" parallel=[accent]{parallel}[/]" if mode == "parallel" else "")
                  + f" budget-each=[accent]{budget_each}s[/] "
                  f"max-findings-each=[accent]{max_findings_each}[/]")
    c.start()


def _handle_workflow(arg: str, console: Console) -> None:
    """/workflow <path> [--continue-on-error] — run a workflow file.
    /workflow install                        — copy starter .wf files
                                                 (morning, retest-cycle,
                                                  nightly-sweep) to
                                                 ~/.argus/workflows/
    /workflow list                           — list installed workflows

    Format: one step per line.
        bbcli <subcommand> <args...>
        rscan <args...>
        retro <handle>
        report <handle> [--out path]
    Variables: $DATE, $EPOCH. Comments: #. Continuation: trailing \\.
    """
    import shlex
    from argus import workflow as wf_mod
    from argus.workflow import run as wf_run
    tokens = shlex.split(arg) if arg else []
    if tokens and tokens[0] == "install":
        n = wf_mod.install_starters()
        if n == 0:
            console.print(f"  [muted]Nothing new to install — every starter "
                          f"already exists at {wf_mod.WORKFLOWS_DIR}[/]")
        else:
            console.print(f"  [ok]Installed[/] {n} starter workflow(s) "
                          f"[muted]→ {wf_mod.WORKFLOWS_DIR}[/]")
        return
    if tokens and tokens[0] == "list":
        wf_mod.WORKFLOWS_DIR.mkdir(parents=True, exist_ok=True)
        files = sorted(wf_mod.WORKFLOWS_DIR.glob("*.wf"))
        if not files:
            console.print(f"  [muted]No workflows at {wf_mod.WORKFLOWS_DIR}[/]")
            console.print("  [muted]Run [accent]/workflow install[/] [muted]to copy starters.[/]")
            return
        t = Table(box=None, padding=(0, 2))
        t.add_column("name", style="accent"); t.add_column("path", style="muted")
        for f in files:
            t.add_row(f.stem, str(f))
        console.print(Padding(t, (0, 0, 0, 2)))
        return
    if not tokens:
        console.print("  [err]Usage: /workflow <path> [--continue-on-error]  ·  "
                      "/workflow install  ·  /workflow list[/]")
        return
    cont = False
    path: Path | None = None
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--continue-on-error":
            cont = True; i += 1; continue
        if path is None and not t.startswith("-"):
            path = Path(t).expanduser(); i += 1; continue
        console.print(f"  [err]Unknown /workflow argument {t!r}[/]")
        return
    if path is None or not path.exists():
        console.print(f"  [err]Workflow file not found: {path}[/]")
        return
    def _event(msg: str) -> None:
        console.print(f"  [muted][wf][/] {msg}")
    try:
        result = wf_run(path, continue_on_error=cont, on_event=_event)
    except SyntaxError as e:
        console.print(f"  [err]{e}[/]")
        return
    marker = "err" if result.stopped_on_error else "ok"
    console.print(f"  [{marker}]{result.summary()}[/]")
    for sr in result.steps_run:
        tag = "ok" if sr.exit_code == 0 else "err"
        console.print(f"    [{tag}]{sr.step.kind:6}[/] "
                      f"[muted]line {sr.step.line_no}[/] "
                      f"[muted]{sr.duration_s:.1f}s exit={sr.exit_code}[/]")


def _handle_mcp(arg: str, console: Console) -> None:
    """/mcp status — launch a child `argus --mcp`, run initialize +
    tools/list against it over stdio, print the result, shut it down.

    This is a health check: it confirms the MCP server actually serves,
    not just that `argus --mcp` is a flag.
    """
    import json, subprocess, sys, shlex
    tokens = shlex.split(arg) if arg else []
    sub = tokens[0] if tokens else "status"
    if sub != "status":
        console.print(f"  [err]Unknown /mcp subcommand {sub!r}  (try: status)[/]")
        return
    # Use the same Python that's running argus — most reliable path.
    cmd = [sys.executable, "-m", "argus", "--mcp"]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1)
    except OSError as e:
        console.print(f"  [err]Could not spawn MCP server: {e}[/]")
        return
    assert proc.stdin and proc.stdout
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    try:
        for m in messages:
            proc.stdin.write(json.dumps(m) + "\n")
        proc.stdin.flush()
        # Read exactly two responses (init + tools/list).
        init_line = proc.stdout.readline()
        tools_line = proc.stdout.readline()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
    try:
        init = json.loads(init_line).get("result", {})
        tl = json.loads(tools_line).get("result", {})
    except (json.JSONDecodeError, AttributeError):
        console.print("  [err]MCP server did not return a parseable response[/]")
        err = proc.stderr.read() if proc.stderr else ""
        if err:
            console.print(f"  [muted]stderr:[/] {err[:500]}")
        return
    si = init.get("serverInfo", {})
    console.print(f"  [ok]MCP server up[/] "
                  f"[muted]{si.get('name', '?')} v{si.get('version', '?')} "
                  f"· protocol {init.get('protocolVersion', '?')}[/]")
    tools = tl.get("tools", [])
    console.print(f"  [muted]{len(tools)} tools:[/]")
    for t in tools:
        desc = t.get("description", "")
        if len(desc) > 72:
            desc = desc[:72] + "…"
        console.print(f"    [accent]{t.get('name'):24}[/] [muted]{desc}[/]")


def _handle_export(agent: Agent, arg: str, console: Console) -> None:
    """/export [--out path] [--with-system-prompt]
    Dump the current session as a markdown dossier."""
    import shlex
    from argus import session_export
    tokens = shlex.split(arg) if arg else []
    out_path: Path | None = None
    include_sys = False
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--out" and i + 1 < len(tokens):
            out_path = Path(tokens[i + 1]).expanduser(); i += 2; continue
        if t == "--with-system-prompt":
            include_sys = True; i += 1; continue
        console.print(f"  [err]Unknown /export flag {t!r}[/]")
        return
    if out_path is None:
        import time as _t
        stamp = _t.strftime("%Y%m%d-%H%M%S", _t.gmtime())
        out_path = Path.cwd() / f"argus-session-{stamp}.md"
    try:
        res = session_export.export_to(agent, out_path,
                                         include_system_prompt=include_sys)
    except OSError as e:
        console.print(f"  [err]Could not write {out_path}: {e}[/]")
        return
    console.print(f"  [ok]Exported[/] {res.path} "
                  f"[muted]({res.size_bytes:,} bytes · {res.messages} messages)[/]")


def _handle_share(agent: Agent, arg: str, console: Console) -> None:
    """/share [--with-system-prompt]
    Write a dossier into ~/.argus/share/ and copy its file:// URL to the
    clipboard if xclip/pbcopy/wl-copy is available."""
    import shlex
    from argus import session_export
    tokens = shlex.split(arg) if arg else []
    include_sys = "--with-system-prompt" in tokens
    res = session_export.share(agent, include_system_prompt=include_sys)
    url = f"file://{res.path}"
    console.print(f"  [ok]Shared[/] {url}")
    console.print(f"  [muted]{res.size_bytes:,} bytes · {res.messages} messages"
                  + (f" · copied to clipboard" if res.clipboard_updated else "")
                  + "[/]")


def _handle_evidence(agent: Agent, arg: str, console: Console) -> None:
    """/evidence <subcommand>
       capture <handle> --name <file> [--from last-bbcli] [--severity sev]
                        [--vuln-class vc] [--title ...]
         Stash evidence into ~/.argus/evidence/<handle>/<finding-id>/.
         --from last-bbcli uses the last bbcli ring-buffer output as the
         file payload (handy for proving a bbcli dedup run or a hunt
         phase's finding).
       list <handle>
         Print every bucket for the handle, newest first.
    """
    import shlex
    from argus import evidence, cross_mode
    tokens = shlex.split(arg) if arg else []
    if not tokens or tokens[0] not in ("capture", "list"):
        console.print("  [err]Usage: /evidence capture <handle> --name <file> [...] · "
                      "/evidence list <handle>[/]")
        return
    if tokens[0] == "list":
        if len(tokens) < 2:
            console.print("  [err]Usage: /evidence list <handle>[/]")
            return
        buckets = evidence.list_for_handle(tokens[1])
        if not buckets:
            console.print(f"  [muted]No evidence for {tokens[1]!r} yet.[/]")
            return
        t = Table(box=None, padding=(0, 2))
        t.add_column("id", style="accent"); t.add_column("sev", style="muted")
        t.add_column("class", style="muted"); t.add_column("title", style="muted")
        t.add_column("files", style="muted")
        for b in buckets:
            t.add_row(b.get("finding_id", "?"), b.get("severity", ""),
                      b.get("vuln_class", ""), (b.get("title", "") or "")[:40],
                      ", ".join(b.get("_files", []))[:60])
        console.print(Padding(t, (0, 0, 0, 2)))
        return
    # capture
    if len(tokens) < 2:
        console.print("  [err]Usage: /evidence capture <handle> --name <file> [...][/]")
        return
    handle = tokens[1]
    name: str | None = None
    source: str | None = None
    severity = "medium"
    vuln_class = ""
    title = ""
    i = 2
    while i < len(tokens):
        t = tokens[i]
        if t == "--name" and i + 1 < len(tokens):
            name = tokens[i + 1]; i += 2; continue
        if t == "--from" and i + 1 < len(tokens):
            source = tokens[i + 1]; i += 2; continue
        if t == "--severity" and i + 1 < len(tokens):
            severity = tokens[i + 1]; i += 2; continue
        if t == "--vuln-class" and i + 1 < len(tokens):
            vuln_class = tokens[i + 1]; i += 2; continue
        if t == "--title" and i + 1 < len(tokens):
            title = tokens[i + 1]; i += 2; continue
        console.print(f"  [err]Unknown /evidence capture flag {t!r}[/]")
        return
    if name is None:
        console.print("  [err]/evidence capture requires --name <filename>[/]")
        return
    # Resolve payload source.
    payload: bytes | str
    if source == "last-bbcli":
        entries = cross_mode.recent(1)
        if not entries:
            console.print("  [muted]No bbcli output captured this session yet.[/]")
            return
        payload = entries[-1].output
    elif source is None:
        console.print("  [err]/evidence capture requires --from last-bbcli (more sources TBD)[/]")
        return
    else:
        console.print(f"  [err]Unknown source {source!r}  — only last-bbcli supported today[/]")
        return
    f = evidence.create_bucket(handle, severity=severity, vuln_class=vuln_class,
                                 title=title)
    written = evidence.capture(f, name, payload)
    console.print(f"  [ok]Captured[/] [accent]{written}[/] "
                  f"[muted]— bucket={f.bucket()}[/]")


def _handle_hooks(arg: str, console: Console) -> None:
    """/hooks           — show the live hook config file path + spec count
    /hooks install    — copy the starter hooks.toml if one isn't present
    """
    from argus import hooks
    arg = arg.strip()
    if arg == "install":
        copied, path = hooks.install_starter()
        if copied:
            console.print(f"  [ok]Installed starter[/] [muted]→ {path}[/]")
            console.print("  [muted]Edit it to suit your workflow; "
                          "argus loads it on next session start.[/]")
        elif path.exists():
            console.print(f"  [muted]Already present at {path} — "
                          f"not overwriting your edits.[/]")
        else:
            console.print(f"  [err]Could not install starter to {path}[/]")
        return
    # Default: status
    if not hooks.HOOKS_PATH.exists():
        console.print(f"  [muted]No hooks config at {hooks.HOOKS_PATH}[/]")
        console.print("  [muted]Run [accent]/hooks install[/] [muted]to seed a starter.[/]")
        return
    specs = hooks._load_specs()
    t = Table(box=None, padding=(0, 2))
    t.add_column("event", style="accent"); t.add_column("count", style="muted")
    for event in hooks.EVENTS:
        n = len(specs.get(event, []))
        if n:
            t.add_row(event, str(n))
    console.print(Padding(t, (0, 0, 0, 2)))
    console.print(f"  [muted]Config: {hooks.HOOKS_PATH}[/]")


def _handle_capture(agent: Agent, arg: str, console: Console) -> None:
    """/capture <handle> --title "<title>" [--sev H|M|L] [--vc <class>]
                [--har <path>] [--notes <text>]

    Unified: one command writes a journal entry, creates an evidence
    bucket, and (if --har is given) copies the HAR into it. Closes the
    loop that /finding and /evidence used to split.
    """
    import shlex
    from argus import evidence
    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /capture <handle> --title \"<title>\" "
                      "[--sev H|M|L] [--vc <class>] [--har <path>] "
                      "[--notes <text>][/]")
        return
    handle = tokens[0]
    kwargs = {"severity": "medium", "vuln_class": "", "title": "",
              "har": None, "notes": ""}
    i = 1
    sev_map = {"H": "high", "M": "medium", "L": "low",
               "C": "critical", "I": "info"}
    while i < len(tokens):
        t = tokens[i]
        if t in ("--title",) and i + 1 < len(tokens):
            kwargs["title"] = tokens[i + 1]; i += 2; continue
        if t in ("--sev", "--severity") and i + 1 < len(tokens):
            v = tokens[i + 1]
            kwargs["severity"] = sev_map.get(v.upper(), v.lower())
            i += 2; continue
        if t in ("--vc", "--vuln-class") and i + 1 < len(tokens):
            kwargs["vuln_class"] = tokens[i + 1]; i += 2; continue
        if t == "--har" and i + 1 < len(tokens):
            kwargs["har"] = tokens[i + 1]; i += 2; continue
        if t == "--notes" and i + 1 < len(tokens):
            kwargs["notes"] = tokens[i + 1]; i += 2; continue
        console.print(f"  [err]Unknown /capture argument: {t}[/]")
        return
    if not kwargs["title"]:
        console.print("  [err]/capture requires --title \"<title>\"[/]")
        return
    f = evidence.create_bucket(handle,
                                severity=kwargs["severity"],
                                vuln_class=kwargs["vuln_class"],
                                title=kwargs["title"])
    bucket = f.bucket()
    # If a campaign is active, record this capture as part of it so
    # /campaign report picks it up alongside the pilot's own findings.
    campaign_id = None
    try:
        campaign_id = getattr(agent, "active_campaign_id", None)
        if campaign_id:
            attrs = {"campaign_id": campaign_id,
                     "finding_id": f.finding_id,
                     "evidence_bucket": str(bucket)}
            (bucket / "campaign.json").write_text(json.dumps(attrs, indent=2))
    except Exception:
        pass
    if kwargs["har"]:
        har_src = Path(kwargs["har"]).expanduser()
        if har_src.exists():
            evidence.capture(f, "request.har", har_src.read_bytes())
        else:
            console.print(f"  [warn]HAR not found: {har_src}[/]")
    if kwargs["notes"]:
        evidence.capture(f, "notes.md", kwargs["notes"])
    console.print(f"  [ok]Captured[/] {f.finding_id} "
                  f"[muted]({kwargs['severity']} · {kwargs['vuln_class'] or '—'})[/]")
    console.print(f"  [muted]Bucket:[/] {bucket}")
    console.print(f"  [muted]Journal row written to "
                  f"{evidence.SHARED_JOURNAL}[/]")
    if campaign_id:
        console.print(f"  [muted]Attached to campaign [accent]{campaign_id}[/][/]")


def _handle_target(arg: str, console: Console) -> None:
    """/target add <handle> [--program <name>] [--platform <plat>]
    /target list
    /target show <handle>

    Scaffolds ~/claude-bug-bounty/targets/<handle>/ with stub SCOPE.md,
    RULES.md, INTEL.md plus the standard subdirs (scope/ recon/ findings/
    source-audit/ testplans/ _logs/). Idempotent — existing files are
    left alone, so you can rerun safely.
    """
    import shlex
    from argus import targets as targets_mod
    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens or tokens[0] == "list":
        rows = targets_mod.list_all()
        if not rows:
            console.print(f"  [muted]No targets at {targets_mod.TARGETS_ROOT}[/]")
            console.print("  [muted]Run [accent]/target add <handle>[/] "
                          "[muted]to scaffold one.[/]")
            return
        t = Table(box=None, padding=(0, 2))
        t.add_column("handle", style="accent")
        t.add_column("scope", style="muted")
        t.add_column("rules", style="muted")
        t.add_column("intel", style="muted")
        t.add_column("recon", style="muted", justify="right")
        t.add_column("findings", style="muted", justify="right")
        for r in rows:
            def mk(b): return "[ok]✓[/]" if b else "[err]·[/]"
            t.add_row(r["handle"], mk(r["has_scope"]), mk(r["has_rules"]),
                      mk(r["has_intel"]),
                      str(r["recon_files"]) if r["recon_files"] else "·",
                      str(r["finding_files"]) if r["finding_files"] else "·")
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print(f"  [muted]Root:[/] {targets_mod.TARGETS_ROOT}")
        return

    if tokens[0] == "add":
        if len(tokens) < 2:
            console.print("  [err]Usage: /target add <handle> "
                          "[--program <name>] [--platform <plat>][/]")
            return
        handle = tokens[1]
        program = ""
        platform = ""
        i = 2
        while i < len(tokens):
            t = tokens[i]
            if t == "--program" and i + 1 < len(tokens):
                program = tokens[i + 1]; i += 2; continue
            if t == "--platform" and i + 1 < len(tokens):
                platform = tokens[i + 1]; i += 2; continue
            console.print(f"  [err]Unknown /target arg: {t}[/]")
            return
        td = targets_mod.add(handle, program=program, platform=platform)
        marker = "accent" if td.existed else "ok"
        verb = "Updated" if td.existed else "Scaffolded"
        console.print(f"  [{marker}]{verb}[/] [accent]{td.handle}[/] "
                      f"[muted]→ {td.path}[/]")
        if td.files_created:
            console.print(f"  [muted]files created:[/] "
                          + ", ".join(td.files_created))
        if td.subdirs_created:
            console.print(f"  [muted]subdirs created:[/] "
                          + ", ".join(td.subdirs_created))
        console.print(f"  [muted]Next: edit SCOPE.md and run "
                      f"[accent]/scope snapshot {td.handle}[/] "
                      "[muted]to lock a baseline.[/]")
        return

    if tokens[0] == "show":
        if len(tokens) < 2:
            console.print("  [err]Usage: /target show <handle>[/]")
            return
        data = targets_mod.show(tokens[1])
        if not data:
            console.print(f"  [err]No target at "
                          f"{targets_mod.path_for(tokens[1])}[/]")
            return
        console.print(f"  [accent]{data['handle']}[/] [muted]— {data['path']}[/]")
        for key, label in (("scope_md_head", "SCOPE.md head"),
                            ("rules_md_head", "RULES.md head"),
                            ("intel_md_head", "INTEL.md head")):
            if data.get(key):
                console.print(Padding(f"[muted]── {label} ──[/]", (1, 0, 0, 2)))
                console.print(Padding(data[key], (0, 0, 0, 2)))
        if "scope_json" in data:
            console.print(Padding("[muted]── scope.json ──[/]", (1, 0, 0, 2)))
            console.print(Padding(json.dumps(data["scope_json"], indent=2),
                                   (0, 0, 0, 2)))
        return

    if tokens[0] == "lock":
        if len(tokens) < 2:
            console.print("  [err]Usage: /target lock <handle>[/]")
            return
        handle = tokens[1].strip().lower()
        _target_lock(handle, console)
        return

    if tokens[0] == "dashboard":
        if len(tokens) < 2:
            console.print("  [err]Usage: /target dashboard <handle>[/]")
            return
        handle = tokens[1].strip().lower()
        _target_dashboard(handle, console)
        return

    console.print(f"  [err]Unknown /target subcommand: {tokens[0]}[/]")
    console.print("  [muted]Try: /target add <handle>  ·  /target list  "
                  "·  /target show <handle>  ·  /target lock <handle>  "
                  "·  /target dashboard <handle>[/]")


# ---------------------------------------------------------------------------
# /target lock — extract in/out-of-scope patterns from an existing
# SCOPE.md (bbcli-sync style or csv-import markers) and write
# scope/scope.json. This is what the honest-audit review asked for:
# a one-step "freeze current scope" that makes /scope check work
# reliably on targets scaffolded by bbcli.
# ---------------------------------------------------------------------------

def _target_lock(handle: str, console: Console) -> None:
    import json as _json
    from argus import scope_gate, targets as targets_mod

    tdir = targets_mod.TARGETS_ROOT / handle
    if not tdir.is_dir():
        console.print(f"  [err]No target at {tdir}[/] "
                       f"[muted](run [accent]/target add {handle}[/] [muted]first)[/]")
        return

    # scope_gate's internal loaders know every supported SCOPE.md shape.
    in_list, out_list, src = scope_gate._load_scope_md(handle)
    if not in_list and not out_list:
        # Try scope.json too — maybe already locked, just surface it.
        in_j, out_j, src_j = scope_gate._load_scope_json(handle)
        if in_j or out_j:
            console.print(f"  [ok]Already locked[/] "
                           f"[muted]→ {src_j} "
                           f"({len(in_j)} in · {len(out_j)} out)[/]")
            return
        console.print(f"  [err]Can't lock: no parsable scope in[/] "
                       f"[muted]{tdir}/SCOPE.md or {tdir}/scope/scope.json. "
                       "Either edit SCOPE.md (use `## In-scope` / "
                       "`## Out-of-scope` headings with `- `pattern`` "
                       "lines) or run [accent]/csv <path>[/] "
                       "[muted]with a scope CSV.[/]")
        return

    scope_dir = tdir / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    out_path = scope_dir / "scope.json"
    payload = {
        "handle": handle,
        "source": str(src) if src else "",
        "in_scope": [{"identifier": p} for p in in_list],
        "out_of_scope": [{"identifier": p} for p in out_list],
    }
    out_path.write_text(_json.dumps(payload, indent=2))
    console.print(f"  [ok]Locked[/] [accent]{handle}[/] "
                   f"[muted]→ {out_path}[/]")
    console.print(f"  [muted]in-scope: {len(in_list)} · "
                   f"out-of-scope: {len(out_list)} · "
                   f"source: {src.name if src else '?'}[/]")

    # Bootstrap apks.txt and binaries.txt from SCOPE.md asset
    # blocks. Both land under sift's own runs dir, not bbcli's
    # targets/<h>/, and both are the input lists their respective
    # phases (mobile-app, binary-*) consume.
    from argus import paths as sift_paths

    def _seed(name: str, assets: list[str], label: str) -> None:
        if not assets:
            return
        dst = sift_paths.runs_root(handle) / name
        if not dst.exists() or not dst.read_text().strip():
            dst.write_text("\n".join(assets) + "\n")
            console.print(f"  [ok]{name}[/] [muted]→ {dst} "
                           f"({len(assets)} {label} asset(s) seeded — "
                           f"unblocks {label} phase)[/]")
        else:
            console.print(f"  [muted]{name} exists at {dst} · "
                           f"{len(assets)} {label} asset(s) in scope "
                           "(not overwriting)[/]")

    _seed("apks.txt", scope_gate.extract_mobile_assets(handle),
            "mobile-app")
    _seed("binaries.txt", scope_gate.extract_binary_assets(handle),
            "binary")

    console.print(f"  [muted]Next: [accent]/scope check {handle} "
                   "<host>[/] [muted]to verify any host against the "
                   "locked gate.[/]")


# ---------------------------------------------------------------------------
# /target dashboard — side-view of everything collected for one handle.
# Scope, recon, findings, evidence, OOB, snapshots, recent journal rows.
# Clickable navigation via /fzf isn't literally clickable in a TTY but
# this view surfaces every path and command so the operator can jump in
# one hop.
# ---------------------------------------------------------------------------

def _target_dashboard(handle: str, console: Console) -> None:
    from argus import targets as targets_mod, scope_gate, evidence as _ev
    from argus.recon_summary import summarize as _recon_summarize

    tdir = targets_mod.TARGETS_ROOT / handle
    if not tdir.is_dir():
        console.print(f"  [err]No target at {tdir}[/]")
        return

    console.print(f"  [accent]── {handle} ──[/] [muted]{tdir}[/]")

    # Scope
    in_j, out_j, src_j = scope_gate._load_scope_json(handle)
    if src_j:
        console.print(f"    [ok]scope.json[/] [muted]{src_j.name} · "
                       f"{len(in_j)} in · {len(out_j)} out[/]")
    else:
        in_m, out_m, src_m = scope_gate._load_scope_md(handle)
        if src_m:
            console.print(f"    [muted]SCOPE.md[/] [muted]{src_m.name} · "
                           f"{len(in_m)} in · {len(out_m)} out · "
                           "run [accent]/target lock[/] [muted]to freeze[/]")
        else:
            console.print(f"    [err]no scope[/] [muted]run /csv or edit SCOPE.md[/]")

    # Recon
    try:
        rs = _recon_summarize(handle)
        if rs and rs.files:
            total = sum(f.hits for f in rs.files) if hasattr(rs, 'files') else 0
            top3 = ", ".join(f.name for f in getattr(rs, 'priority_files', [])[:3])
            console.print(f"    [accent]recon[/] [muted]{len(rs.files)} files"
                           + (f" · priority: {top3}" if top3 else "") + "[/]")
        else:
            console.print(f"    [muted]recon[/] [muted]empty — run bbcli recon or populate {tdir}/recon/[/]")
    except Exception as e:
        console.print(f"    [muted]recon[/] [muted]{type(e).__name__}: {str(e)[:60]}[/]")

    # Evidence
    try:
        root = _ev.EVIDENCE_ROOT / handle
        if root.is_dir():
            buckets = [p for p in root.iterdir() if p.is_dir()]
            console.print(f"    [accent]evidence[/] [muted]{len(buckets)} bucket(s)[/]")
            for b in buckets[:5]:
                console.print(f"      [muted]{b.name}[/]")
            if len(buckets) > 5:
                console.print(f"      [muted]… + {len(buckets) - 5} more[/]")
        else:
            console.print(f"    [muted]evidence[/] [muted]none — run /capture[/]")
    except Exception:
        pass

    # Snapshots
    snap_root = Path.home() / ".argus" / "scope-snapshots" / handle
    if snap_root.is_dir():
        snaps = sorted(snap_root.glob("*.json"))
        console.print(f"    [muted]scope snapshots[/] [muted]{len(snaps)} total[/]")

    # Findings dir
    fdir = tdir / "findings"
    if fdir.is_dir():
        md_count = sum(1 for p in fdir.iterdir()
                        if p.is_file() and p.suffix in (".md", ".txt"))
        console.print(f"    [muted]findings/[/] [muted]{md_count} file(s)[/]")

    # Recent journal rows
    try:
        from argus.v2_journal import load as _j_load
        rows = [r for r in _j_load() if r.get("target", "").lower() == handle]
        rows.sort(key=lambda r: r.get("ts", ""), reverse=True)
        if rows:
            console.print(f"    [accent]journal[/] [muted]{len(rows)} row(s) — last 3:[/]")
            for r in rows[:3]:
                vc = r.get("vuln_class") or r.get("technique") or r.get("action") or "?"
                ts = (r.get("ts") or "")[:19]
                console.print(f"      [muted]{ts} · {vc}[/]")
    except Exception:
        pass

    # Live OOB sessions touching this handle? We can't tell from the
    # oob module directly (sessions aren't handle-tagged), so just
    # surface the total alive count as a nudge.
    try:
        from argus import oob as _oob
        alive = [s for s in _oob.status() if s.alive]
        if alive:
            console.print(f"    [muted]OOB[/] [muted]{len(alive)} session(s) alive — "
                           f"available for blind primitives[/]")
    except Exception:
        pass

    # Jump-points — the "clickable" dashboard the operator asked for.
    # fzf-friendly: each row names a concrete command to run next.
    console.print()
    console.print(f"  [muted]Jump points:[/]")
    console.print(f"    [accent]/scope check {handle} <host>[/]")
    console.print(f"    [accent]/recon {handle}[/] [muted]· /recon pivot {handle}[/]")
    console.print(f"    [accent]/rce classify {handle}[/]")
    console.print(f"    [accent]/chain plan {handle} --from <class>[/]")
    console.print(f"    [accent]/capture {handle} --title \"…\" --sev H --vc <class>[/]")
    console.print(f"    [accent]/auto report {handle}[/]")


def _handle_import(agent: Agent, arg: str, console: Console) -> None:
    """/import <har-path> [--handle H] [--title "…"] [--sev H|M|L] [--vc <class>]

    Drop a HAR from Caido/Burp/DevTools onto argus. Auto-fills:
      - handle: first URL's hostname (strip leading `www.`)
      - title:  "{method} {url_path}" of the first entry
      - severity: medium (override with --sev)
    Builds an evidence bucket, copies the HAR in, mirrors the row to
    the journal. One-shot companion to /capture for the common path:
    "I have a request, give me a bucket."
    """
    import shlex
    from urllib.parse import urlparse
    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /import <har-path> [--handle H] "
                      "[--title \"…\"] [--sev H|M|L] [--vc <class>][/]")
        return
    har_path = Path(tokens[0]).expanduser()
    if not har_path.exists():
        console.print(f"  [err]HAR not found: {har_path}[/]")
        return
    handle = None
    title = None
    severity = "medium"
    vuln_class = ""
    i = 1
    sev_map = {"H": "high", "M": "medium", "L": "low",
                "C": "critical", "I": "info"}
    while i < len(tokens):
        t = tokens[i]
        if t == "--handle" and i + 1 < len(tokens):
            handle = tokens[i + 1]; i += 2; continue
        if t == "--title" and i + 1 < len(tokens):
            title = tokens[i + 1]; i += 2; continue
        if t in ("--sev", "--severity") and i + 1 < len(tokens):
            severity = sev_map.get(tokens[i + 1].upper(),
                                    tokens[i + 1].lower())
            i += 2; continue
        if t in ("--vc", "--vuln-class") and i + 1 < len(tokens):
            vuln_class = tokens[i + 1]; i += 2; continue
        console.print(f"  [err]Unknown /import arg: {t}[/]")
        return
    # Pick handle + title from the first HAR entry if not supplied.
    try:
        har_data = json.loads(har_path.read_text(errors="replace"))
        entries = har_data.get("log", {}).get("entries", []) or []
    except Exception as e:
        console.print(f"  [err]Could not parse HAR: {e}[/]")
        return
    if not entries:
        console.print("  [err]HAR has no entries[/]")
        return
    first = entries[0]
    first_req = first.get("request", {})
    first_url = first_req.get("url", "")
    parsed = urlparse(first_url)
    if handle is None:
        host = parsed.hostname or "unknown"
        if host.startswith("www."):
            host = host[4:]
        handle = host
    if title is None:
        title = f"{first_req.get('method', 'GET')} {parsed.path or '/'}"
    from argus import evidence
    f = evidence.create_bucket(handle, severity=severity,
                                vuln_class=vuln_class, title=title)
    evidence.capture(f, "request.har", har_path.read_bytes())
    console.print(f"  [ok]Imported[/] {f.finding_id} "
                  f"[muted]({severity} · {vuln_class or '—'})[/]")
    console.print(f"  [muted]Handle:[/] {handle}  [muted]Title:[/] {title}")
    console.print(f"  [muted]Bucket:[/] {f.bucket()}")
    console.print(f"  [muted]Entries in HAR:[/] {len(entries)} "
                  "[muted](/retest <handle> {} to replay)[/]".format(f.finding_id))


def _handle_dashboard(arg: str, console: Console) -> None:
    """/dashboard               — one-screen view of every handle
    /dashboard <handle>       — single-handle deep view

    Multi-handle: wins, attempts, sev-mix, evidence, snaps, score,
    try-next. Single-handle: all of that, plus every finding in the
    journal + every evidence bucket + scope snapshot history + retro
    try-next / dead-classes list.
    """
    from rich.rule import Rule
    from argus.dashboard import collect, _fmt_age, _fmt_sev_mix
    handle = (arg or "").strip()
    if handle:
        return _handle_dashboard_single(handle, console)
    try:
        data = collect()
    except Exception as e:
        console.print(f"  [err]dashboard failed: {e}[/]")
        return
    if not data.rows:
        console.print("  [muted]No activity yet. Journal + evidence + "
                      "scope snapshots are empty.[/]")
        console.print("  [muted]Run [accent]/capture[/] [muted]or a hunt "
                      "to seed the first row.[/]")
        return

    now = time.time()
    # Header strip.
    header = (f"[muted]handles=[/][accent]{len(data.rows)}[/]  "
              f"[muted]wins=[/][accent]{data.aggregate_wins}[/]  "
              f"[muted]attempts=[/][accent]{data.aggregate_attempts}[/]  "
              f"[muted]evidence=[/][accent]{data.aggregate_evidence}[/]  "
              f"[muted]last_activity=[/][accent]"
              f"{_fmt_age(data.last_activity_ts, now)} ago[/]")
    console.print(Padding(Rule(title="[accent]argus dashboard[/]",
                                characters="─"), (1, 0, 0, 0)))
    console.print(Padding(header, (0, 0, 1, 2)))

    t = Table(box=None, padding=(0, 2))
    t.add_column("handle", style="accent")
    t.add_column("wins", style="ok", justify="right")
    t.add_column("att", style="muted", justify="right")
    t.add_column("sev-mix", style="muted")
    t.add_column("evid", style="muted", justify="right")
    t.add_column("snaps", style="muted", justify="right")
    t.add_column("score", style="muted", justify="right")
    t.add_column("last", style="muted")
    t.add_column("try-next", style="muted")

    for r in data.rows[:40]:
        try_next = ", ".join(r.try_next[:3]) if r.try_next else "—"
        t.add_row(
            r.handle,
            str(r.wins) if r.wins else "·",
            str(r.attempts),
            _fmt_sev_mix(r.sev_mix),
            str(r.evidence_buckets) if r.evidence_buckets else "·",
            str(r.scope_snapshots) if r.scope_snapshots else "·",
            f"{r.score:.1f}" if r.score else "·",
            _fmt_age(r.last_ts, now),
            try_next[:40],
        )
    console.print(Padding(t, (0, 0, 1, 2)))

    if data.top_techniques:
        parts = " · ".join(f"[accent]{k}[/] [muted]×{n}[/]"
                           for k, n in data.top_techniques)
        console.print(Padding(f"[muted]top techniques:[/] {parts}", (0, 0, 1, 2)))


def _handle_dashboard_single(handle: str, console: Console) -> None:
    """Deep view for one handle: journal timeline + evidence buckets +
    scope snapshot history + retro try-next/dead-classes."""
    from rich.rule import Rule
    from argus import evidence
    from argus.dashboard import _fmt_age, _fmt_sev_mix, _load_journal, _parse_ts
    now = time.time()
    # Journal rows for this handle only.
    rows = [r for r in _load_journal() if r.get("target") == handle]
    wins = sum(1 for r in rows if r.get("action") == "finding")
    from collections import Counter
    sev_mix = Counter(r.get("severity", "").lower()
                      for r in rows if r.get("action") == "finding")
    vuln_classes = Counter(r.get("vuln_class", "") for r in rows
                           if r.get("action") == "finding" and r.get("vuln_class"))
    buckets = evidence.list_for_handle(handle)
    snap_root = Path.home() / ".argus" / "scope-snapshots" / handle
    snaps = sorted(snap_root.glob("*.json")) if snap_root.exists() else []

    console.print(Padding(Rule(title=f"[accent]{handle}[/]",
                                characters="─"), (1, 0, 0, 0)))
    header = (f"[muted]attempts=[/][accent]{len(rows)}[/]  "
              f"[muted]wins=[/][accent]{wins}[/]  "
              f"[muted]evidence=[/][accent]{len(buckets)}[/]  "
              f"[muted]snaps=[/][accent]{len(snaps)}[/]  "
              f"[muted]sev-mix=[/][accent]{_fmt_sev_mix(sev_mix)}[/]")
    console.print(Padding(header, (0, 0, 1, 2)))

    # Retro try-next and dead classes.
    try:
        from argus.retro import compute
        r = compute(handle)
        if r.try_next or r.dead:
            retro_t = Table(box=None, padding=(0, 2),
                             title="[muted]retro[/]")
            retro_t.add_column("try-next", style="accent")
            retro_t.add_column("dead", style="muted")
            retro_t.add_row(", ".join(list(r.try_next)[:5]) or "—",
                             ", ".join(c.vuln_class for c in r.dead[:5]) or "—")
            console.print(Padding(retro_t, (0, 0, 1, 2)))
    except Exception:
        pass

    # Journal timeline — last 15 rows.
    if rows:
        rows_sorted = sorted(rows, key=lambda x: x.get("ts", ""), reverse=True)[:15]
        timeline = Table(box=None, padding=(0, 2),
                          title=f"[muted]journal (last 15 of {len(rows)})[/]")
        timeline.add_column("age", style="muted")
        timeline.add_column("action", style="muted")
        timeline.add_column("sev", style="muted")
        timeline.add_column("class", style="muted")
        timeline.add_column("technique", style="muted")
        for e in rows_sorted:
            age = _fmt_age(_parse_ts(e.get("ts", "")), now)
            timeline.add_row(age, e.get("action", ""),
                             e.get("severity", "") or "·",
                             e.get("vuln_class", "") or "·",
                             e.get("technique", "") or "·")
        console.print(Padding(timeline, (0, 0, 1, 2)))

    # Evidence buckets.
    if buckets:
        ev_t = Table(box=None, padding=(0, 2),
                      title=f"[muted]evidence buckets ({len(buckets)})[/]")
        ev_t.add_column("finding", style="accent")
        ev_t.add_column("sev", style="muted")
        ev_t.add_column("class", style="muted")
        ev_t.add_column("title", style="muted")
        ev_t.add_column("files", style="muted")
        for b in buckets[:15]:
            files = ", ".join(f"`{n}`" for n in b.get("_files", [])[:4])
            ev_t.add_row(b.get("finding_id", ""), b.get("severity", ""),
                         b.get("vuln_class", "") or "·",
                         b.get("title", ""), files)
        console.print(Padding(ev_t, (0, 0, 1, 2)))

    # Vuln-class mix.
    if vuln_classes:
        parts = " · ".join(f"[accent]{k}[/] [muted]×{n}[/]"
                           for k, n in vuln_classes.most_common(6))
        console.print(Padding(f"[muted]vuln classes:[/] {parts}", (0, 0, 1, 2)))

    if not rows and not buckets:
        console.print(Padding(f"[muted]No journal rows or evidence for "
                                f"{handle}. Try [accent]/target add "
                                f"{handle}[/].", (0, 0, 1, 2)))


def _handle_smart(agent: Agent, arg: str, console: Console) -> None:
    """/smart <handle> [--phase P] [--runtime R] [--run]

    Smart engine router — decides which `bbcli brain hunt` call fits
    this handle right now from scope/retro/evidence state. Prints the
    planned argv + rationale; with --run, dispatches it via bbcli.
    """
    import shlex, subprocess
    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /smart <handle> [--phase P] [--runtime R] [--run][/]")
        return
    handle = tokens[0]
    override_phase = None
    override_runtime = None
    do_run = False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--phase" and i + 1 < len(tokens):
            override_phase = tokens[i + 1]; i += 2; continue
        if t == "--runtime" and i + 1 < len(tokens):
            override_runtime = tokens[i + 1]; i += 2; continue
        if t == "--run":
            do_run = True; i += 1; continue
        console.print(f"  [err]Unknown /smart arg: {t}[/]")
        return
    from argus.smart import plan as smart_plan
    p = smart_plan(handle, override_phase, override_runtime)
    # If a campaign is active, thread its id into the bbcli invocation
    # so journal rows written by this dispatch carry the campaign tag.
    campaign_id = getattr(agent, "active_campaign_id", None)
    if campaign_id:
        p.argv = p.argv + ["--campaign-id", campaign_id]
    console.print(f"  [muted]handle:[/] [accent]{p.handle}[/]")
    console.print(f"  [muted]phase:[/]  [accent]{p.phase}[/]")
    console.print(f"  [muted]runtime:[/][accent] {p.runtime}[/]")
    console.print(f"  [muted]why:[/]    {p.rationale}")
    if campaign_id:
        console.print(f"  [muted]campaign:[/] [accent]{campaign_id}[/]")
    console.print(f"  [muted]argv:[/]   [accent]{' '.join(p.argv)}[/]")
    if agent.plan_mode:
        console.print("  [warn]plan mode: not dispatching[/]")
        return
    if not do_run:
        console.print("  [muted]--run to dispatch; omit to inspect only.[/]")
        return
    argv = bbcli_argv()
    if argv is None:
        console.print("  [err]bbcli not found[/]")
        return
    full = argv + p.argv[1:]  # swap "bbcli" for resolved argv
    console.print(Padding(f"[muted]→ {' '.join(full)}[/]", (0, 0, 0, 2)))
    try:
        r = subprocess.run(full, timeout=3600, check=False)
        marker = "ok" if r.returncode == 0 else "err"
        console.print(f"  [{marker}]bbcli exit={r.returncode}[/]")
    except subprocess.TimeoutExpired:
        console.print("  [err]Timed out after 1h[/]")


def _handle_search(arg: str, console: Console) -> None:
    """/search <query>                       — intel mode by default
    /search --cve <cve-or-tech>            — curated CVE search
    /search --disclosed <handle>           — disclosed-bugs search
    /search --subs <domain>                — subdomain discovery

    Friendly wrapper over the searxng tool. Local SearXNG at :8888.
    """
    import shlex
    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /search <query>  ·  /search --cve <q>  "
                      "·  /search --disclosed <handle>  ·  /search --subs <domain>[/]")
        return
    mode = "intel"
    if tokens[0].startswith("--"):
        m = tokens[0][2:]
        if m in ("intel", "cve", "disclosed", "subs"):
            mode = m
            tokens = tokens[1:]
        else:
            console.print(f"  [err]Unknown mode --{m}[/]")
            return
    if not tokens:
        console.print("  [err]Missing query after mode flag[/]")
        return
    query = " ".join(tokens)
    try:
        from argus.tools.searxng import searxng as _searxng
    except Exception as e:
        console.print(f"  [err]searxng tool unavailable: {e}[/]")
        return
    console.print(f"  [muted]searxng[/] [accent]{mode}[/] [muted]— {query}[/]")
    try:
        result = _searxng({"mode": mode, "query": query, "timeout_s": 30})
        text = getattr(result, "text", str(result))
        console.print(Padding(text[:4000], (0, 0, 0, 2)))
    except Exception as e:
        console.print(f"  [err]search failed: {e}[/]")


def _handle_plan(agent: Agent, arg: str, console: Console) -> None:
    """/plan on | off | (no arg → toggle + show)

    Plan mode disables tool dispatch — the model can draft its approach
    without actually running write_file, bbcli, rscan, etc. Any tool
    call made while on returns a stub result. Flip off to execute.
    """
    arg = arg.strip().lower()
    if arg == "on":
        agent.plan_mode = True
    elif arg == "off":
        agent.plan_mode = False
    elif arg == "":
        agent.plan_mode = not agent.plan_mode
    else:
        console.print(f"  [err]Usage: /plan [on|off][/]")
        return
    marker = "err" if agent.plan_mode else "ok"
    tail = ("tools will run normally" if not agent.plan_mode
            else "tool calls return stub results — flip off to execute")
    console.print(f"  [{marker}]plan mode: {'ON' if agent.plan_mode else 'OFF'}[/] "
                  f"[muted]— {tail}[/]")


def _handle_cost(agent: Agent, console: Console) -> None:
    """/cost — rough token / time meter for this session.

    Reads client Timings from the conversation's recorded turns.
    Local backends are zero-dollar — rates aren't exposed today;
    this is a transparency surface, not an invoice.
    """
    conv = agent.conv
    turns = conv.compactions + 1
    # Count messages by role.
    counts: dict[str, int] = {}
    for m in conv.messages:
        r = m.get("role", "?")
        counts[r] = counts.get(r, 0) + 1
    # Tool calls.
    tool_calls = sum(len(m.get("tool_calls") or []) for m in conv.messages)
    # Approximate prompt tokens — the agent tracks pending_tokens on conv.
    pending = getattr(conv, "pending_tokens", 0)
    elapsed = int(time.time() - agent.created)

    t = Table(box=None, padding=(0, 2))
    t.add_column("", style="muted"); t.add_column("", style="accent")
    t.add_row("session id", agent.session_id)
    t.add_row("mode", agent.mode)
    t.add_row("backend", agent.cfg.backend)
    t.add_row("profile", agent.profile.name)
    t.add_row("elapsed", f"{elapsed // 60}m {elapsed % 60}s")
    t.add_row("turns / compactions", f"{turns} / {conv.compactions}")
    t.add_row("messages", str(sum(counts.values())))
    for role in ("user", "assistant", "tool"):
        if role in counts:
            t.add_row(f"  {role}", str(counts[role]))
    t.add_row("tool calls", str(tool_calls))
    t.add_row("pending tokens (approx)", f"{pending:,}")
    console.print(Padding(t, (0, 0, 0, 2)))

    # Backend probes — reachability + round-trip at a glance so the
    # operator can see whether a cheaper backend is ready to switch to.
    backend_t = Table(box=None, padding=(0, 2), title="[muted]backend probes[/]")
    backend_t.add_column("backend", style="accent")
    backend_t.add_column("url", style="muted")
    backend_t.add_column("ok", style="muted")
    backend_t.add_column("rtt (ms)", style="muted", justify="right")
    for name, url in [("llama",    "http://localhost:8010"),
                       ("lmstudio", "http://localhost:1234/v1/models")]:
        t0 = time.time()
        try:
            with httpx.Client(timeout=1.5) as c:
                r = c.get(url)
                ok = r.status_code < 500
            ms = int((time.time() - t0) * 1000)
            backend_t.add_row(name, url,
                              "[ok]✓[/]" if ok else "[err]✗[/]", str(ms))
        except Exception:
            backend_t.add_row(name, url, "[err]✗[/]", "—")
    console.print(Padding(backend_t, (0, 0, 0, 2)))
    console.print("  [muted]Local backends: zero dollar cost. Remote API "
                  "rate cards aren't wired here — set them per-backend if "
                  "you want a $ figure.[/]")


def _handle_review(agent: Agent, arg: str, ui: TerminalUI, console: Console) -> None:
    """/review [prompt] — adversarial self-review of the last turn.

    Instructs the model to reread its last assistant turn and attack
    it: what's unverified, what's hand-waved, what would a skeptical
    reviewer reject? Pulls in the `skeptic` skill if it's registered.
    """
    # Find the last assistant message with actual content.
    last_assistant = ""
    for m in reversed(agent.conv.messages):
        if m.get("role") == "assistant" and (m.get("content") or "").strip():
            last_assistant = m["content"]
            break
    if not last_assistant:
        console.print("  [muted]No prior assistant turn to review.[/]")
        return
    extra = arg.strip() or "look hard for unsupported claims, false positives, and anything a bounty triager would reject"
    prompt = (
        "## Self-review\n\n"
        f"Your previous answer:\n\n> {last_assistant[:4000]}\n\n"
        f"Reread it adversarially — {extra}. "
        "Load the `skeptic` skill if it's registered. "
        "Output: a bullet list of concrete concerns, each with "
        "(a) the exact claim or action that's problematic, "
        "(b) why it's problematic, "
        "(c) what would fix it. "
        "If the answer holds up, say so in one sentence and stop."
    )
    run_turn(agent, prompt, ui, console)


def _handle_lab(arg: str, console: Console) -> None:
    """/lab                     — list every lab directory under ~/
       /lab <name>              — show entry points + README head
       /lab run <name>          — launch via the first SAFE entry point
                                   (docker-compose / Makefile / Taskfile)
                                   subject to the lab.SAFE_ENTRY_POINTS
                                   allowlist. Pass --dry-run to just
                                   print the argv argus would spawn.

    Launch is deliberately narrow: argus will not run a raw start.sh.
    A docker-compose or Makefile lab typically stands up an isolated
    network; a bare script could be anything.
    """
    import shlex, subprocess
    from argus import lab as lab_mod
    tokens = shlex.split(arg) if arg else []
    if not tokens:
        labs = lab_mod.discover()
        if not labs:
            console.print("  [muted]No labs found. Looking for dirs under ~/ matching "
                          "/(^lab$|lab[-_]|[-_]lab$|lab\\d|labs?)/ (case-insensitive).[/]")
            return
        t = Table(box=None, padding=(0, 2))
        t.add_column("name", style="accent")
        t.add_column("entry points", style="muted")
        t.add_column("path", style="muted")
        for l in labs:
            entries = ", ".join(l.entry_points[:4]) or "—"
            t.add_row(l.name, entries, str(l.path))
        console.print(Padding(t, (0, 0, 0, 2)))
        return

    if tokens[0] == "stop":
        if len(tokens) < 2:
            console.print("  [err]Usage: /lab stop <name>[/]")
            return
        name = tokens[1]
        l = lab_mod.find(name)
        if l is None:
            console.print(f"  [err]No lab matches {name!r}[/]")
            return
        picked = lab_mod.pick_stop(l)
        if picked is None:
            console.print(f"  [err]No safe teardown for {l.name} — only "
                          "docker-compose labs have one.[/]")
            return
        entry, cmd = picked
        console.print(f"  [muted]Lab:[/] [accent]{l.name}[/]  "
                      f"[muted]({l.path})[/]")
        console.print(f"  [muted]Entry:[/] [accent]{entry}[/]  "
                      f"[muted]→[/] [accent]{' '.join(cmd)}[/]")
        try:
            p = subprocess.run(cmd, cwd=str(l.path), check=False)
        except FileNotFoundError:
            console.print(f"  [err]{cmd[0]} not on PATH[/]")
            return
        marker = "ok" if p.returncode == 0 else "err"
        console.print(f"  [{marker}]{entry} stop exit={p.returncode}[/]")
        return

    if tokens[0] == "run":
        if len(tokens) < 2:
            console.print("  [err]Usage: /lab run <name> [--dry-run][/]")
            return
        name = tokens[1]
        dry = "--dry-run" in tokens
        l = lab_mod.find(name)
        if l is None:
            console.print(f"  [err]No lab matches {name!r}[/]")
            return
        picked = lab_mod.pick_launch(l)
        if picked is None:
            console.print(f"  [err]No safe launcher in {l.name} — found entry points: "
                          f"{', '.join(l.entry_points) or 'none'}[/]")
            console.print(f"  [muted]Safe entry points today: "
                          f"{', '.join(lab_mod.SAFE_ENTRY_POINTS)}[/]")
            return
        entry, cmd = picked
        argv_s = " ".join(cmd)
        console.print(f"  [muted]Lab:[/] [accent]{l.name}[/]  "
                      f"[muted]({l.path})[/]")
        console.print(f"  [muted]Entry:[/] [accent]{entry}[/]  "
                      f"[muted]→[/] [accent]{argv_s}[/]")
        if dry:
            console.print("  [muted]--dry-run: not spawning.[/]")
            return
        try:
            p = subprocess.run(cmd, cwd=str(l.path), check=False)
        except FileNotFoundError:
            console.print(f"  [err]{cmd[0]} not on PATH — install it first[/]")
            return
        marker = "ok" if p.returncode == 0 else "err"
        console.print(f"  [{marker}]{entry} exit={p.returncode}[/]")
        return

    name = tokens[0]
    l = lab_mod.find(name)
    if l is None:
        console.print(f"  [err]No lab matches {name!r} (exact or unique prefix).[/]")
        console.print("  [muted]Run /lab to see every discovered lab.[/]")
        return
    console.print(f"  [accent]{l.name}[/] [muted]— {l.path}[/]")
    if l.entry_points:
        console.print(f"  [muted]Entry points:[/] {', '.join(l.entry_points)}")
    else:
        console.print("  [muted]No obvious entry points (docker-compose, Makefile, start.sh, …).[/]")
    picked = lab_mod.pick_launch(l)
    if picked is not None:
        entry, cmd = picked
        console.print(f"  [muted]Launchable with:[/] [accent]/lab run {l.name}[/] "
                      f"[muted]→ {' '.join(cmd)} in {l.path}[/]")
    if l.readme_head:
        console.print(Padding("[muted]── README head ──[/]", (1, 0, 0, 2)))
        console.print(Padding(l.readme_head, (0, 0, 0, 2)))


def _handle_cvss(arg: str, console: Console) -> None:
    """/cvss <vector>  — pure-Python CVSS 3.1 Base score.

    Accepts 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' or the shorter
    form without the CVSS:3.1 prefix. Prints normalized vector, score,
    severity, and sub-scores. For the LLM version of the same, use the
    cvss_calc tool or the /cvss <vector> user command.
    """
    from argus.cvss import compute, CvssError
    if not arg.strip():
        console.print("  [err]Usage: /cvss <vector>[/]")
        console.print("  [muted]Example: /cvss AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H[/]")
        return
    try:
        r = compute(arg.strip())
    except CvssError as e:
        console.print(f"  [err]{e}[/]")
        return
    sev_color = {"Critical": "err", "High": "err", "Medium": "accent",
                 "Low": "muted", "None": "muted"}[r.severity]
    console.print(f"  [muted]vector:[/] [accent]{r.vector}[/]")
    console.print(f"  [muted]score:[/]  [{sev_color}]{r.base_score}[/]  [{sev_color}]{r.severity}[/]")
    console.print(f"  [muted]impact: {r.impact}  ·  exploitability: {r.exploitability}[/]")


def _handle_arsenal(arg: str, console: Console) -> None:
    """/arsenal                       — launch arsenal-ng (200+ pentest
                                        cheat-sheets, TUI)
    /arsenal --search <query>        — pre-seed the search box
    /arsenal --category <cat>        — open to a category
    /arsenal --where                 — print install path + exit

    arsenal-ng is a Go TUI. This handler hands the terminal over to
    it as a child process; on exit, the operator is back in sift.
    The TUI injects the selected command into the parent terminal
    using /dev/tty, so a copy-paste happens automatically.

    Install: `go install github.com/Orange-Cyberdefense/arsenal-ng@latest`
    or grab the Kali package `arsenal-ng`.
    """
    import os
    import shlex
    import shutil
    import subprocess

    bin_path = os.environ.get("ARSENAL_NG_BIN", "").strip() or \
                shutil.which("arsenal-ng")
    if not bin_path:
        # Common Go install location, in case $PATH doesn't include ~/go/bin.
        candidate = Path.home() / "go" / "bin" / "arsenal-ng"
        if candidate.exists():
            bin_path = str(candidate)

    if not bin_path:
        console.print("  [err]arsenal-ng not installed[/] "
                       "[muted](set ARSENAL_NG_BIN or `go install "
                       "github.com/Orange-Cyberdefense/arsenal-ng@latest`)[/]")
        return

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return

    if "--where" in tokens:
        console.print(f"  [accent]{bin_path}[/]")
        return

    # /arsenal html | page | docs — open the local 310KB field manual
    # at ~/claude-bug-bounty/tools/arsenal-upgraded.html via xdg-open
    # (WSL has it wired to Windows default browser). Falls back to
    # wslview / start if xdg-open is missing. The HTML has the full
    # cheatsheets + search + categories offline — useful when the Go
    # TUI is awkward (SSH session, screen recording, pasting into a
    # browser-based note-taker).
    if tokens and tokens[0] in ("html", "page", "docs", "manual"):
        pages = [
            Path.home() / "claude-bug-bounty" / "tools" /
                "arsenal-upgraded.html",
            Path.home() / "claude-bug-bounty" / "arsenal.html",
        ]
        page = next((p for p in pages if p.is_file()), None)
        if not page:
            console.print("  [err]No arsenal field manual HTML found[/] "
                           "[muted](expected at ~/claude-bug-bounty/"
                           "tools/arsenal-upgraded.html)[/]")
            return
        opener = (shutil.which("xdg-open") or shutil.which("wslview")
                   or shutil.which("open"))
        if not opener:
            console.print(f"  [accent]{page}[/] "
                           "[muted](no xdg-open/wslview/open; copy the "
                           "path into a browser)[/]")
            return
        try:
            subprocess.Popen([opener, str(page)],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,
                              start_new_session=True)
            console.print(f"  [ok]Opened[/] [accent]{page.name}[/] "
                           f"[muted]({page})[/]")
        except OSError as e:
            console.print(f"  [err]Failed to open: {e}[/]")
        return

    argv = [bin_path]
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in ("--search", "-s") and i + 1 < len(tokens):
            argv.extend(["--search", tokens[i + 1]]); i += 2; continue
        if t in ("--category", "-c") and i + 1 < len(tokens):
            argv.extend(["--category", tokens[i + 1]]); i += 2; continue
        # pass-through any other flag — arsenal-ng's own flag parser
        # decides if it's valid.
        argv.append(t); i += 1

    console.print(f"  [muted]Launching arsenal-ng …[/] "
                   f"[muted](Ctrl-C to cancel, enter to run a cheat)[/]")
    try:
        # TTY passthrough: no capture_output, no redirect, child owns
        # the terminal. Returns whatever exit code the TUI produces.
        rc = subprocess.run(argv, check=False).returncode
    except KeyboardInterrupt:
        console.print("  [muted]arsenal-ng cancelled.[/]")
        return
    except FileNotFoundError:
        console.print(f"  [err]Vanished mid-launch: {bin_path}[/]")
        return
    if rc not in (0, 1, 130):   # 130 = Ctrl-C in most TUIs
        console.print(f"  [muted]arsenal-ng exited with code {rc}[/]")


def _handle_jsattack(arg: str, console: Console) -> None:
    """/jsattack <subcommand> [flags]  — kdairatchi's jsattack 2.1+ CLI.

    Direct passthrough — the CLI is a Go binary with its own flag
    parser, and sift stays out of its way. The handler's job is to
    (a) find the binary, (b) print the exact command it's about to
    run (so the operator sees it in the transcript), (c) exec it with
    TTY/stdout/stderr passthrough so output streams normally.

    Common recipes (from `jsattack --help`):

      /jsattack all -u https://target.com       # recon→analyze→sourcemaps→
                                                  # wayback→CVE→chain
      /jsattack recon -f live-hosts.txt         # batch
      /jsattack mobile -f apks.txt              # pull + scan Android APKs
      /jsattack libs -u https://target.com      # retire.js CVE match
      /jsattack secrets -u https://target.com
      /jsattack sinks -u https://target.com     # DOM XSS tainted vs clean
      /jsattack postmsg -u https://target.com
      /jsattack probe -u https://target.com     # active CORS/JSONP/postMsg
      /jsattack chain report.json               # A→B exploit chain
                                                  # suggestions from report
      /jsattack validate report.json            # bounded browser validation
      /jsattack triage report.json              # filter by status + confidence
      /jsattack diff old.json new.json          # added/removed findings

    Install: binary expected at ~/.local/bin/jsattack or on PATH.
    Override with JSATTACK_BIN env var.
    """
    import os
    import shlex
    import shutil
    import subprocess

    bin_path = os.environ.get("JSATTACK_BIN", "").strip() \
                or shutil.which("jsattack")
    if not bin_path:
        candidate = Path.home() / ".local" / "bin" / "jsattack"
        if candidate.exists():
            bin_path = str(candidate)
    if not bin_path:
        console.print("  [err]jsattack not installed[/] "
                       "[muted](set JSATTACK_BIN, or install from "
                       "kdairatchi/jsattack)[/]")
        return

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return

    # No sub-command = print the CLI's own help, which teaches the
    # operator the surface without claiming knowledge sift doesn't have.
    argv = [bin_path] + (tokens if tokens else ["--help"])
    cmd_shown = " ".join(shlex.quote(a) for a in argv)
    console.print(f"  [muted]$[/] [accent]{cmd_shown}[/]")
    try:
        rc = subprocess.run(argv, check=False).returncode
    except KeyboardInterrupt:
        console.print("  [muted]jsattack cancelled.[/]")
        return
    except FileNotFoundError:
        console.print(f"  [err]Vanished mid-launch: {bin_path}[/]")
        return
    if rc not in (0, 1, 2, 130):
        console.print(f"  [muted]jsattack exited with code {rc}[/]")


def _handle_tools(arg: str, console: Console) -> None:
    """/tools                            — list ~/tools entries by phase
    /tools --phase <name>                — one phase only
    /tools --unmapped                    — ~/tools entries with no catalog entry
    /tools --bbcli                       — list ~/claude-bug-bounty/tools/
                                           grouped by function tag
                                           (platform-h1, programs-db,
                                            scope-mgmt, reports, …)
    /tools --bbcli --tag <name>          — one function tag only
    /tools --bbcli --grep <substring>    — filter the bbcli list

    Two parallel catalogs:
      ~/tools               external OSS CLIs — tag by hunt phase
      ~/claude-bug-bounty/  first-party scripts — tag by function

    Both mappings live in argus/{tool_audit,bbcli_tools_audit}.py so
    the catalog is visible, not hidden in a scanner wrapper.
    """
    import shlex
    from argus import tool_audit, phases as phases_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return

    only_phase = ""
    unmapped_only = False
    bbcli_mode = False
    only_tag = ""
    grep = ""
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--phase" and i + 1 < len(tokens):
            only_phase = tokens[i + 1].strip().lower(); i += 2; continue
        if t == "--unmapped":
            unmapped_only = True; i += 1; continue
        if t == "--bbcli":
            bbcli_mode = True; i += 1; continue
        if t == "--tag" and i + 1 < len(tokens):
            only_tag = tokens[i + 1].strip().lower(); i += 2; continue
        if t == "--grep" and i + 1 < len(tokens):
            grep = tokens[i + 1].strip().lower(); i += 2; continue
        console.print(f"  [err]Unknown /tools flag: {t}[/]")
        return

    # bbcli-workspace mode: ~/claude-bug-bounty/tools/
    if bbcli_mode:
        from argus import bbcli_tools_audit
        from argus.bbcli_tools_audit import _RULES as _BB_RULES
        b = bbcli_tools_audit.audit()
        if b.missing:
            console.print(f"  [err]No bbcli tools dir at {b.root}[/]")
            return
        buckets = b.by_tag
        total = sum(len(v) for v in buckets.values())
        console.print(f"  [muted]Scanned[/] [accent]{total}[/] "
                       f"[muted]entries in {b.root}[/]")
        order = [t for t, _ in _BB_RULES] + ["directory", "misc"]
        for tag in order:
            if tag not in buckets:
                continue
            if only_tag and tag != only_tag:
                continue
            rows = buckets[tag]
            if grep:
                rows = [r for r in rows if grep in r.name.lower()]
                if not rows:
                    continue
            # misc/directory in muted color — not the point of this view.
            marker = f"[accent]{tag}[/]" if tag not in ("misc",
                                                         "directory") \
                      else f"[muted]{tag}[/]"
            console.print(f"  {marker} [muted]({len(rows)})[/]")
            # Short mode for misc/directory (names only), full for named tags.
            if tag in ("misc", "directory") and not only_tag and not grep:
                preview = ", ".join(r.name for r in rows[:8])
                tail = f" [muted]+ {len(rows) - 8} more[/]" if len(rows) > 8 else ""
                console.print(f"    [muted]{preview}{tail}[/]")
            else:
                line = ", ".join(r.name for r in rows)
                console.print(f"    [muted]{line}[/]")
        if only_tag and only_tag not in buckets:
            console.print(f"  [err]No bbcli tag {only_tag!r}[/]")
        return

    a = tool_audit.audit()
    if a.missing:
        console.print(f"  [err]No tools directory at {a.root}[/]")
        return

    if unmapped_only:
        rows = a.unmapped
        if not rows:
            console.print("  [ok]Every tool in ~/tools has a catalog "
                           "entry.[/]")
            return
        console.print(f"  [err]{len(rows)} tool(s) on disk with no catalog "
                       "entry[/] [muted](add to argus/tool_audit.py "
                       "_MAPPING):[/]")
        for t in rows:
            console.print(f"    [accent]{t.name}[/]")
        return

    buckets = a.by_phase
    # Order: catalog phases in flow order, then meta buckets.
    phase_order = list(phases_mod.names())
    meta_order = ["mapped", "cve-match", "mobile", "payload", "wordlist",
                   "meta", "unknown", "unmapped"]
    # Use a stable merge — catalog phases first, meta buckets at the end.
    seen: set[str] = set()
    ordered: list[str] = []
    for name in phase_order + meta_order:
        if name in buckets and name not in seen:
            ordered.append(name); seen.add(name)
    for p in buckets:  # catch anything neither list named
        if p not in seen:
            ordered.append(p); seen.add(p)

    total = sum(len(v) for v in buckets.values())
    console.print(f"  [muted]Scanned[/] [accent]{total}[/] "
                   f"[muted]tools in {a.root}[/]")
    for name in ordered:
        if only_phase and name != only_phase:
            continue
        rows = buckets[name]
        marker = "[err]unmapped[/]" if name == "unmapped" else f"[accent]{name}[/]"
        console.print(f"  {marker} [muted]({len(rows)})[/]")
        line = ", ".join(t.name for t in rows)
        # Wrap long lines into 2 columns' worth of tokens.
        console.print(f"    [muted]{line}[/]")
    if only_phase and only_phase not in buckets:
        console.print(f"  [err]No tools in phase {only_phase!r}[/]")


def _handle_rce(arg: str, console: Console) -> None:
    """/rce classify <handle> [--probes]  — label each gf-rce.txt URL by
                                              sub-class (cgi-cmd-inj,
                                              server-eval, deserialization,
                                              template-inject, ssrf-adjacent).
    /rce probe <url>                      — classify one URL + render a probe

    Uses deterministic pattern matching — no generic "looks like RCE"
    output. --probes substitutes the first live /oob URL into the
    rendered probe strings.
    """
    import shlex
    from argus import rce_classify

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /rce classify <handle> [--probes]  ·  "
                       "/rce probe <url>[/]")
        return

    sub = tokens[0]

    # Resolve a live OOB payload URL for probe substitution.
    def _live_oob() -> str | None:
        try:
            from argus import oob
            for s in oob.status():
                if s.alive:
                    return s.url
        except Exception:
            return None
        return None

    if sub == "probe":
        if len(tokens) < 2:
            console.print("  [err]Usage: /rce probe <url>[/]")
            return
        c = rce_classify.classify_one(tokens[1])
        oob_url = _live_oob()
        console.print(f"  [accent]{c.sub_class}[/] "
                       f"[muted](matched: {c.reason!r})[/]")
        console.print(f"  [muted]URL:[/] {c.url}")
        rendered = c.rendered_probe(oob_url)
        if oob_url is None and "<OOB-URL-UNSET>" in rendered:
            console.print("  [err]No live OOB session[/] "
                           "[muted]— start one with [accent]/oob start[/] "
                           "[muted]before running this probe.[/]")
        console.print(f"  [muted]Probe:[/]")
        for line in rendered.splitlines():
            console.print(f"    [accent]{line}[/]")
        return

    if sub == "classify":
        if len(tokens) < 2:
            console.print("  [err]Usage: /rce classify <handle> [--probes][/]")
            return
        handle = tokens[1].strip().lower()
        with_probes = "--probes" in tokens[2:]
        rows = rce_classify.classify_handle(handle)
        if not rows:
            console.print(f"  [muted]No gf-rce.txt entries for {handle} "
                           f"(or recon folder missing).[/]")
            return
        counts: dict[str, int] = {}
        for c in rows:
            counts[c.sub_class] = counts.get(c.sub_class, 0) + 1
        bits = ", ".join(f"{k}:{v}" for k, v in
                          sorted(counts.items(), key=lambda kv: -kv[1]))
        console.print(f"  [ok]Classified[/] [accent]{len(rows)}[/] "
                       f"[muted]URLs from targets/{handle}/recon/gf-rce.txt "
                       f"· {bits}[/]")
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("sub-class", style="accent", max_width=18)
        t.add_column("match", style="muted", max_width=16, overflow="ellipsis")
        t.add_column("url", style="muted", max_width=72, overflow="ellipsis")
        for c in rows:
            t.add_row(c.sub_class, c.reason, c.url)
        console.print(Padding(t, (0, 0, 0, 2)))
        if with_probes:
            oob_url = _live_oob()
            if oob_url is None:
                console.print("  [err]No live OOB — probes will show "
                               "<OOB-URL-UNSET>.[/] "
                               "[muted]Fix: [accent]/oob start[/][/]")
            console.print(f"  [muted]Probes "
                           + (f"(OOB={oob_url}):" if oob_url else "(no OOB):"))
            for c in rows:
                console.print(f"    [accent]{c.sub_class}[/] "
                               f"[muted]({c.url[:50]}…)[/]")
                for line in c.rendered_probe(oob_url).splitlines():
                    console.print(f"      [accent]$[/] {line}")
        return

    console.print(f"  [err]Unknown /rce subcommand: {sub}[/]")


def _handle_fzf(arg: str, agent: "Agent", console: Console) -> None:
    """/fzf <source>  — interactive picker piped through fzf.

    Sources:
      target    pick from scaffolded ~/claude-bug-bounty/targets/<h>/
      prompt    pick a saved prompt template (then prints body)
      phase     pick a phase (then runs /phases <name> deep view)

    Falls back with a one-line error if fzf isn't installed.
    """
    import shlex
    from argus import fzf_pick

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /fzf target | prompt | phase[/]")
        return
    if not fzf_pick.available():
        console.print("  [err]fzf not installed[/] "
                       "[muted](apt install fzf · or brew install fzf)[/]")
        return

    source = tokens[0].lower()

    if source == "target":
        from argus import targets as targets_mod
        rows = [(r["handle"], f"{r['handle']:<30s} "
                               f"recon={r['recon_files']:>3d} "
                               f"findings={r['finding_files']:>3d}")
                for r in targets_mod.list_all()]
        if not rows:
            console.print("  [muted]No scaffolded targets. "
                           "[accent]/target add <handle>[/] [muted]first.[/]")
            return
        picks = fzf_pick.pick(rows, prompt="target> ")
        if not picks:
            console.print("  [muted]cancelled[/]")
            return
        _handle_target(f"show {picks[0].key}", console)
        return

    if source == "prompt":
        from argus import prompts as prompts_mod
        rows = [(p.name, f"{p.name:<22s} [{p.category or '·':<10s}] "
                          f"{p.short(limit=60)}")
                for p in prompts_mod.list_all()]
        if not rows:
            console.print("  [muted]No prompts. "
                           "[accent]/prompts install[/] [muted]first.[/]")
            return
        picks = fzf_pick.pick(rows, prompt="prompt> ")
        if not picks:
            console.print("  [muted]cancelled[/]")
            return
        _handle_prompts(f"show {picks[0].key}", agent, console)
        return

    if source == "phase":
        from argus import phases as phases_mod
        rows = []
        for p in phases_mod.PHASES:
            prod = "✓" if p.produces_findings else "·"
            auth = "auth" if p.needs_auth else "    "
            rows.append((
                p.name,
                f"{p.name:<16s} [{p.category:<8s}] [{prod}] [{auth}] "
                f"{p.summary[:60]}",
            ))
        picks = fzf_pick.pick(rows, prompt="phase> ")
        if not picks:
            console.print("  [muted]cancelled[/]")
            return
        _handle_phases(picks[0].key, console)
        return

    console.print(f"  [err]Unknown /fzf source: {source}[/] "
                   "[muted](target | prompt | phase)[/]")


def _handle_oob(arg: str, console: Console) -> None:
    """/oob start [--count N] [--server <host>]  — spawn interactsh-client
    /oob status                                    — list sessions + hit counts
    /oob hits [sid] [-n N]                         — show recent interactions
    /oob stop <sid>                                — terminate a session

    The out-of-band channel for blind SSRF / RCE / XSS. Each session
    gets its own payload URL and a hits file at
    ~/.argus/oob/<sid>/interactions.jsonl.
    """
    import shlex
    from argus import oob

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens or tokens[0] == "status":
        rows = oob.status()
        if not rows:
            console.print("  [muted]No OOB sessions. "
                           "[accent]/oob start[/] [muted]to spawn one.[/]")
            return
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("sid", style="accent", max_width=18, overflow="ellipsis")
        t.add_column("alive", style="muted", width=5)
        t.add_column("url", style="accent", max_width=44, overflow="ellipsis")
        t.add_column("hits", style="muted", justify="right", width=5)
        t.add_column("started", style="muted", max_width=20)
        for r in rows:
            alive = "[ok]✓[/]" if r.alive else "[err]·[/]"
            hits_cell = f"[err]{r.hit_count}[/]" if r.hit_count else "·"
            t.add_row(r.sid, alive, r.url, hits_cell, r.started_at)
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print(f"  [muted]{len(rows)} session(s) · {oob.OOB_ROOT}[/]")
        return

    sub = tokens[0]

    if sub == "start":
        count = 1
        server = None
        i = 1
        while i < len(tokens):
            if tokens[i] == "--count" and i + 1 < len(tokens):
                try:
                    count = int(tokens[i + 1])
                except ValueError:
                    console.print(f"  [err]--count expects int, got "
                                   f"{tokens[i+1]!r}[/]")
                    return
                i += 2; continue
            if tokens[i] == "--server" and i + 1 < len(tokens):
                server = tokens[i + 1]; i += 2; continue
            console.print(f"  [err]Unknown /oob start flag: {tokens[i]}[/]")
            return
        try:
            s = oob.start(count=count, server=server)
        except (FileNotFoundError, RuntimeError) as e:
            console.print(f"  [err]{e}[/]")
            return
        console.print(f"  [ok]OOB session started[/] [muted]— sid={s.sid} "
                       f"pid={s.pid}[/]")
        console.print(f"  [accent]Payload URL:[/] "
                       f"[err]{s.url}[/] "
                       "[muted](drop into your SSRF / RCE probe)[/]")
        console.print(f"  [muted]Hits file: {s.interactions_file}[/]")
        console.print(f"  [muted]Check: [accent]/oob status[/] · "
                       f"[accent]/oob hits {s.sid}[/][/]")
        return

    if sub == "hits":
        sid = ""
        n = 20
        i = 1
        while i < len(tokens):
            if tokens[i] == "-n" and i + 1 < len(tokens):
                try:
                    n = int(tokens[i + 1])
                except ValueError:
                    console.print(f"  [err]-n expects int, got "
                                   f"{tokens[i+1]!r}[/]")
                    return
                i += 2; continue
            if not sid:
                sid = tokens[i]
                i += 1; continue
            console.print(f"  [err]Unknown /oob hits arg: {tokens[i]}[/]")
            return
        rows = oob.hits(sid or None)
        if not rows:
            console.print("  [muted]No interactions yet.[/]")
            return
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("ts", style="muted", max_width=20)
        t.add_column("sid", style="muted", max_width=14, overflow="ellipsis")
        t.add_column("proto", style="accent", width=6)
        t.add_column("unique-id", style="muted", max_width=20,
                      overflow="ellipsis")
        t.add_column("remote", style="muted", max_width=30, overflow="ellipsis")
        for r in rows[:n]:
            remote = (r.raw.get("remote-address") or r.raw.get("remote_addr")
                      or "")
            t.add_row(r.timestamp[:19], r.sid, r.protocol,
                       r.full_id, str(remote))
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print(f"  [muted]{len(rows)} total interactions · "
                       f"showing {min(n, len(rows))}[/]")
        return

    if sub == "stop":
        if len(tokens) < 2:
            console.print("  [err]Usage: /oob stop <sid>[/]")
            return
        ok = oob.stop(tokens[1])
        if ok:
            console.print(f"  [ok]Terminated[/] [muted]{tokens[1]}[/]")
        else:
            console.print(f"  [err]No such session or already dead: "
                           f"{tokens[1]}[/]")
        return

    console.print(f"  [err]Unknown /oob subcommand: {sub}[/]")


def _handle_chain_plan(arg: str, agent: "Agent", console: Console) -> None:
    """/chain plan <handle> --from <vuln_class> [--dry-run]

    Chain planner — gathers four pieces of real state (prior findings,
    prior reports, recon pivot, scope) and hands a chain-plan prompt to
    the model. Not a generic ladder; every hop must cite a specific
    input.
    """
    import shlex
    from argus import chain as chain_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if len(tokens) < 1:
        console.print("  [err]Usage: /chain plan <handle> --from <vuln_class> "
                       "[--dry-run][/]")
        return

    handle = tokens[0]
    from_class = ""
    dry_run = False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--from" and i + 1 < len(tokens):
            from_class = tokens[i + 1]; i += 2; continue
        if t == "--dry-run":
            dry_run = True; i += 1; continue
        console.print(f"  [err]Unknown /chain plan flag: {t}[/]")
        return
    if not from_class:
        console.print("  [err]--from <vuln_class> is required "
                       "(e.g. --from rce, --from ssrf, --from auth-bypass)[/]")
        return

    try:
        inputs = chain_mod.plan_inputs(handle, from_class)
    except ValueError as e:
        console.print(f"  [err]{e}[/]")
        return
    console.print(f"  [ok]Chain inputs gathered[/] "
                   f"[muted]— {inputs.summary_line}[/]")

    # Show a quick inventory so the operator sees what the model will
    # reason over.
    if inputs.prior_reports:
        prior_classes = sorted({
            str(r.get("vuln_class", "") or "").lower()
            for r in inputs.prior_reports if r.get("vuln_class")
        })
        console.print(f"  [muted]Prior report classes:[/] "
                       f"[accent]{', '.join(prior_classes) or '(unclassed)'}[/]")
    else:
        console.print("  [muted]No prior reports — fresh ground.[/]")
    if inputs.pivot_candidates:
        pivot_classes = [c["class"] for c in inputs.pivot_candidates]
        console.print(f"  [muted]Pivot candidates:[/] "
                       f"[accent]{', '.join(pivot_classes)}[/]")

    prompt = chain_mod.render_plan_prompt(inputs)
    if dry_run:
        console.print(f"  [muted]--dry-run · {len(prompt):,} char prompt:[/]")
        for line in prompt.splitlines():
            console.print(f"  [muted]│[/] {line}")
        return
    if agent.mode != "ai":
        console.print("  [err]/chain plan needs ai mode. "
                       "Switch with [accent]/mode ai[/].[/]")
        return
    console.print(f"  [ok]Running chain plan[/] "
                   f"[muted]({len(prompt):,} chars, cited inputs: "
                   f"{len(inputs.journal_findings)} journal, "
                   f"{len(inputs.prior_reports)} reports, "
                   f"{len(inputs.pivot_candidates)} pivot)[/]")
    run_turn(agent, prompt, agent.ui, console)


def _handle_phases(arg: str, console: Console) -> None:
    """/phases                    — list every hunt phase by category
    /phases <name>                — describe one phase + related commands
    /phases --category <cat>      — list a single category

    Phases are the catalogued steps `bbcli brain hunt --phase`, autopilot,
    and /smart all speak. Categories follow the natural hunt flow:
    recon → audit → exploit → finalize.
    """
    import shlex
    from argus import phases as phases_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return

    # Flag parse
    only_category = ""
    name_query = ""
    with_tools = False
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--category" and i + 1 < len(tokens):
            only_category = tokens[i + 1].strip().lower()
            i += 2; continue
        if t == "--with-tools":
            with_tools = True; i += 1; continue
        if t.startswith("--"):
            console.print(f"  [err]Unknown /phases flag: {t}[/]")
            return
        if not name_query:
            name_query = t
            i += 1; continue
        console.print(f"  [err]/phases takes at most one name arg[/]")
        return

    # Single-phase deep view.
    if name_query:
        p = phases_mod.get(name_query)
        if not p:
            console.print(f"  [err]No phase named {name_query!r}[/]")
            console.print(f"  [muted]Known: "
                           f"{', '.join(phases_mod.names())}[/]")
            return
        prod = "[ok]yes[/]" if p.produces_findings else "[muted]no[/]"
        auth = "[err]yes[/]" if p.needs_auth else "[muted]no[/]"
        console.print(f"  [accent]{p.name}[/] "
                       f"[muted]— category: {p.category}[/]")
        console.print(f"  [muted]{p.summary}[/]")
        console.print(f"  [muted]produces findings:[/] {prod} · "
                       f"[muted]needs auth:[/] {auth}")
        if p.vuln_classes:
            console.print(f"  [muted]vuln classes:[/] "
                           f"[accent]{', '.join(p.vuln_classes)}[/]")
        if p.related_commands:
            console.print(f"  [muted]related:[/] "
                           f"[accent]{', '.join(p.related_commands)}[/]")
        # Concrete bbcli invocation so the operator can copy-paste.
        console.print(f"  [muted]bbcli:[/] "
                       f"[accent]bbcli brain hunt <handle> --phase "
                       f"{p.name}[/]")
        # Tools in ~/tools mapped to this phase (if any). Cross-wires
        # /phases with the /tools inventory so operator sees what's
        # actually available on disk for this step.
        try:
            from argus import tool_audit
            a = tool_audit.audit()
            if not a.missing:
                tools_here = a.by_phase.get(p.name, [])
                if tools_here:
                    names = ", ".join(t.name for t in tools_here)
                    console.print(f"  [muted]~/tools mapped:[/] "
                                   f"[accent]{len(tools_here)}[/] "
                                   f"[muted]— {names}[/]")
                else:
                    console.print(f"  [muted]~/tools mapped:[/] "
                                   f"[muted]none — sift-native or "
                                   f"handled via another phase's tools[/]")
        except Exception:
            pass
        return

    # List by category. Optional --with-tools column from tool_audit.
    buckets = phases_mod.by_category()
    tool_counts: dict[str, int] = {}
    if with_tools:
        from argus import tool_audit
        a = tool_audit.audit()
        if not a.missing:
            tool_counts = {k: len(v) for k, v in a.by_phase.items()}
    for cat in phases_mod.CATEGORY_ORDER:
        if only_category and cat != only_category:
            continue
        rows = buckets.get(cat) or []
        if not rows:
            continue
        desc = phases_mod.CATEGORY_DESCRIPTIONS.get(cat, "")
        console.print(f"  [accent]{cat}[/] [muted]— {desc}[/]")
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("phase", style="accent", max_width=16, overflow="ellipsis")
        t.add_column("produces", style="muted", width=8)
        t.add_column("auth", style="muted", width=5)
        if with_tools:
            t.add_column("tools", style="muted", width=6, justify="right")
        t.add_column("summary", style="muted", max_width=66, overflow="ellipsis")
        for p in rows:
            prod = "[ok]✓[/]" if p.produces_findings else "·"
            auth = "[err]auth[/]" if p.needs_auth else "·"
            if with_tools:
                n = tool_counts.get(p.name, 0)
                tn = f"[accent]{n}[/]" if n else "[muted]·[/]"
                t.add_row(p.name, prod, auth, tn, p.summary)
            else:
                t.add_row(p.name, prod, auth, p.summary)
        console.print(Padding(t, (0, 0, 0, 2)))
    if not only_category:
        console.print(f"  [muted]{len(phases_mod.PHASES)} phases across "
                       f"{len(phases_mod.CATEGORY_ORDER)} categories. "
                       f"Deep view: [accent]/phases <name>[/] · "
                       f"Tool counts: [accent]/phases --with-tools[/][/]")


def _handle_prompts(arg: str, agent: "Agent", console: Console) -> None:
    """/prompts                              — list saved
    /prompts show <name>                     — print body
    /prompts save <name> <text>              — save explicit text
    /prompts save <name> --last              — save the last user message
    /prompts use <name> [--var k=v ...]      — inject as next turn
    /prompts delete <name>
    /prompts install [--force]               — starter attack-method pack

    Named prompt templates for recurring attack methodologies. Stored
    at ~/.argus/prompts/<name>.md with YAML frontmatter.
    """
    import re as _re
    import shlex
    from argus import prompts as prompts_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return

    if not tokens or tokens[0] == "list":
        rows = prompts_mod.list_all()
        if not rows:
            console.print(f"  [muted]No prompts at {prompts_mod.PROMPTS_DIR}[/]")
            console.print("  [muted]Seed the starter pack: "
                           "[accent]/prompts install[/][/]")
            return
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("name", style="accent", max_width=22, overflow="ellipsis")
        t.add_column("category", style="muted", max_width=14)
        t.add_column("tags", style="muted", max_width=24, overflow="ellipsis")
        t.add_column("summary", style="muted", max_width=60, overflow="ellipsis")
        for p in rows:
            t.add_row(p.name, p.category or "·",
                       ", ".join(p.tags) if p.tags else "·", p.short())
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print(f"  [muted]{len(rows)} prompt(s) · "
                       f"{prompts_mod.PROMPTS_DIR}[/]")
        return

    sub = tokens[0]

    if sub == "install":
        force = "--force" in tokens[1:]
        created = prompts_mod.install_starter(force=force)
        if not created:
            console.print("  [muted]All starter prompts already present. "
                           "Use --force to overwrite.[/]")
            return
        console.print(f"  [ok]Installed[/] {len(created)} starter "
                       f"prompt(s): [muted]{', '.join(created)}[/]")
        console.print(f"  [muted]Location: {prompts_mod.PROMPTS_DIR}[/]")
        return

    if sub == "show":
        if len(tokens) < 2:
            console.print("  [err]Usage: /prompts show <name>[/]")
            return
        p = prompts_mod.get(tokens[1])
        if not p:
            console.print(f"  [err]No prompt named {tokens[1]!r}[/]")
            return
        console.print(f"  [accent]{p.name}[/] "
                       f"[muted]({p.category or 'uncategorized'}"
                       + (f" · {', '.join(p.tags)}" if p.tags else "")
                       + ")[/]")
        for line in p.body.strip().splitlines():
            console.print(f"  [muted]│[/] {line}")
        console.print(f"  [muted]{p.path}[/]")
        return

    if sub == "delete":
        if len(tokens) < 2:
            console.print("  [err]Usage: /prompts delete <name>[/]")
            return
        ok = prompts_mod.delete(tokens[1])
        marker = "[ok]Deleted[/]" if ok else "[err]Not found:[/]"
        console.print(f"  {marker} {tokens[1]}")
        return

    if sub == "save":
        if len(tokens) < 2:
            console.print("  [err]Usage: /prompts save <name> "
                           "(<text> | --last)[/]")
            return
        name = tokens[1]
        if "--last" in tokens[2:]:
            last = agent.conv.last_user_text().strip()
            if not last:
                console.print("  [err]No prior user message to save.[/]")
                return
            body = last
        else:
            body = " ".join(tokens[2:]).strip()
            if not body:
                console.print("  [err]Provide prompt text or pass --last.[/]")
                return
        try:
            p = prompts_mod.save(name, body)
        except ValueError as e:
            console.print(f"  [err]{e}[/]")
            return
        console.print(f"  [ok]Saved[/] [accent]{p.name}[/] "
                       f"[muted]→ {p.path}[/]")
        return

    if sub == "use":
        if len(tokens) < 2:
            console.print("  [err]Usage: /prompts use <name> "
                           "[--var key=value ...][/]")
            return
        name = tokens[1]
        p = prompts_mod.get(name)
        if not p:
            console.print(f"  [err]No prompt named {name!r}[/]")
            return
        variables: dict[str, str] = {}
        i = 2
        while i < len(tokens):
            if tokens[i] == "--var" and i + 1 < len(tokens):
                raw = tokens[i + 1]
                if "=" not in raw:
                    console.print(f"  [err]--var expects key=value, got "
                                   f"{raw!r}[/]")
                    return
                k, v = raw.split("=", 1)
                variables[k] = v
                i += 2; continue
            console.print(f"  [err]Unknown /prompts use arg: {tokens[i]}[/]")
            return
        rendered = prompts_mod.render(p, variables)
        # Flag unresolved placeholders instead of silently sending them.
        unresolved = set(_re.findall(r"\{\{([a-zA-Z0-9_]+)\}\}", rendered))
        if unresolved:
            console.print(f"  [err]Unresolved placeholders:[/] "
                          f"[accent]{', '.join(sorted(unresolved))}[/]")
            console.print(f"  [muted]Pass them with --var "
                           f"{next(iter(unresolved))}=value[/]")
            return
        if agent.mode != "ai":
            console.print("  [err]/prompts use needs ai mode. "
                           "Switch with [accent]/mode ai[/].[/]")
            return
        console.print(f"  [ok]Running prompt[/] [accent]{p.name}[/] "
                       f"[muted]({len(rendered):,} chars)[/]")
        run_turn(agent, rendered, agent.ui, console)
        return

    console.print(f"  [err]Unknown /prompts subcommand: {sub}[/]")


def _recon_run(handle: str, extra: list[str], console: Console) -> None:
    """Dispatch recon in one of two modes:

      cli mode (default): pure tooling, NO LLM.
          Runs ~/claude-bug-bounty/tools/recon_chain.sh <handle>.
          subfinder/assetfinder/httpx/gau/katana + classifiers.
          Fastest path, deterministic, no model tokens burned.

      ai mode:           bbcli brain hunt --phase recon <handle>.
          Routes through the configured LLM runtime for
          context-aware recon planning. Slower, costs tokens,
          useful for targets where the planner's judgment helps.

    Mode is picked by `--mode cli|ai`; default cli, because the
    user pointed out recon through tools doesn't need an LLM.
    Extra args after --mode are passed through to the chosen
    runner (bbcli in ai mode; nothing in cli mode since
    recon_chain.sh takes only <handle> [domain]).
    """
    import shlex
    import shutil
    import subprocess
    from argus import scope_gate, targets as targets_mod

    tdir = targets_mod.TARGETS_ROOT / handle
    if not tdir.is_dir():
        console.print(f"  [err]No target at {tdir}[/] "
                       f"[muted](run [accent]/target add {handle}[/] "
                       "[muted]first, then [accent]/target lock "
                       f"{handle}[/][muted])[/]")
        return

    # Must be scope-locked before active recon — the honest-audit
    # review flagged "no deterministic gate" as the #1 truth issue,
    # so gate here before touching the network.
    in_j, _, src_j = scope_gate._load_scope_json(handle)
    if not src_j or not in_j:
        in_m, _, src_m = scope_gate._load_scope_md(handle)
        if not src_m:
            console.print(f"  [err]No scope found for {handle}.[/] "
                           f"[muted]Edit {tdir}/SCOPE.md or run "
                           f"[accent]/csv <path>[/][muted], then "
                           f"[accent]/target lock {handle}[/].[/]")
            return
        console.print(f"  [muted]Scope found in SCOPE.md but no "
                       f"scope.json — locking first…[/]")
        _target_lock(handle, console)

    # Parse --mode out of extra; default to cli so recon never
    # fires an LLM round-trip unless the operator asked for it.
    mode = "cli"
    passthrough: list[str] = []
    i = 0
    while i < len(extra):
        if extra[i] == "--mode" and i + 1 < len(extra):
            m = extra[i + 1].lower()
            if m not in ("cli", "ai"):
                console.print(f"  [err]--mode must be cli or ai (got "
                               f"{extra[i + 1]!r})[/]")
                return
            mode = m
            i += 2
        else:
            passthrough.append(extra[i])
            i += 1

    bb_root = Path.home() / "claude-bug-bounty"
    if mode == "cli":
        chain = bb_root / "tools" / "recon_chain.sh"
        if not chain.is_file():
            console.print(f"  [err]recon_chain.sh missing at {chain}[/]")
            return
        argv = [str(chain), handle]
        if passthrough:
            argv.extend(passthrough)
        label = "cli · recon_chain.sh"
    else:
        bbcli_bin = shutil.which("bbcli")
        if not bbcli_bin:
            console.print(f"  [err]bbcli not on PATH for ai mode.[/] "
                           f"[muted]Use [accent]/recon run {handle} "
                           "--mode cli[/] [muted]or install bbcli.[/]")
            return
        argv = [bbcli_bin, "brain", "hunt", "--phase", "recon", handle]
        if passthrough:
            argv.extend(passthrough)
        label = "ai · bbcli brain hunt"

    cmd_shown = " ".join(shlex.quote(a) for a in argv)
    console.print(f"  [muted]mode:[/] [accent]{label}[/]")
    console.print(f"  [muted]$[/] [accent]{cmd_shown}[/]")
    try:
        rc = subprocess.run(
            argv,
            cwd=str(bb_root),
            check=False,
        ).returncode
    except KeyboardInterrupt:
        console.print("  [muted]recon cancelled.[/]")
        return
    except FileNotFoundError:
        console.print(f"  [err]runner vanished: {argv[0]}[/]")
        return
    if rc == 0:
        console.print(f"  [ok]recon complete[/] "
                       f"[muted]→ {tdir}/recon/ · "
                       f"next: [accent]/recon {handle}[/] [muted]to "
                       "triage, [accent]/target dashboard "
                       f"{handle}[/] [muted]for overview[/]")
    else:
        console.print(f"  [muted]recon exited rc={rc}[/]")


def _handle_run(arg: str, console: Console) -> None:
    """/run <handle> [--phases a,b,c] [--mode cli|ai] [--dry-run]

    The end-to-end one-liner. Chains the minimum viable workflow:

        /target lock <h>                 # freeze scope
        /recon run <h> --mode <mode>     # cli=recon_chain.sh, ai=bbcli brain
        /recon <h>                       # triage priority signals
        /rce classify <h>                # classify any gf-rce hits
        (phases from --phases, one per step — cli=per-phase shell runner
         when available, ai=bbcli brain hunt --phase)
        /target dashboard <h>            # final overview

    Modes:
      cli (default): pure tooling, NO LLM. Dispatches shell scripts
          under ~/claude-bug-bounty/tools/. Fastest, deterministic,
          doesn't burn model tokens. The user's point: running recon
          through all tools on scope doesn't need an LLM.
      ai: routes bbcli brain hunt through the configured LLM runtime.
          Slower, costs tokens; use when planner judgment helps.

    --dry-run prints the plan without executing.
    """
    import shlex
    import shutil
    import subprocess
    from argus import phases as phases_mod
    from argus import targets as targets_mod
    from argus import run_plan as run_plan_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print(
            "  [err]Usage: /run <handle> [--phases a,b,c] "
            "[--mode cli|ai] [--dry-run][/]\n"
            "  [muted]Default --mode cli: runs tooling scripts, "
            "no LLM. Chains: lock → recon → triage → classify → "
            "<phases> → dashboard.[/]"
        )
        return

    handle = tokens[0].strip().lower()
    phases_arg: list[str] = []
    dry = False
    mode = "cli"
    explicit_phases = False
    i = 1
    while i < len(tokens):
        if tokens[i] == "--phases" and i + 1 < len(tokens):
            phases_arg = [p.strip() for p in tokens[i + 1].split(",") if p.strip()]
            explicit_phases = True
            i += 2
        elif tokens[i] == "--mode" and i + 1 < len(tokens):
            m = tokens[i + 1].lower()
            if m not in ("cli", "ai"):
                console.print(f"  [err]--mode must be cli or ai[/]")
                return
            mode = m
            i += 2
        elif tokens[i] == "--dry-run":
            dry = True
            i += 1
        else:
            console.print(f"  [err]Unknown flag: {tokens[i]}[/]")
            return

    tdir = targets_mod.TARGETS_ROOT / handle
    if not tdir.is_dir():
        console.print(f"  [err]No target at {tdir}[/] "
                       f"[muted](run [accent]/target add {handle}[/] "
                       "[muted]first)[/]")
        return

    # Auto-fingerprint when --phases wasn't given. Smart default:
    # the operator rarely knows the exact phase list before seeing
    # the fingerprint anyway — pick it for them from scope + recon.
    # They can still override with --phases, or /run <h> --phases
    # with an empty list to force nothing.
    if not explicit_phases:
        from argus import fingerprint as fp_mod
        fp = fp_mod.fingerprint(handle)
        if fp.suggestions:
            seen: set[str] = set()
            auto: list[str] = []
            for s in fp.suggestions:
                for p in s.phases:
                    if p not in seen:
                        seen.add(p)
                        auto.append(p)
            phases_arg = auto
            console.print(f"  [muted]auto-phase ({len(fp.suggestions)} "
                           f"campaign{'s' if len(fp.suggestions) != 1 else ''} "
                           f"matched):[/] [accent]{','.join(phases_arg)}[/]")
        elif not fp.is_empty:
            console.print(f"  [muted]fingerprint has signals but no "
                           "campaign matched; running base pipeline "
                           "only. Use [accent]--phases[/] [muted]to "
                           "override.[/]")
        # If recon isn't done yet, auto picks nothing and the plan
        # is just lock → recon → triage → classify → dashboard.
        # Operator re-runs after recon to get full auto-selection.

    # Validate requested phases against the catalog.
    catalog = {p.name for p in phases_mod.PHASES}
    bad = [p for p in phases_arg if p not in catalog]
    if bad:
        console.print(f"  [err]Unknown phase(s): {', '.join(bad)}[/] "
                       f"[muted](see /phases)[/]")
        return

    bbcli_bin = shutil.which("bbcli")
    plan_obj = run_plan_mod.build_plan(handle, mode, phases_arg)
    # Legacy-shape list for the rest of this handler (which was
    # already written against (label, argv) tuples). The plan
    # module is the source of truth; this is just unpacking.
    plan: list[tuple[str, list[str]]] = [
        (s.label, list(s.argv)) for s in plan_obj.steps
    ]

    # Sentinel prefixes: argv[0] is a display label, argv[1] is the
    # real binary path, argv[2:] are the actual args. Used for shell
    # scripts (ending in .sh) and known external runners (jsattack).
    _RUNNER_SENTINELS = {"jsattack"}

    def _is_runner(argv: list[str]) -> bool:
        return (
            len(argv) >= 2
            and (argv[0].endswith(".sh") or argv[0] in _RUNNER_SENTINELS)
        )

    console.print(Padding(Panel(
        f"[accent]/run {handle}[/] · [muted]{len(plan)} step(s) · "
        f"mode={mode}" + (" · DRY-RUN" if dry else "") + "[/]",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))
    _plan_tbl = Table(box=None, padding=(0, 1), expand=False)
    _plan_tbl.add_column("#", style="muted", justify="right", width=3)
    _plan_tbl.add_column("step", style="accent", max_width=30)
    _plan_tbl.add_column("command", style="muted", overflow="fold")
    for i, (label, argv) in enumerate(plan, start=1):
        if _is_runner(argv):
            display = [argv[0]] + argv[2:]
        else:
            display = argv
        cmd = " ".join(shlex.quote(a) for a in display)
        _plan_tbl.add_row(str(i), label, cmd)
    console.print(Padding(_plan_tbl, (0, 0, 0, 4)))

    if dry:
        console.print(f"\n  [muted]Dry-run — nothing executed. "
                       "Drop --dry-run to run.[/]")
        return

    # Log directory for this /run — one file per step, timestamped so
    # re-runs don't clobber each other. Lives under sift's own runs
    # root (~/.argus/runs/<h>/logs/<ts>/), NOT under bbcli's
    # targets/<h>/ — sift keeps its captured output out of the
    # shared workspace.
    run_ts = time.strftime("%Y%m%d-%H%M%S")
    try:
        from argus import paths as sift_paths
        log_root = sift_paths.logs_root(handle, run_ts)
    except OSError:
        log_root = None  # best-effort; non-capturing exec still works

    def _exec_capture(full_argv: list[str], log_name: str) -> int | None:
        """Exec `full_argv`, tee output to a log file, return rc.

        Uses `bash -c 'set -o pipefail; cmd 2>&1 | tee log'` so most
        tools still detect a terminal-ish stdout (preserves nuclei
        progress, sqlmap bars) while we persist the output. On
        non-POSIX or if the log dir isn't writable, falls back to
        direct exec without capture.
        """
        if log_root is None:
            try:
                return subprocess.run(
                    full_argv,
                    cwd=str(Path.home() / "claude-bug-bounty"),
                    check=False,
                ).returncode
            except FileNotFoundError:
                return 127
        log_path = log_root / f"{log_name}.log"
        cmd_str = " ".join(shlex.quote(a) for a in full_argv)
        bash_cmd = (
            f"set -o pipefail; {cmd_str} 2>&1 | "
            f"tee {shlex.quote(str(log_path))}"
        )
        try:
            return subprocess.run(
                ["bash", "-c", bash_cmd],
                cwd=str(Path.home() / "claude-bug-bounty"),
                check=False,
            ).returncode
        except FileNotFoundError:
            return 127

    console.print()
    outcomes: list[tuple[int, str, str, float, int | None]] = []
    overall_start = time.monotonic()
    for i, (label, argv) in enumerate(plan, start=1):
        # Step banner — a thin Rule + label so each phase is visually
        # separated in the transcript.
        console.print(Padding(Rule(
            f"[accent]step {i}/{len(plan)}[/] · [ok]{label}[/]",
            style="muted", align="left",
        ), (0, 0, 0, 2)))
        first = argv[0]
        step_start = time.monotonic()
        rc: int | None = None
        status = "ok"
        if first.startswith("/"):
            inner_cmd = first.lstrip("/")
            inner_arg = " ".join(shlex.quote(a) for a in argv[1:])
            console.print(f"    [muted]→ internal[/] "
                           f"[accent]{first} {inner_arg}[/]")
            try:
                _run_internal(inner_cmd, inner_arg, console)
                rc = 0
            except Exception as e:
                console.print(f"    [err]internal error: "
                               f"{type(e).__name__}: {e}[/]")
                rc = 99
                status = "fail"
        elif _is_runner(argv):
            # External runner: argv[0]=sentinel, argv[1]=path,
            # argv[2:]=real args.
            full = argv[1:]
            if not Path(full[0]).is_file():
                console.print(f"    [err]missing: {full[0]}[/]")
                rc = 127
                status = "skip"
            else:
                cmd_shown = " ".join(shlex.quote(a) for a in full)
                console.print(f"    [muted]→ {first}[/] "
                               f"[muted]$[/] [accent]{cmd_shown}[/]")
                try:
                    rc = _exec_capture(full, f"{i:02d}-{first}")
                except KeyboardInterrupt:
                    console.print(f"    [err]step {i} cancelled — "
                                   "aborting /run[/]")
                    return
                if rc not in (0, 1, 2):
                    status = "fail"
        else:
            if first == "bbcli" and not bbcli_bin:
                console.print(f"    [err]bbcli not on PATH — skipping "
                               f"step {i}[/]")
                rc = 127
                status = "skip"
            else:
                argv0 = bbcli_bin if first == "bbcli" else first
                full = [argv0] + argv[1:]
                cmd_shown = " ".join(shlex.quote(a) for a in full)
                console.print(f"    [muted]→ {first}[/] "
                               f"[muted]$[/] [accent]{cmd_shown}[/]")
                try:
                    rc = _exec_capture(full, f"{i:02d}-{first}")
                except KeyboardInterrupt:
                    console.print(f"    [err]step {i} cancelled — "
                                   "aborting /run[/]")
                    return
                if rc == 127:
                    console.print(f"    [err]binary missing: {argv0}[/]")
                    status = "skip"
                elif rc is not None and rc not in (0, 1, 2):
                    status = "fail"
        elapsed = time.monotonic() - step_start
        glyph = {"ok": "[ok]✓[/]", "fail": "[err]✗[/]",
                  "skip": "[muted]·[/]"}[status]
        console.print(f"    {glyph} [muted]step {i} · {status} · "
                       f"{elapsed:4.1f}s"
                       + (f" · rc={rc}" if rc not in (0, None) else "")
                       + "[/]")
        outcomes.append((i, label, status, elapsed, rc))
        # Journal row per step — closes the "run doesn't journal
        # per-step evidence" gap so payout-analyst and /journal-tail
        # see /run activity.
        try:
            run_plan_mod.journal_step(
                handle=handle,
                step=plan_obj.steps[i - 1],
                index=i,
                total=len(plan),
                status=status,
                rc=rc,
                elapsed=elapsed,
            )
        except Exception:
            pass
        console.print()

    # Visual summary — mirrors /doctor's style so the shape is familiar.
    total = time.monotonic() - overall_start
    ok_n = sum(1 for _, _, s, _, _ in outcomes if s == "ok")
    fail_n = sum(1 for _, _, s, _, _ in outcomes if s == "fail")
    skip_n = sum(1 for _, _, s, _, _ in outcomes if s == "skip")
    _sum = Table(box=None, padding=(0, 1), expand=False)
    _sum.add_column("#", style="muted", justify="right", width=3)
    _sum.add_column("step", style="accent", max_width=30)
    _sum.add_column("status", width=6)
    _sum.add_column("elapsed", style="muted", justify="right", width=8)
    _sum.add_column("rc", style="muted", justify="right", width=4)
    for i, lbl, s, el, rc in outcomes:
        s_styled = {"ok": "[ok]ok[/]", "fail": "[err]fail[/]",
                     "skip": "[muted]skip[/]"}[s]
        _sum.add_row(str(i), lbl, s_styled, f"{el:4.1f}s",
                      str(rc) if rc is not None else "-")
    console.print(Padding(Panel(
        _sum,
        title=f"[accent]/run {handle}[/] · summary",
        subtitle=(f"[ok]{ok_n} ok[/] · [err]{fail_n} fail[/] · "
                   f"[muted]{skip_n} skip · total {total:4.1f}s[/]"),
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))
    if log_root is not None:
        console.print(f"  [muted]Logs: [accent]{log_root}[/] "
                       f"[muted]({len(outcomes)} step file(s))[/]")
    console.print(f"  [muted]Next: [accent]/target dashboard {handle}[/] "
                   "[muted]· [accent]/rce probe {handle}[/] "
                   "[muted](if OOB alive) · "
                   "[accent]/capture {handle} …[/][/]")


def _handle_gaps(arg: str, console: Console) -> None:
    """/gaps — honest list of what sift CAN'T do yet.

    Lives in-REPL so the catalog stays visible and operators don't
    discover gaps by hitting them mid-hunt. Grouped by severity:
    important (blocks a workflow), moderate (makes it slower), and
    nit (polish).

    Each row is a single-line, source-of-truth claim: the UI prints
    this exact text verbatim, no paraphrasing, no "could potentially"
    — same rule the report writer follows.
    """
    rows: list[tuple[str, str, str]] = [
        # ---- important ----
        ("important", "bbcli scope passthrough",
         "`bbcli brain hunt --phase recon <h>` reports `scope=0 assets` "
         "even after `/target lock` wrote scope/scope.json. --mode cli "
         "sidesteps this entirely via recon_chain.sh + direct binaries; "
         "--mode ai is still affected. Fix lives in the bbcli repo."),

        # ---- moderate ----
        ("moderate", "mobile-app phase: no apks.txt bootstrap",
         "/run --phases mobile-app requires targets/<h>/apks.txt pre-"
         "seeded. No command yet reads Google Play / App Store IDs out "
         "of SCOPE.md's mobile buckets and populates apks.txt."),
        ("moderate", "SCOPE.md parser: non-DOMAIN asset types ignored",
         "scope_gate._load_scope_md parses `### DOMAIN` well. Other "
         "asset types (`### URL`, `### APPLE_STORE`, `### GOOGLE_PLAY_"
         "APP_ID`) parse but only host-shaped entries get verdicts. "
         "Mobile store IDs are silently skipped by /scope check."),
        ("moderate", "xss runner: rscan takes ONE *.<apex> at a time",
         "rscan has no -l hosts-file flag, so cli mode runs it against "
         "a single apex derived from scope.json's first in-scope entry. "
         "For multi-brand programs (e.g. zebra_vdp has 55 in-scope), "
         "the operator must loop manually for the rest."),
        ("moderate", "sqli runner: urls-params.txt dependency",
         "sqlmap -m /recon/urls-params.txt means recon_chain.sh must "
         "have populated that file first. /run chains them so this "
         "works end-to-end, but /run <h> --phases sqli alone on a "
         "bare target will scan nothing and exit clean."),
        ("moderate", "`/health` in /doctor footer isn't a command",
         "Several /doctor rows reference `/health` as a next step but "
         "no handler exists. Either wire it (shortcut for /doctor + "
         "/tools) or drop the reference."),

        # ---- nit ----
        ("nit", "pre-hunt gate triggers on casual 'recon' keyword",
         "bbcli-repo hook (~/claude-bug-bounty/hooks/pre_hunt_gate.py) "
         "regex-matches 'recon' or 'research' anywhere in the user "
         "prompt, including this conversation's casual mentions. "
         "One-line regex fix in that repo — not sift-side."),
    ]

    # Filter by severity if arg given.
    wanted = arg.strip().lower()
    if wanted in ("important", "moderate", "nit"):
        rows = [r for r in rows if r[0] == wanted]
    elif wanted and wanted not in ("", "all"):
        console.print(f"  [err]Unknown severity: {wanted!r}[/] "
                       f"[muted](important · moderate · nit · all)[/]")
        return

    buckets: dict[str, list[tuple[str, str]]] = {}
    for sev, name, body in rows:
        buckets.setdefault(sev, []).append((name, body))

    counts = {sev: len(v) for sev, v in buckets.items()}
    header = (
        f"[err]{counts.get('important', 0)} important[/] · "
        f"[muted]{counts.get('moderate', 0)} moderate · "
        f"{counts.get('nit', 0)} nit[/]"
    )
    console.print(Padding(Panel(
        f"[accent]open gaps[/] · {header}",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    _SEV_COLOR = {"important": "err", "moderate": "accent", "nit": "muted"}
    for sev in ("important", "moderate", "nit"):
        if sev not in buckets:
            continue
        t = Table(box=None, padding=(0, 1), expand=True, show_header=False)
        t.add_column("name", style=_SEV_COLOR[sev], max_width=36,
                      overflow="fold")
        t.add_column("detail", style="muted", overflow="fold")
        for name, body in buckets[sev]:
            t.add_row(name, body)
        console.print(Padding(Rule(f"[{_SEV_COLOR[sev]}]{sev}[/]",
                                     style="muted", align="left"),
                                (0, 0, 0, 2)))
        console.print(Padding(t, (0, 0, 0, 4)))
    console.print(f"  [muted]Filter: /gaps important · /gaps moderate · "
                   "/gaps nit[/]")


def _handle_fingerprint(arg: str, console: Console) -> None:
    """/fingerprint <handle>

    Read whatever recon_chain.sh already wrote (tech.json, headers.txt,
    live-hosts.txt) and map detected tech to the hunt phases that
    actually matter. Always prints the deduped /run one-liner —
    no flag needed. The operator pastes it to drive a full campaign.

    Tech → campaign routing lives in argus/fingerprint.py; new tech
    classes are one dict row.
    """
    import shlex
    from argus import fingerprint as fp_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /fingerprint <handle>[/]")
        return
    handle = tokens[0].strip().lower()
    # Backwards-compat: --suggest-phases is now the default, flag
    # becomes a no-op. Rejecting it would break old pastes.
    suggest = True

    r = fp_mod.fingerprint(handle)
    sources_line = " · ".join(
        f"[{'ok' if present else 'muted'}]{name}[/]"
        for name, present in r.sources_present.items()
    )
    surface_pills = " ".join(f"[accent]{s}[/]" for s in r.surfaces) \
                        or "[muted]web[/]"
    console.print(Padding(Panel(
        f"[accent]/fingerprint {handle}[/] · surfaces: "
        f"{surface_pills}\n{sources_line}",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    if r.is_empty:
        console.print(f"  [muted]No recon evidence found for {handle}. "
                       f"Run [accent]/recon run {handle}[/] [muted]first "
                       "to populate recon/tech.json + headers.txt.[/]")
        return

    # Signals table
    sig_tbl = Table(box=None, padding=(0, 1), expand=False)
    sig_tbl.add_column("tech", style="accent", max_width=36)
    sig_tbl.add_column("source", style="muted", max_width=14)
    sig_tbl.add_column("evidence", style="muted", overflow="fold")
    for s in r.signals[:40]:
        sig_tbl.add_row(s.name, s.source, s.evidence or "-")
    console.print(Padding(Rule(f"[accent]{len(r.signals)} signal(s)[/]",
                                  style="muted", align="left"),
                             (0, 0, 0, 2)))
    console.print(Padding(sig_tbl, (0, 0, 0, 4)))
    if len(r.signals) > 40:
        console.print(f"    [muted]+ {len(r.signals) - 40} more[/]")

    if not r.suggestions:
        console.print(f"  [muted]No campaign matched these signals. "
                       "Nothing to recommend — proceed with generic "
                       "/run flow.[/]")
        return

    # Campaign table
    cam_tbl = Table(box=None, padding=(0, 1), expand=True)
    cam_tbl.add_column("trigger", style="accent", max_width=24)
    cam_tbl.add_column("phases", style="ok", max_width=40,
                        overflow="fold")
    cam_tbl.add_column("severity floor", style="muted",
                        max_width=12)
    cam_tbl.add_column("rationale", style="muted", overflow="fold")
    for s in r.suggestions:
        cam_tbl.add_row(s.trigger, ", ".join(s.phases),
                         s.severity_floor, s.rationale)
    console.print(Padding(Rule(
        f"[accent]{len(r.suggestions)} campaign suggestion(s)[/]",
        style="muted", align="left"), (0, 0, 0, 2)))
    console.print(Padding(cam_tbl, (0, 0, 0, 4)))

    if suggest:
        # Union of all phases from suggestions, dedup-preserving order.
        seen: set[str] = set()
        phases: list[str] = []
        for s in r.suggestions:
            for p in s.phases:
                if p not in seen:
                    seen.add(p)
                    phases.append(p)
        console.print()
        console.print(f"  [muted]Suggested one-liner:[/]")
        console.print(f"  [accent]/run {handle} --phases "
                       f"{','.join(phases)}[/]")


def _handle_oneliners(arg: str, console: Console) -> None:
    """/oneliners [phase|query]              — list, grouped by phase
    /oneliners run <id> <handle> [--exec]    — render + print or execute
    /oneliners show <id> [<handle>]          — render one (no exec)

    `<id>` is a stable phase/index combo like "xss/2" (the number
    shown in the listing). `<handle>` lets the renderer substitute
    <TARGET> and <APEX> from scope.json, and <FILE>-style paths
    from targets/<h>/recon/. Without a handle, placeholders stay
    verbatim so you can paste into a different context.

    --exec actually runs the rendered command in a shell. Without
    it, we print the resolved line only — safer default, since a
    one-liner can pipe to curl / build URLs etc.
    """
    import shlex
    import subprocess
    from argus import oneliners as ol_mod
    from argus import fingerprint as fp_mod
    from argus import targets as targets_mod

    tokens = arg.split() if arg else []

    # Subcommand dispatch
    if tokens and tokens[0] in ("run", "show"):
        sub = tokens[0]
        rest = tokens[1:]
        if not rest:
            console.print(f"  [err]Usage: /oneliners {sub} "
                           "<phase>/<index> [<handle>] "
                           + ("[--exec]" if sub == "run" else "")
                           + "[/]")
            return
        oid = rest[0]
        exec_flag = "--exec" in rest[1:]
        handle = next((t for t in rest[1:] if not t.startswith("--")),
                        None)
        _oneliners_render(oid, handle, run_exec=exec_flag and sub == "run",
                           console=console)
        return

    # List mode — the original behavior, now with stable IDs.
    q = arg.strip()
    hits_by_phase: dict[str, list] = {}
    if q:
        hits = ol_mod.search(q)
        if not hits:
            console.print(f"  [muted]No oneliners matched {q!r}[/]")
            return
        for e in hits:
            hits_by_phase.setdefault(e.phase, []).append(e)
    else:
        hits_by_phase = ol_mod.by_phase()

    total = sum(len(v) for v in hits_by_phase.values())
    console.print(Padding(Panel(
        f"[accent]oneliners[/] · [muted]{total} recipe(s) across "
        f"{len(hits_by_phase)} phase(s)[/]"
        + (f" · [muted]query: {q!r}[/]" if q else ""),
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    for phase in sorted(hits_by_phase):
        console.print(Padding(Rule(f"[accent]{phase}[/]",
                                      style="muted", align="left"),
                                 (0, 0, 0, 2)))
        for idx, e in enumerate(hits_by_phase[phase], start=1):
            oid = f"{phase}/{idx}"
            console.print(f"    [muted]{oid:14s}[/] "
                           f"[ok]•[/] [muted]{e.purpose}[/]")
            console.print(f"    {'':14s}   [accent]{e.command}[/]")
    console.print(f"\n  [muted]Render one: [accent]/oneliners show "
                   "<id> [<handle>][/]  [muted]· Run: "
                   "[accent]/oneliners run <id> <handle> --exec[/]")


def _oneliners_render(
    oid: str, handle: str | None, run_exec: bool, console: Console,
) -> None:
    """Resolve a one-liner by id, substitute placeholders from the
    handle's scope + recon files, print it, optionally exec."""
    import re
    import shlex
    import subprocess
    import json as _json
    from argus import oneliners as ol_mod
    from argus import targets as targets_mod

    # Resolve the id → entry.
    try:
        phase, idx_str = oid.split("/", 1)
        idx = int(idx_str)
    except (ValueError, AttributeError):
        console.print(f"  [err]Bad id: {oid!r} "
                       "(use `<phase>/<index>`, e.g. xss/2)[/]")
        return
    grouped = ol_mod.by_phase()
    entries = grouped.get(phase, [])
    if idx < 1 or idx > len(entries):
        console.print(f"  [err]No entry {idx} in phase "
                       f"{phase!r} (have {len(entries)})[/]")
        return
    entry = entries[idx - 1]

    # Build substitution map.
    subs: dict[str, str] = {}
    if handle:
        tdir = targets_mod.TARGETS_ROOT / handle
        subs["<TARGET>"] = handle  # a URL-ish fallback is picked below
        # Pull apex from scope.json
        scope_json = tdir / "scope" / "scope.json"
        apex = ""
        first_host = ""
        if scope_json.is_file():
            try:
                data = _json.loads(scope_json.read_text())
                for row in data.get("in_scope", []):
                    ident = (row.get("identifier") or "").strip()
                    if not ident:
                        continue
                    host = re.sub(r"^https?://", "", ident)\
                             .split("/", 1)[0]\
                             .removeprefix("*.").lower()
                    if "." not in host:
                        continue
                    if not first_host:
                        first_host = host
                    parts = host.split(".")
                    apex = ".".join(parts[-2:])
                    break
            except (OSError, _json.JSONDecodeError):
                pass
        if apex:
            subs["<APEX>"] = apex
        if first_host:
            subs["<TARGET>"] = f"https://{first_host}"
        # Replace recon file names with their real absolute path.
        recon = tdir / "recon"
        if recon.is_dir():
            for name in ("live-hosts.txt", "urls.txt",
                           "urls-params.txt", "subdomains.txt",
                           "js-files.txt", "endpoints.txt"):
                real = recon / name
                if real.is_file():
                    subs[name] = str(real)

    rendered = entry.command
    for k, v in subs.items():
        rendered = rendered.replace(k, v)
    unresolved = re.findall(r"<[A-Z_]+>", rendered)

    console.print(Padding(Panel(
        f"[accent]{phase}/{idx}[/] · [muted]{entry.purpose}[/]"
        + (f" · [muted]handle={handle}[/]" if handle else ""),
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))
    console.print(f"    [muted]$[/] [accent]{rendered}[/]")
    if unresolved:
        console.print(f"    [err]Unresolved placeholders:[/] "
                       f"[muted]{', '.join(sorted(set(unresolved)))}[/] "
                       "[muted](pass a handle, or substitute by hand)[/]")

    if not run_exec:
        console.print(f"\n  [muted]Render only. To execute: "
                       f"[accent]/oneliners run {phase}/{idx} "
                       f"{handle or '<handle>'} --exec[/]")
        return

    if unresolved:
        console.print(f"  [err]Refusing to exec with unresolved "
                       "placeholders.[/]")
        return

    console.print(f"  [muted]Executing in shell…[/]")
    try:
        rc = subprocess.run(rendered, shell=True, check=False).returncode
    except KeyboardInterrupt:
        console.print(f"  [muted]cancelled[/]")
        return
    status = "[ok]ok[/]" if rc == 0 else f"[err]rc={rc}[/]"
    console.print(f"  {status}")


def _handle_findings(arg: str, console: Console) -> None:
    """/results <handle> [--min-severity high|medium|low]
                         [--limit N]

    Close the loop: after /run writes to targets/<h>/findings/,
    this reads them back and summarizes.

    Parses nuclei/dalfox/ffuf/sqlmap/commix/semgrep outputs into a
    uniform FindingRow shape (via argus.findings_reader), groups by
    tool, shows top findings sorted by severity. Pure reader.
    """
    import shlex
    from argus import findings_reader as fr

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /results <handle> "
                       "[--min-severity high|medium|low] "
                       "[--limit N][/]")
        return

    handle = tokens[0].strip().lower()
    min_sev = "info"
    limit = 20
    i = 1
    while i < len(tokens):
        if tokens[i] == "--min-severity" and i + 1 < len(tokens):
            min_sev = tokens[i + 1].lower()
            i += 2
        elif tokens[i] == "--limit" and i + 1 < len(tokens):
            try:
                limit = max(1, min(500, int(tokens[i + 1])))
            except ValueError:
                console.print(f"  [err]--limit expects int[/]")
                return
            i += 2
        else:
            console.print(f"  [err]Unknown flag: {tokens[i]}[/]")
            return

    rep = fr.read(handle)

    sev_summary = " · ".join(
        f"[{_sev_style(k)}]{v} {k}[/]"
        for k, v in sorted(rep.by_severity.items(),
                             key=lambda kv: fr.severity_order(kv[0]))
    ) or "[muted]none[/]"
    console.print(Padding(Panel(
        f"[accent]/results {handle}[/] · [muted]{rep.total} total · "
        f"{len(rep.buckets)} tool(s)[/]"
        + (f" · {sev_summary}" if rep.total else ""),
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    if rep.is_empty:
        if rep.findings_root and rep.findings_root.is_dir():
            console.print(f"  [muted]{rep.findings_root} exists but "
                           "parsed no findings. Tools might have "
                           "written output nothing matched, or you "
                           "need to run [accent]/run "
                           f"{handle}[/] [muted]first.[/]")
        else:
            console.print(f"  [muted]No findings directory at "
                           f"targets/{handle}/findings/. Run "
                           f"[accent]/run {handle}[/] [muted]to "
                           "populate it.[/]")
        return

    # Filter by min_severity.
    min_rank = fr.severity_order(min_sev)
    # Per-tool summary table.
    tool_tbl = Table(box=None, padding=(0, 1), expand=True)
    tool_tbl.add_column("tool", style="accent", width=10)
    tool_tbl.add_column("files", style="muted", justify="right", width=6)
    tool_tbl.add_column("total", style="muted", justify="right", width=6)
    tool_tbl.add_column("severity breakdown", style="muted",
                         overflow="fold")
    for b in rep.buckets:
        by_sev: dict[str, int] = {}
        for f in b.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        breakdown = " · ".join(
            f"[{_sev_style(k)}]{v} {k}[/]"
            for k, v in sorted(by_sev.items(),
                                 key=lambda kv: fr.severity_order(kv[0]))
        ) or "[muted]—[/]"
        tool_tbl.add_row(b.tool, str(b.files_scanned),
                          str(len(b.findings)), breakdown)
    console.print(Padding(Rule("[accent]per-tool[/]", style="muted",
                                  align="left"), (0, 0, 0, 2)))
    console.print(Padding(tool_tbl, (0, 0, 0, 4)))

    # Flat top-findings list, severity-sorted.
    all_rows: list = []
    for b in rep.buckets:
        for f in b.findings:
            if fr.severity_order(f.severity) <= min_rank:
                all_rows.append(f)
    all_rows.sort(key=lambda f: (fr.severity_order(f.severity), f.tool))
    shown = all_rows[:limit]

    if shown:
        top_tbl = Table(box=None, padding=(0, 1), expand=True)
        top_tbl.add_column("sev", width=8)
        top_tbl.add_column("tool", style="muted", width=10)
        top_tbl.add_column("name", style="accent", overflow="fold")
        top_tbl.add_column("target", style="muted", overflow="fold",
                            max_width=40)
        for f in shown:
            top_tbl.add_row(
                f"[{_sev_style(f.severity)}]{f.severity}[/]",
                f.tool, f.name, f.target,
            )
        console.print(Padding(Rule(
            f"[accent]top {len(shown)} / {len(all_rows)} findings "
            f"(≥{min_sev})[/]", style="muted", align="left"),
            (0, 0, 0, 2)))
        console.print(Padding(top_tbl, (0, 0, 0, 4)))

    console.print(f"\n  [muted]Filters: /results {handle} "
                   "--min-severity high · --limit 50[/]")


def _sev_style(sev: str) -> str:
    """Pick a theme color for a severity label."""
    return {
        "critical": "err",
        "high":     "err",
        "medium":   "accent",
        "low":      "muted",
        "info":     "muted",
        "unknown":  "muted",
    }.get(sev, "muted")


def _handle_replay(arg: str, console: Console) -> None:
    """/rerun <handle> [--mode cli|ai] [--dry-run]

    Rerun the most recent /run for `handle`. Extracts the phase list
    from the journal's step_label fields (phase <name> (cli)), drops
    the base-pipeline labels (lock scope, triage, classify, overview),
    and hands the result straight to /run.

    The point: "/run the same thing I ran on this target last time"
    is the single most common follow-up action, and it currently
    takes copying the phase list from /history by hand.
    """
    import json as _json
    import shlex
    from argus.run_plan import HUNT_JOURNAL

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /rerun <handle> "
                       "[--mode cli|ai] [--dry-run][/]")
        return

    handle = tokens[0].strip().lower()
    passthrough: list[str] = tokens[1:]

    if not HUNT_JOURNAL.exists():
        console.print(f"  [muted]No journal at {HUNT_JOURNAL}. "
                       f"Run [accent]/run {handle}[/] [muted]first.[/]")
        return

    # Read every run-step row for this handle, pick the most recent
    # contiguous cluster (within a 10min window of the latest ts),
    # extract phase names from "phase <name> (...)" step labels.
    rows: list[dict] = []
    try:
        with HUNT_JOURNAL.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = _json.loads(line)
                except _json.JSONDecodeError:
                    continue
                if row.get("kind") != "run-step":
                    continue
                if row.get("target", "").lower() != handle:
                    continue
                rows.append(row)
    except OSError as e:
        console.print(f"  [err]Journal read failed: {e}[/]")
        return

    if not rows:
        console.print(f"  [muted]No prior /run for {handle} "
                       "in journal. Try [accent]/run "
                       f"{handle}[/][muted].[/]")
        return

    def _parse_ts(s: str) -> float:
        try:
            return time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            return 0.0

    rows.sort(key=lambda r: _parse_ts(r.get("ts", "")), reverse=True)
    latest_ts = _parse_ts(rows[0].get("ts", ""))
    # Keep only rows within 10 minutes of the latest — that's
    # one run.
    cluster = [r for r in rows
                 if abs(_parse_ts(r.get("ts", "")) - latest_ts) <= 600]
    cluster.sort(key=lambda r: r.get("step_index", 0))

    phases: list[str] = []
    for r in cluster:
        lbl = r.get("step_label", "")
        if lbl.startswith("phase "):
            name = lbl[len("phase "):].split(" (")[0]
            # If a batched nuclei phase shows up, expand it back
            # into its constituent phases so replay doesn't skip
            # the batching logic.
            if name.startswith("nuclei:"):
                for p in name.split(":", 1)[1].split("+"):
                    if p and p not in phases:
                        phases.append(p)
            elif name not in phases:
                phases.append(name)

    if not phases:
        console.print(f"  [muted]Found {len(cluster)} step(s) for "
                       f"{handle} but no phase labels — the last run "
                       "was the base pipeline. Re-running that:[/]")

    # Hand off to /run with the reconstructed phases and any extra
    # flags the operator passed (--mode, --dry-run).
    inner = handle
    if phases:
        inner += f" --phases {','.join(phases)}"
    if passthrough:
        inner += " " + " ".join(shlex.quote(a) for a in passthrough)

    console.print(Padding(Panel(
        f"[accent]/rerun {handle}[/] · [muted]{len(phases)} "
        f"phase(s) from journal · last run "
        f"{rows[0].get('ts', '?')}[/]",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))
    if phases:
        console.print(f"  [muted]Phases:[/] "
                       f"[accent]{','.join(phases)}[/]")
    _run_internal("run", inner, console)


def _handle_next(arg: str, console: Console) -> None:
    """/next [--limit N] — recommend what to hunt next.

    Ranks every scaffolded target by actionability:
      + locked scope (ready for /run) vs needs /target lock
      + no prior /run in journal → fresh surface
      + has prior /run with failures → investigate
      + has fingerprint signal → paid phases pre-identified
      - stale: last run >14d ago AND no findings → defer

    One row per target with: score, state, next command to run.
    Not a replacement for payout-analyst (that's $/hour); this
    answers "what's the next useful keystroke?"
    """
    import json as _json
    from argus import fingerprint as fp_mod
    from argus import scope_gate
    from argus import targets as targets_mod
    from argus.run_plan import HUNT_JOURNAL

    tokens = arg.split() if arg else []
    limit = 10
    i = 0
    while i < len(tokens):
        if tokens[i] == "--limit" and i + 1 < len(tokens):
            try:
                limit = max(1, min(100, int(tokens[i + 1])))
            except ValueError:
                console.print(f"  [err]--limit expects int[/]")
                return
            i += 2
        else:
            console.print(f"  [err]Unknown arg: {tokens[i]}[/]")
            return

    root = targets_mod.TARGETS_ROOT
    if not root.is_dir():
        console.print(f"  [muted]No targets scaffolded at {root}.[/]")
        return

    # Journal index: target → (last_ts, run_count, any_fail)
    j_index: dict[str, dict] = {}
    if HUNT_JOURNAL.exists():
        try:
            with HUNT_JOURNAL.open() as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = _json.loads(line)
                    except _json.JSONDecodeError:
                        continue
                    if row.get("kind") != "run-step":
                        continue
                    t = row.get("target", "")
                    if not t:
                        continue
                    rec = j_index.setdefault(t, {
                        "last_ts": "", "runs": 0, "any_fail": False,
                    })
                    ts = row.get("ts", "")
                    if ts > rec["last_ts"]:
                        rec["last_ts"] = ts
                    rec["runs"] += 1
                    if row.get("status") == "fail":
                        rec["any_fail"] = True
        except OSError:
            pass

    now_sec = time.time()
    def _parse_ts(s: str) -> float:
        try:
            return time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            return 0.0

    recommendations: list[dict] = []
    for tdir in sorted(root.iterdir()):
        if not tdir.is_dir() or tdir.name.startswith("."):
            continue
        handle = tdir.name
        if not (tdir / "SCOPE.md").exists():
            continue   # not a real target folder

        scope_json = tdir / "scope" / "scope.json"
        locked = scope_json.is_file()
        j = j_index.get(handle, {"last_ts": "", "runs": 0,
                                   "any_fail": False})
        last_ts_sec = _parse_ts(j["last_ts"])
        days_since = ((now_sec - last_ts_sec) / 86400.0) \
                      if last_ts_sec else None

        # Fingerprint: cheap filesystem read.
        fp = fp_mod.fingerprint(handle)
        fp_suggestions = len(fp.suggestions)

        # Scoring:
        # +10 if locked (ready), +5 if needs lock (one command away)
        # +5 if no runs yet (fresh surface)
        # +3 per fingerprint suggestion (up to +9)
        # +2 if any_fail (needs investigation)
        # +2 per non-web surface actually runnable here (binary/
        #    source/mobile, capped at +4) — a binary-only scope with
        #    rea-studio installed outranks a web-only scope with no
        #    fingerprint hits
        # -4 if stale (>14d) with no fingerprint signal
        score = 0
        reasons: list[str] = []
        if locked:
            score += 10
            reasons.append("locked")
        else:
            score += 5
            reasons.append("needs-lock")
        if j["runs"] == 0:
            score += 5
            reasons.append("fresh")
        if fp_suggestions:
            bonus = min(fp_suggestions * 3, 9)
            score += bonus
            reasons.append(f"+{fp_suggestions} campaign")

        # Surface bonus: only count a surface if a runner for its
        # first phase actually resolves on this host.
        from argus.run_plan import _resolve_cli_runner
        from argus.surfaces import Surface, phases_for
        non_web_surfaces: list[str] = []
        for s in fp.surfaces:
            if s == Surface.WEB.value:
                continue
            sample = phases_for(Surface(s))[:3]
            if any(_resolve_cli_runner(p, handle) for p in sample):
                non_web_surfaces.append(s)
        if non_web_surfaces:
            surf_bonus = min(len(non_web_surfaces) * 2, 4)
            score += surf_bonus
            reasons.append("+".join(non_web_surfaces))

        if j["any_fail"]:
            score += 2
            reasons.append("has-fail")
        if days_since is not None and days_since > 14 and not fp_suggestions:
            score -= 4
            reasons.append(f"stale {int(days_since)}d")

        # Suggest next command:
        if not locked:
            next_cmd = f"/target lock {handle}"
        elif j["runs"] == 0:
            next_cmd = f"/run {handle}"
        elif fp_suggestions:
            next_cmd = f"/run {handle}   # re-run with fresh fingerprint"
        else:
            next_cmd = f"/target dashboard {handle}"

        recommendations.append({
            "handle": handle,
            "score": score,
            "locked": locked,
            "runs": j["runs"],
            "last": (f"{int(days_since)}d ago" if days_since is not None
                      else "never"),
            "campaigns": fp_suggestions,
            "any_fail": j["any_fail"],
            "next_cmd": next_cmd,
            "reasons": reasons,
        })

    if not recommendations:
        console.print(f"  [muted]No targets found at {root}. "
                       "Run [accent]/target add <handle>[/] "
                       "[muted]to scaffold one.[/]")
        return

    recommendations.sort(key=lambda r: (-r["score"], r["handle"]))
    recommendations = recommendations[:limit]

    console.print(Padding(Panel(
        f"[accent]/next[/] · [muted]{len(recommendations)} "
        f"candidate(s), ranked[/]",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    t = Table(box=None, padding=(0, 1), expand=True, show_header=True)
    t.add_column("score", style="muted", justify="right", width=5)
    t.add_column("target", style="accent", max_width=18)
    t.add_column("state", style="muted", max_width=30, overflow="fold")
    t.add_column("runs", style="muted", justify="right", width=4)
    t.add_column("last", style="muted", width=10)
    t.add_column("next", style="ok", overflow="fold")
    for r in recommendations:
        t.add_row(
            str(r["score"]), r["handle"], ", ".join(r["reasons"]),
            str(r["runs"]), r["last"], r["next_cmd"],
        )
    console.print(Padding(t, (0, 0, 0, 4)))
    console.print(f"  [muted]Top pick: [accent]"
                   f"{recommendations[0]['next_cmd']}[/]")


def _handle_history(arg: str, console: Console) -> None:
    """/history [<handle>] [--limit N]

    Read ~/.claude-bug-bounty/hunt_journal.jsonl, group rows with
    kind=run-step by (target, approximate timestamp), and surface
    recent /run invocations: target · phases · step counts · elapsed
    · status mix. No <handle> → every target; <handle> → filter.

    Groups runs by target + a 3-minute window on the first step's ts
    (cheap clustering — a single /run writes its steps in one burst).
    """
    import json as _json
    from argus.run_plan import HUNT_JOURNAL

    tokens = arg.split() if arg else []
    handle: str | None = None
    limit = 15
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--limit" and i + 1 < len(tokens):
            try:
                limit = max(1, min(200, int(tokens[i + 1])))
            except ValueError:
                console.print(f"  [err]--limit expects int[/]")
                return
            i += 2
        elif t.startswith("--"):
            console.print(f"  [err]Unknown flag: {t}[/]")
            return
        else:
            handle = t.strip().lower()
            i += 1

    if not HUNT_JOURNAL.exists():
        console.print(f"  [muted]No journal yet at {HUNT_JOURNAL}. "
                       "Run [accent]/run <h>[/] [muted]to populate it.[/]")
        return

    rows: list[dict] = []
    try:
        with HUNT_JOURNAL.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = _json.loads(line)
                except _json.JSONDecodeError:
                    continue
                if row.get("kind") != "run-step":
                    continue
                if handle and row.get("target", "").lower() != handle:
                    continue
                rows.append(row)
    except OSError as e:
        console.print(f"  [err]Journal read failed: {e}[/]")
        return

    if not rows:
        suffix = f" for {handle}" if handle else ""
        console.print(f"  [muted]No /run activity{suffix} in journal yet.[/]")
        return

    # Cluster into runs: contiguous steps per target with no 180s gap
    # between adjacent timestamps count as one run.
    rows.sort(key=lambda r: (r.get("ts", ""), r.get("step_index", 0)))

    def _parse_ts(s: str) -> float:
        try:
            return time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            return 0.0

    runs: list[dict] = []
    for r in rows:
        t_now = _parse_ts(r.get("ts", ""))
        matched = None
        for run in reversed(runs):
            if run["target"] != r["target"]:
                continue
            if abs(t_now - run["last_ts"]) <= 600:  # 10-min window
                matched = run
                break
        if matched is None:
            matched = {
                "target": r.get("target", "?"),
                "start_ts": r.get("ts", ""),
                "last_ts": t_now,
                "steps": [],
                "statuses": {"ok": 0, "fail": 0, "skip": 0},
                "elapsed": 0.0,
                "phase_labels": [],
            }
            runs.append(matched)
        matched["steps"].append(r)
        matched["last_ts"] = t_now
        matched["statuses"][r.get("status", "ok")] = \
            matched["statuses"].get(r.get("status", "ok"), 0) + 1
        matched["elapsed"] += float(r.get("elapsed_sec", 0.0))
        lbl = r.get("step_label", "")
        if lbl.startswith("phase "):
            # strip the "(cli)" / "(ai)" / "(cli→ai fallback)" suffix
            name = lbl[len("phase "):].split(" (")[0]
            if name not in matched["phase_labels"]:
                matched["phase_labels"].append(name)

    runs.sort(key=lambda r: r["start_ts"], reverse=True)
    runs = runs[:limit]

    suffix = f" · filter: [accent]{handle}[/]" if handle else ""
    console.print(Padding(Panel(
        f"[accent]/history[/] · [muted]{len(runs)} run(s){suffix}[/]",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))

    t = Table(box=None, padding=(0, 1), expand=True, show_header=True)
    t.add_column("when", style="muted", width=19)
    t.add_column("target", style="accent", max_width=16)
    t.add_column("steps", style="muted", justify="right", width=6)
    t.add_column("status", width=15)
    t.add_column("elapsed", style="muted", justify="right", width=8)
    t.add_column("phases", style="ok", overflow="fold")
    for run in runs:
        statuses = run["statuses"]
        status_str = (
            f"[ok]{statuses.get('ok', 0)}[/]·"
            f"[err]{statuses.get('fail', 0)}[/]·"
            f"[muted]{statuses.get('skip', 0)}[/]"
        )
        t.add_row(
            run["start_ts"][:19].replace("T", " "),
            run["target"],
            str(len(run["steps"])),
            status_str,
            f"{run['elapsed']:4.1f}s",
            ", ".join(run["phase_labels"]) or "-",
        )
    console.print(Padding(t, (0, 0, 0, 4)))
    console.print(f"  [muted]Filter: /history <handle>  ·  "
                   "More rows: /history --limit N[/]")


def _handle_multi(arg: str, console: Console) -> None:
    """/multi <handle1> [<handle2> ...] [--phases a,b,c]
             [--mode cli|ai] [--dry-run] [--auto]

    Multi-target /run wrapper. Lets the operator work a couple of
    targets in sequence per their rule:
      "Keeps scope tight: a couple named targets at a time".

    (Named /multi because sift's older /campaign already does
    per-class campaign save. This one is the multi-handle driver.)

    With --auto, fingerprints each handle first and uses the
    detected campaign's phases automatically — no --phases needed
    on the command line. Otherwise --phases applies to every
    handle (same list for each).
    """
    import shlex
    from argus import fingerprint as fp_mod
    from argus import targets as targets_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print(
            "  [err]Usage: /multi <h1> [<h2> ...] "
            "[--phases a,b,c] [--mode cli|ai] [--dry-run] [--auto][/]\n"
            "  [muted]--auto: pick phases per handle from "
            "/fingerprint. --phases: same list for every handle.[/]"
        )
        return

    handles: list[str] = []
    phases_csv = ""
    mode = "cli"
    dry = False
    auto = False
    explicit_no_auto = False
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--phases" and i + 1 < len(tokens):
            phases_csv = tokens[i + 1]
            i += 2
        elif t == "--mode" and i + 1 < len(tokens):
            mode = tokens[i + 1].lower()
            i += 2
        elif t == "--dry-run":
            dry = True
            i += 1
        elif t == "--auto":
            auto = True
            i += 1
        elif t == "--no-auto":
            explicit_no_auto = True
            i += 1
        elif t.startswith("--"):
            console.print(f"  [err]Unknown flag: {t}[/]")
            return
        else:
            handles.append(t.strip().lower())
            i += 1

    if not handles:
        console.print("  [err]At least one handle required[/]")
        return

    # Smart default: --auto is implicit when neither --phases nor
    # --no-auto was given. The operator rarely wants a single phase
    # list applied verbatim across heterogeneous targets — each
    # handle's own fingerprint picks better.
    if not phases_csv and not auto and not explicit_no_auto:
        auto = True
        console.print("  [muted]no --phases given — defaulting to "
                       "--auto (per-handle fingerprint). Use "
                       "[accent]--no-auto[/] [muted]to run the base "
                       "pipeline only.[/]")

    # If --auto, fingerprint each handle and pick phases. The CSV
    # argument is ignored in auto mode (but we warn).
    if auto and phases_csv:
        console.print("  [muted]--auto overrides --phases; ignoring "
                       "--phases value.[/]")

    plans: list[tuple[str, list[str]]] = []  # (handle, phases)
    missing_recon: list[str] = []
    for h in handles:
        tdir = targets_mod.TARGETS_ROOT / h
        if not tdir.is_dir():
            console.print(f"  [err]No target at {tdir} — skip {h}[/]")
            continue
        if auto:
            r = fp_mod.fingerprint(h)
            if r.is_empty:
                missing_recon.append(h)
                plans.append((h, []))
                continue
            seen: set[str] = set()
            picked: list[str] = []
            for s in r.suggestions:
                for p in s.phases:
                    if p not in seen:
                        seen.add(p)
                        picked.append(p)
            plans.append((h, picked))
        else:
            phases = [p.strip() for p in phases_csv.split(",")
                       if p.strip()]
            plans.append((h, phases))

    # Plan preview
    preview = Table(box=None, padding=(0, 1), expand=True)
    preview.add_column("#", style="muted", justify="right", width=3)
    preview.add_column("handle", style="accent", max_width=20)
    preview.add_column("phases", style="ok", overflow="fold")
    preview.add_column("note", style="muted", max_width=20)
    for i, (h, phases) in enumerate(plans, start=1):
        note = ""
        if auto and h in missing_recon:
            note = "no recon yet"
        elif not phases:
            note = "no phases"
        preview.add_row(str(i), h,
                         ", ".join(phases) if phases else "—",
                         note)
    console.print(Padding(Panel(
        f"[accent]/multi[/] · [muted]{len(plans)} handle(s) · "
        f"mode={mode}" + (" · auto" if auto else "")
        + (" · DRY-RUN" if dry else "") + "[/]",
        border_style="muted", padding=(0, 1), expand=False,
    ), (0, 0, 0, 2)))
    console.print(Padding(preview, (0, 0, 0, 4)))

    if dry:
        console.print(f"\n  [muted]Dry-run — nothing executed. Drop "
                       "--dry-run to fire /run per handle.[/]")
        return

    if missing_recon and auto:
        console.print(f"\n  [muted]Note: {len(missing_recon)} handle(s) "
                       "have no recon yet — they'll still run through "
                       "/target lock + /recon run (phase list empty).[/]")

    # Execute /run per handle in sequence.
    for h, phases in plans:
        console.print()
        inner_arg = h
        if phases:
            inner_arg += f" --phases {','.join(phases)}"
        inner_arg += f" --mode {mode}"
        _run_internal("run", inner_arg, console)


def _run_internal(cmd: str, arg: str, console: Console) -> None:
    """Dispatch a sift internal command by name. Thin shim used by
    /run's chain so each step prints its own output in-line."""
    if cmd == "target":
        _handle_target(arg, console)
    elif cmd == "recon":
        _handle_recon(arg, console)
    elif cmd == "rce":
        _handle_rce(arg, console)
    elif cmd == "scope":
        _handle_scope(arg, console)
    elif cmd == "run":
        _handle_run(arg, console)
    elif cmd == "fingerprint":
        _handle_fingerprint(arg, console)
    else:
        console.print(f"  [err]/run: unknown internal command /{cmd}[/]")


def _handle_recon(arg: str, console: Console) -> None:
    """/recon <handle> [--dupcheck]           — summarize recon/
    /recon snapshot <handle>                  — freeze current state
    /recon diff <handle>                      — show new/removed vs last snapshot

    Priority-0 classifier hits (gf-rce, gf-xss, reflections, cdc-hits)
    sort to the top. --dupcheck cross-references gf-* with the reports
    DB so you skip classes that already have a public report.

    The snapshot/diff pair supports iterative hunting: snapshot once,
    re-run url_harvest/katana, then diff to see only the new attack
    surface — never re-triage URLs you already looked at.
    """
    import shlex
    from argus import recon_summary, recon_diff as recon_diff_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /recon <handle> [--dupcheck]  ·  "
                       "/recon run <handle>  ·  /recon snapshot <handle>  "
                       "·  /recon diff <handle>  ·  /recon pivot <handle>[/]")
        return

    # /recon run <handle> — actually TRIGGER recon via bbcli brain hunt.
    # This is the fix for "Recon folder is empty" being a dead-end:
    # /recon <h> summarizes; /recon run <h> populates.
    if tokens[0] in ("run", "start", "begin"):
        if len(tokens) < 2:
            console.print(f"  [err]Usage: /recon {tokens[0]} <handle>[/]")
            return
        sub_handle = tokens[1].strip().lower()
        _recon_run(sub_handle, tokens[2:], console)
        return

    # Subcommand dispatch for snapshot/diff/pivot.
    if tokens[0] == "pivot":
        if len(tokens) < 2:
            console.print("  [err]Usage: /recon pivot <handle>[/]")
            return
        sub_handle = tokens[1].strip().lower()
        s = recon_summary.summarize(sub_handle)
        if s.missing:
            console.print(f"  [err]No recon folder: {s.recon_dir}[/]")
            return
        candidates = recon_summary.pivot(s)
        if not candidates:
            console.print(f"  [muted]No pivot candidates: every "
                           "priority-0 class with signal already has a "
                           "prior report, or there are no live signals "
                           "in recon/.[/]")
            return
        console.print(f"  [ok]Hunt these next[/] [muted]— "
                       f"{len(candidates)} vuln class(es) with signal "
                       "AND no prior report on this program:[/]")
        t = Table(box=None, padding=(0, 1), expand=False)
        t.add_column("rank", style="muted", justify="right", width=4)
        t.add_column("vuln class", style="accent", max_width=22,
                      overflow="ellipsis")
        t.add_column("signal", style="muted", max_width=24,
                      overflow="ellipsis")
        t.add_column("hits", style="muted", justify="right", width=6)
        t.add_column("why", style="muted", max_width=48, overflow="ellipsis")
        for i, c in enumerate(candidates, start=1):
            t.add_row(f"#{i}", c.vuln_class, c.source_file,
                      f"{c.hits_in_file:,}", c.reason)
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print("  [muted]User rule: dupcheck tells you what's "
                       "closed; pivot tells you what's still open.[/]")
        return

    if tokens[0] in ("snapshot", "diff"):
        sub = tokens[0]
        if len(tokens) < 2:
            console.print(f"  [err]Usage: /recon {sub} <handle>[/]")
            return
        sub_handle = tokens[1].strip().lower()
        if sub == "snapshot":
            try:
                out = recon_diff_mod.snapshot(sub_handle)
            except FileNotFoundError as e:
                console.print(f"  [err]{e}[/]")
                return
            n_files = len([p for p in out.iterdir() if p.is_file()])
            console.print(f"  [ok]Snapshot[/] [accent]{sub_handle}[/] "
                          f"[muted]→ {out} ({n_files} files)[/]")
            return
        # sub == "diff"
        d = recon_diff_mod.diff(sub_handle)
        if d is None:
            console.print(f"  [err]No snapshot yet for {sub_handle}.[/] "
                          f"[muted]Run [accent]/recon snapshot "
                          f"{sub_handle}[/] [muted]first.[/]")
            return
        if d.empty():
            console.print(f"  [ok]No change[/] [muted]since snapshot "
                           f"{d.baseline_ts}[/]")
            return
        console.print(f"  [accent]Recon diff[/] [muted]— baseline "
                       f"{d.baseline_ts} → now · +{d.total_added()} / "
                       f"-{d.total_removed()} lines across "
                       f"{len(d.file_diffs)} file(s)[/]")
        if d.new_files:
            console.print(f"  [ok]New files:[/] "
                           + ", ".join(d.new_files[:8])
                           + (f" (+{len(d.new_files) - 8})"
                              if len(d.new_files) > 8 else ""))
        if d.removed_files:
            console.print(f"  [err]Removed files:[/] "
                           + ", ".join(d.removed_files[:8]))
        for fd in sorted(d.file_diffs, key=lambda x: -len(x.added)):
            console.print(f"    [accent]{fd.name}[/] [muted]({fd.category})"
                           f" +{len(fd.added)} -{len(fd.removed)}[/]")
            for line in fd.added[:5]:
                short = line[:140]
                console.print(f"      [ok]+[/] [muted]{short}[/]")
            if len(fd.added) > 5:
                console.print(f"      [muted]… and {len(fd.added) - 5} "
                              "more added[/]")
            for line in fd.removed[:3]:
                short = line[:140]
                console.print(f"      [err]-[/] [muted]{short}[/]")
        return

    handle = tokens[0].strip().lower()
    dup_mode = "--dupcheck" in tokens[1:]

    s = recon_summary.summarize(handle)
    if s.missing:
        console.print(f"  [err]No recon folder: {s.recon_dir}[/]")
        console.print(f"  [muted]Run [accent]/target add {handle}[/] "
                       "[muted]first, then drop recon output into recon/.[/]")
        return
    if not s.files:
        console.print(f"  [muted]Recon folder is empty: {s.recon_dir}[/]")
        console.print(f"  [muted]Next: [accent]/recon run {handle}[/] "
                       "[muted]to dispatch bbcli brain hunt and "
                       "populate it, or [accent]/run "
                       f"{handle}[/] [muted]for the full workflow "
                       "(lock → recon → triage → classify → dashboard).[/]")
        return

    def _human(n: float) -> str:
        for unit in ("B", "K", "M", "G"):
            if n < 1024:
                return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
            n /= 1024
        return f"{n:.1f}T"

    t = Table(box=None, padding=(0, 1), expand=False)
    t.add_column("pri", style="muted", justify="right", width=3)
    t.add_column("file", style="accent", max_width=28, overflow="ellipsis")
    t.add_column("category", style="muted", max_width=18, overflow="ellipsis")
    t.add_column("lines", style="muted", justify="right", width=8)
    t.add_column("size", style="muted", justify="right", width=7)
    rows_sorted = sorted(s.files,
                          key=lambda f: (f.priority, -f.lines, f.name))
    for f in rows_sorted:
        marker = {0: "[err]!!![/]", 1: "[accent]·[/]",
                  2: "[muted]·[/]"}.get(f.priority, " ")
        lines = f"{f.lines:,}" if f.lines else "·"
        t.add_row(marker, f.name, f.category, lines, _human(f.size))
    console.print(Padding(t, (0, 0, 0, 2)))

    hot = s.priority_files
    if hot:
        console.print(f"  [ok]Triage first[/] [muted]({len(hot)} files, "
                       f"total {sum(f.lines for f in hot):,} hits):[/]")
        for f in hot[:5]:
            console.print(f"    [accent]{f.path}[/] "
                          f"[muted]— {f.lines:,} lines[/]")
        if len(hot) > 5:
            console.print(f"    [muted]…and {len(hot) - 5} more[/]")
    console.print(f"  [muted]Total: {len(s.files)} files · "
                   f"{_human(s.total_bytes)} · {s.recon_dir}[/]")

    if dup_mode:
        dups = recon_summary.dupcheck(s)
        if not dups:
            console.print(f"  [ok]Dup check: clean[/] "
                          "[muted]— no priority-0 classifier class "
                          "overlaps with prior reports on this program.[/]")
            return
        console.print(f"  [err]Dup check: {len(dups)} overlap(s) with "
                       "prior reports:[/]")
        for d in dups:
            console.print(f"    [err]{d.file}[/] [muted]({d.vuln_class}) "
                          f"— {d.hits_in_file} live hits · "
                          f"{len(d.priors)} prior report(s):[/]")
            for pr in d.priors[:3]:
                title = (pr.get("title") or "")[:90]
                url = pr.get("url") or ""
                upvotes = pr.get("upvotes")
                tail = f" [{upvotes} up]" if upvotes else ""
                console.print(f"      [muted]·[/] [accent]{url}[/] "
                              f"[muted]— {title}{tail}[/]")
            if len(d.priors) > 3:
                console.print(f"      [muted]…and {len(d.priors) - 3} "
                              "more[/]")
        console.print("  [muted]User rule: don't re-hunt a class with a "
                       "public report — pivot to an unreported class.[/]")


def _handle_csv(arg: str, console: Console) -> None:
    """/csv <path> [--handle <h>] [--kind scope|programs] [--dry-run]

    Parse a CSV export from a bug bounty platform and merge it into
    the matching target's scaffold. Handle + kind are auto-detected
    from the filename (HackerOne's `scopes_for_<handle>_at_<ts>.csv`
    is the primary shape). Column names are normalized via aliases
    so Bugcrowd / Intigriti exports work too.

    Writes:
      targets/<handle>/SCOPE.md          merged, preserving human sections
      targets/<handle>/scope/scope.json  machine-readable dump
    """
    import shlex
    from argus import csv_import
    from argus import targets as targets_mod

    try:
        tokens = shlex.split(arg) if arg else []
    except ValueError as e:
        console.print(f"  [err]Bad args: {e}[/]")
        return
    if not tokens:
        console.print("  [err]Usage: /csv <path> [--handle <h>] "
                      "[--kind scope|programs] [--dry-run][/]")
        return

    raw_path = tokens[0]
    handle_override = ""
    kind_override = ""
    dry_run = False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--handle" and i + 1 < len(tokens):
            handle_override = tokens[i + 1]; i += 2; continue
        if t == "--kind" and i + 1 < len(tokens):
            kind_override = tokens[i + 1]; i += 2; continue
        if t == "--dry-run":
            dry_run = True; i += 1; continue
        console.print(f"  [err]Unknown /csv arg: {t}[/]")
        return

    path = Path(raw_path).expanduser().resolve()
    if not path.exists():
        console.print(f"  [err]Not found: {path}[/]")
        return
    if not path.is_file():
        console.print(f"  [err]Not a file: {path}[/]")
        return

    kind = kind_override or csv_import.detect_kind(path)
    if kind == "programs":
        console.print(f"  [muted]/csv {path.name} — kind=programs. "
                      "Programs CSV import is a bbcli concern; this "
                      "command currently only handles scope exports.[/]")
        return
    if kind not in ("scope", "unknown"):
        console.print(f"  [err]Unknown --kind {kind!r}[/]")
        return

    detected = csv_import.detect_handle(path)
    handle = handle_override or detected
    if not handle:
        console.print(f"  [err]Could not detect handle from filename "
                      f"{path.name!r}. Pass --handle <h>.[/]")
        return

    try:
        imp = csv_import.parse_scope_csv(path, handle=handle)
    except Exception as e:
        console.print(f"  [err]Parse failed: {type(e).__name__}: {e}[/]")
        return

    # Summary line first — operator sees the shape before anything writes.
    detected_bit = (f" (detected: {detected})" if detected
                    and detected != handle else "")
    console.print(f"  [ok]Parsed[/] [accent]{path.name}[/] "
                  f"[muted]→ handle=[/][accent]{handle}[/]"
                  f"[muted]{detected_bit} · {imp.summary}[/]")

    # Preview: first 5 in-scope + 3 out-of-scope.
    if imp.in_scope:
        console.print("  [muted]In-scope sample:[/]")
        for e in imp.in_scope[:5]:
            tag = f" [{e.asset_type}]" if e.asset_type else ""
            bounty = "" if e.bounty else " [vdp-only]"
            console.print(f"    [accent]{e.identifier}[/][muted]{tag}{bounty}[/]")
        if len(imp.in_scope) > 5:
            console.print(f"    [muted]…and {len(imp.in_scope) - 5} more[/]")
    if imp.out_of_scope:
        console.print("  [muted]Out-of-scope sample:[/]")
        for e in imp.out_of_scope[:3]:
            console.print(f"    [err]{e.identifier}[/]")
        if len(imp.out_of_scope) > 3:
            console.print(f"    [muted]…and {len(imp.out_of_scope) - 3} more[/]")

    if dry_run:
        console.print("  [muted]--dry-run: no files written.[/]")
        return

    scope_md, created = csv_import.write_scope_md(imp, targets_mod.TARGETS_ROOT)
    scope_json = csv_import.write_scope_json(imp, targets_mod.TARGETS_ROOT)
    verb = "Created" if created else "Merged"
    console.print(f"  [ok]{verb}[/] [accent]{scope_md}[/]")
    console.print(f"  [ok]Wrote[/]   [accent]{scope_json}[/]")
    console.print(f"  [muted]Next: [accent]/scope snapshot {handle}[/] "
                   "[muted]to lock a baseline for diffing.[/]")


def _handle_scope(arg: str, console: Console) -> None:
    """/scope <handle>              — print live scope via bbcli
    /scope diff <handle>           — diff live scope against last snapshot
    /scope snapshot <handle>       — take a snapshot now
    /scope check <handle> <host>…  — deterministic scope gate against
                                     the handle's recorded SCOPE.md +
                                     scope.json. Each host gets a
                                     verdict: in_scope / out_of_scope /
                                     unknown / no_scope_recorded.

    The diff path catches the case where a bounty program silently
    dropped a path from scope since the last snapshot was taken.
    The check path is the hard gate active operations SHOULD consult
    before running — no match = NOT in-scope (not "probably ok").
    """
    import shlex
    from argus import scope_diff
    tokens = shlex.split(arg) if arg else []
    if not tokens:
        console.print("  [err]Usage: /scope <handle>  ·  /scope diff <handle>  ·  /scope snapshot <handle>  ·  /scope check <handle> <host>…[/]")
        return
    sub = tokens[0]
    if sub == "check":
        if len(tokens) < 3:
            console.print("  [err]Usage: /scope check <handle> <host>…[/]")
            return
        from argus import scope_gate
        handle = tokens[1]
        hosts = tokens[2:]
        r = scope_gate.check(hosts, handle)
        if r.scope_file is None:
            console.print(f"  [err]No recorded scope for {handle!r}[/] "
                           f"[muted](targets/{handle}/scope/scope.json "
                           "and SCOPE.md both missing). "
                           "Run [accent]/csv <path>[/] [muted]or "
                           "[accent]/new-target[/] [muted]first.[/]")
            for v in r.host_verdicts:
                console.print(f"    [err]no_scope_recorded[/] {v.host}")
            return
        console.print(f"  [muted]Gate for[/] [accent]{r.handle}[/] "
                       f"[muted]— source: {r.scope_file.name} · "
                       f"{r.summary}[/]")
        for v in r.host_verdicts:
            if v.status == "in_scope":
                tag = "[ok]in_scope[/]"
            elif v.status == "out_of_scope":
                tag = "[err]out_of_scope[/]"
            else:
                tag = "[err]unknown[/]"
            match = (f" [muted](via {v.matched_pattern!r})[/]"
                      if v.matched_pattern else "")
            console.print(f"    {tag} {v.host}{match}")
        if r.any_out_of_scope or r.any_unknown:
            console.print("  [err]Not safe to run active operations "
                           "against the flagged hosts.[/]")
        return
    if sub == "diff":
        if len(tokens) < 2:
            console.print("  [err]Usage: /scope diff <handle>[/]")
            return
        d = scope_diff.diff(tokens[1])
        if d.empty():
            console.print(f"  [ok]{d.summary()}[/]")
            return
        console.print(f"  [err]Scope changed since {d.baseline_ts}:[/]")
        for item in d.removed_in:
            console.print(f"    [err]− in-scope:[/] {item}")
        for item in d.added_in:
            console.print(f"    [ok]+ in-scope:[/] {item}")
        for item in d.removed_out:
            console.print(f"    [err]− out-of-scope:[/] {item}")
        for item in d.added_out:
            console.print(f"    [ok]+ out-of-scope:[/] {item}")
        return
    if sub == "snapshot":
        if len(tokens) < 2:
            console.print("  [err]Usage: /scope snapshot <handle>[/]")
            return
        out = scope_diff.snapshot(tokens[1])
        if out is None:
            console.print(f"  [err]No live scope.json for {tokens[1]!r} at "
                          f"{scope_diff.BBCLI_TARGETS}/{tokens[1]}/scope/scope.json[/]")
            return
        console.print(f"  [ok]Snapshot[/] {out}")
        return
    # Default: /scope <handle>  →  bbcli scope passthrough
    _run_bbcli(f"scope info {arg}", console)


def _handle_intel(arg: str, console: Console) -> None:
    """/intel <target> [class]  — bbcli intel + optional searxng follow-up.

    The target is the first positional. If a second arg is given, it's
    treated as a vuln-class hint and a SearXNG `cve` query runs against
    it so you get the recent CVE surface alongside the picked-over
    verdict.
    """
    import shlex
    tokens = shlex.split(arg) if arg else []
    if not tokens:
        console.print("  [err]Usage: /intel <target> [vuln-class][/]")
        return
    target = tokens[0]
    vuln_class = tokens[1] if len(tokens) > 1 else ""
    _run_bbcli(f"intel {target}", console)
    if vuln_class:
        # Follow up with a SearXNG CVE query. Non-fatal if SearXNG is down.
        from argus.tools.searxng import _resolve_argv
        import subprocess as _sp
        try:
            argv = _resolve_argv()
        except Exception as e:
            console.print(f"  [muted]SearXNG unavailable: {e}[/]")
            return
        console.print(f"\n  [muted]── CVE surface for {vuln_class} on {target} ──[/]")
        try:
            p = _sp.run(argv + ["cve", f"{target} {vuln_class}"],
                         capture_output=True, text=True, timeout=30)
        except _sp.TimeoutExpired:
            console.print("  [muted]SearXNG CVE query timed out (30s)[/]")
            return
        if p.returncode != 0:
            console.print(f"  [muted]SearXNG exit={p.returncode}: {p.stderr[-200:]}[/]")
            return
        out = p.stdout.strip() or "(no results)"
        console.print(Padding(out[:2000], (0, 0, 0, 2)))


def _handle_bbcli_passthrough(name: str, arg: str, console: Console) -> None:
    """Dispatchers for /dedup, /chain, /replay, /retest.

    /retest  — if arg is `<handle> <finding-id>` AND that evidence bucket
                has a request.har, run the local HAR replay (httpx) and
                print the diff summary. Otherwise bbcli passthrough.
    /chain   — if arg is `<handle> <finding-id>` and the evidence bucket
                exists, feed the finding's meta + notes into bbcli chain
                via stdin so the engine starts from real context instead
                of asking for it.
    /dedup, /replay — pure bbcli passthrough.
    """
    import shlex, subprocess
    from argus import evidence
    tokens = shlex.split(arg) if arg else []

    if name == "retest" and len(tokens) == 2:
        handle, finding_id = tokens
        bucket = evidence.EVIDENCE_ROOT / evidence._slugify(handle) / finding_id
        har = bucket / "request.har"
        if har.exists():
            from argus.har_replay import replay as _har_replay
            console.print(f"  [muted]Replaying {har}[/]")
            report = _har_replay(handle, finding_id)
            if not report.entries:
                console.print("  [err]HAR has no entries or could not be parsed[/]")
                return
            console.print(f"  [ok]{report.summary()}[/]")
            t = Table(box=None, padding=(0, 2))
            t.add_column("verdict", style="muted")
            t.add_column("status", style="muted")
            t.add_column("body sim", style="muted")
            t.add_column("url", style="muted")
            for r in report.entries[:20]:
                color = {"fixed": "ok", "still-live": "err",
                         "changed": "accent", "error": "muted"}.get(r.verdict, "muted")
                status = (f"{r.status_before}→{r.status_after}"
                          if r.status_before != r.status_after
                          else f"{r.status_after}")
                sim = f"{r.body_similarity*100:.0f}%"
                t.add_row(f"[{color}]{r.verdict}[/]", status, sim,
                          f"{r.method} {r.url[:60]}")
            console.print(Padding(t, (0, 0, 0, 2)))
            return
        # Falls through to bbcli passthrough if no HAR.

    if name == "chain" and len(tokens) == 2:
        handle, finding_id = tokens
        bucket = evidence.EVIDENCE_ROOT / evidence._slugify(handle) / finding_id
        meta_path = bucket / "meta.json"
        notes_path = bucket / "notes.md"
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text())
            except (OSError, ValueError):
                meta = {}
            notes = notes_path.read_text() if notes_path.exists() else ""
            stdin_payload = json.dumps({"finding": meta, "notes": notes})
            argv = bbcli_argv()
            if argv is None:
                console.print("  [err]bbcli not found[/]")
                return
            console.print(f"  [muted]Auto-feeding bucket {bucket} → bbcli chain {handle}[/]")
            p = subprocess.run(argv + ["chain", handle],
                                input=stdin_payload, text=True,
                                capture_output=True, timeout=1800)
            out = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
            console.print(Padding(out[-4000:], (0, 0, 0, 2)))
            return

    # Default passthrough.
    passthrough = {
        "dedup": "dedup",
        "chain": "chain",
        "replay": "replay",
        "retest": "retest",
    }
    sub = passthrough.get(name)
    if not sub:
        console.print(f"  [err]Unknown passthrough command /{name}[/]")
        return
    _run_bbcli(f"{sub} {arg}".strip(), console)


def _handle_revert(agent: Agent, console: Console) -> None:
    """/revert — roll back the last file-mutating tool call (write_file /
    edit_file). Backups live under ~/.argus/undo/<session>/ until they're
    restored. Prints the resulting undo stack.
    """
    if agent.undo is None:
        console.print("  [muted]Undo journal is not initialized yet (no session).[/]")
        return
    if not agent.undo.stack:
        console.print("  [muted]Nothing to revert — the undo stack is empty.[/]")
        return
    try:
        entry = agent.undo.pop_and_restore()
    except OSError as e:
        console.print(f"  [err]Revert failed, kept on stack for retry: {e}[/]")
        return
    action = "removed" if not entry.existed_before else "restored"
    console.print(f"  [ok]{action}[/] [accent]{entry.path}[/] "
                  f"[muted]— was {entry.tool} #{entry.seq:04d}[/]")
    remaining = agent.undo.summary()
    if remaining:
        console.print("  [muted]Remaining:[/]")
        for line in remaining:
            console.print(line)


def _handle_commands_list(arg: str, console: Console) -> None:
    """/commands              — list user-authored slash commands
    /commands install       — copy the starter pack (cvss, chain, intel)
                               into ~/.argus/commands/ (skips existing)
    """
    from argus import user_commands
    if arg.strip() == "install":
        n = user_commands.install_starters()
        if n == 0:
            console.print(f"  [muted]Nothing new to install — every starter already exists at "
                          f"{user_commands.COMMANDS_DIR}[/]")
        else:
            console.print(f"  [ok]Installed[/] {n} starter command(s) "
                          f"[muted]→ {user_commands.COMMANDS_DIR}[/]")
        return
    cmds = user_commands.discover()
    if not cmds:
        console.print(f"  [muted]No user commands at {user_commands.COMMANDS_DIR}[/]")
        console.print("  [muted]Run [accent]/commands install[/] [muted]to copy a 3-command "
                      "starter pack (cvss, chain, intel).[/]")
        console.print("  [muted]Or add your own:[/]")
        console.print("    [accent]~/.argus/commands/<name>.md[/]  with frontmatter "
                      "[muted](name, description, mode)[/]")
        return
    t = Table(box=None, padding=(0, 2))
    t.add_column("name", style="accent")
    t.add_column("mode", style="muted")
    t.add_column("description", style="muted")
    t.add_column("source", style="muted")
    for cmd in sorted(cmds.values(), key=lambda c: c.name):
        t.add_row("/" + cmd.name, cmd.mode, cmd.description or "(no description)",
                  str(cmd.source))
    console.print(Padding(t, (0, 0, 0, 2)))


def _handle_digest(arg: str, console: Console) -> None:
    """/digest [--limit N] — one table across every recently active handle,
    combining the picker's score with each target's retro."""
    import shlex
    from argus.digest import build

    tokens = shlex.split(arg) if arg else []
    limit = 10
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--limit" and i + 1 < len(tokens):
            try:
                limit = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--limit expects int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        console.print(f"  [err]Unknown /digest flag {t!r}[/]")
        return

    rows = build(limit=limit)
    if not rows:
        console.print("  [muted]No targets with recent activity.[/]")
        return
    # Width-aware layout: numeric columns get fixed widths so they don't
    # wrap, handle gets a 24-char cap (overflow ellipsized), the three
    # multi-value columns share the remaining width via Rich's ratio.
    t = Table(box=None, padding=(0, 1), expand=False)
    t.add_column("handle", style="accent", max_width=24, overflow="ellipsis")
    t.add_column("score", style="muted", justify="right", width=7)
    t.add_column("pay/hr", style="muted", justify="right", width=6)
    t.add_column("fresh", style="muted", justify="right", width=5)
    t.add_column("wins", style="muted", justify="right", width=4)
    t.add_column("worked", style="muted", max_width=18, overflow="ellipsis")
    t.add_column("dead", style="muted", max_width=18, overflow="ellipsis")
    t.add_column("try-next", style="muted", max_width=24, overflow="ellipsis")
    for r in rows:
        t.add_row(
            r.handle,
            f"{r.score:.1f}",
            f"{r.payout_rate:.1f}",
            f"{r.freshness_h:.0f}h",
            str(r.wins),
            ", ".join(r.worked[:3]) or "·",
            ", ".join(r.dead[:3]) or "·",
            ", ".join(r.try_next[:3]) or "·",
        )
    console.print(Padding(t, (0, 0, 0, 2)))
    err_rows = [r for r in rows if r.phase_errors]
    if err_rows:
        console.print("  [err]Hot phase errors:[/]")
        for r in err_rows[:5]:
            errs = ", ".join(f"{p}×{c}" for p, c in r.phase_errors)
            console.print(f"    [accent]{r.handle}[/] [muted]— {errs}[/]")

    # Runtime-override verdict — surface stack-routing entries that don't pay.
    try:
        from argus.override_feedback import analyze
        stats = analyze()
        pays = [s for s in stats if s.verdict == "pays"]
        hurts = [s for s in stats if s.verdict == "not-helpful"]
        if pays or hurts:
            console.print("  [muted]Stack-routing verdict (medium+ finding within 2h of override):[/]")
        for s in pays[:5]:
            console.print(f"    [ok]pays[/] [accent]{s.matched_token}[/] "
                          f"[muted]→ {s.runtime} on {s.phase} "
                          f"({s.wins}/{s.observations} wins across {len(s.targets)} targets)[/]")
        for s in hurts[:5]:
            console.print(f"    [err]not-helpful[/] [accent]{s.matched_token}[/] "
                          f"[muted]→ {s.runtime} on {s.phase} "
                          f"({s.wins}/{s.observations} wins · "
                          f"consider removing from STACK_OVERRIDES)[/]")
    except Exception as e:
        console.print(f"  [muted]override-feedback skipped: {type(e).__name__}[/]")

    console.print(f"  [muted]{len(rows)} targets · /auto {rows[0].handle} to launch top pick[/]")


def _handle_pick(arg: str, console: Console) -> None:
    """/pick [--limit N] — rank handles by real journal evidence.

    No static class preferences; the ranking formula weights:
      payout_rate * 10 + min(freshness_h/24, 7) - dead_classes * 1.5
    """
    import shlex
    from argus.target_picker import rank
    tokens = shlex.split(arg) if arg else []
    limit = 10
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--limit" and i + 1 < len(tokens):
            try:
                limit = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--limit expects int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        console.print(f"  [err]Unknown /pick flag {t!r}[/]")
        return

    scored = rank()
    if not scored:
        console.print("  [muted]No journal evidence yet, and bbcli target recommend returned nothing.[/]")
        return
    t = Table(box=None, padding=(0, 2))
    for col in ("handle", "score", "pay/hr", "fresh", "dead", "wins", "reason"):
        t.add_column(col, style="muted")
    for s in scored[:limit]:
        t.add_row(*s.to_row())
    console.print(Padding(t, (0, 0, 0, 2)))
    console.print(f"  [muted]{len(scored)} candidates · window 30d · "
                  f"/auto {scored[0].handle}  to launch the top pick[/]")


def _handle_cron(agent: Agent, arg: str, console: Console) -> None:
    """/cron health              — check CronLord reachable + token present
       /cron <handle> <schedule> [flags]
                                 — upsert a scheduled autopilot run

    Examples:
       /cron mapbox '@daily'
       /cron mapbox '0 3 * * *' --budget 3600 --max-findings 10
    """
    import shlex
    from argus import cronlord

    tokens = shlex.split(arg) if arg else []
    if not tokens:
        console.print("  [err]Usage: /cron <handle> <schedule> [flags]  or  /cron health[/]")
        return
    if tokens[0] == "health":
        ok, status = cronlord.health()
        ep = cronlord.resolve_endpoint()
        mark = "[ok]" if ok else "[err]"
        console.print(f"  {mark}{status}[/] [muted]@ {ep.url} · "
                      f"token {'set' if ep.token else 'MISSING'}[/]")
        return

    if tokens[0] == "list":
        try:
            jobs = cronlord.list_jobs(tag_filter="argus")
        except cronlord.CronLordError as e:
            console.print(f"  [err]CronLord: {e}[/]")
            return
        if not jobs:
            console.print("  [muted]No argus-tagged jobs registered.[/]")
            return
        t = Table(box=None, padding=(0, 2))
        for col in ("id", "name", "schedule", "last_status", "next_run"):
            t.add_column(col, style="muted")
        for j in jobs:
            t.add_row(
                str(j.get("id", ""))[:40],
                str(j.get("name", ""))[:38],
                str(j.get("schedule", ""))[:20],
                str(j.get("last_status", "") or "(none)")[:12],
                str(j.get("next_run", "") or "")[:20],
            )
        console.print(Padding(t, (0, 0, 0, 2)))
        console.print(f"  [muted]{len(jobs)} jobs · /cron delete <id> to remove · "
                      f"/cron <handle> <sched> to add[/]")
        return

    if tokens[0] == "maintenance":
        # Register two housekeeping jobs — a morning digest and a nightly
        # journal GC — in one call. Both schedules use cron syntax and are
        # overridable by passing --digest-schedule / --gc-schedule.
        digest_sched = "0 8 * * *"
        gc_sched = "0 4 * * *"
        i = 1
        while i < len(tokens):
            t = tokens[i]
            if t == "--digest-schedule" and i + 1 < len(tokens):
                digest_sched = tokens[i + 1]; i += 2; continue
            if t == "--gc-schedule" and i + 1 < len(tokens):
                gc_sched = tokens[i + 1]; i += 2; continue
            console.print(f"  [err]Unknown /cron maintenance flag {t!r}[/]")
            return
        argus_cmd = cronlord.argus_binary()
        jobs = [
            ("argus.maint.digest", "argus · morning digest", digest_sched,
             f"{argus_cmd} --digest --digest-limit 10", ["argus", "maintenance", "digest"]),
            ("argus.maint.journal-gc", "argus · nightly journal GC", gc_sched,
             f"{argus_cmd} --journal-gc --journal-gc-before 90d", ["argus", "maintenance", "gc"]),
        ]
        for jid, name, sched, cmdstr, tags in jobs:
            try:
                job = cronlord.register_pilot(
                    job_id=jid, name=name, schedule=sched,
                    command=cmdstr, tags=tags, timeout_s=1800,
                )
            except cronlord.CronLordError as e:
                console.print(f"  [err]{jid}: {e}[/]")
                continue
            console.print(f"  [ok]Registered[/] [accent]{job.get('id', jid)}[/] "
                          f"[muted]schedule=[/][accent]{sched}[/]")
        return

    if tokens[0] == "run":
        if len(tokens) < 2:
            console.print("  [err]Usage: /cron run <id>[/]")
            return
        try:
            res = cronlord.run_job(tokens[1])
        except cronlord.CronLordError as e:
            console.print(f"  [err]CronLord: {e}[/]")
            return
        run_id = res.get("id") or res.get("run_id") or tokens[1]
        console.print(f"  [ok]Queued[/] [accent]{tokens[1]}[/] "
                      f"[muted]→ run_id={run_id}[/]")
        return

    if tokens[0] == "delete":
        if len(tokens) < 2:
            console.print("  [err]Usage: /cron delete <id>[/]")
            return
        try:
            ok_del = cronlord.delete_job(tokens[1])
        except cronlord.CronLordError as e:
            console.print(f"  [err]CronLord: {e}[/]")
            return
        if ok_del:
            console.print(f"  [ok]Deleted[/] [accent]{tokens[1]}[/]")
        else:
            console.print(f"  [muted]No job matching[/] {tokens[1]}")
        return

    if len(tokens) < 2:
        console.print("  [err]Usage: /cron <handle> <schedule> [flags][/]")
        return
    handle, schedule = tokens[0], tokens[1]

    budget_s = 1800
    max_findings = 5
    phases_csv = "recon,code-audit,chain-build"
    i = 2
    while i < len(tokens):
        t = tokens[i]
        if t == "--budget" and i + 1 < len(tokens):
            budget_s = int(tokens[i + 1]); i += 2; continue
        if t == "--max-findings" and i + 1 < len(tokens):
            max_findings = int(tokens[i + 1]); i += 2; continue
        if t == "--phases" and i + 1 < len(tokens):
            phases_csv = tokens[i + 1]; i += 2; continue
        console.print(f"  [err]Unknown /cron flag {t!r}[/]")
        return

    argus_cmd = cronlord.argus_binary()
    # CronLord's shell runner expects one string. Safe here because handle is
    # user-supplied in the REPL only.
    full_cmd = (f"{argus_cmd} --backend {agent.cfg.backend} "
                f"--auto {shlex.quote(handle)} "
                f"--auto-budget {budget_s} "
                f"--auto-max-findings {max_findings} "
                f"--auto-phases {shlex.quote(phases_csv)}")
    job_id = f"argus.auto.{handle}".replace("/", "_")
    try:
        job = cronlord.register_pilot(
            job_id=job_id,
            name=f"argus autopilot · {handle}",
            schedule=schedule,
            command=full_cmd,
            tags=["argus", "autopilot", f"target:{handle}"],
            timeout_s=budget_s + 300,  # a little headroom for shutdown + KV flush
        )
    except cronlord.CronLordError as e:
        console.print(f"  [err]CronLord: {e}[/]")
        return
    console.print(f"  [ok]Registered[/] [accent]{job.get('id', job_id)}[/] "
                  f"[muted]schedule=[/][accent]{schedule}[/]")
    console.print(f"  [muted]command: {full_cmd}[/]")


def _handle_auto(agent: Agent, arg: str, console: Console) -> None:
    """Dispatch /auto subcommands: start | status | stop.

    /auto <handle> [flags]
    /auto status
    /auto stop
    """
    import shlex
    from argus.autopilot import Pilot, DEFAULT_PHASES

    tokens = shlex.split(arg) if arg else []
    if not tokens:
        console.print("  [err]Usage: /auto <handle> [flags] · /auto status · /auto stop[/]")
        return
    head = tokens[0]

    if head == "status":
        pilot = getattr(agent, "pilot", None)
        if not pilot:
            console.print("  [muted]No pilot in this session.[/]")
            return
        state = pilot.state
        tag = "[ok]running[/]" if pilot.is_running() else "[muted]idle[/]"
        console.print(f"  {tag} {state.summary()}")
        # Show recent phase results.
        if state.phases_done:
            t = Table(box=None, padding=(0, 2))
            for col in ("phase", "rc", "duration_s", "findings"):
                t.add_column(col, style="muted")
            for p in state.phases_done[-5:]:
                rc_style = "ok" if p.returncode == 0 else "err"
                t.add_row(p.phase, f"[{rc_style}]{p.returncode}[/]",
                          str(int(p.duration_s)), str(p.findings))
            console.print(Padding(t, (0, 0, 0, 2)))
        return

    if head == "stop":
        pilot = getattr(agent, "pilot", None)
        if not pilot or not pilot.is_running():
            console.print("  [muted]No pilot running.[/]")
            return
        pilot.stop(reason="user")
        console.print("  [muted]Stop requested — current phase will be killed.[/]")
        return

    if head == "report":
        if len(tokens) < 2:
            console.print("  [err]Usage: /auto report <handle> [--out path][/]")
            return
        handle = tokens[1]
        out_path = None
        i = 2
        while i < len(tokens):
            if tokens[i] == "--out" and i + 1 < len(tokens):
                out_path = Path(tokens[i + 1]).expanduser()
                i += 2
                continue
            console.print(f"  [err]Unknown flag {tokens[i]!r}[/]")
            return
        from argus.autopilot import _bbcli_argv
        argv = _bbcli_argv()
        if not argv:
            console.print("  [err]bbcli not found — cannot run report phase.[/]")
            return
        import subprocess as _sp
        cmd = argv + ["brain", "hunt", handle, "--phase", "report"]
        console.print(f"  [muted]Running: {' '.join(cmd)}[/]")
        try:
            proc = _sp.run(cmd, capture_output=True, text=True,
                           timeout=1200, check=False)
        except _sp.TimeoutExpired:
            console.print(f"  [err]Report phase timed out[/]")
            return
        if proc.returncode != 0:
            console.print(f"  [err]bbcli exited {proc.returncode}[/]")
            if proc.stderr:
                console.print(f"  [muted]{proc.stderr[-300:]}[/]")
            return
        out = out_path or Path.cwd() / f"argus-report-{handle}.md"
        # Polish: append a "Hunt methodology" section built from retro.compute
        # so the triager sees WHY we hunted the classes we hunted on this
        # target, and WHAT we deliberately skipped.
        body = proc.stdout.rstrip()
        try:
            from argus.retro import compute as _retro_compute
            r = _retro_compute(handle)
            if r.total_attempts or r.worked or r.dead or r.try_next:
                methodology = _format_retro_section(handle, r)
                body = body + "\n\n" + methodology
        except Exception as _e:
            # Never block a written report on retro computation; just note it.
            body = body + f"\n\n<!-- retro section skipped: {type(_e).__name__} -->\n"
        # Attach evidence buckets (if any exist for this handle).
        try:
            from argus.evidence import report_section as _ev_section
            ev = _ev_section(handle)
            if ev:
                body = body + "\n\n" + ev
        except Exception:
            pass
        try:
            out.write_text(body)
        except OSError as e:
            console.print(f"  [err]Could not write {out}: {e}[/]")
            return
        # Also log into the argus engagement as a finding if the engagement is open.
        try:
            if agent.engagement and not agent.engagement.is_empty:
                agent.engagement.add_coverage(
                    f"brain report · {handle}",
                    note=f"written to {out}", source="argus-autopilot")
        except Exception:
            pass
        console.print(f"  [ok]Report written:[/] {out} [muted]({len(body):,} bytes)[/]")
        return

    if head == "retro":
        from argus.retro import compute
        if len(tokens) < 2:
            console.print("  [err]Usage: /auto retro <handle>[/]")
            return
        r = compute(tokens[1])
        if r.total_attempts == 0:
            console.print(f"  [muted]No journal entries for {tokens[1]!r} in the last 30 days.[/]")
            return
        console.print(f"  [accent]retro {r.target}[/] [muted]({r.total_wins}/{r.total_attempts} wins)[/]")
        t = Table(box=None, padding=(0, 2))
        t.add_column("bucket", style="muted"); t.add_column("classes", style="accent")
        t.add_row("worked", ", ".join(c.vuln_class for c in r.worked) or "(none)")
        t.add_row("dead",   ", ".join(c.vuln_class for c in r.dead) or "(none)")
        t.add_row("try next", ", ".join(r.try_next) or "(none)")
        if r.dupes:
            t.add_row("dupes (bbcli)", ", ".join(r.dupes))
        if r.phase_errors:
            t.add_row("phase errors", ", ".join(f"{p}×{c}" for p, c in r.phase_errors))
        console.print(Padding(t, (0, 0, 0, 2)))
        return

    if head == "resume":
        from argus.autopilot import (
            unfinished_pilots, completed_phases_for, crashed_phases_for,
            Pilot, DEFAULT_PHASES,
        )
        candidates = unfinished_pilots(max_age_h=24)
        # Also consider targets with crashed phases even when the newest event
        # is not a phase-start — e.g. phase-start followed by a REPL exit.
        if len(tokens) > 1:
            handle = tokens[1]
        elif candidates:
            handle = candidates[0]["target"]
        else:
            console.print("  [muted]No unfinished pilots in the last 24h.[/]")
            return
        existing = getattr(agent, "pilot", None)
        if existing and existing.is_running():
            console.print("  [err]Pilot already running — /auto stop first.[/]")
            return
        done = completed_phases_for(handle)
        crashed = crashed_phases_for(handle)
        # Build phase order: skip done, replay crashed + any untouched phases.
        remaining = tuple(p for p in DEFAULT_PHASES
                          if p not in done or p in crashed)
        if not remaining:
            console.print(f"  [muted]All default phases already completed for {handle!r}; nothing to resume.[/]")
            return
        def _event(msg: str) -> None:
            console.print(f"  [muted][auto][/] {msg}")
        pilot = Pilot(handle, phases=remaining, on_event=_event)
        agent.pilot = pilot
        crashed_note = f" · crashed replay: {', '.join(crashed)}" if crashed else ""
        console.print(f"  [ok]Resuming[/] [accent]{handle}[/] "
                      f"[muted]— skipping completed: {', '.join(sorted(done)) or 'none'} · "
                      f"running: {', '.join(remaining)}{crashed_note}[/]")
        pilot.start()
        return

    if head == "config":
        from argus.autopilot import load_target_config, DEFAULT_PHASES, PHASE_TIMEOUTS
        if len(tokens) < 2:
            console.print("  [err]Usage: /auto config <handle>[/]")
            return
        handle = tokens[1].lower()
        p = Path.home() / ".argus" / "targets" / f"{handle}.toml"
        cfg = load_target_config(handle)
        if not cfg:
            console.print(f"  [muted]No override file at {p}[/]")
            console.print(f"  [muted]Template:[/]")
            console.print("    phases = [\"recon\", \"code-audit\", \"chain-build\"]")
            console.print("    budget_s = 3600")
            console.print("    max_findings = 10")
            console.print("    [runtime_overrides]")
            console.print("    code-audit = \"claude\"")
            console.print("    recon = \"lmstudio\"")
            return
        t = Table(box=None, padding=(0, 2))
        t.add_column("key", style="muted"); t.add_column("value", style="accent")
        t.add_row("file", str(p))
        t.add_row("phases", ", ".join(cfg.get("phases") or DEFAULT_PHASES))
        t.add_row("budget_s", str(cfg.get("budget_s", "(default 1800)")))
        t.add_row("max_findings", str(cfg.get("max_findings", "(default 5)")))
        for phase, runtime in (cfg.get("runtime_overrides") or {}).items():
            t.add_row(f"runtime[{phase}]", runtime)
        console.print(Padding(t, (0, 0, 0, 2)))
        return

    # Start.
    existing = getattr(agent, "pilot", None)
    if existing and existing.is_running():
        console.print(f"  [err]Pilot already running:[/] {existing.state.summary()}")
        console.print("  [muted]Use /auto stop first.[/]")
        return

    handle = head
    phases = DEFAULT_PHASES
    budget_s = 1800
    max_findings = 5
    dry_run = False
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--phases" and i + 1 < len(tokens):
            phases = tuple(x.strip() for x in tokens[i + 1].split(",") if x.strip())
            i += 2; continue
        if t == "--budget" and i + 1 < len(tokens):
            try:
                budget_s = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--budget expects int seconds, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        if t == "--max-findings" and i + 1 < len(tokens):
            try:
                max_findings = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--max-findings expects int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        if t == "--dry-run":
            dry_run = True; i += 1; continue
        console.print(f"  [err]Unknown /auto flag {t!r}[/]")
        return

    def _event(msg: str) -> None:
        # Fired from the pilot thread — Rich console is thread-safe for print.
        console.print(f"  [muted][auto][/] {msg}")

    # Plan mode on the agent forces dry_run on any pilot it dispatches.
    # Rationale: /plan on should stop every side effect, not just tool
    # dispatch. A pilot that writes to the journal while plan mode is
    # on would surprise the operator.
    if agent.plan_mode and not dry_run:
        dry_run = True
        console.print("  [muted]plan mode: pilot flipped to --dry-run[/]")
    pilot = Pilot(handle, phases=phases, budget_s=budget_s,
                  max_findings=max_findings, dry_run=dry_run, on_event=_event)
    agent.pilot = pilot
    console.print(f"  [ok]Pilot armed:[/] target=[accent]{handle}[/] "
                  f"phases=[accent]{','.join(phases)}[/] "
                  f"budget=[accent]{budget_s}s[/] "
                  f"max_findings=[accent]{max_findings}[/]"
                  + (" [muted](dry-run)[/]" if dry_run else ""))
    pilot.start()


def _journal_gc(arg: str, console: Console) -> None:
    """/journal gc [--before Nd] [--keep N] [--dry-run] [--no-drop-garbage]

    Prunes the shared v2 journal, with these rules always on:
      - every medium+ finding is retained forever (historical dead-class signal)
      - the last N entries per target are retained (default 20)
      - a .bak snapshot is written before any truncation
      - rows whose target is a JSON blob or query string (e.g.
        `'{"query":"{__typename}"}'`) are dropped as corrupt data;
        pass --no-drop-garbage to preserve them for forensic review
    """
    import shlex
    from argus.journal_gc import run as _gc_run, SHARED_JOURNAL as _J

    tokens = shlex.split(arg) if arg else []
    before_days = 90
    keep_per_target = 20
    dry_run = False
    drop_garbage = True
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--before" and i + 1 < len(tokens):
            raw = tokens[i + 1]
            if raw.endswith("d"):
                raw = raw[:-1]
            try:
                before_days = int(raw)
            except ValueError:
                console.print(f"  [err]--before expects an int (days), got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        if t == "--keep" and i + 1 < len(tokens):
            try:
                keep_per_target = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--keep expects int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        if t == "--dry-run":
            dry_run = True; i += 1; continue
        if t == "--no-drop-garbage":
            drop_garbage = False; i += 1; continue
        console.print(f"  [err]Unknown /journal gc flag {t!r}[/]")
        return
    try:
        res = _gc_run(before_days=before_days,
                       keep_per_target=keep_per_target,
                       dry_run=dry_run,
                       drop_garbage_handles=drop_garbage)
    except RuntimeError as e:
        console.print(f"  [err]{e}[/]")
        return
    if not dry_run and res.dropped > 0:
        try:
            from argus.digest import invalidate_cache
            invalidate_cache()
        except Exception:
            pass
    console.print(f"  [ok]{res.summary()}[/]")
    if res.backup_path:
        console.print(f"  [muted]backup: {res.backup_path}[/]")


def _journal_check(arg: str, console: Console) -> None:
    """/journal check [--limit N]  — non-destructive integrity scan.
    Reports malformed JSON, schema-version mismatches, missing timestamps,
    clock-skew-impossible timestamps.
    """
    import shlex
    from argus.journal_gc import check as _gc_check
    tokens = shlex.split(arg) if arg else []
    limit = 20
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--limit" and i + 1 < len(tokens):
            try:
                limit = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]--limit expects int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        console.print(f"  [err]Unknown /journal check flag {t!r}[/]")
        return
    result = _gc_check()
    console.print(f"  [{'ok' if result.clean else 'err'}]{result.summary()}[/]")
    if not result.clean:
        for issue in result.issues[:limit]:
            console.print(f"    [muted]line {issue.line_no}[/] "
                          f"[err]{issue.kind}[/]  [muted]{issue.detail}[/]")


def _tail_journal(arg: str, console: Console) -> None:
    """Filtered tail of the shared v2 hunt journal. Supports:
        -n N          last N entries (default 20)
        --class VC    vuln_class filter (substring match)
        --target T    target filter (substring match)
        --brain       only entries whose technique starts with "brain:"
        --argus       only entries whose technique starts with "argus:"
    Severity is color-coded so critical/high stand out when skimming.
    Subcommand:
        gc [--before Nd] [--keep N] [--dry-run]    prune old entries
    """
    import shlex
    tokens = shlex.split(arg) if arg else []
    if tokens and tokens[0] == "gc":
        _journal_gc(" ".join(tokens[1:]), console)
        return
    if tokens and tokens[0] == "check":
        _journal_check(" ".join(tokens[1:]), console)
        return
    n = 20
    cls = target = None
    want_brain = want_argus = False
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "-n" and i + 1 < len(tokens):
            try:
                n = int(tokens[i + 1])
            except ValueError:
                console.print(f"  [err]-n expects an int, got {tokens[i+1]!r}[/]")
                return
            i += 2; continue
        if t == "--class" and i + 1 < len(tokens):
            cls = tokens[i + 1].lower(); i += 2; continue
        if t == "--target" and i + 1 < len(tokens):
            target = tokens[i + 1].lower(); i += 2; continue
        if t == "--brain":
            want_brain = True; i += 1; continue
        if t == "--argus":
            want_argus = True; i += 1; continue
        console.print(f"  [err]unknown flag {t!r}[/] [muted]— see /help[/]")
        return

    if not SHARED_JOURNAL.exists():
        console.print(f"  [muted]{SHARED_JOURNAL} does not exist yet — no probes/findings logged.[/]")
        return

    rows: list[dict] = []
    try:
        with SHARED_JOURNAL.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if cls and cls not in str(entry.get("vuln_class", "")).lower():
                    continue
                if target and target not in str(entry.get("target", "")).lower():
                    continue
                tech = str(entry.get("technique", ""))
                if want_brain and not tech.startswith("brain:"):
                    continue
                if want_argus and not tech.startswith("argus:"):
                    continue
                rows.append(entry)
    except OSError as e:
        console.print(f"  [err]Could not read {SHARED_JOURNAL}: {e}[/]")
        return

    rows = rows[-n:]
    if not rows:
        console.print("  [muted]No matching entries.[/]")
        return

    sev_style = {"critical": "err", "high": "err", "medium": "accent",
                 "low": "muted", "informational": "muted"}
    t = Table(box=None, padding=(0, 1))
    for col in ("time", "target", "sev", "class", "technique", "title"):
        t.add_column(col, style="muted")
    for entry in rows:
        sev = str(entry.get("severity", ""))
        style = sev_style.get(sev, "muted")
        ts = str(entry.get("ts", ""))[11:19]  # HH:MM:SS from ISO
        t.add_row(
            ts,
            str(entry.get("target", ""))[:20],
            f"[{style}]{sev}[/]",
            str(entry.get("vuln_class", ""))[:16],
            str(entry.get("technique", ""))[:30],
            str(entry.get("title", ""))[:60],
        )
    console.print(Padding(t, (0, 0, 0, 2)))
    console.print(f"  [muted]{len(rows)} entries · {SHARED_JOURNAL}[/]")


def _health_check(agent: Agent, console: Console) -> None:
    """One-screen status: backend reachable, bbcli resolvable, shared journal
    writable, active model and its recommended profile. Does not make
    chat requests — pure probe."""
    from argus.client import LlamaClient, LMStudioClient
    import shutil
    t = Table(box=None, padding=(0, 2))
    t.add_column("", style="muted")
    t.add_column("", style="accent")
    t.add_column("", style="muted")
    cfg = agent.cfg

    # Backend
    client = agent.client
    reachable = False
    try:
        reachable = client.health()
    except Exception:
        pass
    status = "[ok]ok[/]" if reachable else "[err]unreachable[/]"
    t.add_row("backend", f"{cfg.backend} @ {cfg.server_url}", status)

    # Active model (lmstudio only lists; llama-server advertises via /props)
    model_id = ""
    if isinstance(client, LMStudioClient) and reachable:
        try:
            models = client.list_models()
            t.add_row("loaded models", ", ".join(models[:5]) or "(none)", "")
            model_id = getattr(client, "model", "") or (models[0] if models else "")
            if model_id:
                rec = profile_for_model(model_id)
                hint = f"suggests profile [accent]{rec}[/]" if rec else "no profile hint"
                t.add_row("active model", model_id, hint)
        except Exception as e:
            t.add_row("models", "", f"[err]{e}[/]")
    elif isinstance(client, LlamaClient) and reachable:
        try:
            p = client.props()
            n_ctx = p.get("default_generation_settings", {}).get("n_ctx", 0)
            t.add_row("llama n_ctx", str(n_ctx), "")
        except Exception:
            pass

    # bbcli resolution
    argv = bbcli_argv()
    if argv:
        t.add_row("bbcli", " ".join(argv), "[ok]found[/]")
    else:
        t.add_row("bbcli", "(not found)",
                  "[err]set BBCLI_BIN or install at ~/claude-bug-bounty/tools/bbcli.py[/]")

    # Shared journal
    jpath = SHARED_JOURNAL
    jok = "[ok]writable[/]" if (jpath.parent.exists() or jpath.parent.parent.exists()) else "[err]parent missing[/]"
    try:
        n = sum(1 for _ in jpath.open()) if jpath.exists() else 0
        t.add_row("shared journal", f"{jpath} ({n} entries)", jok)
    except OSError as e:
        t.add_row("shared journal", str(jpath), f"[err]{e}[/]")

    # Mode + profile
    t.add_row("mode", agent.mode, "")
    t.add_row("profile", agent.profile.name, f"effort={agent.effort}")

    console.print(Padding(t, (0, 0, 0, 2)))


def _swap_backend(agent: Agent, want: str, console: Console,
                    quiet: bool = False) -> bool:
    """Swap agent.client to `want` ("llama"|"lmstudio"), probing first.

    Returns True on successful swap, False if unreachable / invalid /
    already active. Shared by /backend and /profile (when a profile
    declares a preferred backend). Never leaves the session with a
    broken client — refusal preserves the current state.
    """
    import os
    from argus.client import LlamaClient, LMStudioClient
    from argus.config import BACKENDS, DEFAULT_URLS

    if want not in BACKENDS:
        if not quiet:
            console.print(f"  [err]unknown backend: {want!r}[/] "
                           f"[muted](known: {', '.join(BACKENDS)})[/]")
        return False

    current = agent.cfg.backend
    if want == current:
        if not quiet:
            console.print(f"  [muted]already on[/] [accent]{current}[/]")
        return False

    url = DEFAULT_URLS[want]
    api_key = os.environ.get("ARGUS_API_KEY") or agent.cfg.api_key

    new_client = (LlamaClient(url) if want == "llama"
                    else LMStudioClient(url, api_key=api_key))
    if not new_client.health():
        if not quiet:
            console.print(f"  [err]{want} not reachable at {url}[/]")
            if want == "llama":
                console.print("  [muted]Start it with [accent]sift-llama up[/]"
                               "[muted] (or launch llama-server.exe on Windows).[/]")
            else:
                console.print("  [muted]Open LM Studio and load a model.[/]")
            console.print(f"  [muted]Staying on [accent]{current}[/] "
                           f"[muted]at [accent]{agent.cfg.server_url}[/][/]")
        return False

    agent.client = new_client
    agent.cfg.backend = want
    agent.cfg.server_url = url
    if not quiet:
        console.print(f"  [ok]switched to[/] [accent]{want}[/] "
                       f"[muted]· {url}[/]")
    return True


def _handle_backend(agent: Agent, arg: str, console: Console) -> None:
    """/backend                       — show the active backend
    /backend llama|lmstudio       — hot-swap to the other backend"""
    from argus.config import BACKENDS

    arg = arg.strip().lower()
    current = agent.cfg.backend
    if not arg:
        other = "lmstudio" if current == "llama" else "llama"
        console.print(f"  [ok]active[/]   [accent]{current}[/] "
                       f"[muted]· {agent.cfg.server_url}[/]")
        # Show which profile prefers which backend so the operator
        # knows what /profile will auto-swap to.
        prefs = [f"{n}→{p.backend}" for n, p in PROFILES.items()
                  if p.backend]
        if prefs:
            console.print(f"  [muted]profile prefs: {' · '.join(prefs)}[/]")
        console.print(f"  [muted]switch:  [accent]/backend {other}[/]")
        return

    if _swap_backend(agent, arg, console):
        console.print(f"  [muted]Session history preserved. "
                       "Env var [accent]ARGUS_BACKEND[/] [muted]in "
                       "~/.zshrc still pins the DEFAULT at startup.[/]")


def _handle_model(agent: Agent, arg: str, console: Console) -> None:
    """List loaded LM Studio models, or hot-swap to one by id.
    On llama-server, show the single pinned model (hot-swap is a
    server restart on that backend — see `sift-llama up`)."""
    from argus.client import LMStudioClient, LlamaClient
    client = agent.client
    if isinstance(client, LlamaClient):
        try:
            # /v1/models returns the alias llama-server was started with
            import httpx
            r = httpx.get(f"{agent.cfg.server_url.rstrip('/')}/models",
                           timeout=5.0)
            data = r.json().get("data") or []
            model_name = data[0].get("id") if data else "?"
        except Exception as e:
            model_name = f"? ({type(e).__name__})"
        if arg:
            console.print(f"  [muted]llama-server pins one model per "
                           "launch — can't hot-swap. Current: "
                           f"[accent]{model_name}[/][/]")
            console.print(f"  [muted]To change: stop + relaunch with "
                           f"[accent]sift-llama up[/] [muted]and a "
                           "different `-Model` in [/][accent]start.ps1[/][muted].[/]")
        else:
            console.print(f"  [ok]backend[/] [muted]llama · "
                           f"{agent.cfg.server_url}[/]")
            console.print(f"  [ok]model[/]   [accent]{model_name}[/] "
                           "[muted](pinned at startup)[/]")
        return
    if not arg:
        try:
            models = client.list_models()
        except Exception as e:
            console.print(f"  [err]Could not list models: {e}[/]")
            return
        if not models:
            console.print("  [muted]No models loaded in LM Studio.[/]")
            return
        active = getattr(client, "model", None) or models[0]
        t = Table(box=None, padding=(0, 2))
        t.add_column("", style="muted")
        t.add_column("", style="accent")
        t.add_column("", style="muted")
        for m in models:
            marker = "●" if m == active else " "
            rec = profile_for_model(m)
            t.add_row(marker, m, f"→ profile {rec}" if rec else "")
        console.print(Padding(t, (0, 0, 0, 2)))
        return
    # Swap.
    want = arg.strip()
    try:
        available = client.list_models()
    except Exception as e:
        console.print(f"  [err]Could not list models: {e}[/]")
        return
    if want not in available:
        console.print(f"  [err]{want!r} is not loaded in LM Studio.[/] [muted]Load it first.[/]")
        return
    client.model = want
    console.print(f"  [ok]Active model:[/] [accent]{want}[/]")
    rec = profile_for_model(want)
    if rec and rec in PROFILES and rec != agent.profile.name:
        console.print(f"  [muted]Recommended profile for this model: [/]"
                      f"[accent]{rec}[/] [muted]— /profile {rec} to switch (starts a new session)[/]")


def _show_settings(agent: Agent, console: Console) -> None:
    """One-screen dump of the live config — shows what /mode, /model,
    /profile, /effort are currently set to, plus limits and paths the
    user would otherwise have to grep config.py for."""
    cfg = agent.cfg
    client = agent.client
    model_id = getattr(client, "model", None) or "(backend-pinned)"
    t = Table(box=None, padding=(0, 2))
    t.add_column("", style="muted")
    t.add_column("", style="accent")
    for k, v in [
        ("mode", agent.mode),
        ("backend", cfg.backend),
        ("server_url", cfg.server_url),
        ("active model", model_id),
        ("profile", agent.profile.name),
        ("reasoning effort", agent.effort),
        ("temperature", str(cfg.temperature)),
        ("soft limit (tokens)", f"{cfg.soft_limit:,}"),
        ("hard limit (tokens)", f"{cfg.hard_limit:,}"),
        ("bash timeout (s)", str(cfg.bash_timeout)),
        ("auto-allow tools", ", ".join(cfg.auto_allow)),
        ("home dir", str(cfg.home_dir)),
        ("shared journal", str(SHARED_JOURNAL)),
    ]:
        t.add_row(k, v)
    console.print(Padding(t, (0, 0, 0, 2)))


def _handle_doctor(agent: Agent, console: Console) -> None:
    """/doctor — full environment diagnostic. Every surface argus touches
    gets a green/red/warn dot. Non-destructive; a few subprocesses, no
    LLM traffic.

    Layout: one table, four sections, grouped by concern. Each row is
    (status · name · detail).
    """
    import shutil, subprocess, sys, time, json, socket
    from argus.hooks import HookManager
    from argus.config import BACKENDS

    OK, WARN, FAIL = "[ok]●[/]", "[muted]●[/]", "[err]●[/]"

    t = Table(box=None, padding=(0, 2))
    t.add_column("", style="muted", width=2)
    t.add_column("", style="accent", width=22)
    t.add_column("", style="muted")

    # Track counts directly — Rich's Table.rows yields Row objects
    # that aren't subscriptable, so reflecting on them after-the-fact
    # breaks (the crash this replaces).
    counts = {"ok": 0, "warn": 0, "fail": 0}

    def row(status: str, name: str, detail: str) -> None:
        t.add_row(status, name, detail)
        if status == OK:
            counts["ok"] += 1
        elif status == FAIL:
            counts["fail"] += 1
        else:
            counts["warn"] += 1

    # --- Backend ---
    reachable = False
    err_detail = ""
    try:
        reachable = agent.client.props() is not None
    except Exception as e:
        err_detail = f"{type(e).__name__}: {str(e)[:80]}"
    row(OK if reachable else FAIL, "backend",
        f"{agent.cfg.backend} · {agent.cfg.server_url}"
        + (f" · {err_detail}" if err_detail else ""))

    # LM Studio model pick
    if agent.cfg.backend == "lmstudio":
        model = getattr(agent.client, "model", None)
        row(OK if model else WARN, "model",
            model or "(backend-pinned, no explicit model set)")

    # Also probe the backends we are not currently using — useful for
    # "which backend should I switch to" at a glance.
    for other_backend, default_url in [("llama", "http://localhost:8010"),
                                        ("lmstudio", "http://localhost:1234")]:
        if other_backend == agent.cfg.backend:
            continue
        try:
            with httpx.Client(timeout=1.5) as c:
                probe_url = default_url if other_backend == "llama" else f"{default_url}/v1/models"
                r = c.get(probe_url)
                up = r.status_code < 500
        except Exception:
            up = False
        row(OK if up else WARN, f"other backend", f"{other_backend} at {default_url} "
            + ("(reachable)" if up else "(not running)"))

    # --- Workspace ---
    bb = bbcli_argv()
    row(OK if bb else FAIL, "bbcli",
        " ".join(bb) if bb else "not found (BBCLI_BIN / PATH / fallback all empty)")

    rscan_path = shutil.which("rscan") or (
        str(Path("~/claude-bug-bounty/tools/rscan.py").expanduser())
        if Path("~/claude-bug-bounty/tools/rscan.py").expanduser().exists()
        else None
    )
    row(OK if rscan_path else WARN, "rscan",
        rscan_path or "not found (RSCAN_BIN / PATH / fallback all empty)")

    # Interactsh client — needed for /oob + chain plan OOB channel.
    interactsh_path = shutil.which("interactsh-client")
    row(OK if interactsh_path else WARN, "interactsh",
        interactsh_path or
        "not found — /oob is unavailable; chain plan will warn on blind hops. "
        "Install: `go install github.com/projectdiscovery/interactsh/"
        "cmd/interactsh-client@latest`")

    # fzf — optional, only /fzf needs it.
    fzf_path = shutil.which("fzf")
    row(OK if fzf_path else WARN, "fzf",
        fzf_path or
        "not found — /fzf is unavailable. Install: `apt install fzf` "
        "or `brew install fzf`")

    # ego-browser (used by the ego_browser tool).
    ego_path = (os.environ.get("EGO_BROWSER_BIN", "").strip()
                or shutil.which("ego-browser"))
    row(OK if ego_path else WARN, "ego-browser",
        ego_path or
        "not found — the ego_browser AI-tool will error. "
        "Install ego-lite from github.com/citrolabs/ego-lite")

    # arsenal-ng (used by the /arsenal command).
    _arsenal_env = os.environ.get("ARSENAL_NG_BIN", "").strip()
    _arsenal_go = Path.home() / "go" / "bin" / "arsenal-ng"
    arsenal_path = (_arsenal_env or shutil.which("arsenal-ng")
                     or (str(_arsenal_go) if _arsenal_go.exists() else ""))
    row(OK if arsenal_path else WARN, "arsenal-ng",
        arsenal_path or
        "not found — /arsenal is unavailable. "
        "Install: `go install github.com/Orange-Cyberdefense/arsenal-ng@latest` "
        "or apt install arsenal-ng (Kali)")

    # jsattack — kdairatchi's JS hunting CLI (/jsattack command).
    _jsa_env = os.environ.get("JSATTACK_BIN", "").strip()
    _jsa_local = Path.home() / ".local" / "bin" / "jsattack"
    jsa_path = (_jsa_env or shutil.which("jsattack")
                 or (str(_jsa_local) if _jsa_local.exists() else ""))
    jsa_detail = jsa_path
    if jsa_path:
        try:
            v = subprocess.run([jsa_path, "--version"],
                                capture_output=True, text=True,
                                timeout=2).stdout.strip()
            if v:
                jsa_detail = f"{jsa_path} · {v}"
        except Exception:
            pass
    row(OK if jsa_path else WARN, "jsattack",
        jsa_detail or
        "not found — /jsattack is unavailable. "
        "Install: binary at ~/.local/bin/jsattack or on PATH")

    # --- Shared journal ---
    if SHARED_JOURNAL.exists():
        from argus.journal_gc import check as _j_check
        res = _j_check()
        if res.clean:
            row(OK, "journal", f"{SHARED_JOURNAL} · {res.scanned} rows · clean")
        else:
            row(WARN, "journal",
                f"{SHARED_JOURNAL} · {res.summary()}")
    else:
        row(WARN, "journal",
            f"{SHARED_JOURNAL} (not yet created; first write will create it)")

    # --- CronLord endpoint ---
    try:
        from argus.cronlord import resolve_endpoint
        ep = resolve_endpoint()
        row(OK if ep.token else WARN, "cronlord",
            f"{ep.url}" + ("" if ep.token else " · no admin token"))
    except Exception as e:
        row(WARN, "cronlord", f"{type(e).__name__}: {str(e)[:60]}")

    # --- MCP stdio server ---
    mcp_ok = False
    mcp_detail = ""
    try:
        cmd = [sys.executable, "-m", "argus", "--mcp"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1,
                                       "method": "initialize", "params": {}}) + "\n")
        proc.stdin.flush()
        try:
            line = proc.stdout.readline()
            init = json.loads(line)
            if init.get("result", {}).get("protocolVersion"):
                mcp_ok = True
                mcp_detail = f"protocol {init['result']['protocolVersion']} · 4 tools"
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    except Exception as e:
        mcp_detail = f"{type(e).__name__}: {str(e)[:60]}"
    row(OK if mcp_ok else WARN, "mcp server", mcp_detail or "(no response)")

    # --- Hooks ---
    hooks = HookManager()
    if hooks.enabled():
        counts = {e: len(specs) for e, specs in hooks.specs.items() if specs}
        parts = ", ".join(f"{e}={n}" for e, n in counts.items())
        row(OK, "hooks", f"~/.argus/hooks.toml · {parts}")
    else:
        row(WARN, "hooks", "~/.argus/hooks.toml not present (hooks disabled)")

    # --- User slash commands ---
    cmd_dir = Path.home() / ".argus" / "commands"
    if cmd_dir.exists():
        files = sorted(cmd_dir.glob("*.md"))
        row(OK if files else WARN, "user commands",
            f"{cmd_dir} · {len(files)} loaded"
            + (": " + ", ".join(p.stem for p in files[:5])) if files else "")
    else:
        row(WARN, "user commands", f"{cmd_dir} not present "
            "(run /commands install)")

    # --- Workflows ---
    wf_dir = Path.home() / ".argus" / "workflows"
    if wf_dir.exists():
        files = sorted(wf_dir.glob("*.wf"))
        row(OK if files else WARN, "workflows",
            f"{wf_dir} · {len(files)} file(s)"
            + (": " + ", ".join(p.stem for p in files[:5]) if files else ""))
    else:
        row(WARN, "workflows", f"{wf_dir} not present "
            "(run /workflow install)")

    # --- Labs ---
    try:
        from argus import lab as _lab
        labs = _lab.discover()
        if labs:
            launchable = sum(1 for l in labs if _lab.pick_launch(l) is not None)
            names = ", ".join(l.name for l in labs[:5])
            row(OK, "labs",
                f"{len(labs)} discovered · {launchable} launchable · {names}")
        else:
            row(WARN, "labs", "no lab directories under ~")
    except Exception as e:
        row(WARN, "labs", f"discovery failed: {e}")

    # --- Evidence buckets ---
    from argus import evidence as _ev
    if _ev.EVIDENCE_ROOT.exists():
        handles = [p for p in _ev.EVIDENCE_ROOT.iterdir() if p.is_dir()]
        buckets = sum(len([b for b in h.iterdir() if b.is_dir()])
                       for h in handles)
        row(OK if buckets else WARN, "evidence",
            f"{_ev.EVIDENCE_ROOT} · {len(handles)} handle(s) · {buckets} bucket(s)")
    else:
        row(WARN, "evidence", f"{_ev.EVIDENCE_ROOT} not present "
            "(run /capture to create first bucket)")

    # --- OOB sessions (interactsh) ---
    try:
        from argus import oob as _oob
        sessions = _oob.status()
        alive = [s for s in sessions if s.alive]
        hits = sum(s.hit_count for s in sessions)
        if alive:
            urls = ", ".join(s.url for s in alive[:3])
            tail = f" +{len(alive) - 3}" if len(alive) > 3 else ""
            row(OK, "oob sessions",
                f"{len(alive)} alive{tail} · {hits} hit(s) total · "
                f"{urls}")
        elif sessions:
            row(WARN, "oob sessions",
                f"{len(sessions)} session(s) on disk, none alive "
                f"({hits} total hit(s) preserved)")
        else:
            row(WARN, "oob sessions",
                "no sessions — /oob start before blind primitives")
    except Exception as e:
        row(WARN, "oob sessions", f"{type(e).__name__}: {str(e)[:60]}")

    # --- Workflow files ---
    wf_dir = Path.home() / ".argus" / "workflows"
    if wf_dir.exists():
        from argus.workflow import parse as wf_parse
        good, bad = 0, 0
        bad_detail: list[str] = []
        for p in sorted(wf_dir.glob("*.wf")):
            try:
                wf_parse(p)
                good += 1
            except SyntaxError as e:
                bad += 1
                bad_detail.append(f"{p.name}: {e}")
        status = OK if bad == 0 else WARN if good else FAIL
        detail = f"{wf_dir} · {good} good · {bad} broken"
        if bad_detail:
            detail += " · " + bad_detail[0]
        row(status, "workflows", detail)
    else:
        row(WARN, "workflows", f"{wf_dir} not present")

    # --- Skill registry reachability ---
    try:
        skill_count = len(agent.skills.all())
        row(OK, "skills", f"{skill_count} loaded from "
                           f"{len(agent.cfg.skills_dirs)} dir(s)")
    except Exception as e:
        row(FAIL, "skills", f"{type(e).__name__}: {str(e)[:60]}")

    console.print(Padding(t, (0, 0, 0, 2)))
    # One-line roll-up using the counts we tracked as rows were added.
    summary = (f"[ok]{counts['ok']} ok[/] · "
                f"[muted]{counts['warn']} warn[/] · "
                f"[err]{counts['fail']} fail[/]")
    hint = ("/health for the condensed view · "
             "~/.argus/hooks.toml for a pre-hunt scope check")
    console.print(Padding(f"{summary}  [muted]— {hint}[/]",
                           (0, 0, 0, 2)))


def _run_bbcli(arg: str, console: Console) -> None:
    """Shell out to bbcli, stream output to the terminal, and tee a bounded
    capture into the cross-mode ring buffer so /ai can see what just ran.
    Used by /bb and by bbcli-mode's non-slash dispatch."""
    import shlex, subprocess, sys
    from argus import cross_mode
    argv = bbcli_argv()
    if argv is None:
        console.print("  [err]bbcli not found[/] [muted]— set BBCLI_BIN or install at ~/claude-bug-bounty/tools/bbcli.py[/]")
        return
    tokens = shlex.split(arg) if arg else ["--help"]
    full = argv + tokens
    captured_parts: list[str] = []
    captured_size = 0
    CAP = cross_mode.MAX_BYTES_PER_ENTRY  # same cap the ring enforces
    exit_code = 1
    try:
        # Stream line-by-line so the user keeps seeing live output; tee into
        # the capture buffer until we hit the cap.
        p = subprocess.Popen(full, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, bufsize=1)
        assert p.stdout is not None
        for line in p.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            if captured_size < CAP:
                captured_parts.append(line)
                captured_size += len(line)
        p.wait()
        exit_code = p.returncode
    except FileNotFoundError:
        console.print(f"  [err]Could not run bbcli: {full[0]} not executable[/]")
        return
    except KeyboardInterrupt:
        console.print("  [muted]bbcli interrupted[/]")
        exit_code = 130
    cross_mode.record(tokens, "".join(captured_parts), exit_code)


def _write_shared_finding(agent: Agent, severity: str, vuln_class: str,
                          title: str, console: Console) -> None:
    """Append one finding to the shared v2 journal that bbcli + the README
    leaderboard read. Technique is argus:<model|backend> so these entries
    are distinguishable from brain:* probes but counted together.
    """
    import json, time
    client = getattr(agent, "client", None)
    model = getattr(client, "model", None) or agent.cfg.backend
    technique = f"argus:{model}"
    sev_map = {"info": "informational", "informational": "informational",
               "low": "low", "med": "medium", "medium": "medium",
               "high": "high", "crit": "critical", "critical": "critical"}
    sev = sev_map.get(severity.lower())
    if not sev:
        console.print(f"  [err]Unknown severity {severity!r}[/] [muted]— info|low|medium|high|critical[/]")
        return
    entry = {
        "schema_version": 2,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": agent.session_id,
        "target": os.path.basename(os.getcwd()),  # best-effort — the engagement folder
        "action": "finding",
        "result": "recorded",
        "technique": technique,
        "severity": sev,
        "vuln_class": vuln_class,
        "title": title,
        "source": "argus",
    }
    try:
        SHARED_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        with SHARED_JOURNAL.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        console.print(f"  [ok]Logged[/] [accent]{sev}[/] [muted]/[/] [accent]{vuln_class}[/] "
                      f"[muted]→ {SHARED_JOURNAL}[/]")
    except OSError as e:
        console.print(f"  [err]Could not append to {SHARED_JOURNAL}: {e}[/]")


def handle_command(line: str, agent: Agent, ui: TerminalUI, console: Console) -> bool:
    """Returns False to exit."""
    cmd, _, arg = line[1:].partition(" ")
    arg = arg.strip()
    if cmd in ("quit", "exit", "q"):
        return False
    if cmd == "mode":
        from argus.config import MODES
        if not arg:
            console.print(f"  Mode: [accent]{agent.mode}[/]  [muted]({' / '.join(MODES)})[/]")
        elif arg not in MODES:
            console.print(f"  [err]Unknown mode. Choose: {' / '.join(MODES)}[/]")
        else:
            agent.mode = arg
            console.print(f"  [ok]Mode:[/] [accent]{arg}[/] "
                          f"[muted]— {'LLM-driven (type questions)' if arg == 'ai' else 'bbcli shell (non-slash lines run bbcli)'}[/]")
    elif cmd == "bb":
        _run_bbcli(arg, console)
    elif cmd == "ai":
        if not arg:
            console.print("  [err]Usage: /ai <question>  ·  /ai see-bbcli [N]  (inject recent bbcli output and ask)[/]")
            return True
        # /ai see-bbcli [N] <question> — prepend the recent bbcli ring to the question.
        tokens = arg.split()
        if tokens and tokens[0] == "see-bbcli":
            from argus import cross_mode
            n = 5
            idx = 1
            if len(tokens) > 1 and tokens[1].isdigit():
                n = int(tokens[1]); idx = 2
            question = " ".join(tokens[idx:]).strip()
            block = cross_mode.format_for_ai(n)
            if not block:
                console.print("  [muted]No bbcli-mode output captured in this session yet.[/]")
                return True
            if not question:
                # Just print what the ai would see.
                console.print(Padding(block, (0, 0, 0, 2)))
                return True
            prompt = block + "\n\n" + question
            run_turn(agent, prompt, ui, console)
        else:
            run_turn(agent, arg, ui, console)
    elif cmd == "finding":
        parts = arg.split(None, 2)
        if len(parts) < 3:
            console.print("  [err]Usage: /finding <severity> <vuln_class> <title>[/]")
        else:
            _write_shared_finding(agent, parts[0], parts[1], parts[2], console)
    elif cmd == "health":
        _health_check(agent, console)
    elif cmd == "doctor":
        _handle_doctor(agent, console)
    elif cmd == "model":
        _handle_model(agent, arg, console)
    elif cmd == "backend":
        _handle_backend(agent, arg, console)
    elif cmd == "settings":
        _show_settings(agent, console)
    elif cmd == "journal":
        _tail_journal(arg, console)
    elif cmd == "auto":
        _handle_auto(agent, arg, console)
    elif cmd == "pick":
        _handle_pick(arg, console)
    elif cmd == "digest":
        _handle_digest(arg, console)
    elif cmd == "cron":
        _handle_cron(agent, arg, console)
    elif cmd == "campaign":
        _handle_campaign(agent, arg, console)
    elif cmd == "workflow":
        _handle_workflow(arg, console)
    elif cmd == "mcp":
        _handle_mcp(arg, console)
    elif cmd == "revert":
        _handle_revert(agent, console)
    elif cmd == "commands":
        _handle_commands_list(arg, console)
    elif cmd == "export":
        _handle_export(agent, arg, console)
    elif cmd == "share":
        _handle_share(agent, arg, console)
    elif cmd == "evidence":
        _handle_evidence(agent, arg, console)
    elif cmd == "cvss":
        _handle_cvss(arg, console)
    elif cmd == "scope":
        _handle_scope(arg, console)
    elif cmd == "csv":
        _handle_csv(arg, console)
    elif cmd == "recon":
        _handle_recon(arg, console)
    elif cmd == "prompts":
        _handle_prompts(arg, agent, console)
    elif cmd == "phases":
        _handle_phases(arg, console)
    elif cmd == "oob":
        _handle_oob(arg, console)
    elif cmd == "fzf":
        _handle_fzf(arg, agent, console)
    elif cmd == "rce":
        _handle_rce(arg, console)
    elif cmd == "tools":
        _handle_tools(arg, console)
    elif cmd == "arsenal":
        _handle_arsenal(arg, console)
    elif cmd == "jsattack":
        _handle_jsattack(arg, console)
    elif cmd == "run":
        _handle_run(arg, console)
    elif cmd == "gaps":
        _handle_gaps(arg, console)
    elif cmd == "fingerprint":
        _handle_fingerprint(arg, console)
    elif cmd == "oneliners":
        _handle_oneliners(arg, console)
    elif cmd == "multi":
        _handle_multi(arg, console)
    elif cmd == "history":
        _handle_history(arg, console)
    elif cmd == "next":
        _handle_next(arg, console)
    elif cmd == "rerun":
        _handle_replay(arg, console)
    elif cmd == "results":
        _handle_findings(arg, console)
    elif cmd == "intel":
        _handle_intel(arg, console)
    elif cmd == "chain" and arg.strip().startswith("plan"):
        # /chain plan <handle> --from <vc> — sift-local planner, not bbcli.
        _handle_chain_plan(arg[len("plan"):].strip(), agent, console)
    elif cmd in ("dedup", "chain", "replay", "retest"):
        _handle_bbcli_passthrough(cmd, arg, console)
    elif cmd == "lab":
        _handle_lab(arg, console)
    elif cmd == "plan":
        _handle_plan(agent, arg, console)
    elif cmd == "cost":
        _handle_cost(agent, console)
    elif cmd == "review":
        _handle_review(agent, arg, ui, console)
    elif cmd == "hooks":
        _handle_hooks(arg, console)
    elif cmd == "capture":
        _handle_capture(agent, arg, console)
    elif cmd == "search":
        _handle_search(arg, console)
    elif cmd == "dashboard":
        _handle_dashboard(arg, console)
    elif cmd == "smart":
        _handle_smart(agent, arg, console)
    elif cmd == "import":
        _handle_import(agent, arg, console)
    elif cmd == "target":
        _handle_target(arg, console)
    elif cmd == "help":
        console.print(f"  [muted]Current mode:[/] [accent]{agent.mode}[/] "
                      f"[muted](flip with /mode)[/]")
        for title, names, blurb in COMMAND_SECTIONS:
            console.print(f"\n  [accent]{title}[/]  [muted]— {blurb}[/]")
            t = Table(box=None, padding=(0, 2))
            t.add_column(style="accent")
            t.add_column(style="muted")
            for name in names:
                if name in COMMANDS:
                    t.add_row("/" + name, COMMANDS[name])
            console.print(Padding(t, (0, 0, 0, 2)))
    elif cmd in ("new", "clear"):
        agent.save()
        agent.new_session()
        console.print("  [ok]New session.[/]")
    elif cmd == "sessions":
        print_sessions(agent, console, all_dirs=(arg == "all"))
    elif cmd == "resume":
        sid = (agent.store.resolve(arg, os.getcwd()) if arg else None) or \
            (agent.store.resolve(arg) if arg else pick_session(agent, console))
        if sid:
            agent.save()
            resume_session(agent, sid, console)
        else:
            console.print("  [err]No matching session.[/] [muted]Try /sessions[/]")
    elif cmd == "rename":
        if not arg:
            console.print("  [err]Usage: /rename <title>[/]")
        else:
            agent.title = arg
            agent.save()
            console.print(f"  [ok]Renamed to[/] {arg}")
    elif cmd == "delete":
        sid = agent.store.resolve(arg, os.getcwd()) if arg else None
        if not sid:
            console.print("  [err]No matching session.[/] [muted]Usage: /delete <number|id>[/]")
        elif sid == agent.session_id:
            console.print("  [err]That's the current session. Use /new first.[/]")
        else:
            agent.store.delete(sid)
            console.print(f"  [ok]Deleted[/] {sid}")
    elif cmd == "effort":
        if arg and arg not in EFFORT_LEVELS:
            console.print(f"  [err]Unknown level. Choose: {', '.join(EFFORT_LEVELS)}[/]")
        else:
            agent.effort = arg or agent.effort
            console.print(f"  Reasoning effort: [accent]{agent.effort}[/]")
    elif cmd == "profile":
        # Sub-command: /profile audit [<name>] — shows which expected
        # tool/skill references each profile is missing.
        if arg.strip().split(" ", 1)[0] == "audit":
            from argus import profile_audit
            rest = arg.strip().split(" ", 1)
            only = rest[1].strip() if len(rest) > 1 else ""
            audits = (profile_audit.audit_all() if not only
                       else [profile_audit.audit_one(only)]) if (
                          not only or only in PROFILES) else []
            if not audits:
                console.print(f"  [err]Unknown profile {only!r}. "
                               f"Known: {', '.join(PROFILES)}[/]")
                return True
            # Honest label: the % only measures whether a profile's
            # role/focus TEXT cites each expected tool — it does NOT
            # prove those tools are installed, reachable, or policy-
            # gated. See /doctor for installed-tool checks.
            console.print(f"  [muted]Catalog-coverage: whether the "
                           "profile text cites each expected tool. "
                           "NOT a run-readiness check — see [accent]/doctor"
                           "[/] [muted]for installed-tool status.[/]")
            for a in audits:
                pct = int(a.coverage * 100)
                mcount = len(a.missing)
                active = "[ok]●[/]" if a.name == agent.profile.name \
                          else "[muted]·[/]"
                console.print(f"  {active} [accent]{a.name:9s}[/] "
                               f"[muted]catalog-coverage={pct}%  "
                               f"present={len(a.present)}  "
                               f"missing={mcount}[/]")
                if not a.refs:
                    console.print(f"    [muted]No expected references "
                                   "declared for this profile.[/]")
                    continue
                if a.missing:
                    console.print(f"    [muted]Missing from role/focus:[/]")
                    for r in a.missing:
                        console.print(f"      [err]-[/] "
                                       f"[accent]{r.name}[/] "
                                       f"[muted]({r.category})[/]")
                if a.present and only:
                    console.print(f"    [muted]Already referenced:[/]")
                    for r in a.present:
                        console.print(f"      [ok]+[/] "
                                       f"[accent]{r.name}[/] "
                                       f"[muted]({r.category})[/]")
            return True
        if not arg:
            # One-line role summary per profile so the choice is readable.
            _PROFILE_HINTS = {
                "coding":   "software engineering — read, write, run code",
                "pentest":  "bounty / engagement — scope + impact floor, "
                            "exhaustive coverage checklist",
                "recon":    "surface mapping only — no probes, no payloads",
                "research": "security research / variant hunting / patch "
                            "archaeology — depth over speed",
                "audit":    "static source/binary review — sinks on sources, "
                            "no network traffic",
            }
            console.print(f"  Current profile: [accent]{agent.profile.name}[/] "
                           f"[muted](backend [accent]{agent.cfg.backend}[/][muted])[/]")
            for name in PROFILES:
                hint = _PROFILE_HINTS.get(name, "")
                marker = "[ok]●[/]" if name == agent.profile.name else "[muted]·[/]"
                prof = PROFILES[name]
                bend = f"[muted]→ {prof.backend}[/]" if prof.backend else ""
                console.print(f"    {marker} [accent]{name:9s}[/] "
                               f"{bend:20s} [muted]— {hint}[/]")
            console.print(f"  [muted]Switch with [accent]/profile <name>[/] "
                           f"(starts a new session; swaps backend if the "
                           "profile prefers one and it's reachable)[/]")
        elif arg not in PROFILES:
            console.print(f"  [err]Unknown profile. Choose: "
                           f"{', '.join(PROFILES)}[/]")
        else:
            agent.save()
            agent.cfg.profile = arg
            agent.profile = get_profile(arg)
            agent.new_session()  # the system prompt is frozen per session
            console.print(f"  [ok]Switched to[/] [accent]{arg}[/] "
                           f"[muted]profile — new session started.[/]")
            # Profile-preferred backend swap — only probes + swaps
            # when the pref is set, differs from active, AND is
            # reachable. On refusal, print one hint, keep current.
            pref = agent.profile.backend
            if pref and pref != agent.cfg.backend:
                console.print(f"  [muted]Profile prefers backend "
                               f"[accent]{pref}[/] [muted]— probing...[/]")
                if _swap_backend(agent, pref, console, quiet=True):
                    console.print(f"  [ok]Auto-switched backend to "
                                   f"[accent]{pref}[/] [muted]· "
                                   f"{agent.cfg.server_url}[/]")
                else:
                    console.print(f"  [muted]Backend [accent]{pref}[/] "
                                   "[muted]unreachable — staying on [/]"
                                   f"[accent]{agent.cfg.backend}[/][muted]. "
                                   f"Start it, then /backend {pref}.[/]")
    elif cmd == "context":
        c = agent.conv
        console.print(f"  Context ~{c.tokens:,} tokens · soft limit {agent.cfg.soft_limit:,} · "
                      f"hard limit {agent.cfg.hard_limit:,} · {len(c.messages)} messages · "
                      f"{c.compactions} compaction(s) · session {agent.session_id}")
    elif cmd == "compact":
        if len(agent.conv.messages) <= 2:
            console.print("  [muted]Nothing to compact.[/]")
        else:
            agent.compact()
            agent.save()
    elif cmd == "skills":
        import shlex
        try:
            tokens = shlex.split(arg) if arg else []
        except ValueError:
            tokens = []
        verbose = "--verbose" in tokens or "-v" in tokens
        source_filter = ""
        i = 0
        while i < len(tokens):
            if tokens[i] == "--source" and i + 1 < len(tokens):
                source_filter = tokens[i + 1].lower(); i += 2; continue
            i += 1
        skills = agent.skills.all()
        if not skills:
            console.print("  [muted]No skills. Add skills/<name>/SKILL.md "
                           "or ~/.argus/skills/<name>/SKILL.md[/]")
        else:
            # Group by source_root so .agents vs .claude vs bundled is visible.
            from collections import defaultdict
            by_src: dict[str, list] = defaultdict(list)
            for s in skills:
                root = str(s.source_root) if s.source_root else "unknown"
                by_src[root].append(s)
            stats = {str(st.root): st for st in agent.skills.stats()}
            total = len(skills)
            console.print(f"  [muted]{total} skill(s) loaded from "
                           f"{len(by_src)} source(s)[/]")
            # Preserve the configured order rather than alphabetical.
            seen: set[str] = set()
            ordered_srcs = []
            for st in agent.skills.stats():
                k = str(st.root)
                if k in by_src and k not in seen:
                    ordered_srcs.append(k); seen.add(k)
            for src in ordered_srcs + [k for k in by_src if k not in seen]:
                if source_filter and source_filter not in src.lower():
                    continue
                rows = by_src[src]
                st = stats.get(src)
                short = src.replace(str(Path.home()), "~")
                extra = ""
                if st and st.overridden:
                    extra = (f" [muted]· {st.overridden} overridden by "
                              "an earlier-winning dir[/]")
                console.print(f"  [accent]{short}[/] "
                               f"[muted]({len(rows)} skill(s))[/]{extra}")
                for s in rows:
                    desc = s.description if len(s.description) < 100 else s.description[:99] + "…"
                    console.print(f"    [accent]{s.name}[/] "
                                   f"[muted]— {desc}[/]")
            if verbose:
                # Surface disk-level issues: missing SKILL.md files.
                any_missing = False
                for st in agent.skills.stats():
                    if st.exists and st.missing_skill_md:
                        if not any_missing:
                            console.print()
                            any_missing = True
                        short = str(st.root).replace(str(Path.home()), "~")
                        console.print(f"  [err]{short}[/] [muted]— "
                                       f"{len(st.missing_skill_md)} subdir(s) "
                                       f"without SKILL.md:[/]")
                        for name in st.missing_skill_md:
                            console.print(f"    [muted]{name}[/]")
                    if not st.exists:
                        short = str(st.root).replace(str(Path.home()), "~")
                        console.print(f"  [muted]{short} — not present[/]")
    elif cmd == "memory":
        entries = agent.memory.entries()
        for name, desc in entries:
            console.print(f"  [accent]{name}[/] [muted]— {desc}[/]")
        if not entries:
            console.print(f"  [muted]No memories yet ({agent.memory.root})[/]")
    elif cmd == "findings":
        eng = agent.engagement
        if eng.is_empty:
            console.print("  [muted]Nothing tracked yet this session.[/]")
        else:
            console.print(Padding(Text(eng.render_brief(), style="muted"), (0, 0, 0, 2)))
    elif cmd == "report":
        eng = agent.engagement
        if eng.is_empty:
            console.print("  [muted]Nothing to report — no coverage or findings recorded.[/]")
        else:
            path = Path(arg).expanduser() if arg else Path(f"argus-report-{agent.session_id}.md")
            report = eng.render_report(f"Argus report — {agent.title or agent.session_id}")
            try:
                path.write_text(report)
                console.print(f"  [ok]Report written to[/] {path} "
                              f"[muted]({len(eng.findings)} findings, {len(eng.coverage)} coverage items)[/]")
            except OSError as e:
                console.print(f"  [err]Could not write {path}: {e}[/]")
    elif cmd == "reasoning":
        ui.toggle_reasoning()
    else:
        # User slash commands — ~/.argus/commands/<cmd>.md
        from argus import user_commands
        user_cmds = user_commands.discover()
        uc = user_cmds.get(cmd)
        if uc is not None:
            if uc.mode == "bbcli" or (uc.mode == "both" and agent.mode == "bbcli"):
                _run_bbcli(user_commands.render(uc, arg), console)
            else:
                run_turn(agent, user_commands.render(uc, arg), ui, console)
            return True
        console.print(f"  [err]Unknown command /{cmd}.[/] [muted]Try /help · "
                      f"or add ~/.argus/commands/{cmd}.md[/]")
    return True


def run_turn(agent: Agent, text: str, ui: TerminalUI, console: Console) -> bool:
    ui.turn_begin()
    interrupted = False
    # Expand @file / @folder references in the user's text before sending.
    # Non-resolving @tokens are left literal so a product name like
    # `@openapi` isn't mangled. Each resolved path gets a short note.
    try:
        from argus.at_refs import expand as _expand_refs
        new_text, resolved = _expand_refs(text)
        if resolved:
            paths = ", ".join(f"{p}" for p in resolved[:5])
            tail = "" if len(resolved) <= 5 else f" (+{len(resolved) - 5} more)"
            console.print(f"  [muted]Expanded @refs:[/] {paths}{tail}")
            text = new_text
    except Exception:
        pass
    try:
        agent.run_turn(text)
    except KeyboardInterrupt:
        ui.clear_status()
        agent.conv.repair_after_interrupt()
        console.print("  [warn]Interrupted — go ahead, type your next message.[/]")
        interrupted = True
        succeeded = False
    except ServerError as e:
        ui.clear_status()
        agent.conv.repair_after_interrupt()
        console.print(f"  [err]Server error: {e}[/]")
        succeeded = False
    except RuntimeError as e:
        ui.clear_status()
        console.print(f"  [err]{e}[/]")
        succeeded = False
    else:
        succeeded = True
    agent.save()  # cheap JSON write; always do it
    # KV save is multi-GB and slow, so never block the prompt on it. Skip it
    # entirely after an interrupt (the turn is incomplete anyway).
    saving = agent.save_kv_async() if not interrupted else False
    ui.turn_end(agent.conv.tokens, agent.cfg.soft_limit, saving)
    return succeeded


def main() -> None:
    # argv[0] reflects the installed name — sift when invoked as `sift`,
    # argus when invoked via the back-compat alias. The --version string
    # mirrors it so the user sees the name they typed.
    _prog_name = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else "sift"
    if _prog_name not in ("sift", "argus"):
        _prog_name = "sift"
    ap = argparse.ArgumentParser(
        prog=_prog_name,
        description="sift — local coding & pentest agent (llama · lmstudio)")
    ap.add_argument("--version", action="version",
                     version=f"{_prog_name} {__version__}")
    ap.add_argument("-p", "--prompt", help="run one prompt non-interactively, then exit")
    ap.add_argument("-c", "--continue", dest="cont", action="store_true",
                    help="continue the most recent session in this folder")
    ap.add_argument("-r", "--resume", nargs="?", const="", metavar="ID",
                    help="resume a session by id/number, or pick from a list")
    ap.add_argument("--url", help="backend URL (default from config)")
    ap.add_argument("--backend", choices=("llama", "lmstudio"),
                    help="which backend to drive (default from config)")
    ap.add_argument("--mode", choices=("ai", "bbcli"),
                    help="start in ai (LLM-driven) or bbcli (CLI shell) mode")
    ap.add_argument("--auto", metavar="HANDLE",
                    help="headless autopilot: run the default phase pipeline against HANDLE, "
                         "then exit. Combine with --auto-budget, --auto-max-findings, "
                         "--auto-phases, --auto-dry-run.")
    ap.add_argument("--auto-budget", type=int, default=1800,
                    help="autopilot wall-clock budget in seconds (default 1800)")
    ap.add_argument("--auto-max-findings", type=int, default=5,
                    help="autopilot max findings before stop (default 5)")
    ap.add_argument("--auto-phases", default="",
                    help="autopilot comma-separated phase list; default recon,code-audit,chain-build")
    ap.add_argument("--auto-dry-run", action="store_true",
                    help="autopilot plan-only; print phases but do not execute")
    ap.add_argument("--digest", action="store_true",
                    help="print the cross-target digest and exit (headless)")
    ap.add_argument("--digest-limit", type=int, default=10,
                    help="handles in --digest output (default 10)")
    ap.add_argument("--journal-gc", action="store_true",
                    help="prune the shared v2 journal and exit (headless). "
                         "Always preserves medium+ findings and the tail-per-target.")
    ap.add_argument("--journal-gc-before", default="90d",
                    help="drop entries older than this (e.g. '90d'; default 90d)")
    ap.add_argument("--journal-gc-keep", type=int, default=20,
                    help="always retain this many latest entries per target (default 20)")
    ap.add_argument("--journal-gc-dry-run", action="store_true",
                    help="print what would be pruned and exit, do not rewrite the file")
    ap.add_argument("--journal-check", action="store_true",
                    help="scan the journal for malformed rows, schema-version mismatches, "
                         "and impossible timestamps. Exit 0 if clean, 1 if any issues.")
    ap.add_argument("--doctor", action="store_true",
                     help="headless /doctor — environment + backend check, "
                     "then exit. No LLM backend required.")
    ap.add_argument("--mcp", action="store_true",
                    help="run the ten-tool MCP stdio server. Listens on stdin, "
                         "replies on stdout, and exits on EOF.")
    ap.add_argument("--effort", choices=EFFORT_LEVELS, help="reasoning effort")
    ap.add_argument("--profile", choices=list(PROFILES), help="role preset (default from config)")
    ap.add_argument("--config", type=Path, help="config file (default ~/.argus/config.toml)")
    ap.add_argument("--yolo", action="store_true", help="skip all permission prompts")
    args = ap.parse_args()

    cfg = load_config(args.config)
    # --backend has to apply BEFORE --url, otherwise a bare --backend lmstudio
    # (with no explicit --url) keeps the llama default and the health check
    # fails. Do a second URL swap if the CLI flipped the backend.
    if args.backend and args.backend != cfg.backend:
        from argus.config import DEFAULT_URLS
        prior_url, prior_backend = cfg.server_url, cfg.backend
        cfg.backend = args.backend
        if prior_url == DEFAULT_URLS.get(prior_backend):
            cfg.server_url = DEFAULT_URLS[args.backend]
    if args.url:
        cfg.server_url = args.url
    if args.effort:
        cfg.reasoning_effort = args.effort
    if args.profile:
        cfg.profile = args.profile
    if args.mode:
        cfg.mode = args.mode

    console = Console(highlight=False, theme=THEME)

    # Headless digest exits before the backend/LLM is required — the
    # digest is pure journal mining.
    if args.digest:
        _handle_digest(f"--limit {args.digest_limit}", console)
        return

    # Headless journal GC — also pre-backend.
    if args.journal_gc:
        gc_args = f"--before {args.journal_gc_before} --keep {args.journal_gc_keep}"
        if args.journal_gc_dry_run:
            gc_args += " --dry-run"
        _journal_gc(gc_args, console)
        return

    # Headless MCP server — stdio loop, no backend check needed.
    if args.mcp:
        from argus.mcp_server import serve as mcp_serve
        sys.exit(mcp_serve())

    # Headless journal integrity check — exit code reflects clean/dirty.
    if args.journal_check:
        from argus.journal_gc import check as _gc_check
        res = _gc_check()
        console.print(f"  [{'ok' if res.clean else 'err'}]{res.summary()}[/]")
        for issue in res.issues[:30]:
            console.print(f"    [muted]line {issue.line_no}[/] "
                          f"[err]{issue.kind}[/]  [muted]{issue.detail}[/]")
        sys.exit(0 if res.clean else 1)

    def _build_client(backend: str, url: str, api_key: str | None):
        if backend == "lmstudio":
            return LMStudioClient(url, api_key=api_key), (
                f"LM Studio is not reachable at {url} — open the GUI and load a model")
        return LlamaClient(url), (
            f"llama-server is not reachable at {url} — "
            f"start one with `llama-server -m <model>` or switch backends "
            f"(ARGUS_BACKEND=lmstudio)")

    client, unreachable = _build_client(cfg.backend, cfg.server_url, cfg.api_key)
    if not client.health():
        # Auto-fall-through: probe the other backend at its default URL.
        # If reachable, switch over with a clear notice instead of dying
        # on cold-start.
        from argus.config import DEFAULT_URLS as _DEF
        other = "lmstudio" if cfg.backend == "llama" else "llama"
        other_url = _DEF[other]
        probe_client, _ = _build_client(other, other_url, cfg.api_key)
        if probe_client.health():
            console.print(f"[muted]{unreachable}[/]")
            console.print(f"[ok]Auto-switched to [accent]{other}[/] [ok]at "
                          f"[accent]{other_url}[/][/] [muted](reachable)[/]")
            cfg.backend = other
            cfg.server_url = other_url
            client = probe_client
        else:
            console.print(f"[err]{unreachable}[/]")
            console.print("[muted]Neither backend reachable. Options:[/]")
            console.print("  [muted]• llama.cpp:[/] [accent]llama-server -m <model.gguf>[/]")
            console.print("  [muted]• LM Studio:[/] [accent]open GUI, load a model[/]")
            sys.exit(1)
    props = client.props()
    n_ctx = props.get("default_generation_settings", {}).get("n_ctx", 0)
    if n_ctx and cfg.hard_limit > n_ctx:
        cfg.hard_limit = n_ctx - cfg.max_output_tokens
        cfg.soft_limit = min(cfg.soft_limit, cfg.hard_limit)
    # Per-model profile hint at launch time: if the active LM Studio model
    # names itself as a coder/pentest variant, surface the recommendation
    # without touching the profile (profile swap starts a new session; we
    # don't do that automatically for a resumed session).
    if isinstance(client, LMStudioClient):
        try:
            models = client.list_models()
            active = getattr(client, "model", None) or (models[0] if models else "")
            rec = profile_for_model(active) if active else None
            if rec and rec != cfg.profile:
                console.print(f"  [muted]Model[/] [accent]{active}[/] [muted]suggests profile[/] "
                              f"[accent]{rec}[/] [muted]— currently on[/] [accent]{cfg.profile}[/] "
                              f"[muted]([/]/profile {rec}[muted] to switch)[/]")
        except Exception:
            pass

    ui = TerminalUI(console)
    perms = Permissions(cfg.auto_allow, ui.ask_permission, yolo=args.yolo)
    agent = Agent(cfg, client, perms, ui)
    # An explicit effort (CLI flag or ARGUS_EFFORT env) overrides the profile's
    # baseline; a config-file default does not (the profile baseline wins there).
    explicit_effort = args.effort or os.environ.get("ARGUS_EFFORT")
    if explicit_effort:
        agent.effort = explicit_effort

    # Headless /doctor — runs the same diagnostic as the REPL command,
    # then exits. No prompt loop, no session start. /doctor itself
    # tolerates an unreachable backend (surfaces it as a FAIL row).
    if args.doctor:
        _handle_doctor(agent, console)
        return

    sid = None
    if args.cont:
        recent = agent.store.list(os.getcwd())
        sid = recent[0].id if recent else None
        if not sid:
            console.print("  [muted]No previous session in this folder; starting a new one.[/]")
    elif args.resume is not None and args.resume != "":
        sid = agent.store.resolve(args.resume, os.getcwd()) or agent.store.resolve(args.resume)
        if not sid:
            console.print(f"[err]No session matching '{args.resume}'.[/]")
            sys.exit(1)

    if args.prompt:
        if sid:
            agent.resume(sid)
        succeeded = run_turn(agent, args.prompt, ui, console)
        agent.flush_kv()  # finish the background save before the process exits
        console.print(f"  [muted]session {agent.session_id} · continue with: argus -r {agent.session_id}[/]")
        if not succeeded:
            sys.exit(1)
        return

    if args.auto:
        from argus.autopilot import Pilot, DEFAULT_PHASES
        phases = (tuple(x.strip() for x in args.auto_phases.split(",") if x.strip())
                  or DEFAULT_PHASES)
        def _event(msg: str) -> None:
            console.print(f"  [muted][auto][/] {msg}")
        pilot = Pilot(args.auto, phases=phases, budget_s=args.auto_budget,
                      max_findings=args.auto_max_findings, dry_run=args.auto_dry_run,
                      on_event=_event)
        console.print(f"  [ok]Pilot armed:[/] target=[accent]{args.auto}[/] "
                      f"phases=[accent]{','.join(phases)}[/] "
                      f"budget=[accent]{args.auto_budget}s[/] "
                      f"max_findings=[accent]{args.auto_max_findings}[/]"
                      + (" [muted](dry-run)[/]" if args.auto_dry_run else ""))
        pilot.start()
        try:
            pilot.join()
        except KeyboardInterrupt:
            pilot.stop(reason="SIGINT")
            pilot.join(timeout=10)
        # exit code 0 on complete, 1 on preflight / stop
        if pilot.state.reason_stopped and pilot.state.reason_stopped not in (
                None, "complete") and not pilot.state.phases_done:
            sys.exit(1)
        return

    model = props.get("model_path", "").rsplit("/", 1)[-1].removesuffix(".gguf")
    prof = agent.profile.name
    extra = [f"profile: {'[warn]' + prof + ' — authorized engagement[/]' if prof == 'pentest' else prof}",
             f"kv cache: {'[muted]off[/]' if agent.kv_enabled is False else '[ok]auto[/] [muted](needs --slot-save-path)[/]'}"]
    if args.yolo:
        extra.append("mode: [err]yolo — no permission prompts[/]")
    label = sid if sid else ("pick below" if args.resume == "" else f"new ({agent.session_id})")
    ui.banner(model, n_ctx, os.getcwd().replace(str(Path.home()), "~"), label, extra)

    if args.resume == "":
        sid = pick_session(agent, console)
    if sid:
        resume_session(agent, sid, console)

    cfg.home_dir.mkdir(parents=True, exist_ok=True)
    session = PromptSession(history=FileHistory(str(cfg.home_dir / "history")),
                            completer=SlashCompleter(), complete_while_typing=True,
                            key_bindings=key_bindings(ui), multiline=True,
                            bottom_toolbar=toolbar(agent), style=PROMPT_STYLE)
    # Second Ctrl+C in a row at the empty prompt exits. Tracks since the
    # last successful line so rapid double-tap breaks the loop even when
    # a model call isn't in flight.
    consecutive_sigints = 0
    while True:
        try:
            # Prompt prefix shows the current mode so the user never guesses
            # whether a typed line will hit the model or shell out to bbcli.
            prefix = f"\n{agent.mode}❯ "
            line = session.prompt([("class:prompt", prefix)],
                                  prompt_continuation=lambda w, n, s: "  ").strip()
            consecutive_sigints = 0
        except KeyboardInterrupt:
            consecutive_sigints += 1
            if consecutive_sigints >= 2:
                console.print("  [muted]Double Ctrl-C — exiting. "
                              "(Next time: Ctrl-D, or type [accent]exit[/][muted].)[/]")
                break
            console.print("  [muted]Ctrl-C again to exit, or type [accent]exit[/][muted] / Ctrl-D.[/]")
            continue
        except EOFError:
            break
        if not line:
            continue
        # Bare exit / quit / q — same as /quit. Users expect this from every
        # REPL and typing it into a hung ai-mode prompt is a legit
        # "please exit" signal. Only applies when the line is EXACTLY one
        # of those words so it doesn't swallow "quit the hunt and start over".
        if line.lower() in ("exit", "quit", "q", ":q"):
            break
        if line.startswith("/"):
            try:
                if not handle_command(line, agent, ui, console):
                    break
            except (KeyboardInterrupt, ServerError, RuntimeError) as e:
                ui.clear_status()
                _print_friendly_error(e, agent, console)
            continue
        # Non-slash dispatch depends on mode.
        if agent.mode == "bbcli":
            _run_bbcli(line, console)
        else:
            try:
                run_turn(agent, line, ui, console)
            except (ServerError, RuntimeError) as e:
                ui.clear_status()
                _print_friendly_error(e, agent, console)
    # Stop any in-flight autonomous driver (pilot or campaign) before saving
    # — otherwise daemon threads keep writing to the journal after the user
    # thinks they quit.
    campaign = getattr(agent, "campaign", None)
    if campaign and campaign.is_running():
        campaign.stop(reason="session-exit")
        campaign.join(timeout=10)
    pilot = getattr(agent, "pilot", None)
    if pilot and pilot.is_running():
        pilot.stop(reason="session-exit")
        pilot.join(timeout=5)
    agent.save()
    # Finish writing the KV cache before we exit (a daemon thread would be killed
    # mid-write, leaving a corrupt file), but show that we're waiting.
    if agent.save_kv_async() or (agent._kv_thread and agent._kv_thread.is_alive()):
        try:
            with console.status("  [muted]saving session cache…[/]", spinner="dots"):
                agent.flush_kv()
        except KeyboardInterrupt:
            pass
    if len(agent.conv.messages) > 1:
        console.print(f"  [muted]Saved. Resume with[/] [accent]argus -c[/] [muted]or[/] "
                      f"[accent]argus -r {agent.session_id}[/]")


if __name__ == "__main__":
    main()
