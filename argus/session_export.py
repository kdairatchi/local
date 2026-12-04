"""Session export + share — turn the current argus conversation into a
self-contained markdown dossier.

A dossier includes:
  - the session metadata (id, created, mode, backend, profile)
  - every user / assistant / tool message, in chronological order
  - the system prompt (the first time only, collapsed by default)
  - the journal slice that overlaps the session's time window
  - a trailing retro section if the session had a /auto run against
    an identifiable target

Export writes to a file; share writes to a file inside the
~/.argus/share/ directory and prints a file:// URL. If `xclip` /
`pbcopy` is on PATH, the URL is copied to the clipboard too.

No cloud dependency on purpose — "share" means "make it one-click
openable", not "publish to the internet".
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


SHARE_DIR = Path.home() / ".argus" / "share"


@dataclass
class ExportResult:
    path: Path
    size_bytes: int
    messages: int
    clipboard_updated: bool = False


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def _render_messages(messages: list[dict]) -> list[str]:
    """Render chat messages as a readable markdown block. Tool-result
    messages are collapsed by default — a triager rarely needs the full
    search output, but the shape is preserved."""
    lines: list[str] = []
    for m in messages:
        role = m.get("role", "?")
        content = m.get("content", "") or ""
        if role == "system":
            continue  # handled separately so it doesn't repeat per message
        if role == "user":
            lines.append(f"### User\n\n{content}\n")
        elif role == "assistant":
            if content.strip():
                lines.append(f"### Assistant\n\n{content}\n")
            tcs = m.get("tool_calls") or []
            for tc in tcs:
                fn = tc.get("function", {})
                name = fn.get("name", "?")
                args_raw = fn.get("arguments", "")
                try:
                    args = json.dumps(json.loads(args_raw), indent=2)
                except (json.JSONDecodeError, TypeError):
                    args = args_raw
                lines.append(f"**→ tool call: `{name}`**\n\n```json\n{args}\n```\n")
        elif role == "tool":
            # Collapse long tool outputs — a triager usually wants the shape,
            # not every grep line.
            trimmed = content if len(content) <= 1200 else content[:1200] + "\n…[truncated]"
            lines.append(f"<details><summary>tool result</summary>\n\n```\n{trimmed}\n```\n\n</details>\n")
    return lines


def _journal_slice(since_ts: float, until_ts: float,
                   journal_path: Path) -> list[dict]:
    """Return every journal entry whose ts falls within [since, until]."""
    import calendar as _cal
    if not journal_path.exists():
        return []
    out: list[dict] = []
    for raw in journal_path.read_text().splitlines():
        try:
            e = json.loads(raw)
        except json.JSONDecodeError:
            continue
        ts_raw = e.get("ts", "")
        try:
            ts = _cal.timegm(time.strptime(str(ts_raw), "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            continue
        if since_ts <= ts <= until_ts:
            out.append(e)
    return out


def build(session_id: str, title: str, created_ts: float, mode: str,
          backend: str, profile: str, system_prompt: str,
          messages: list[dict],
          journal_path: Path | None = None,
          include_system_prompt: bool = False) -> str:
    """Build the full markdown body. Pure — no file writes here."""
    body: list[str] = []
    body.append(f"# Session dossier — `{title or session_id}`")
    body.append("")
    body.append(f"- **Session id:** `{session_id}`")
    body.append(f"- **Created:** {_fmt_ts(created_ts)}")
    body.append(f"- **Mode / backend / profile:** `{mode}` · `{backend}` · `{profile}`")
    body.append(f"- **Messages:** {sum(1 for m in messages if m.get('role') != 'system')}")
    body.append("")

    # Journal slice bracketing the session.
    if journal_path is None:
        from argus.autopilot import SHARED_JOURNAL as _j
        journal_path = _j
    entries = _journal_slice(created_ts, time.time(), journal_path)
    handles_this_session: set[str] = set()
    if entries:
        body.append(f"## Journal slice during this session ({len(entries)} entries)")
        body.append("")
        body.append("| ts | target | action | technique | severity / vuln_class |")
        body.append("|---|---|---|---|---|")
        for e in entries[:50]:
            sev = e.get("severity", "")
            vc = e.get("vuln_class", "")
            sev_vc = f"{sev}/{vc}" if sev or vc else ""
            tgt = e.get("target", "")
            if tgt:
                handles_this_session.add(tgt)
            body.append(f"| {e.get('ts', '')} | {tgt} | "
                        f"{e.get('action', '')} | {e.get('technique', '')} | "
                        f"{sev_vc} |")
        if len(entries) > 50:
            body.append(f"\n_({len(entries) - 50} more entries omitted.)_")
        body.append("")

    # Evidence buckets: handles touched by the journal slice. Lists each
    # bucket's files + path so a reader can grab the HARs, screenshots,
    # PoCs in a follow-up.
    if handles_this_session:
        try:
            from argus import evidence
            evid_rows: list[tuple[str, dict]] = []
            for h in sorted(handles_this_session):
                for b in evidence.list_for_handle(h):
                    evid_rows.append((h, b))
            if evid_rows:
                body.append(f"## Evidence buckets ({len(evid_rows)})")
                body.append("")
                body.append("| handle | finding | severity | vuln_class | "
                            "title | bucket · files |")
                body.append("|---|---|---|---|---|---|")
                for h, b in evid_rows[:30]:
                    files = ", ".join(f"`{n}`" for n in b.get("_files", [])[:6])
                    body.append(f"| {h} | `{b.get('finding_id', '')}` | "
                                f"{b.get('severity', '')} | {b.get('vuln_class', '')} | "
                                f"{b.get('title', '')} | `{b.get('_bucket', '')}` — {files} |")
                body.append("")
        except Exception:
            pass

    body.append("## Conversation")
    body.append("")
    body.extend(_render_messages(messages))

    if include_system_prompt:
        body.append("\n<details><summary>System prompt</summary>\n")
        body.append("```")
        body.append(system_prompt)
        body.append("```")
        body.append("</details>")

    body.append("")
    body.append("---")
    body.append(f"<sub>Exported by argus at {_fmt_ts(time.time())}.</sub>")
    return "\n".join(body)


def _update_clipboard(text: str) -> bool:
    """Try xclip (Linux), pbcopy (macOS), wl-copy (Wayland). Return True
    if one worked."""
    for cmd in (["xclip", "-selection", "clipboard"],
                ["pbcopy"],
                ["wl-copy"]):
        if not shutil.which(cmd[0]):
            continue
        try:
            subprocess.run(cmd, input=text, text=True, check=True,
                            capture_output=True, timeout=3)
            return True
        except (subprocess.SubprocessError, OSError):
            continue
    return False


def export_to(agent, out_path: Path, include_system_prompt: bool = False) -> ExportResult:
    """Write the dossier to `out_path`. Returns ExportResult."""
    messages = list(agent.conv.messages)
    body = build(
        session_id=agent.session_id,
        title=agent.title,
        created_ts=agent.created,
        mode=agent.mode,
        backend=agent.cfg.backend,
        profile=agent.profile.name,
        system_prompt=agent.conv.system_prompt,
        messages=messages,
        include_system_prompt=include_system_prompt,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(body)
    return ExportResult(path=out_path, size_bytes=len(body.encode("utf-8")),
                         messages=len([m for m in messages if m.get("role") != "system"]))


def share(agent, include_system_prompt: bool = False) -> ExportResult:
    """Write to the share directory with a stable naming convention.
    Attempts to copy the file:// URL to the clipboard."""
    SHARE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(agent.created))
    out = SHARE_DIR / f"argus-{stamp}-{agent.session_id[:8]}.md"
    res = export_to(agent, out, include_system_prompt=include_system_prompt)
    url = f"file://{out}"
    res.clipboard_updated = _update_clipboard(url)
    return res
