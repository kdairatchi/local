---
name: argus-session-tools
description: Argus's session-shaped quality-of-life layer — hooks, /doctor, user slash commands, /revert undo journal, /export + /share dossiers, and the PoC evidence bucket. Reach for these when the question is about reproducibility, recovery, extension, or triager-ready proof. The scope deliberately excludes journal-mining (that is argus-journal-mining) and the autopilot (that is bbcli-bridge for the integration side).
---

# argus-session-tools

Six session-shaped additions that round out argus for real hunt sessions
and triager-facing deliverables. Every one is dormant until the operator
opts in — a missing config file means the feature is off, never that
argus is broken.

## When to use

| Need | Command | Behind the scenes |
|---|---|---|
| "Always scope-check before `bbcli brain hunt`" | Edit `~/.argus/hooks.toml` | HookManager fires pre/post tool-use + lifecycle events |
| "Is everything wired up right?" | `/doctor` | 10-row green/red/warn sheet across every surface |
| "Add my own slash command" | Drop `~/.argus/commands/<n>.md` | user_commands.discover + render |
| "Undo that last write" | `/revert` | UndoJournal captures pre-state around every write_file/edit_file |
| "Hand this session to a triager" | `/export` or `/share` | Markdown dossier with the journal slice, tool calls folded |
| "Attach proof to this finding" | `/evidence capture …` | File bucket at `~/.argus/evidence/<handle>/<id>/` |

## Hooks — `~/.argus/hooks.toml`

Five events: `pre_tool_use`, `post_tool_use`, `session_start`,
`pilot_start`, `pilot_end`. Match on tool name (tool events) or target
(pilot events). `on_nonzero = "block"` refuses a tool when a pre-hook
exits non-zero; `"warn"` logs but proceeds.

```toml
[[pre_tool_use]]
match = "bbcli"
command = "bbcli scope check {arg0}"
on_nonzero = "block"

[[session_start]]
command = "argus-journal check"

[[pilot_end]]
command = "cat ~/.argus/retros/{target}.json | slack-cli post"
```

Variables: `{tool}`, `{target}`, `{arg0..argN}`, `{args_json}`,
`{exit_code}`, `{budget_s}`, `{findings}`, `{duration_s}`,
`{reason_stopped}`, `{session_id}`, `{mode}`, `{profile}`.

## /doctor — environment diagnostic

Rolls up every argus surface into one green/red/warn sheet: backend,
bbcli, rscan, journal integrity, CronLord endpoint, MCP spawn, hooks,
user commands, workflows, skills. Non-destructive. Use `/health` for
the one-liner view.

## User slash commands — `~/.argus/commands/*.md`

```markdown
---
name: cvss
description: CVSS 3.1 Base score calculator
mode: ai
---

Score the vector `$ARGS` and return the base metric + triager-acceptability.
```

Expansion: `$ARGS` → whole arg string, `$1..$9` → positional tokens.
Built-in commands always win. `/commands install` drops a 3-command
starter pack (cvss, chain, intel) without overwriting user edits.

## /revert — undo last file mutation

Captures pre-state before every `write_file` / `edit_file` to
`~/.argus/undo/<session>/NNNN.bak`. `/revert` restores the top of the
stack and prints what's left. Session-scoped; backups cleared on
`new_session()`.

## /export and /share — triager dossiers

Both write a markdown dossier with session metadata, chronological
messages, tool calls folded into JSON blocks, tool outputs collapsed,
the journal slice bracketing the session, and the system prompt only
with `--with-system-prompt`.

`/share` writes into `~/.argus/share/` and copies a `file://` URL to
the clipboard via `xclip` / `pbcopy` / `wl-copy` when available.

## /evidence — PoC bucket

Layout: `~/.argus/evidence/<handle>/<finding-id>/`
```
meta.json       — severity, vuln_class, title, ts
request.har     — raw HTTP capture
response.html   — rendered body
screenshot.png  — browser capture
curl.sh         — reproducer
notes.md        — operator narrative
```

```
/evidence capture mapbox --name screenshot.png --from last-bbcli \
                         --severity high --vuln-class ssti \
                         --title "Jinja2 SSTI via /api/v1/preview"
/evidence list mapbox
```

**Auto-attach to /auto report** — every bucket for a handle is emitted
as a Markdown `## Evidence` table at the end of the generated report,
with file paths a triager can click.

## Design note

- No hooks.toml → no hooks fire.
- No commands/ → no user commands exist.
- No evidence/<handle>/ → no evidence section on a report.
- No .argus/ at all → everything still works; features just don't light up.

Baseline experience is "open argus, start hunting"; power features are
ten minutes of config away for anyone who wants them.
