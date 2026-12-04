---
name: argus-journal-mining
description: Argus's journal-mining surface — cross-target digest, non-biased target picker, 30-day per-target retro, integrity check, garbage collection. Reach for these when deciding what to hunt next, when a session wants context on past work against a target, or when the shared v2 journal needs maintenance. Exposed three ways — in-REPL slash commands, direct tool calls (bbcli, rscan, bbcli_last_output), and a ten-tool stdio MCP server (`argus --mcp`).
---

# argus-journal-mining

Every hunt argus runs appends to the shared v2 journal at
`~/.claude-bug-bounty/hunt_journal.jsonl`. The entries stack up into a
decent picture of which targets paid, which classes are dead, and which
phases crashed. This skill's job is to **read** that picture — never to
write to the journal.

## When to use

- "What should I hunt today?"  → `/digest` or `argus_digest`
- "Where should the campaign go?"  → `/pick` or `argus_pick`
- "What's my history on this handle?"  → `/auto retro <h>` or `argus_retro`
- "Is the journal healthy?"  → `/journal check` or `argus_journal_check`
- "The journal is getting big."  → `/journal gc`
- "Did that hunt I just ran in bbcli-mode find anything?"  → `bbcli_last_output`
- "Can Claude Code see this stuff?"  → run `argus --mcp` and wire the
  four tools into Claude Code's `mcp.json`.

## Three surfaces, same data

### 1. In-REPL (ai mode or bbcli mode)

```
/digest            [--limit N]
/pick              [--limit N]
/auto retro        <handle>
/auto report       <handle> [--out path]
/campaign report   [--out path]
/journal check
/journal gc        [--before 90d] [--keep 20] [--dry-run]
/workflow          <path> [--continue-on-error]
/mcp status
```

### 2. Direct ai-tool calls

| Tool | What it does |
|---|---|
| `bbcli(subcommand, args, timeout)` | Full workspace surface — scope, brain hunt, dedup, etc. |
| `rscan(args, timeout_s)` | Direct recon scanner. Faster than spinning the brain engine for a quick probe. |
| `bbcli_last_output(n)` | Read what the human just ran in bbcli-mode this session. |

### 3. MCP stdio server — `argus --mcp`

Ten tools for Claude Code / Claude Desktop. Eight are read-only; capture and
evidence deletion mutate local evidence state:

```json
{
  "argus-journal": {
    "command": "argus",
    "args": ["--mcp"]
  }
}
```

| Tool | Returns |
|---|---|
| `argus_digest(limit=5)` | Compact hunt-landscape block |
| `argus_pick(limit=10)` | Picker top-N with scores |
| `argus_retro(handle)` | 30-day retro JSON |
| `argus_journal_check()` | Integrity scan JSON |
| `argus_evidence_list(handle?)` | Evidence buckets for one or all handles |
| `argus_scope_diff(handle)` | Live scope compared with its last snapshot |
| `argus_lab_list()` | Discovered local labs |
| `argus_workflow_list()` | Installed workflow files |
| `argus_capture(handle, title, ...)` | Create a bucket and mirror its journal row (write) |
| `argus_evidence_delete(handle, finding_id, reason?)` | Add a recoverable tombstone (write) |

## Standalone CLI — `argus-journal`

Installed alongside `argus` by the same wheel. Lighter: no REPL, no LLM
imports. Suitable for cron and CI.

```
argus-journal digest   [--limit N]
argus-journal pick     [--limit N] [--json]
argus-journal retro    <handle>
argus-journal check    [--limit N]
argus-journal gc       [--before 90d] [--keep N] [--dry-run]
argus-journal mcp
```

Exit codes:
- `check` → 0 clean, 1 dirty (same contract as `argus --journal-check`)
- `gc` → 0 success, 2 on write failure

## Judgment calls

- **The digest is deliberately dumb** — it's journal evidence, not opinion.
  If it says "`xss` is dead on this target," that's because 3+ probes
  came back informational-or-worse. Treat it as a hint, not a veto.
- **Dead-class flagging has a 30-day window**. A class that went cold six
  months ago but had a win in the last 30d is NOT flagged dead.
- **The picker falls back to `bbcli target recommend --json`** on a cold
  journal. That's a feature; the picker still works on day 1.
- **The retro is non-authoritative** — argus appends it to generated
  reports in a `## Hunt methodology` section explicitly marked
  "non-authoritative" so a triager knows the finding body above is
  the primary payload.

## The TZ gotcha, documented

All timestamps in the v2 journal are ISO UTC (`Z` suffix). Argus's
journal readers use `calendar.timegm(time.strptime(...))` — NOT
`time.mktime`, which treats struct_time as local and silently skews
ages by the local offset. This matters because every age-based cut
(dead-class lookback, picker freshness, retro 30-day window,
override-feedback attribution, journal GC) compares a parsed ts to
`time.time()`. If a new journal reader is written, use
`calendar.timegm` or import the existing `_parse_ts` helper from
`argus.autopilot` / `argus.retro` — there's a test for this at
`tests/test_autopilot.py::test_dead_end_classes_respects_30d_window`.
