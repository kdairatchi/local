# sift 🜛

**A local coding & pentest agent — journal-aware, bbcli-integrated, three backends, nine MCP tools.**

```
  ╱╲    S I F T  · hunt the surface that already paid
 ╱  ╲   a local pentest agent — forked from Faiyaz Ahmad's Argus
╱____╲  github.com/kdairatchi/local
```

> Forked from [Faiyaz Ahmad's Argus](https://youtube.com/c/BePracticalTech) — the hundred-eyed
> watchman. **sift** takes that chassis and turns it into a bug-bounty hunter's daily driver:
> tight bbcli integration, shared v2 journal, nine MCP tools, three LLM backends, a smart
> engine router, and the full hunt loop from scope → recon → capture → retest → report wired
> through one REPL. Everything still runs locally.

---

## What's new in sift vs Argus

| Argus (upstream) | sift (this fork) |
|---|---|
| llama.cpp only | **llama · lmstudio** (auto-detect, auto-swap URL) |
| Coding agent | **Coding + pentest** (switchable profile, workflow-aware) |
| No workspace integration | **bbcli-mode** · shared v2 journal · scope snapshots · pilot campaigns |
| Pure REPL | REPL **plus** 9 MCP stdio tools (Claude Code / Desktop can drive it) |
| No evidence surface | **Evidence buckets** + HAR replay + journal mirror |
| — | **Smart engine router** picks phase+runtime from retro state |
| — | **/dashboard, /capture, /import, /target, /smart** |
| — | **vulnx, searchsploit, searxng** callable by the model |
| — | **Starter packs** (hooks, workflows, user slash commands) |
| — | **AGENTS.md autoload** with `@file` refs |

**179 tests pass.** 25 commits of additions on top of the upstream baseline.

## Install

```bash
git clone https://github.com/kdairatchi/local ~/local
cd ~/local
uv tool install . --force
```

That installs **four binaries** to `~/.local/bin`:
- `sift` — main REPL + CLI
- `sift-journal` — read-only journal mining (digest, pick, retro, check, gc, mcp, capture)
- `argus`, `argus-journal` — back-compat aliases (same code)

Now `sift` is callable from anywhere — from `~/reaStudio`, from `~/claude-bug-bounty`, from a
systemd unit, from CI.

```bash
cd ~/reaStudio      # or any other directory
sift                # launches the REPL
sift --help
sift --mcp          # stdio MCP server for Claude Code
```

## Backends

Pick one. `sift` auto-detects the reachable one and swaps the server URL to match.

| Backend | Default URL | Install |
|---|---|---|
| llama.cpp | `http://localhost:8010` | [github.com/ggerganov/llama.cpp](https://github.com/ggerganov/llama.cpp) |
| LM Studio | `http://localhost:1234` | [lmstudio.ai](https://lmstudio.ai) (OpenAI-compat endpoint) |

```bash
ARGUS_BACKEND=lmstudio sift
```

Run `/doctor` inside the REPL to see which backends are reachable right now.

## The hunt loop

Three paths are supported. Mix and match.

### 1. Scaffold a new target → capture → report

```
sift
> /target add mapbox.com --program mapbox --platform hackerone
> /scope snapshot mapbox.com         # lock a baseline for diff later
> /smart mapbox.com                  # router picks phase + runtime
> /smart mapbox.com --run            # dispatch the picked bbcli brain hunt
> # … hunt, find something …
> /capture mapbox.com --title "SSTI via /render" --sev H --vc ssti --har request.har
> /auto report mapbox.com            # markdown dossier, picks up the bucket
```

### 2. Drop a HAR straight in

```
> /import ~/caido-exports/mapbox-render.har
  Imported f3a2c1 (medium · —)
  Handle: mapbox.com  Title: POST /render
  Bucket: ~/.argus/evidence/mapbox.com/f3a2c1
  Entries in HAR: 1 (/retest mapbox.com f3a2c1 to replay)
> /retest mapbox.com f3a2c1          # replays every HAR entry, verdicts: fixed/still-live/changed
```

### 3. Dashboard-driven triage

```
> /dashboard
  ────────── sift dashboard ──────────
  handles=14  wins=7  attempts=203  evidence=18  last_activity=3h ago

  handle            wins  att   sev-mix     evid  snaps  score  last  try-next
  mapbox.com          3   48    H2 M1        4      2    8.3    3h    ssrf, idor
  patchstack          2   67    H1 M1        5      1    7.1    6h    xss, cmd-inj
  epicgames.com       1   12    M1           2      3    4.2    1d    auth-boundary
  …
  top techniques: brain:claude ×52 · rscan ×44 · bbcli-dedup ×19
```

## Slash commands — 99 and counting

Grouped in `/help`. The highlights:

**Hunt cycle**
- `/target add|list|show` — scaffold `~/claude-bug-bounty/targets/<handle>/`
- `/smart <handle> [--run]` — router picks phase + runtime from retro state
- `/cvss <vector>` — pure-Python CVSS 3.1 Base
- `/scope diff <handle>` — live vs. last snapshot
- `/intel <target> [class]` — bbcli intel + SearXNG CVE follow-up
- `/dedup <handle>` · `/chain <handle> <finding-id>` · `/replay <req-id>`
- `/retest <handle> <finding-id>` — HAR replay against the live target
- `/capture <handle> --title "…" [--sev H] [--vc ssti] [--har x.har] [--notes "…"]`
- `/import <har-path>` — bucket from a single HAR

**Dashboards & views**
- `/dashboard` — one screen across every handle
- `/search <q>` · `/search --cve <q>` · `/search --disclosed <handle>`

**Workspace**
- `/journal check` · `/retro <handle>` · `/campaign <handles…>`
- `/auto report <handle>` · `/export` · `/share`
- `/lab list` · `/lab run <name>` · `/lab stop <name>`
- `/workflow install|list|<path>` — reproducible pipelines
- `/hooks install` · `/commands install`

**Reflection**
- `/plan on|off` — stub tool calls; pilot flips to `--dry-run`
- `/cost` — session meter with backend probe table
- `/review` — adversarial self-review of the last assistant turn
- `/doctor` — health sheet with starter-pack presence

## MCP tools (9) — Claude Code / Desktop bridge

```jsonc
// ~/.config/Claude/claude_desktop_config.json
{
  "mcpServers": {
    "sift": { "command": "sift", "args": ["--mcp"] }
  }
}
```

The server exposes:

| Tool | Access | Purpose |
|---|---|---|
| `argus_digest` | read | Compact hunt-landscape block |
| `argus_pick` | read | Target picker's top N handles |
| `argus_retro` | read | 30-day retro JSON for one handle |
| `argus_journal_check` | read | Integrity scan |
| `argus_evidence_list` | read | Buckets for one or all handles |
| `argus_scope_diff` | read | Live scope vs. last snapshot |
| `argus_lab_list` | read | Discovered labs |
| `argus_workflow_list` | read | Installed `.wf` files |
| **`argus_capture`** | **write** | Create bucket + mirror journal row |

Tool names stay `argus_*` for back-compat with existing Claude Code configs.

## AI-callable tools (21)

`sift`'s REPL agent can call these directly:

```
Workspace      bbcli · rscan · searxng · vulnx · searchsploit · bbcli_last_output
Browser        ego_browser   — Chromium automation via the ego lite harness
Hunt cycle     cvss_calc
Files          read_file · write_file · edit_file · list_dir · glob · grep
Session        finding · coverage · track · load_skill · remember
Shell          bash · read_output
```

Including **vulnx** (ProjectDiscovery vuln intel), **searchsploit** (offline ExploitDB),
and **ego_browser** — the AI writes a JS snippet, ego lite runs it on the live page in one
pass: `await page.fill('#q', payload); await page.click('submit'); await page.info()`.
A CVE lookup → PoC → live confirmation in three tool calls.

## bbcli integration

If `bbcli` is on PATH, `sift` finds it automatically. The bbcli workspace keeps per-target
dirs at `~/claude-bug-bounty/targets/<handle>/`; `/target add` scaffolds them. The shared v2
journal at `~/.claude-bug-bounty/hunt_journal.jsonl` is written by:

- `/capture`, `/evidence` → `action: finding, source: argus-evidence`
- `/auto` pilot phases → `action: phase, technique: <phase>`
- `/workflow` steps → `action: workflow, technique: workflow:<kind>`
- `bbcli brain hunt` itself (not via sift)

## AGENTS.md

Drop one at your project root, `~/.argus/AGENTS.md`, or anywhere upward in the cwd walk. `@`
references inside are inlined relative to the file's own directory.

```markdown
# AGENTS.md

Always consult @scope.md before testing endpoints.
When unsure which class to try next, run /retro <handle>.
```

## Install from source

```bash
# Dev install
git clone https://github.com/kdairatchi/local ~/local
cd ~/local
uv sync
uv run pytest tests/      # 179 pass

# Global install (what you want 99% of the time)
uv tool install . --force
```

## Attribution

sift is a fork of **Argus** by Faiyaz Ahmad
([youtube.com/c/BePracticalTech](https://youtube.com/c/BePracticalTech)). The upstream project
built the harness (local llama.cpp, context budget, tool registry, REPL, kv-cache awareness).
This fork adds the bug-bounty workflow surface. The Python package name stays `argus`
internally — importing continues to work without changes.

## License

Same as upstream Argus. See `LICENSE`.

## Tests

```sh
uv run pytest
```
