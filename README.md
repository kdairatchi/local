# sift 🜛

**A local coding & pentest agent — journal-aware, bbcli-integrated, two backends, ten MCP tools.**

```
  ╱╲    S I F T  · hunt the surface that already paid
 ╱  ╲   a local pentest agent — forked from Faiyaz Ahmad's Argus
╱____╲  github.com/kdairatchi/local
```

> Forked from [Faiyaz Ahmad's Argus](https://youtube.com/c/BePracticalTech) — the hundred-eyed
> watchman. **sift** takes that chassis and turns it into a bug-bounty hunter's daily driver:
> tight bbcli integration, shared v2 journal, ten MCP tools, two LLM backends, a smart
> engine router, and the full hunt loop from scope → recon → capture → retest → report wired
> through one REPL. Everything still runs locally.

---

## What's new in sift vs Argus

| Argus (upstream) | sift (this fork) |
|---|---|
| llama.cpp only | **llama · lmstudio** (auto-detect, auto-swap URL) |
| Coding agent | **Coding + pentest** (switchable profile, workflow-aware) |
| No workspace integration | **bbcli-mode** · shared v2 journal · scope snapshots · pilot campaigns |
| Pure REPL | REPL **plus** 10 MCP stdio tools (Claude Code / Desktop can drive it) |
| No evidence surface | **Evidence buckets** + HAR replay + journal mirror |
| — | **Smart engine router** picks phase+runtime from retro state |
| — | **/dashboard, /capture, /import, /target, /smart** |
| — | **vulnx, searchsploit, searxng** callable by the model |
| — | **Starter packs** (hooks, workflows, user slash commands) |
| — | **AGENTS.md autoload** with `@file` refs |

The regression suite runs with `uv run pytest`.

## Install

```bash
git clone https://github.com/kdairatchi/local ~/local
cd ~/local
uv tool install . --force
```

That installs **four binaries** to `~/.local/bin`:
- `sift` — main REPL + CLI
- `sift-journal` — journal/evidence utility (most commands read-only; `gc` and `capture` write)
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

## Slash commands

Grouped in `/help`. The highlights:

**Hunt cycle**
- `/target add|list|show` — scaffold `~/claude-bug-bounty/targets/<handle>/`
- `/csv <path>` — import a scope CSV (HackerOne `scopes_for_<h>_at_*.csv`, Bugcrowd, Intigriti); auto-detects handle from filename, merges into SCOPE.md preserving human sections, writes `scope/scope.json`
- `/recon <handle> [--dupcheck]` — summarize a target's `recon/` folder; classifier hits sort to the top. `--dupcheck` cross-references priority-0 gf-* classes against bbcli's reports DB so you don't waste time on a vuln class that already has a public report on this program
- `/recon snapshot <handle>` — freeze current recon state to `~/.argus/recon-snapshots/<handle>/<epoch>/`
- `/recon diff <handle>` — show added / removed lines in priority-0 + 1 files since the last snapshot (raw crawl dumps like `all.txt` are excluded — too noisy); order-insensitive so a re-sort between crawls doesn't show as change
- `/recon pivot <handle>` — ranked "hunt these next" queue: vuln classes with live recon signal AND no prior public report on this program; sorted by hit count desc
- `/chain plan <handle> --from <vuln_class>` — chain planner. Gathers prior journal findings, prior public reports, recon pivot candidates, and any live `/oob` URLs, then hands a structured prompt to the model. Every hop must cite a specific input. Not a generic ladder.
- `/oob start [--count N]` · `/oob status` · `/oob hits [sid]` · `/oob stop <sid>` — wraps `interactsh-client`. Each session gets a payload URL stored at `~/.argus/oob/<sid>/`. Chain plan pulls live URLs automatically.
- `/fzf target | prompt | phase` — pipe the matching list through fzf for interactive narrowing; runs the deep view on your selection
- `/rce classify <handle> [--probes]` — label each `gf-rce.txt` URL by sub-class (`cgi-cmd-inj`, `server-eval`, `command-injection`, `deserialization`, `template-inject`, `ssrf-adjacent`, `unknown`). `--probes` substitutes a live `/oob` payload into each rendered probe string
- `/rce probe <url>` — classify one URL + render a specific probe (not a generic payload)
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

**Phases — catalogued hunt steps**

23 phases across 4 categories that `bbcli brain hunt --phase`, autopilot, and `/smart` all speak:
- **recon** (5): `scope-diff` · `recon` · `js-mining` · `subdomain-enum` · `secret-mining` — no probing, just inventory
- **audit** (2): `code-audit` · `source-audit` — static analysis
- **exploit** (12): `http-fuzz` · `xss` · `rce` · `ssrf` · `sqli` · `idor` (auth-needed, last-resort) · `auth-bypass` · `lfi` · `cve-match` · `subdomain-takeover` · `cors-misconfig` · `cloud-bucket`
- **finalize** (4): `chain-build` · `retest` · `dedupe-check` · `report-draft`

**Profiles — 5 role presets** (`/profile`, `--profile`)
- `coding` — software engineering: read, write, run code (default)
- `pentest` — bounty / engagement: scope + impact floor, exhaustive coverage checklist (effort: medium)
- `recon` — surface mapping only, no probes, no payloads (effort: low)
- `research` — security research / variant hunting / patch archaeology, depth over speed (effort: high)
- `audit` — static source/binary review, sinks on sources, no network traffic (effort: high)

Each sets the agent's role in the frozen system prompt. The pentest-only coverage-nudge gate stays scoped to pentest; the other four profiles don't get nagged for incomplete checklists. Switch with `/profile <name>` (starts a new session — system prompt is frozen per session).

**Tool inventory** — two parallel catalogs
- `/tools` — `~/tools/` (external OSS CLIs) grouped by hunt phase. Zero unmapped on the maintainer's machine (89/89). Static mapping in `argus/tool_audit.py`; extend when `~/tools` grows.
- `/tools --bbcli` — `~/claude-bug-bounty/tools/` (first-party helpers) grouped by function tag: `platform-h1`, `programs-db`, `scope-mgmt`, `target-picking`, `reports`, `intel`, `scanners`, `arsenal`, `fuzz`, `sandbox`, `bench`, `jsattack`, `wrappers`. Each H1-specific tool (`h1_idor_scanner.py`, `h1_oauth_tester.py`, `h1_race.py`, `hackerone_api.py`, …) lives under `platform-h1`; `new_target.sh` under `target-setup`. Mapping in `argus/bbcli_tools_audit.py`.

- `/phases` — full categorized listing
- `/phases <name>` — deep view (summary, vuln classes, related commands, auth signal)
- `/phases --category exploit` — one category only

**Prompts — named attack-methodology templates**
- `/prompts` — list what's saved; stored at `~/.argus/prompts/<name>.md`
- `/prompts save <name> --last` — save the last user message
- `/prompts save <name> <text>` — save explicit text
- `/prompts show <name>` — print body
- `/prompts use <name> --var key=value` — inject as next turn (with `{{var}}` substitution)
- `/prompts install` — starter pack: `recon-triage`, `impact-escalation`, `pivot-from-prior`, `scope-verify`, `cvss-justify`, `js-mining`, `retest-plan`

## MCP tools (10) — Claude Code / Desktop bridge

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
| **`argus_evidence_delete`** | **write** | Add a recoverable tombstone to an evidence bucket |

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
uv run pytest tests/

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

This repository does not currently include a license file. Do not assume reuse rights until
the upstream terms are verified and an applicable license is added.

## Tests

```sh
uv run pytest
```
