---
name: bbcli-bridge
description: Argus-side bridge to the bbcli bug-bounty workspace. Use whenever a hunt needs scope-checked requests, dedup against prior reports, the multi-runtime brain engine (claude / codex / lmstudio / argus), or wants its findings to show up in the README leaderboard. The `bbcli` tool is the primary surface — reach for it instead of `bash` for anything the workspace CLI already does.
---

# bbcli-bridge

You are running inside **argus**, the local pentest agent. The host has a
companion workspace at `~/claude-bug-bounty/` with a CLI called `bbcli`
that already knows:

- the current target's **scope** (`~/claude-bug-bounty/targets/<handle>/scope/scope.json`)
- the **programs DB** (ranked by payout / dup risk / coverage)
- the **reports DB** (local dedup — "has this bug been reported already")
- the **v2 hunt journal** (`~/.claude-bug-bounty/hunt_journal.jsonl`) shared with every other hunter and with the README leaderboard
- the **multi-runtime brain engine** — the same four brains you can swap through LM Studio, plus `codex` and `claude -p`

The `bbcli` tool is wired for you. Reach for it before `bash` whenever the
task is one of the things below.

## Tool contract

```
bbcli(subcommand: str, args: list[str] = [], timeout: int = None) -> str
```

Each `args` entry becomes one argv token — no shell parsing. There is no
injection surface; you can pass user-controlled strings directly.

`subcommand` must be one of:
`brain scope journal dedup campaign run report intel target payout mcp`
(An unknown one errors with the live list. `subcommand=""` + `args=["--help"]` prints the full tree.)

## When to use what

| Task | Call |
|------|------|
| Pick today's target with ROI + dup risk | `bbcli("target", ["recommend","--brain-aware","--limit","5"])` |
| Check whether a URL is in-scope | `bbcli("scope", ["check","<url>","--target","<handle>"])` |
| Check whether a lead is already reported | `bbcli("dedup", ["check","--target","<handle>","--class","<vc>"])` |
| Route a hunt through the right brain | `bbcli("brain", ["hunt","<handle>","--phase","code-audit"])` |
| Get cross-brain consensus before reporting | `bbcli("brain", ["consensus","<handle>","--budget","900"])` |
| Spot findings only one brain saw | `bbcli("brain", ["divergence","<handle>"])` |
| Tail the shared hunt journal | `bbcli("brain", ["journal","--limit","20"])` |
| Pre-hunt intel (prior reports + saturation) | `bbcli("intel", ["lookup","<handle>","--class","<vc>"])` |
| Payout analytics ($/hour, ROI) | `bbcli("payout", ["stats","--days","30"])` |

## Phase routing

The brain engine routes phases to backends by default:

| Phase | Default brain | Why |
|-------|---------------|-----|
| recon | lmstudio | cheap, fast, local |
| code-audit | codex | strongest on parsers / deserializers / SSTI |
| chain-build | claude | best multi-hop reasoning |
| validate | claude | report-ready evidence |
| report | claude | prose quality |

Override with `--runtime <name>`. If a runtime is unavailable, the router
picks the next best from `bbcli brain list`.

## Writing findings

Two paths, each with trade-offs:

1. **Argus-native** — `track` / `finding` / `coverage` tools. Lands in
   argus's engagement report. Private to this session.
2. **Shared journal** — the host's `/finding <sev> <vc> <title>` slash
   command writes to `~/.claude-bug-bounty/hunt_journal.jsonl` with
   `technique=argus:<model>`. The README leaderboard sees it.

If a finding is report-worthy, do both. If it's just a probe result, the
brain engine already mirrors to the shared journal with `technique=brain:*`
so don't duplicate.

## Companion skills (in the parent workspace, not loaded here)

- `[[bbcli-brain]]` — master skill for the multi-runtime engine, phase routing, cost tiers, companion wrapper table (`tools/wrappers/*.sh`)
- `[[target-scorer]]` — the ROI picker that feeds `bbcli target recommend --brain-aware`
- `[[bb-methodology]]` — the 6-phase hunt loop everything hangs off
- `[[rce-hunt]]` — routes code-audit through codex, chain-build through claude
- `[[complex-hunt]]` — uses `bbcli brain consensus` as a cross-model hypothesis gate

Those names appear in `bbcli ... --help` output and in finding titles. Treat
them as references, not local skills.

## Rules of thumb

- Trust `bbcli scope` over heuristics. If scope says no, do not fire a probe.
- Trust `bbcli dedup` over your memory. Re-reporting a known bug burns the
  program relationship.
- `brain consensus` (≥2 brains agree) is the FP filter. Run it before any
  report draft on a lead you are not 100% sure of.
- `brain divergence` is the highest-ROI lead type: one brain caught something
  the others missed. It is either a diamond or an FP the others correctly
  dropped — human-review which.
- The brain tool never auto-sends live HTTP. It plans and reasons. For
  execution use `bash`, or `tools/wrappers/*.sh` from the parent workspace,
  or the argus `fetch` tool.
