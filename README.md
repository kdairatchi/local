# argus 👁

Designed by **Faiyaz Ahmad** — [youtube.com/c/BePracticalTech](https://youtube.com/c/BePracticalTech)

**Argus** — the hundred-eyed watchman. A local coding agent for Inkling-2-Mini on llama.cpp,
built around the prompt cache: on a 24 GB M4 a cold 32k-token prompt takes about 7 minutes,
but a turn that only reads new tokens takes seconds. Sessions persist across runs, KV cache
included. It talks casually (a sharp pair-programming friend, not a corporate assistant) and
colorizes command output — URLs, IPs/ports, paths, and result codes — so recon and logs are
readable at a glance.

## Install

Argus is a normal Python package (needs Python ≥3.11). On any machine, from a checkout:

```sh
./install.sh
```

This installs the `argus` command (via `uv tool`, else `pipx`, else a venv), links a
`argus-serve` helper, and creates `~/.argus` with a default `config.toml`. Re-run it to
upgrade. It does **not** install llama.cpp or the model (below).

Other ways:

```sh
uv tool install .                       # from a checkout
uv build && pipx install dist/argus-0.1.0-py3-none-any.whl   # from a built wheel
```

To move Argus to another machine, copy the repo (or the built `dist/*.whl`) and run
`./install.sh` there. The bundled skills (`commit`, `web-recon`) ship inside the package,
so they work from any directory — no need to be in the repo.

### The model server

Argus talks to a local `llama-server`. Install llama.cpp (macOS: `brew install llama.cpp`),
get the GGUF model, then start the server with the tuned flags via the helper:

```sh
argus-serve ~/models/Inkling-2-Mini-UD-IQ3_XXS.gguf
```

That is equivalent to:

```sh
llama-server -m <model.gguf> -c 100000 -np 1 -ngl 99 -fa on -ctk q8_0 -ctv q8_0 \
  -b 2048 -ub 256 -n 8192 --jinja --port 8010 \
  --slot-save-path ~/.argus/kv --ctx-checkpoints 4
```

`--slot-save-path` makes resuming instant (the saved KV cache is restored instead of the
server re-reading history); `--ctx-checkpoints 4` keeps each saved cache small. The helper
honors `ARGUS_PORT`, `ARGUS_CTX`, `ARGUS_KV_DIR`, and passes extra args through to
llama-server. Point Argus at a non-default host with `ARGUS_URL`.

## Use

```sh
cd ~/some-project
argus                 # new session
argus -c              # continue the latest session in this folder
argus -r              # pick a session to resume
argus -r 20261127-1   # resume by id (prefix is fine)
argus -p "fix the failing test"     # one-shot; prints the session id to continue
argus --yolo          # no permission prompts
argus --effort high   # more thinking: smarter but slower
argus --profile pentest   # security-testing role (see Profiles)
```

Keys: Enter sends, Esc+Enter or Ctrl-J adds a newline, Tab completes `/commands`,
Ctrl-C interrupts a reply, and Ctrl-D exits (the session is saved).

| Command | |
|---|---|
| `/sessions [all]` | saved sessions for this folder (or all folders) |
| `/resume <n\|id>` | switch to a saved session |
| `/new` | start a fresh session (the current one stays saved) |
| `/rename <title>` · `/delete <n\|id>` | manage sessions |
| `/profile [name]` | show or switch role preset (starts a new session) |
| `/effort <level>` | reasoning effort: none … max |
| `/context` · `/compact` | context usage · summarize now |
| `/skills` · `/memory` | list skills and memories |
| `/reasoning` | show the model's full thinking instead of "✻ thought for 3s" |

The bottom bar shows the session, a context gauge and the effort level. While the server
reads a long prompt you get a progress bar with speed and time left. Each step ends with
`read N new / M cached`, and each turn ends with its total time and context use.

## How it works

- **Append-only history.** The system prompt and tool list are fixed for a session, and
  messages are never rewritten. `reasoning_content` is sent back exactly as received.
- **Sessions** are saved to `~/.argus/sessions/<id>.json` after every step. A resumed
  session keeps its original system prompt, so the prompt prefix stays byte-identical.
- **KV cache:** at the end of each turn the server's slot is saved to
  `~/.argus/kv/argus-<id>.bin` and restored on resume. Support is detected from the first
  save, not by probing: a failed restore clears the server's cache, so argus only restores
  files that exist. It keeps the 3 newest caches (`kv_keep`).
- **Budget:** compacts at 32k tokens (summarizing while still cached) and stops at 48k.
  Tool output is capped at 8k tokens; the full output can be paged with `read_output`.
- **Loop & truncation safety.** Small models can fall into verbatim loops (repeating a
  payload until the token limit); anti-repetition sampling (`repeat_penalty` + DRY) breaks
  those, and `max_output_tokens` caps the worst case. A tool call cut off at that limit has
  invalid-JSON arguments — argus rewrites it to valid JSON before storing it (so the server
  can't 500 re-parsing history on the next turn) and tells the model to retry with a smaller
  call. Three such failures in a row end the turn.
- **Skills:** `skills/<name>/SKILL.md`, `.argus/skills/`, `~/.argus/skills/`, plus the
  shared `~/.agents/skills` and `~/.claude/skills`. Only names and descriptions go in the
  system prompt; `load_skill` loads the full body.
- **Web/browser:** through installed skills such as ego-browser. The model loads the skill,
  runs `ego-browser skill`, then writes its own `ego-browser nodejs` scripts through `bash`.
- **Memory:** `remember` writes to `~/.argus/memory/`, picked up from the next session.
- **Permissions:** read-only tools run freely. Write, edit, bash and remember ask y / a / n,
  with edits shown as a real diff. Bash commands that edit files are sent back to `edit_file`.

## Profiles

A profile sets the agent's role in the (frozen) system prompt. Defined in
`argus/profiles.py`; pick one with `--profile`, `/profile <name>`, or
`profile` in config.

- **coding** (default) — software engineering: read, edit, debug, run.
- **pentest** — a penetration-testing assistant for an **authorized** engagement.
  It establishes that the operator holds signed authorization and a defined scope
  and is responsible for staying in it, so the model carries out in-scope security
  work (recon, enumeration, web testing, WAF analysis, exploitation, PoCs, password
  attacks) directly instead of over-refusing. It still steers away from destructive
  actions (data loss, DoS) unless you explicitly ask, and flags steps that would
  reach outside the scope you gave it. It defaults to **medium** reasoning effort
  (override with `--effort`/`ARGUS_EFFORT`) and works as a loop — map the surface,
  track every item, test each, record findings — rather than one shot.

### Coverage tracking & findings (pentest)

The main reason detection used to be inconsistent — losing the endpoint inventory
when context compacts — is fixed with a durable per-session tracker the model drives
through tools:

- `track(item, status, note)` — build and update the coverage checklist
  (`todo` / `tested` / `gated` / `vuln` / `na`).
- `finding(title, severity, evidence, repro, recommendation)` — record a confirmed vuln.
- `coverage()` — review what's left before concluding.

These persist to `~/.argus/engagement/<session>.json`, so they **survive compaction**
(re-injected verbatim) and accumulate across resumes. A **self-review gate** won't let
the model conclude while tracked items are still `todo` — it nudges it to finish the
checklist (bounded, pentest profile only), which is what stops it quitting after the
first finding. Inspect or export anytime:

```
/findings            # show the live checklist + findings
/report [path]       # write a severity-sorted markdown report (default ./argus-report-<id>.md)
```

### Browser-first web testing

The pentest profile tells the model to use **ego-browser** (not just curl) for SPA/JS apps,
login flows, enumerating routes from the client bundle, inspecting/swapping localStorage or
session tokens, DOM/stored XSS, CSP, and diffing nav across roles. The bundled **web-recon**
skill (`argus/skills/web-recon/SKILL.md`) is the how-to; it pairs with any access-control skill you add.

Put the engagement's specifics — target list, scope/CIDR, rules of engagement,
preferred tooling — in `system_prompt_append`; they're added under an **Operator
instructions** heading in the system prompt:

```toml
profile = "pentest"
system_prompt_append = """
Engagement: ACME web app test, authorized 2026-11-20 to 2026-12-04.
In scope: app.acme-lab.test and *.acme-lab.test. Out of scope: everything else.
Avoid DoS and destructive payloads.
"""
```

You are responsible for having authorization for anything you point it at.

## Config — `~/.argus/config.toml`

```toml
server_url = "http://localhost:8010"
soft_limit = 32000
hard_limit = 48000
tool_output_max_tokens = 8000
max_output_tokens = 4096    # backstop for runaway generation
reasoning_effort = "low"
profile = "coding"          # or "pentest"
# Anti-repetition sampling (stops the model looping on a payload/command):
repeat_penalty = 1.1
dry_multiplier = 0.8        # DRY sampler; 0 disables it
kv_cache = true
kv_dir = "~/.argus/kv"     # must match llama-server --slot-save-path
kv_keep = 3
```

## Tests

```sh
uv run pytest
```
