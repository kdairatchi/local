# Windows-native llama.cpp activation for sift

Replaces LM Studio as sift's primary local inference backend with a
native `llama-server.exe` running under Windows (CUDA). sift's existing
`LlamaServerClient` in `argus/client.py` already handles this — this
directory just provides the launcher and plumbing.

## What's already in sift (don't rewrite)

- `argus/client.py::LlamaServerClient` — OpenAI-compat + llama-server-
  specific endpoints (`/health`, `/props`, `/tokenize`, `/slots`)
- `argus/client.py::LMStudioClient` — fallback, preserved
- `argus/config.py` env vars:
  - `ARGUS_BACKEND=llama|lmstudio` — explicit, no auto-discovery
  - `ARGUS_URL` — base URL, any OpenAI-compat endpoint
  - `ARGUS_API_KEY` — bearer token

## Files in this directory

| File | What it does |
|---|---|
| `start.ps1` | **One-shot bootstrap**: secret dir + ACL'd key + launch |
| `llama-server.ps1` | Direct launcher for `llama-server.exe` (lower level) |
| `sift-llama` | **WSL-side one-liner**: `sift-llama up` / `down` / `status` |
| `health-check.sh` | WSL-side reachability + real tool-calling probe |
| `benchmark.sh` | LM Studio vs llama.cpp on same model, same prompt |
| `README.md` | This file |

## Discovery output (actual provider env vars, not guesses)

### reaStudio (`~/reaStudio/rea_studio/api/routers/tools.py:475-477`)

```python
lm_url_env   = ... or os.environ.get("LMSTUDIO_URL") or _zsh_var("LMSTUDIO_URL") or "http://172.31.160.1:1234"
lm_key_env   = ... or os.environ.get("LMSTUDIO_API_KEY") or ...
lm_model_env = ... or os.environ.get("LMSTUDIO_MODEL") or "local-model"
```

The variable names say "LMSTUDIO" but the endpoint is a plain POST to
`/v1/chat/completions` — any OpenAI-compat server works. To point
reaStudio at llama-server, set `LMSTUDIO_URL=http://172.31.160.1:8010/v1`.

### ars0n-framework-v2

**Not present** on this host. `~/reaStudio/vendor/` contains only
`artex/`. Confirmed via `find` across `~/*`. Nothing to integrate until
the framework is actually checked out — this task is deferred.

### Current `~/.zshrc`

```
export LMSTUDIO_API_KEY="sk-lm-..."      # already set
export LMSTUDIO_URL=http://172.31.160.1:1234
export LMSTUDIO_MODEL="qwen3.8-27b-..."
# ARGUS_* not set — sift falls back to defaults
```

Windows host IP (WSL NAT gateway): `172.31.160.1`.

## Activation — three paths from easiest to most explicit

### Easiest: `sift-llama up` from WSL (one command)

```bash
~/local/scripts/windows/sift-llama up
```

Does the whole flow from WSL:
1. Invokes `start.ps1` on Windows via `powershell.exe` interop
2. `start.ps1` ensures `C:\AI\llama\secrets\` exists with current-user +
   SYSTEM ACL, generates a 32-byte hex key at `api-keys.txt` if absent,
   locks it read-only
3. `start.ps1` launches `llama-server.exe` with the verified flag set
4. Polls `http://127.0.0.1:8010/health` for up to 60s
5. Reads the API key back from `/mnt/c/AI/llama/secrets/api-keys.txt`
6. Runs `health-check.sh` to verify tool-calling round trip works
7. Prints the three export lines to add to `~/.zshrc`

Subcommands: `up [--new-key]` · `down` · `status` · `logs`.

### Middle: `start.ps1` directly on Windows

```powershell
cd C:\path\to\sift\scripts\windows
.\start.ps1                           # defaults to kdairatchi's layout
.\start.ps1 -Model "C:\models\x.gguf"
.\start.ps1 -NewKey                   # rotate the API key
```

The one-shot bootstrap: secret dir + ACL'd key + launcher invocation.
Idempotent — re-running without `-NewKey` reuses the existing key.

### Lowest: `llama-server.ps1` alone (direct launcher, no key management)

```powershell
.\llama-server.ps1 -Model "<path>.gguf" `
                    -ApiKeyFile C:\AI\llama\secrets\api-keys.txt
```

Verified-working flags (matches kdairatchi's Dec 2026 session that
booted the HauhauCS Qwen3.5-9B):
- `--host 127.0.0.1` (WSL mirrored mode reaches this; no LAN exposure)
- `--gpu-layers 99 --ctx-size 4096 --parallel 1`
- `--jinja --flash-attn auto --no-mmproj`
- `--api-key-file <path>` (never prints the key)
- `--alias qwen35-9b` (what `/v1/models` returns)

Pass `-LanBind` only if another machine on the LAN needs access.

### Add to `~/.zshrc` (manual)

The health-check prints these lines on success — paste them in:

```bash
# Both backends stay available; sift picks by ARGUS_BACKEND.
export ARGUS_BACKEND=llama
export ARGUS_URL=http://127.0.0.1:8010/v1
export ARGUS_API_KEY="$(cat /mnt/c/AI/llama/secrets/api-keys.txt | tr -d '\r\n')"

# Optional: point reaStudio at llama-server too.
# (Comment out the existing LMSTUDIO_URL=172.31.160.1:1234 line.)
# export LMSTUDIO_URL=http://127.0.0.1:8010/v1
```

## Benchmark

```bash
# Both servers running (LM Studio on 1234, llama-server on 8010)
MODEL="qwen3.8-27b-..." MAX_TOKENS=256 \
    ~/local/scripts/windows/benchmark.sh > bench.md
```

Outputs a markdown report with:
- Total latency per backend
- Completion + prompt tokens
- Generation tokens/sec
- Structured tool_calls count (success check)
- First 120 chars of response (sanity)

Uses the same model name + prompt + max_tokens for both — switching
backends should not change what the model does, only how fast.

## Rollback

```bash
# Unset the three ARGUS vars, keep LMSTUDIO_* — sift falls back to LM Studio.
unset ARGUS_BACKEND ARGUS_URL ARGUS_API_KEY
```

Or stop `llama-server.exe` (Ctrl+C in its window); sift's
`LlamaServerClient.healthy()` returns False and the operator sees a
clear error instead of a silent swap.

## Constraints (per the task brief)

- No LiteLLM, no vLLM, no model downloads
- No modifications to `argus/client.py`
- LM Studio stays installed as fallback
- No source changes in reaStudio or ars0n until the real provider
  interface is probed (reaStudio: done, see above; ars0n: not present)
