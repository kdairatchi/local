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
| `llama-server.ps1` | Windows PowerShell launcher for `llama-server.exe` |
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

## Activation (3 commands, zero source changes)

### 1. On Windows (PowerShell)

```powershell
cd \path\to\sift\scripts\windows
.\llama-server.ps1 -Model C:\models\qwen2.5-coder-32b.Q4_K_M.gguf `
                    -Port 8010 -GpuLayers 25 -CtxSize 4096 `
                    -ApiKey (cat .\api-key.txt)
```

Launcher validates the binary, model, and port before starting; refuses
to print the API key. Flags set:
- `--jinja` — use the model's embedded chat template
- `--api-key` — bearer-token auth
- `--n-gpu-layers 25 --ctx-size 4096` — benchmark baseline

### 2. In WSL (bash/zsh)

```bash
~/local/scripts/windows/health-check.sh
```

Probes `localhost:8010` (mirrored-mode WSL), `host.docker.internal:8010`,
then the WSL default gateway. Runs a plain chat completion, a real
`tools[]` function-call request (asserts `tool_calls[]` is present in
the structured response, not just text that resembles one), and a
tool-result round trip. Prints the working `ARGUS_URL` on success.

### 3. In `~/.zshrc` (manual — script never writes shell dotfiles)

```bash
# Add — do not replace LMSTUDIO_* lines; both backends stay available
export ARGUS_BACKEND=llama
export ARGUS_URL=http://172.31.160.1:8010/v1
export ARGUS_API_KEY="<same-token-you-passed-to-llama-server>"

# Optional: point reaStudio at llama-server too (same env var name,
# different URL). Comment out LMSTUDIO_URL line and replace:
# export LMSTUDIO_URL=http://172.31.160.1:8010/v1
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
