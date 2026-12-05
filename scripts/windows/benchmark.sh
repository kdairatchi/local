#!/usr/bin/env bash
# benchmark.sh — compare LM Studio vs native llama.cpp on the same model.
#
# Usage:
#   ARGUS_URL=http://172.31.160.1:8010/v1LMSTUDIO_URL=http://172.31.160.1:1234/v1 \
#     ./benchmark.sh > bench.md
#
# Measures per backend:
#   - time to first token
#   - generation tokens/second
#   - total latency
#   - tool_calls success (OpenAI tools[])
#
# Uses the same model name + prompt + max_tokens for both sides.
# Peak VRAM / startup time are not measured here — nvidia-smi + the
# launcher's own timestamps are the sources for those.

set -euo pipefail

LMSTUDIO_URL="${LMSTUDIO_URL:-http://172.31.160.1:1234/v1}"
LMSTUDIO_API_KEY="${LMSTUDIO_API_KEY:-}"
LLAMA_URL="${ARGUS_URL:-http://172.31.160.1:8010/v1}"
LLAMA_API_KEY="${ARGUS_API_KEY:-}"
MODEL="${MODEL:-${LMSTUDIO_MODEL:-local-model}}"
MAX_TOKENS="${MAX_TOKENS:-256}"

PROMPT="${PROMPT:-Explain in one paragraph how HTTP request smuggling works and name two real-world examples.}"

py_parse() {
python3 -I <<'PY'
import json, sys, time
raw = sys.stdin.read()
try:
    d = json.loads(raw)
except json.JSONDecodeError:
    print("PARSE-ERR"); sys.exit(2)
choice = d["choices"][0]
content = (choice["message"].get("content") or "").strip()
usage = d.get("usage") or {}
ct = usage.get("completion_tokens", 0)
pt = usage.get("prompt_tokens", 0)
# OpenAI response doesn't include ttft; we measure total latency outside.
print(f"{ct}|{pt}|{len(content)}|{content[:120].replace(chr(10),' ')}")
PY
}

bench_one() {
    local label="$1" url="$2" key="$3"
    local auth=()
    [[ -n "$key" ]] && auth+=(-H "Authorization: Bearer $key")
    echo
    echo "### $label — $url"

    # --- Plain prompt latency ------------------------------------------
    local req
    req=$(python3 -I <<EOF
import json, os
print(json.dumps({"model":"$MODEL","messages":[{"role":"user","content":"${PROMPT//\"/\\\"}"}],"max_tokens":$MAX_TOKENS,"stream":False}))
EOF
)
    local t0=$(date +%s.%N)
    local resp
    resp=$(curl -sS --max-time 300 "${auth[@]}" -H "Content-Type: application/json" -d "$req" "$url/chat/completions" || echo '{"error":"curl-fail"}')
    local t1=$(date +%s.%N)
    local elapsed
    elapsed=$(python3 -I -c "print(f'{($t1)-($t0):.2f}')")

    local parsed
    parsed=$(printf '%s' "$resp" | py_parse || echo "PARSE-ERR")
    if [[ "$parsed" == "PARSE-ERR" ]]; then
        echo "- status: PARSE-ERR"
        echo "- raw: $(echo "$resp" | head -c 200)"
        return
    fi
    IFS='|' read -r ct pt clen first <<<"$parsed"
    local tps="n/a"
    if (( ct > 0 )); then
        tps=$(python3 -I -c "print(f'{$ct/$elapsed:.1f}')")
    fi
    echo "- total: ${elapsed}s"
    echo "- completion tokens: $ct (prompt tokens: $pt)"
    echo "- generation tok/s: $tps"
    echo "- first 120 chars: $first"

    # --- Tool-call success --------------------------------------------
    local tool_req='{"model":"'"$MODEL"'","messages":[{"role":"user","content":"What is the weather in Boston? Call the tool."}],"tools":[{"type":"function","function":{"name":"get_weather","description":"Get current weather for a city.","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}],"tool_choice":"auto","max_tokens":64}'
    local tc_resp
    tc_resp=$(curl -sS --max-time 60 "${auth[@]}" -H "Content-Type: application/json" -d "$tool_req" "$url/chat/completions" || echo '{}')
    local tc_count
    tc_count=$(printf '%s' "$tc_resp" | python3 -I -c '
import json, sys
try: d=json.load(sys.stdin)
except: print(0); sys.exit(0)
print(len((d.get("choices",[{}])[0].get("message",{}).get("tool_calls") or [])))')
    echo "- structured tool_calls count: $tc_count"
}

echo "# llama.cpp vs LM Studio benchmark"
echo
echo "model: \`$MODEL\`"
echo "prompt: \`$(echo "$PROMPT" | head -c 80)...\`"
echo "max_tokens: $MAX_TOKENS"
echo "date: $(date -Iseconds)"

bench_one "LM Studio"   "$LMSTUDIO_URL" "$LMSTUDIO_API_KEY"
bench_one "llama.cpp native" "$LLAMA_URL" "$LLAMA_API_KEY"

echo
echo "## Notes"
echo "- TTFT not measured by this script — add via streaming mode later if it matters."
echo "- Peak VRAM: \`nvidia-smi --query-gpu=memory.used --format=csv\` during the run."
echo "- Model load time: compare launcher's first-connection latency after a cold start."
