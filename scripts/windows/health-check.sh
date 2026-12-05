#!/usr/bin/env bash
# health-check.sh — WSL-side reachability + tool-calling probe for the
# Windows-native llama-server (or any OpenAI-compatible endpoint).
#
# What it does:
#   1. Discovers WSL networking mode (mirrored vs NAT) and tries, in order:
#      localhost (mirrored), host.docker.internal, WSL default gateway.
#   2. Hits /health (llama-server-specific) or /v1/models (OpenAI-compat).
#   3. Runs a plain chat completion.
#   4. Runs a real OpenAI tools[] function-calling request.
#   5. Verifies tool_calls present in the structured response.
#   6. Performs a dummy tool-result round trip.
#
# Env:
#   ARGUS_URL     — override the base URL (e.g. http://172.31.160.1:8010/v1)
#   ARGUS_API_KEY — bearer token
#   PORT          — default 8010
#   MODEL         — model name to send; llama-server ignores this but logs it
#
# Does NOT: run tool calls from the model's output, write to disk, modify env.

set -euo pipefail

PORT="${PORT:-8010}"
MODEL="${MODEL:-$(echo ${LMSTUDIO_MODEL:-local-model})}"
TIMEOUT=10

say()   { printf "\033[36m[*]\033[0m %s\n" "$*"; }
ok()    { printf "\033[32m[+]\033[0m %s\n" "$*"; }
warn()  { printf "\033[33m[!]\033[0m %s\n" "$*" >&2; }
fail()  { printf "\033[31m[-]\033[0m %s\n" "$*" >&2; }

# --- Discover candidate base URLs ----------------------------------------

CANDIDATES=()

if [[ -n "${ARGUS_URL:-}" ]]; then
    base="${ARGUS_URL%/v1}"   # strip trailing /v1 for probing
    CANDIDATES+=("${base%/}")
    say "explicit: $base"
fi

# WSL2 mirrored mode (current default on Windows 11) maps Windows'
# 127.0.0.1 into WSL's localhost, so this is the primary path.
CANDIDATES+=("http://127.0.0.1:$PORT")
CANDIDATES+=("http://localhost:$PORT")

# host.docker.internal is resolvable when Docker Desktop provisioned it.
CANDIDATES+=("http://host.docker.internal:$PORT")

# NAT-mode fallback: WSL default gateway → Windows host.
if gw=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}') && [[ -n "$gw" ]]; then
    CANDIDATES+=("http://$gw:$PORT")
fi

# --- Find the working base URL ------------------------------------------

BASE=""
for candidate in "${CANDIDATES[@]}"; do
    say "probing $candidate"
    code=$(curl -sS -o /dev/null -w '%{http_code}' \
            --max-time "$TIMEOUT" \
            "$candidate/health" 2>/dev/null || true)
    if [[ "$code" == "200" ]]; then
        BASE="$candidate"
        ok "reachable: $BASE  (/health 200)"
        break
    fi
    code=$(curl -sS -o /dev/null -w '%{http_code}' \
            --max-time "$TIMEOUT" \
            ${ARGUS_API_KEY:+-H "Authorization: Bearer $ARGUS_API_KEY"} \
            "$candidate/v1/models" 2>/dev/null || true)
    if [[ "$code" == "200" ]]; then
        BASE="$candidate"
        ok "reachable: $BASE  (/v1/models 200, OpenAI-compat)"
        break
    fi
done

if [[ -z "$BASE" ]]; then
    fail "No candidate responded. Tried:"
    printf '    %s\n' "${CANDIDATES[@]}"
    exit 1
fi

AUTH_HDR=()
if [[ -n "${ARGUS_API_KEY:-}" ]]; then
    AUTH_HDR+=(-H "Authorization: Bearer $ARGUS_API_KEY")
fi

# --- /v1/models ---------------------------------------------------------

say "GET $BASE/v1/models"
models=$(curl -sS --max-time "$TIMEOUT" "${AUTH_HDR[@]}" "$BASE/v1/models" \
          | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("data",[{}])[0].get("id","?"))' 2>/dev/null || echo "?")
ok "primary model: $models"

# --- Plain chat completion ----------------------------------------------

say "POST $BASE/v1/chat/completions (plain)"
plain_resp=$(curl -sS --max-time 60 "${AUTH_HDR[@]}" \
    -H "Content-Type: application/json" \
    -d "$(cat <<EOF
{"model":"$MODEL","messages":[{"role":"user","content":"Reply with the single word: pong"}],"max_tokens":256}
EOF
)" \
    "$BASE/v1/chat/completions")

# Thinking models put chain-of-thought in reasoning_content and the
# final answer in content. Either one proves the server rendered a
# turn — accept both so the probe doesn't fail on healthy models.
plain_text=$(printf '%s' "$plain_resp" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
    msg = d["choices"][0]["message"]
    content = (msg.get("content") or "").strip()
    reasoning = (msg.get("reasoning_content") or "").strip()
    print(content or reasoning or "")
except Exception as e:
    print(f"PARSE-ERR: {e}", file=sys.stderr)
    sys.exit(2)
')
if [[ -z "$plain_text" ]]; then
    fail "plain completion produced no content or reasoning"
    echo "$plain_resp" | head -c 400 >&2; echo >&2
    exit 2
fi
ok "plain completion: '$plain_text'"

# --- Real OpenAI tools[] function-calling -------------------------------
#
# The claim being tested: the model emits a structured
# message.tool_calls[] entry, not just text that looks like one.

say "POST $BASE/v1/chat/completions (tools[], real function-calling)"
tool_req=$(cat <<'EOF'
{
  "model": "MODEL_PLACEHOLDER",
  "messages": [
    {"role": "system", "content": "You are a helpful assistant. Use tools when helpful."},
    {"role": "user", "content": "What is the weather in Boston right now? Call the tool."}
  ],
  "tools": [
    {
      "type": "function",
      "function": {
        "name": "get_weather",
        "description": "Get current weather for a city.",
        "parameters": {
          "type": "object",
          "properties": {
            "city": {"type": "string", "description": "City name"}
          },
          "required": ["city"]
        }
      }
    }
  ],
  "tool_choice": "auto",
  "max_tokens": 1024
}
EOF
)
tool_req=${tool_req/MODEL_PLACEHOLDER/$MODEL}

tool_resp=$(curl -sS --max-time 60 "${AUTH_HDR[@]}" \
    -H "Content-Type: application/json" \
    -d "$tool_req" \
    "$BASE/v1/chat/completions")

tool_tmp=$(mktemp)
trap 'rm -f "$tool_tmp" "${rt_tmp:-}"' EXIT
printf '%s' "$tool_resp" > "$tool_tmp"
tool_call=$(RESP="$tool_tmp" python3 -I <<'PYEOF'
import json, os, sys
try:
    with open(os.environ["RESP"]) as f:
        d = json.load(f)
    msg = d["choices"][0]["message"]
    tcs = msg.get("tool_calls") or []
    if not tcs:
        print("NO_TOOL_CALLS")
        sys.exit(0)
    tc = tcs[0]
    fn = tc.get("function") or {}
    print(f"{tc.get('id','?')}|{fn.get('name','?')}|{fn.get('arguments','{}')}")
except Exception as e:
    print(f"PARSE-ERR: {e}", file=sys.stderr)
    sys.exit(2)
PYEOF
)
if [[ "$tool_call" == "NO_TOOL_CALLS" ]]; then
    fail "model did NOT emit structured tool_calls — text-that-resembles-a-call does not count"
    echo "$tool_resp" | head -c 600 >&2; echo >&2
    exit 3
fi
if [[ "$tool_call" == PARSE-ERR* ]]; then
    fail "$tool_call"
    exit 3
fi
IFS='|' read -r tc_id tc_fn tc_args <<< "$tool_call"
ok "structured tool_call: id=$tc_id function=$tc_fn args=$tc_args"

# --- Tool-result round trip (deterministic fake result) -----------------
#
# We never run the model's suggested call. We feed back a canned result
# and confirm the model consumes a tool-role message and produces a final
# assistant turn.

say "POST $BASE/v1/chat/completions (tool-result round trip)"
rt_req=$(python3 -I <<EOF
import json, os
req = {
  "model": os.environ.get("MODEL","$MODEL"),
  "messages": [
    {"role": "system", "content": "You are a helpful assistant. Use tools when helpful."},
    {"role": "user", "content": "What is the weather in Boston right now? Call the tool."},
    {"role": "assistant", "content": None, "tool_calls": [
      {"id": "$tc_id", "type": "function",
       "function": {"name": "$tc_fn", "arguments": $(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$tc_args")}}
    ]},
    {"role": "tool", "tool_call_id": "$tc_id",
     "content": "{\"city\": \"Boston\", \"temperature_c\": 3, \"condition\": \"overcast\"}"}
  ],
  "max_tokens": 512
}
print(json.dumps(req))
EOF
)

rt_resp=$(curl -sS --max-time 60 "${AUTH_HDR[@]}" \
    -H "Content-Type: application/json" \
    -d "$rt_req" \
    "$BASE/v1/chat/completions")

final=$(printf '%s' "$rt_resp" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
    msg = d["choices"][0]["message"]
    content = (msg.get("content") or "").strip()
    reasoning = (msg.get("reasoning_content") or "").strip()
    print(content or reasoning or "")
except Exception as e:
    print(f"PARSE-ERR: {e}", file=sys.stderr)
    sys.exit(2)
')
if [[ -z "$final" ]] || [[ "$final" == PARSE-ERR* ]]; then
    fail "tool-result round trip did not produce an assistant reply"
    echo "$rt_resp" | head -c 600 >&2; echo >&2
    exit 4
fi
ok "tool-result reply: '${final:0:200}'"

# --- Summary -----------------------------------------------------------

echo
ok "WORKING ENDPOINT: $BASE"
echo "    export ARGUS_URL='$BASE/v1'"
echo "    export ARGUS_BACKEND='llama'"
[[ -n "${ARGUS_API_KEY:-}" ]] && echo "    export ARGUS_API_KEY='<set>'"
