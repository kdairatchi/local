#!/usr/bin/env bash
# Argus installer — installs the `argus` CLI from this source tree and sets up
# its data dir and a default config. Re-runnable (upgrades in place).
#
#   ./install.sh            # install/upgrade argus
#   ./install.sh --help     # usage
#
# Requires Python >=3.11. Uses uv if present (recommended), else pipx, else a
# plain venv. Does NOT install llama-server or the model — see README / the
# `argus serve` helper the installer links.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARGUS_HOME="${ARGUS_HOME:-$HOME/.argus}"
BIN_DIR="${ARGUS_BIN_DIR:-$HOME/.local/bin}"
PY_MIN="3.11"

say()  { printf '\033[38;5;141m▟█▙\033[0m %s\n' "$*"; }
ok()   { printf '  \033[38;5;121m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[38;5;221m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[38;5;217m✗ %s\033[0m\n' "$*" >&2; exit 1; }

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'USAGE'
Argus installer — installs the `argus` CLI from this source tree and sets up
its data dir and a default config. Re-runnable (upgrades in place).

  ./install.sh            install or upgrade argus
  ./install.sh --help     this message

Requires Python >=3.11. Prefers uv, then pipx, then a plain venv. Does NOT
install llama-server or the model — use `argus-serve` and see the README.
Honors ARGUS_HOME (data dir) and ARGUS_BIN_DIR (symlink location).
USAGE
  exit 0
fi

say "Installing Argus from $SRC"

install_with_uv() {
  uv tool install --force --python ">=$PY_MIN" "$SRC"
  UV_BIN="$(uv tool dir 2>/dev/null)/../bin" || true
  ok "installed via uv tool"
}

install_with_pipx() {
  pipx install --force "$SRC"
  ok "installed via pipx"
}

install_with_venv() {
  local venv="$ARGUS_HOME/venv"
  local py
  py="$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3)" \
    || die "need Python >= $PY_MIN"
  "$py" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,11) else 1)' \
    || die "Python >= $PY_MIN required (found $("$py" -V))"
  "$py" -m venv "$venv"
  "$venv/bin/pip" install --quiet --upgrade pip
  "$venv/bin/pip" install --quiet "$SRC"
  mkdir -p "$BIN_DIR"
  ln -sf "$venv/bin/argus" "$BIN_DIR/argus"
  ok "installed into $venv and linked $BIN_DIR/argus"
}

if command -v uv >/dev/null 2>&1;   then install_with_uv
elif command -v pipx >/dev/null 2>&1; then install_with_pipx
else warn "uv/pipx not found — using a plain venv"; install_with_venv
fi

# Resolve the installed command.
ARGUS_CMD="$(command -v argus || echo "$BIN_DIR/argus")"
[[ -x "$ARGUS_CMD" ]] || warn "could not find 'argus' on PATH yet (see below)"

# Data dir + default config (never clobber an existing config).
mkdir -p "$ARGUS_HOME/kv" "$ARGUS_HOME/sessions" "$ARGUS_HOME/engagement" "$ARGUS_HOME/memory"
CONFIG="$ARGUS_HOME/config.toml"
if [[ ! -f "$CONFIG" ]]; then
  cat > "$CONFIG" <<'TOML'
# Argus config — see README for all keys. Env vars (ARGUS_URL, ARGUS_PROFILE, …)
# and CLI flags override these.
server_url = "http://localhost:8010"
profile = "coding"          # or "pentest"
# reasoning_effort = "low"
kv_cache = true
kv_dir = "~/.argus/kv"      # must match llama-server --slot-save-path
TOML
  ok "wrote default config $CONFIG"
else
  ok "kept existing config $CONFIG"
fi

# Link the server helper next to argus for convenience.
if [[ -f "$SRC/scripts/argus-serve" ]]; then
  mkdir -p "$BIN_DIR"
  ln -sf "$SRC/scripts/argus-serve" "$BIN_DIR/argus-serve"
  ok "linked argus-serve (starts llama-server with the tuned flags)"
fi

echo
"$ARGUS_CMD" --version 2>/dev/null && ok "argus is callable" || true
case ":$PATH:" in
  *":$BIN_DIR:"*) : ;;
  *) warn "add $BIN_DIR to your PATH:  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.zshrc" ;;
esac

echo
say "Next:"
echo "  1. Install llama.cpp and get the model (see README)."
echo "  2. Start the server:   argus-serve /path/to/model.gguf"
echo "  3. Run:                argus            (or: argus --profile pentest)"
