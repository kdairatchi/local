"""Configuration, loaded from ~/.argus/config.toml with defaults below."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

HOME_DIR = Path.home() / ".argus"

EFFORT_LEVELS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")

# Environment variable -> Config field. Env overrides the config file; CLI flags
# (applied in __main__) override env. Values are coerced to the field's type.
ENV_PREFIX = "ARGUS_"
ENV_MAP = {
    "ARGUS_URL": "server_url",
    "ARGUS_PROFILE": "profile",
    "ARGUS_EFFORT": "reasoning_effort",
    "ARGUS_HOME": "home_dir",
    "ARGUS_KV_DIR": "kv_dir",
    "ARGUS_SOFT_LIMIT": "soft_limit",
    "ARGUS_HARD_LIMIT": "hard_limit",
    "ARGUS_BASH_TIMEOUT": "bash_timeout",
    "ARGUS_BACKEND": "backend",
    "ARGUS_API_KEY": "api_key",
    "ARGUS_MODE": "mode",
}

BACKENDS = ("llama", "lmstudio", "exo")
MODES = ("ai", "bbcli")

# Per-backend defaults for server_url when the user has not set one. We keep
# a single `server_url` field so the LlamaClient/LMStudioClient split stays
# invisible to every caller except the factory in __main__.
DEFAULT_URLS = {
    "llama":    "http://localhost:8010",
    "lmstudio": "http://localhost:1234",
    # exo-explore/exo exposes an OpenAI-compatible endpoint on :52415 by
    # default. Same JSON shape as LM Studio so argus reuses the client.
    "exo":      "http://localhost:52415",
}


@dataclass
class Config:
    # REPL mode:
    #   "ai"    — the normal LLM-driven agent (every non-slash line goes to the model)
    #   "bbcli" — every non-slash line is passed to the bbcli workspace CLI and its
    #             output streams back. Still supports slash commands (/mode, /bb, /ai, …)
    # Toggle at runtime with /mode.
    mode: str = "ai"
    # Which backend to drive: "llama" (llama-server) or "lmstudio"
    # (LM Studio's OpenAI-compatible endpoint).
    backend: str = "llama"
    # Server URL. If this stays at the default, load_config swaps in
    # DEFAULT_URLS[backend] so the two backends do not step on each other.
    server_url: str = "http://localhost:8010"
    # Bearer token for OpenAI-compatible backends (LM Studio accepts any
    # non-empty string; some proxies enforce the value).
    api_key: str = "lm-studio"
    # Context budget (tokens). Past the soft limit the session is compacted
    # before the next turn; the hard limit is never sent to the server.
    soft_limit: int = 32_000
    hard_limit: int = 48_000
    tool_output_max_tokens: int = 8_000
    # Backstop for runaway generation. At ~17 tok/s this is still a couple of
    # minutes, so anti-repetition sampling below is the real defense.
    max_output_tokens: int = 4_096
    reasoning_effort: str = "low"
    temperature: float = 0.2
    # Anti-repetition sampling. Small models can fall into verbatim loops
    # (repeating a payload until the token limit); DRY breaks those hard.
    repeat_penalty: float = 1.1
    repeat_last_n: int = 320
    dry_multiplier: float = 0.8
    dry_base: float = 1.75
    dry_allowed_length: int = 2
    dry_penalty_last_n: int = 0  # 0 = scan the whole context
    # Role preset for the system prompt: "coding" or "pentest" (see profiles.py).
    profile: str = "coding"
    # Extra operator instructions appended to the system prompt (engagement scope,
    # target list, rules of engagement, preferred tooling, etc.).
    system_prompt_append: str = ""
    # When ai mode starts a new session, prepend a compact digest (top handles
    # with their worked/dead/try-next) to the system prompt so the model
    # already knows what is worth hunting. Costs ~400 tokens; off by default
    # on a cold workspace (no journal) and skipped automatically when empty.
    digest_in_context: bool = True
    # Max handles included in the in-context digest.
    digest_in_context_limit: int = 5
    # Max consecutive model calls in one user turn before we stop the loop.
    max_steps: int = 40
    # Consecutive failed tool calls (bad args / unknown tool) before giving up.
    max_tool_errors: int = 3
    bash_timeout: int = 120
    # Tools that never prompt. Others ask y/n/always.
    auto_allow: list[str] = field(default_factory=lambda: [
        "read_file", "list_dir", "glob", "grep", "read_output", "load_skill",
        "track", "finding", "coverage",  # the agent's own bookkeeping
        "bbcli",                          # bbcli is scope/dedup-aware itself
    ])
    home_dir: Path = HOME_DIR
    # Skill folders shared with other agents (e.g. installed by ego-browser).
    shared_skill_dirs: list[str] = field(default_factory=lambda: [
        "~/.agents/skills", "~/.claude/skills",
    ])
    # KV cache persistence: start llama-server with --slot-save-path pointing here.
    kv_cache: bool = True
    kv_dir: str = "~/.argus/kv"
    # Saved KV caches to keep on disk. Each is ~350 MB of model checkpoints
    # plus ~60 KB per token (a 30k-token session is ~2 GB).
    kv_keep: int = 3

    @property
    def skills_dirs(self) -> list[Path]:
        # Earlier dirs win (SkillLibrary processes them reversed), so project and
        # user skills override the ones bundled with the package (last).
        return [Path.cwd() / "skills", Path.cwd() / ".argus" / "skills", self.home_dir / "skills",
                *(Path(d).expanduser() for d in self.shared_skill_dirs),
                Path(__file__).resolve().parent / "skills"]

    @property
    def sessions_dir(self) -> Path:
        return self.home_dir / "sessions"

    @property
    def engagement_dir(self) -> Path:
        return self.home_dir / "engagement"

    @property
    def kv_path(self) -> Path:
        return Path(self.kv_dir).expanduser()

    @property
    def memory_dir(self) -> Path:
        return self.home_dir / "memory"

    @property
    def outputs_dir(self) -> Path:
        return Path.cwd() / ".argus" / "outputs"


def apply_env(cfg: Config, environ: dict) -> None:
    """Override config fields from ARGUS_* environment variables, coercing to the
    field's declared type."""
    types = {f.name: f.type for f in fields(Config)}
    for env_name, field_name in ENV_MAP.items():
        raw = environ.get(env_name)
        if raw is None or raw == "":
            continue
        if field_name == "home_dir":
            cfg.home_dir = Path(raw).expanduser()
        elif types.get(field_name) == "int":
            cfg_set_int(cfg, field_name, env_name, raw)
        else:
            setattr(cfg, field_name, raw)


def cfg_set_int(cfg: Config, field_name: str, env_name: str, raw: str) -> None:
    try:
        setattr(cfg, field_name, int(raw))
    except ValueError:
        raise ValueError(f"{env_name} must be an integer, got {raw!r}")


def load_config(path: Path | None = None) -> Config:
    path = path or HOME_DIR / "config.toml"
    cfg = Config()
    default_llama_url = cfg.server_url  # remember the compiled default before overrides
    if path.exists():
        data = tomllib.loads(path.read_text())
        known = {f.name for f in fields(Config)}
        for key, value in data.items():
            if key in known:
                setattr(cfg, key, Path(value).expanduser() if key == "home_dir" else value)
    apply_env(cfg, os.environ)
    if cfg.reasoning_effort not in EFFORT_LEVELS:
        raise ValueError(f"reasoning_effort must be one of {EFFORT_LEVELS}")
    if cfg.backend not in BACKENDS:
        raise ValueError(f"backend must be one of {BACKENDS}, got {cfg.backend!r}")
    if cfg.mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {cfg.mode!r}")
    # Auto-swap server_url only if the user left it at the llama default.
    # A user who explicitly set an llama URL while on lmstudio gets an
    # explanatory error elsewhere (health check will fail), not a silent swap.
    if cfg.backend in ("lmstudio", "exo") and cfg.server_url == default_llama_url:
        cfg.server_url = DEFAULT_URLS[cfg.backend]
    from argus.profiles import PROFILES
    if cfg.profile not in PROFILES:
        raise ValueError(f"profile must be one of {tuple(PROFILES)}")
    return cfg
