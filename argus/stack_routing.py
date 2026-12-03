"""Stack → phase → runtime routing.

The default phase router inside bbcli routes recon→lmstudio, code-audit→codex,
chain-build→claude. That is a sensible global default, but a target's actual
tech stack matters: a Rails app benefits more from claude on code-audit
(long-chain reasoning across Ruby's metaprogramming) while a Go service
benefits more from codex (parser-heavy static review). The pilot queries
`bbcli ... fingerprint` (via the installed workspace tool) to learn the stack,
then applies the overrides in STACK_OVERRIDES below.

The map is intentionally short. New mappings should be added only when they
have survived real hunts — a biased table is worse than no table.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path


# Each entry is (lowercase stack token found in fingerprint output, phase
# overrides). Only phases named here override the default — any unlisted
# phase keeps bbcli brain's own routing. Longest-stack match wins.
#
# Rationale lives in the comment next to each row; do not remove without a
# replacement, because the pilot logs the reason to the journal.
STACK_OVERRIDES: list[tuple[str, dict[str, str]]] = [
    # Ruby/Rails metaprogramming: claude is stronger across the chain.
    ("rails",   {"code-audit": "claude", "chain-build": "claude"}),
    ("ruby",    {"code-audit": "claude"}),
    # Django / Python frameworks: codex is strongest on parsers, chain goes
    # to claude for the business-logic hops.
    ("django",  {"code-audit": "codex"}),
    ("flask",   {"code-audit": "codex"}),
    ("fastapi", {"code-audit": "codex"}),
    # Node / TypeScript: codex on code audit (prototype pollution, protocol
    # confusion), claude on chain-build for the auth/session composition.
    ("node",       {"code-audit": "codex"}),
    ("express",    {"code-audit": "codex"}),
    ("nextjs",     {"code-audit": "codex"}),
    ("typescript", {"code-audit": "codex"}),
    # Go: parser-heavy, strict typing — codex everywhere it matters.
    ("golang", {"code-audit": "codex", "chain-build": "codex"}),
    ("go",     {"code-audit": "codex"}),
    # Java/Spring: deserialization is king, codex catches more of it.
    ("spring", {"code-audit": "codex"}),
    ("java",   {"code-audit": "codex"}),
    # PHP / Laravel / WP: claude reasons better about taint across the
    # ecosystem's long-standing idioms.
    ("laravel",   {"code-audit": "claude"}),
    ("wordpress", {"code-audit": "claude", "chain-build": "claude"}),
    ("php",       {"code-audit": "claude"}),
]


def _bbcli_argv() -> list[str] | None:
    env = os.environ.get("BBCLI_BIN", "").strip()
    if env:
        return shlex.split(env)
    on_path = shutil.which("bbcli")
    if on_path:
        return [on_path]
    fallback = Path("~/claude-bug-bounty/tools/bbcli.py").expanduser()
    if fallback.exists():
        return [sys.executable, str(fallback)]
    return None


def stack_tokens_for(target: str, timeout: int = 30) -> set[str]:
    """Best-effort fingerprint lookup. Returns a lowercase set of stack
    tokens — framework names, language names, server names. Empty set on
    any failure; the pilot then falls back to default routing."""
    argv = _bbcli_argv()
    if not argv:
        return set()
    # Try two shapes: `bbcli brain fingerprint <target> --json` first
    # (the brain wrapper we landed earlier), then the direct
    # prehunt_fingerprint.py if that is available.
    candidates = [
        argv + ["brain", "fingerprint", target, "--json"],
        argv + ["fingerprint", target, "--json"],
    ]
    for cmd in candidates:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0 or not r.stdout.strip():
            continue
        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError:
            continue
        return _extract_tokens(data)
    return set()


def _extract_tokens(data) -> set[str]:
    """Pick plausible stack tokens out of whatever JSON shape the
    fingerprint tool returns. We accept a flat list, a nested
    {tech|stack|frameworks|languages} dict, or a {recs: [{tech:…}]} list."""
    out: set[str] = set()

    def eat(v):
        if isinstance(v, str):
            out.add(v.strip().lower())
        elif isinstance(v, list):
            for x in v:
                eat(x)
        elif isinstance(v, dict):
            for key in ("tech", "stack", "frameworks", "languages", "name"):
                if key in v:
                    eat(v[key])

    eat(data)
    # Remove empties and anything suspiciously long.
    return {t for t in out if 0 < len(t) < 64}


def resolve_phase_runtime(phase: str, stack_tokens: set[str]) -> tuple[str | None, str | None]:
    """Return (runtime, matched_token) or (None, None) if no override applies.

    Longest matching token wins so "rails" beats "ruby" when both are present.
    """
    if not stack_tokens:
        return (None, None)
    best: tuple[str | None, str | None] = (None, None)
    best_len = -1
    for tok, overrides in STACK_OVERRIDES:
        if tok in stack_tokens and phase in overrides and len(tok) > best_len:
            best = (overrides[phase], tok)
            best_len = len(tok)
    return best
