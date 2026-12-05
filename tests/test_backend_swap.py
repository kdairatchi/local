"""Tests for /backend hot-swap (argus/__main__.py:_swap_backend)
and the profile-preferred backend auto-swap on /profile.

These cover the untested surface shipped in commits e08438e
(/backend) and fbfc0d1 (profile.backend + auto-swap). The audit at
6ba98a5 called this out as a gap.

The helper under test — _swap_backend — rebuilds agent.client in
place after a .health() probe. We mock health() and the two client
constructors so no network goes out.
"""
from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import MagicMock, patch

import pytest

from argus import __main__ as cli
from argus.config import DEFAULT_URLS


# --- tiny fakes stand in for Agent + its dependencies ------------------


@dataclass
class _Cfg:
    backend: str = "lmstudio"
    server_url: str = "http://localhost:1234"
    api_key: str | None = None


class _FakeAgent:
    """Just the surface _swap_backend touches on an Agent."""

    def __init__(self, backend: str = "lmstudio") -> None:
        self.cfg = _Cfg(backend=backend,
                         server_url=DEFAULT_URLS[backend])
        # Original client — must be preserved if the swap refuses.
        self.client = MagicMock(name=f"orig-{backend}-client")
        self.client.health = MagicMock(return_value=True)


class _FakeConsole:
    """Captures what _swap_backend would print."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def print(self, *a, **_kw) -> None:  # noqa: D401 - console interface
        self.lines.append(" ".join(str(x) for x in a))


# --- _swap_backend ----------------------------------------------------


def test_swap_backend_unknown_name_refused() -> None:
    agent = _FakeAgent("lmstudio")
    console = _FakeConsole()

    ok = cli._swap_backend(agent, "ollama", console)

    assert ok is False
    assert agent.cfg.backend == "lmstudio"
    assert any("unknown backend" in line for line in console.lines)


def test_swap_backend_same_backend_is_a_noop() -> None:
    agent = _FakeAgent("llama")
    console = _FakeConsole()

    ok = cli._swap_backend(agent, "llama", console)

    assert ok is False
    assert agent.cfg.backend == "llama"
    assert any("already on" in line for line in console.lines)


def test_swap_backend_target_unreachable_keeps_current() -> None:
    """Probe fails — client / cfg must not change. This is the
    guarantee /backend relies on to never leave a dead session."""
    agent = _FakeAgent("lmstudio")
    original_client = agent.client
    console = _FakeConsole()

    probe_client = MagicMock(name="probe-llama")
    probe_client.health = MagicMock(return_value=False)

    # _swap_backend does `from argus.client import ...` inside the
    # function body, so we patch argus.client (the resolution site),
    # not cli (where the module-level import never happened).
    with patch("argus.client.LlamaClient", return_value=probe_client), \
         patch("argus.client.LMStudioClient", return_value=MagicMock()):
        ok = cli._swap_backend(agent, "llama", console)

    assert ok is False
    assert agent.cfg.backend == "lmstudio"
    assert agent.client is original_client
    assert any("not reachable" in line for line in console.lines)


def test_swap_backend_happy_path_commits_swap() -> None:
    agent = _FakeAgent("lmstudio")
    console = _FakeConsole()

    probe_client = MagicMock(name="probe-llama")
    probe_client.health = MagicMock(return_value=True)

    with patch("argus.client.LlamaClient", return_value=probe_client):
        ok = cli._swap_backend(agent, "llama", console)

    assert ok is True
    assert agent.cfg.backend == "llama"
    assert agent.cfg.server_url == DEFAULT_URLS["llama"]
    assert agent.client is probe_client
    assert any("switched to" in line for line in console.lines)


def test_swap_backend_quiet_mode_suppresses_messages() -> None:
    """Profile auto-swap passes quiet=True so its own line is the
    only output. Verifies refusal paths respect quiet too."""
    agent = _FakeAgent("lmstudio")
    console = _FakeConsole()

    ok = cli._swap_backend(agent, "lmstudio", console, quiet=True)

    assert ok is False
    assert console.lines == []


def test_swap_backend_llama_hint_names_sift_llama_up() -> None:
    """On llama-unreachable refusal, the hint must mention sift-llama
    so the operator knows how to start it. Non-quiet mode only."""
    agent = _FakeAgent("lmstudio")
    console = _FakeConsole()

    probe_client = MagicMock(name="probe-llama")
    probe_client.health = MagicMock(return_value=False)

    with patch("argus.client.LlamaClient", return_value=probe_client):
        cli._swap_backend(agent, "llama", console)

    assert any("sift-llama up" in line for line in console.lines)


# --- Profile.backend wiring -------------------------------------------


def test_every_builtin_profile_backend_pref_is_valid() -> None:
    """Every Profile.backend value must be a backend sift supports.
    Catches typos ('lmsdudio') at import time."""
    from argus.config import BACKENDS
    from argus.profiles import PROFILES

    for name, prof in PROFILES.items():
        if prof.backend is None:
            continue
        assert prof.backend in BACKENDS, (
            f"profile {name!r} prefers unknown backend "
            f"{prof.backend!r}; want one of {BACKENDS}")


def test_pentest_profile_prefers_llama_speed_matters() -> None:
    """Documented policy: pentest profile wants fast local turns
    over big-model latency. If this flips, the test must flip too
    (and the commit message should say why)."""
    from argus.profiles import PROFILES
    assert PROFILES["pentest"].backend == "llama"


def test_coding_and_research_prefer_lmstudio() -> None:
    """Documented policy: code reasoning + research depth prefer
    the bigger LM Studio model over llama-server's local Qwen."""
    from argus.profiles import PROFILES
    assert PROFILES["coding"].backend == "lmstudio"
    assert PROFILES["research"].backend == "lmstudio"


def test_all_profiles_declare_a_backend_preference() -> None:
    """Every built-in profile has a backend preference today. If
    that changes, update this test. Its purpose is to flag the
    case where someone adds a new profile and forgets the field."""
    from argus.profiles import PROFILES
    for name, prof in PROFILES.items():
        assert prof.backend is not None, (
            f"profile {name!r} missing a backend preference — "
            "add one or explicitly set backend=None with a comment")
