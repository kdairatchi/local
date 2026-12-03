from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus.agent import Agent
from argus.client import ChatResult, Timings
from argus.config import Config
from argus.permissions import Permissions


def call(name: str, args: dict | str, cid: str = "c1") -> dict:
    raw = args if isinstance(args, str) else json.dumps(args)
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": raw}}


def reply(content: str = "", tool_calls: list | None = None, ctx: int = 100) -> ChatResult:
    return ChatResult(content=content, tool_calls=tool_calls or [],
                      finish_reason="tool_calls" if tool_calls else "stop",
                      timings=Timings(cache_n=ctx - 10, prompt_n=5, predicted_n=5))


class FakeClient:
    """Replays canned ChatResults and records what was sent."""

    def __init__(self, responses: list[ChatResult]):
        self.responses = list(responses)
        self.sent: list[list[dict]] = []
        self.tools_sent: list[list[dict]] = []

    def chat(self, messages, tools, **kw):
        self.sent.append(json.loads(json.dumps(messages)))
        self.tools_sent.append(tools)
        return self.responses.pop(0)

    def count_tokens(self, text: str) -> int:
        return len(text) // 4 + 1


@pytest.fixture(autouse=True)
def _isolate_digest_cache(tmp_path_factory, monkeypatch):
    """Keep every test's digest cache private. compact_cached writes to
    ~/.argus/cache by default, which would leak between tests and between
    the test run and the user's real home. Pin it per-test."""
    from argus import digest
    cache_dir = tmp_path_factory.mktemp("argus-cache")
    monkeypatch.setattr(digest, "CACHE_DIR", cache_dir)
    monkeypatch.setattr(digest, "CACHE_PATH", cache_dir / "digest-compact.txt")


@pytest.fixture
def workdir(tmp_path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def make_agent(workdir, monkeypatch):
    def make(responses, answers=None, **cfg_kw):
        cfg_kw.setdefault("shared_skill_dirs", [])
        cfg_kw.setdefault("kv_dir", str(workdir / "kv"))
        # Digest injection reads the user's real ~/.claude-bug-bounty journal;
        # off by default in tests so Agent-shape tests aren't noised by it.
        # Tests that need it can pass digest_in_context=True explicitly.
        cfg_kw.setdefault("digest_in_context", False)
        cfg = Config(home_dir=workdir / "home", **cfg_kw)
        # Exclude the argus package's own skills from discovery so a new
        # SKILL.md written during this project's development doesn't bloat
        # the system prompt past a tight test soft_limit. Agent-shape tests
        # need a predictable prompt size.
        monkeypatch.setattr(
            type(cfg), "skills_dirs",
            property(lambda self: [workdir / "skills"]),
        )
        answers = list(answers or [])
        perms = Permissions(cfg.auto_allow, lambda name, args: answers.pop(0) if answers else "n")
        client = FakeClient(responses)
        return Agent(cfg, client, perms), client
    return make
