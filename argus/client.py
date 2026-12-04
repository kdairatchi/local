"""Thin client for llama-server's OpenAI-compatible API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Protocol

import httpx


@dataclass
class Progress:
    total: int
    cached: int
    processed: int
    time_ms: float


@dataclass
class Timings:
    cache_n: int = 0
    prompt_n: int = 0
    prompt_ms: float = 0.0
    prompt_per_second: float = 0.0
    predicted_n: int = 0
    predicted_ms: float = 0.0
    predicted_per_second: float = 0.0

    @classmethod
    def from_dict(cls, d: dict | None) -> "Timings":
        d = d or {}
        return cls(**{k: d.get(k, 0) or 0 for k in cls.__dataclass_fields__})

    @property
    def context_tokens(self) -> int:
        """Tokens in context after this response (prompt incl. cache + generated)."""
        return self.cache_n + self.prompt_n + self.predicted_n


@dataclass
class ChatResult:
    content: str = ""
    reasoning: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    finish_reason: str | None = None
    timings: Timings = field(default_factory=Timings)

    def to_message(self) -> dict:
        """Assistant message to append to history, byte-identical across turns.

        reasoning_content is kept because the chat template re-renders it;
        dropping it would change the prompt prefix and break the KV cache.
        """
        msg: dict[str, Any] = {"role": "assistant", "content": self.content}
        if self.reasoning:
            msg["reasoning_content"] = self.reasoning
        if self.tool_calls:
            msg["tool_calls"] = self.tool_calls
        return msg


@dataclass
class StreamHandlers:
    on_progress: Callable[[Progress], None] = lambda p: None
    on_reasoning: Callable[[str], None] = lambda s: None
    on_content: Callable[[str], None] = lambda s: None
    on_tool_call_start: Callable[[str], None] = lambda name: None


class ChatClient(Protocol):
    def chat(self, messages: list[dict], tools: list[dict], *, max_tokens: int,
             reasoning_effort: str, temperature: float, sampling: dict | None = None,
             handlers: StreamHandlers | None = None) -> ChatResult: ...

    def count_tokens(self, text: str) -> int: ...


class ServerError(RuntimeError):
    pass


class LlamaClient:
    def __init__(self, base_url: str, timeout: float = 3600.0):
        self.base_url = base_url.rstrip("/")
        # Long read timeout: a cold 64k prompt took ~20 min on the M4.
        self.http = httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0))

    def health(self) -> bool:
        try:
            return self.http.get(f"{self.base_url}/health").json().get("status") == "ok"
        except (httpx.HTTPError, ValueError):
            return False

    def props(self) -> dict:
        return self.http.get(f"{self.base_url}/props").json()

    def count_tokens(self, text: str) -> int:
        r = self.http.post(f"{self.base_url}/tokenize", json={"content": text})
        r.raise_for_status()
        return len(r.json()["tokens"])

    # -- KV cache persistence (needs llama-server --slot-save-path) ----------

    # Note: never probe support with a dummy restore. A failed restore clears
    # the slot, wiping the in-memory prompt cache.

    def slot_save(self, filename: str) -> int:
        """Save slot 0's KV cache. Returns tokens saved, 0 on failure, -1 if the
        server has no --slot-save-path."""
        try:
            r = self.http.post(f"{self.base_url}/slots/0?action=save", json={"filename": filename})
            if r.status_code == 501:
                return -1
            return r.json().get("n_saved", 0) if r.status_code == 200 else 0
        except (httpx.HTTPError, ValueError):
            return 0

    def slot_restore(self, filename: str) -> int:
        """Load a saved KV cache into slot 0; returns tokens restored (0 on failure)."""
        try:
            r = self.http.post(f"{self.base_url}/slots/0?action=restore", json={"filename": filename})
            return r.json().get("n_restored", 0) if r.status_code == 200 else 0
        except (httpx.HTTPError, ValueError):
            return 0

    def chat(self, messages, tools, *, max_tokens, reasoning_effort, temperature,
             sampling=None, handlers=None) -> ChatResult:
        handlers = handlers or StreamHandlers()
        body = {
            "messages": messages,
            "tools": tools or None,
            "stream": True,
            "return_progress": True,
            "cache_prompt": True,
            "id_slot": 0,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "chat_template_kwargs": {"reasoning_effort": reasoning_effort},
            # Sampler params don't affect the cached prompt prefix.
            **(sampling or {}),
        }
        with self.http.stream("POST", f"{self.base_url}/v1/chat/completions", json=body) as r:
            if r.status_code != 200:
                r.read()
                raise ServerError(f"HTTP {r.status_code}: {r.text[:500]}")
            return accumulate(_sse_events(r.iter_lines()), handlers)


class LMStudioClient:
    """Alternative backend — LM Studio's OpenAI-compatible server on :1234.

    Implements the same ChatClient Protocol as LlamaClient so Agent can swap
    in without any awareness. LM Studio does not expose llama-server's
    /tokenize, /props, or /slots endpoints, so those methods degrade:
      count_tokens  → chars/4 estimate (good enough for the soft-limit check)
      props         → loaded model metadata from LM Studio's native API
      slot_save/restore → no-op (-1 / 0) so Agent skips KV caching

    Reasoning extraction: Qwen3 variants loaded in LM Studio emit
    reasoning inside <think>...</think> blocks on the content stream (no
    separate reasoning_content SSE field). We split those out to match
    LlamaClient's ChatResult shape.
    """

    def __init__(self, base_url: str, api_key: str = "lm-studio", timeout: float = 3600.0):
        self.base_url = base_url.rstrip("/")
        if not self.base_url.endswith("/v1"):
            self.base_url = self.base_url + "/v1"
        self.api_key = api_key
        self.model: str | None = None  # resolved on first chat()
        self.http = httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0))

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    def health(self) -> bool:
        try:
            return self.http.get(f"{self.base_url}/models", headers=self._headers()).status_code == 200
        except httpx.HTTPError:
            return False

    def list_models(self) -> list[str]:
        records = self._model_records()
        if records:
            chat = [m for m in records
                    if m.get("type") not in ("embedding", "embeddings") and m.get("id")]
            chat.sort(key=lambda m: m.get("state") != "loaded")
            return [m["id"] for m in chat]
        try:
            r = self.http.get(f"{self.base_url}/models", headers=self._headers())
            return [m.get("id", "") for m in r.json().get("data", []) if m.get("id")]
        except (httpx.HTTPError, ValueError):
            return []

    def _model_records(self) -> list[dict]:
        """Return LM Studio runtime metadata, including loaded context size."""
        server_root = self.base_url.removesuffix("/v1")
        try:
            r = self.http.get(f"{server_root}/api/v1/models", headers=self._headers())
            r.raise_for_status()
            models = r.json().get("models", [])
            records: list[dict] = []
            for model in models:
                if not isinstance(model, dict) or not model.get("key"):
                    continue
                instances = model.get("loaded_instances") or []
                if instances:
                    for instance in instances:
                        records.append({
                            "id": instance.get("id") or model["key"],
                            "model_key": model["key"],
                            "type": model.get("type"),
                            "state": "loaded",
                            "loaded_context_length":
                                (instance.get("config") or {}).get("context_length", 0),
                            "max_context_length": model.get("max_context_length", 0),
                        })
                else:
                    records.append({
                        "id": model["key"],
                        "model_key": model["key"],
                        "type": model.get("type"),
                        "state": "not-loaded",
                        "max_context_length": model.get("max_context_length", 0),
                    })
            return records
        except (httpx.HTTPError, ValueError):
            # LM Studio before 0.4 exposed equivalent metadata through v0.
            try:
                r = self.http.get(f"{server_root}/api/v0/models", headers=self._headers())
                r.raise_for_status()
                return [m for m in r.json().get("data", []) if isinstance(m, dict)]
            except (httpx.HTTPError, ValueError):
                return []

    def _pick_model(self) -> str:
        if self.model:
            return self.model
        env = (os.environ.get("LMSTUDIO_MODEL")
               or os.environ.get("ARGUS_MODEL"))
        if env:
            self.model = env
            return env
        models = self.list_models()
        if not models:
            raise ServerError("LM Studio reports no loaded models; load one in the GUI")
        self.model = models[0]
        return self.model

    def props(self) -> dict:
        model = self._pick_model()
        records = self._model_records()
        record = next((m for m in records
                       if model in (m.get("id"), m.get("model_key"))), {})
        n_ctx = int(record.get("loaded_context_length") or 0)
        return {
            "model_path": model,
            "default_generation_settings": {"n_ctx": n_ctx},
        }

    def count_tokens(self, text: str) -> int:
        # chars/4 is the standard GPT-ish estimate; precise enough for the
        # soft-limit check in Agent.
        return max(1, len(text) // 4)

    def slot_save(self, filename: str) -> int:
        return -1  # unsupported — Agent treats -1 as "do not try again"

    def slot_restore(self, filename: str) -> int:
        return 0

    def chat(self, messages, tools, *, max_tokens, reasoning_effort, temperature,
             sampling=None, handlers=None) -> ChatResult:
        handlers = handlers or StreamHandlers()
        body = {
            "model": self._pick_model(),
            "messages": messages,
            "stream": True,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        # Sampling params are best-effort — LM Studio ignores unknown keys.
        if sampling:
            body.update(sampling)

        with self.http.stream(
            "POST", f"{self.base_url}/chat/completions",
            json=body, headers=self._headers(),
        ) as r:
            if r.status_code != 200:
                r.read()
                raise ServerError(f"HTTP {r.status_code}: {r.text[:500]}")
            return _accumulate_openai_compat(_sse_events(r.iter_lines()), handlers)


def _split_reasoning(content: str) -> tuple[str, str]:
    """Pull <think>...</think> blocks out of a Qwen-style content stream.

    Returns (clean_content, reasoning). The agent appends reasoning back to
    the assistant message so the KV cache stays byte-identical across turns.
    """
    import re
    reasoning_parts = re.findall(r"<think>(.*?)</think>", content, flags=re.DOTALL)
    clean = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
    return clean, "\n".join(reasoning_parts)


def _accumulate_openai_compat(events: Iterator[dict], handlers: StreamHandlers) -> ChatResult:
    """OpenAI-compat stream accumulator. Same shape as accumulate() but with
    no prompt_progress / timings events (LM Studio does not emit them) and
    a post-pass to split <think>...</think> reasoning from content.
    """
    res = ChatResult()
    calls: dict[int, dict] = {}
    content: list[str] = []
    reasoning: list[str] = []
    for ev in events:
        for choice in ev.get("choices", []):
            delta = choice.get("delta") or {}
            # Some LM Studio runtimes already split reasoning into
            # reasoning_content — honor it when present.
            if delta.get("reasoning_content"):
                reasoning.append(delta["reasoning_content"])
                handlers.on_reasoning(delta["reasoning_content"])
            if delta.get("content"):
                content.append(delta["content"])
                handlers.on_content(delta["content"])
            for tc in delta.get("tool_calls") or []:
                slot = calls.setdefault(tc.get("index", 0), {
                    "id": "", "type": "function", "function": {"name": "", "arguments": ""}})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    slot["function"]["name"] += fn["name"]
                    handlers.on_tool_call_start(slot["function"]["name"])
                if fn.get("arguments"):
                    slot["function"]["arguments"] += fn["arguments"]
            if choice.get("finish_reason"):
                res.finish_reason = choice["finish_reason"]

    raw = "".join(content)
    # If reasoning hasn't been split out of the stream yet, do it now.
    if not reasoning and "<think>" in raw:
        clean, think = _split_reasoning(raw)
        res.content = clean
        res.reasoning = think
    else:
        res.content = raw
        res.reasoning = "".join(reasoning)

    res.tool_calls = [calls[i] for i in sorted(calls)]
    for i, tc in enumerate(res.tool_calls):
        tc["id"] = tc["id"] or f"call_{i}"
    return res


def _sse_events(lines: Iterator[str]) -> Iterator[dict]:
    for line in lines:
        if not line.startswith("data: "):
            continue
        data = line[6:].strip()
        if data == "[DONE]":
            return
        event = json.loads(data)
        if "error" in event:
            raise ServerError(str(event["error"]))
        yield event


def accumulate(events: Iterator[dict], handlers: StreamHandlers) -> ChatResult:
    """Fold streamed chunks into a ChatResult, firing handlers as data arrives."""
    res = ChatResult()
    calls: dict[int, dict] = {}
    content, reasoning = [], []
    for ev in events:
        if "prompt_progress" in ev:
            p = ev["prompt_progress"]
            handlers.on_progress(Progress(p.get("total", 0), p.get("cache", 0),
                                          p.get("processed", 0), p.get("time_ms", 0)))
        if "timings" in ev:
            res.timings = Timings.from_dict(ev["timings"])
        for choice in ev.get("choices", []):
            delta = choice.get("delta") or {}
            if delta.get("reasoning_content"):
                reasoning.append(delta["reasoning_content"])
                handlers.on_reasoning(delta["reasoning_content"])
            if delta.get("content"):
                content.append(delta["content"])
                handlers.on_content(delta["content"])
            for tc in delta.get("tool_calls") or []:
                slot = calls.setdefault(tc.get("index", 0), {
                    "id": "", "type": "function", "function": {"name": "", "arguments": ""}})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    slot["function"]["name"] += fn["name"]
                    handlers.on_tool_call_start(slot["function"]["name"])
                if fn.get("arguments"):
                    slot["function"]["arguments"] += fn["arguments"]
            if choice.get("finish_reason"):
                res.finish_reason = choice["finish_reason"]
    res.content = "".join(content)
    res.reasoning = "".join(reasoning)
    res.tool_calls = [calls[i] for i in sorted(calls)]
    for i, tc in enumerate(res.tool_calls):
        tc["id"] = tc["id"] or f"call_{i}"
    return res
