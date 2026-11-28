"""Permission checks for tools that change things."""

from __future__ import annotations

from typing import Callable

from argus.tools.registry import Tool

# ask(tool_name, args) -> "y" (once), "a" (always this session), or "n" (deny)
AskFn = Callable[[str, dict], str]


class Permissions:
    def __init__(self, auto_allow: list[str], ask: AskFn, yolo: bool = False):
        self.allowed = set(auto_allow)
        self.ask = ask
        self.yolo = yolo

    def check(self, tool: Tool, args: dict) -> bool:
        if self.yolo or tool.read_only or tool.name in self.allowed:
            return True
        answer = self.ask(tool.name, args)
        if answer == "a":
            self.allowed.add(tool.name)
        return answer in ("y", "a")
