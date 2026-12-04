"""Tests for scope_gate.extract_binary_assets.

Mirrors the mobile-asset extraction tests. Pulls EXECUTABLE,
BINARY, DOWNLOADABLE, FIRMWARE, OTHER_BIN, DESKTOP_APP blocks
from SCOPE.md and returns the identifier list that /target lock
seeds into ~/.argus/runs/<h>/binaries.txt.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import scope_gate as sg_mod


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "targets"
    (root / "h").mkdir(parents=True)
    monkeypatch.setattr(sg_mod, "TARGETS_ROOT", root)
    return root / "h"


def _write_scope(tree_: Path, body: str) -> None:
    (tree_ / "SCOPE.md").write_text(body)


def test_empty_when_no_scope_md(tmp_path: Path,
                                   monkeypatch: pytest.MonkeyPatch,
                                   ) -> None:
    monkeypatch.setattr(sg_mod, "TARGETS_ROOT", tmp_path / "x")
    assert sg_mod.extract_binary_assets("absent") == []


def test_empty_when_no_binary_headings(tree: Path) -> None:
    _write_scope(tree, """
## In-scope
### DOMAIN
*.example.com
""")
    assert sg_mod.extract_binary_assets("h") == []


def test_executable_block_parsed(tree: Path) -> None:
    _write_scope(tree, """
## In-scope
### EXECUTABLE
- `desktop-app-installer.exe`
- `agent.dmg`
### DOMAIN
example.com
""")
    assert sg_mod.extract_binary_assets("h") == \
        ["desktop-app-installer.exe", "agent.dmg"]


def test_multiple_binary_headings_merged(tree: Path) -> None:
    _write_scope(tree, """
## In-scope
### EXECUTABLE
- `installer.exe`
### FIRMWARE
- `device-firmware.bin`
### DOWNLOADABLE
- `https://cdn.example.com/agent.pkg`
""")
    assets = sg_mod.extract_binary_assets("h")
    assert "installer.exe" in assets
    assert "device-firmware.bin" in assets
    assert "https://cdn.example.com/agent.pkg" in assets
    assert len(assets) == 3


def test_dedupes_within_headings(tree: Path) -> None:
    _write_scope(tree, """
## In-scope
### EXECUTABLE
- `app.exe`
- `app.exe`
### OTHER_BIN
- `app.exe`
""")
    assert sg_mod.extract_binary_assets("h") == ["app.exe"]


def test_stops_at_next_heading(tree: Path) -> None:
    _write_scope(tree, """
## In-scope
### EXECUTABLE
- `only-this.exe`
### DOMAIN
- `example.com`
- `example.net`
""")
    # DOMAIN items must not leak into the binary list.
    assert sg_mod.extract_binary_assets("h") == ["only-this.exe"]
