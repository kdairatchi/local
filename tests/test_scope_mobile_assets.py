"""Tests for the mobile-asset extractor used by /target lock to
populate apks.txt."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import scope_gate


@pytest.fixture
def targets_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(scope_gate, "TARGETS_ROOT", tmp_path)
    return tmp_path


def _write(root: Path, handle: str, body: str) -> None:
    (root / handle).mkdir(parents=True, exist_ok=True)
    (root / handle / "SCOPE.md").write_text(body)


def test_extract_mobile_assets_returns_empty_without_scope(
    targets_root: Path,
) -> None:
    assert scope_gate.extract_mobile_assets("nope") == []


def test_extract_from_google_play_block(targets_root: Path) -> None:
    _write(targets_root, "h", """# SCOPE — h

## In-scope

### GOOGLE_PLAY_APP_ID
- `com.example.app` · eligible
- `com.example.other` · eligible

## Out-of-scope
""")
    assets = scope_gate.extract_mobile_assets("h")
    assert "com.example.app" in assets
    assert "com.example.other" in assets


def test_extract_from_apple_store_block(targets_root: Path) -> None:
    _write(targets_root, "h", """# SCOPE — h

## In-scope

### APPLE_STORE_APP_ID
- `https://apps.apple.com/us/app/example/id1234` · eligible
""")
    assets = scope_gate.extract_mobile_assets("h")
    assert len(assets) == 1
    assert "apps.apple.com" in assets[0]


def test_extract_mixed_blocks(targets_root: Path) -> None:
    _write(targets_root, "h", """# SCOPE

## In-scope

### DOMAIN
- `api.example.com`

### GOOGLE_PLAY_APP_ID
- `com.example.app`

### APPLE_STORE_APP_ID
- `https://apps.apple.com/us/app/example/id1`

### OTHER_APK
- `https://cdn.example.com/release.apk`
""")
    assets = scope_gate.extract_mobile_assets("h")
    assert "com.example.app" in assets
    assert any("apps.apple.com" in a for a in assets)
    assert any(a.endswith(".apk") for a in assets)
    # DOMAIN entries must NOT appear.
    assert "api.example.com" not in assets


def test_extract_dedupes_preserving_order(targets_root: Path) -> None:
    _write(targets_root, "h", """## In-scope

### GOOGLE_PLAY_APP_ID
- `com.a`
- `com.b`
- `com.a`

### OTHER_APK
- `com.b`
""")
    assets = scope_gate.extract_mobile_assets("h")
    assert assets == ["com.a", "com.b"]


def test_extract_returns_empty_when_only_domain_blocks(
    targets_root: Path,
) -> None:
    _write(targets_root, "h", """## In-scope

### DOMAIN
- `example.com`
- `api.example.com`
""")
    assert scope_gate.extract_mobile_assets("h") == []
