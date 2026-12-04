"""Tests for the surface taxonomy + surface detection.

Surfaces tag phases so /fingerprint can pick the right campaign
for whatever scope exposes. Four surfaces: web, source, binary,
mobile. Any phase without an explicit mapping defaults to web.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import fingerprint as fp_mod
from argus.surfaces import PHASE_SURFACES, Surface, phases_for, surfaces_for


# -- taxonomy sanity -------------------------------------------------


def test_every_binary_phase_tagged_binary() -> None:
    for p in ("binary-ingest", "binary-analyze", "binary-fuzz",
               "binary-full", "game-arsenal"):
        assert Surface.BINARY in surfaces_for(p), p


def test_every_source_phase_tagged_source() -> None:
    for p in ("source-audit", "code-audit"):
        assert Surface.SOURCE in surfaces_for(p), p


def test_mobile_phase_tagged_mobile() -> None:
    assert Surface.MOBILE in surfaces_for("mobile-app")


def test_web_exploit_phases_stay_web_only() -> None:
    for p in ("xss", "rce", "ssrf", "sqli", "lfi"):
        assert surfaces_for(p) == (Surface.WEB,), p


def test_unknown_phase_defaults_to_web() -> None:
    assert surfaces_for("nonexistent-phase") == (Surface.WEB,)


def test_scope_diff_is_cross_surface() -> None:
    """scope-diff is useful on any surface — assert all four."""
    surfs = set(surfaces_for("scope-diff"))
    assert surfs == {Surface.WEB, Surface.SOURCE,
                       Surface.BINARY, Surface.MOBILE}


def test_phases_for_surface_contains_expected() -> None:
    bin_phases = phases_for(Surface.BINARY)
    assert "binary-fuzz" in bin_phases
    assert "game-arsenal" in bin_phases
    assert "xss" not in bin_phases   # web-only, not mapped to binary


# -- detect_surfaces(handle) -----------------------------------------


def _mk_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                body: str) -> str:
    tgts = tmp_path / "targets"
    (tgts / "h").mkdir(parents=True)
    (tgts / "h" / "SCOPE.md").write_text(body)
    monkeypatch.setattr(fp_mod, "TARGETS_ROOT", tgts)
    return "h"


def test_web_only_scope(tmp_path: Path,
                         monkeypatch: pytest.MonkeyPatch) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### DOMAIN
*.example.com
api.example.com
""")
    assert fp_mod.detect_surfaces(h) == ("web",)


def test_web_plus_source(tmp_path: Path,
                           monkeypatch: pytest.MonkeyPatch) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### DOMAIN
example.com
### SOURCE_CODE
https://github.com/example/app
""")
    surfs = fp_mod.detect_surfaces(h)
    assert "web" in surfs and "source" in surfs


def test_binary_scope(tmp_path: Path,
                        monkeypatch: pytest.MonkeyPatch) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### EXECUTABLE
desktop-app-installer.exe
firmware.bin
""")
    surfs = fp_mod.detect_surfaces(h)
    assert "binary" in surfs


def test_mobile_scope_from_apk(tmp_path: Path,
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### GOOGLE_PLAY_APP_ID
com.example.app
### OTHER_APK
build-release.apk
""")
    surfs = fp_mod.detect_surfaces(h)
    assert "mobile" in surfs


def test_mixed_surface(tmp_path: Path,
                         monkeypatch: pytest.MonkeyPatch) -> None:
    """A real bounty — web app + Android client + GitHub repo."""
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### DOMAIN
*.example.com
### GOOGLE_PLAY_APP_ID
com.example.app
### SOURCE_CODE
https://github.com/example/web
""")
    surfs = set(fp_mod.detect_surfaces(h))
    assert surfs == {"web", "source", "mobile"}


def test_missing_scope_defaults_to_web(tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch,
                                         ) -> None:
    tgts = tmp_path / "targets"
    (tgts / "h").mkdir(parents=True)
    monkeypatch.setattr(fp_mod, "TARGETS_ROOT", tgts)
    assert fp_mod.detect_surfaces("h") == ("web",)


# -- fingerprint() surface integration -------------------------------


def test_fingerprint_result_carries_surfaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### SOURCE_CODE
https://github.com/example/app
""")
    r = fp_mod.fingerprint(h)
    assert "source" in r.surfaces


def test_fingerprint_source_scope_emits_source_campaign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### SOURCE_CODE
https://github.com/example/app
""")
    r = fp_mod.fingerprint(h)
    triggers = [s.trigger for s in r.suggestions]
    assert any("Source available" in t for t in triggers)


def test_fingerprint_binary_scope_emits_binary_campaign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### EXECUTABLE
my-desktop-app.exe
""")
    r = fp_mod.fingerprint(h)
    phases = []
    for s in r.suggestions:
        phases.extend(s.phases)
    assert "binary-ingest" in phases
    assert "binary-analyze" in phases


def test_fingerprint_web_only_scope_no_binary_campaign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Web-only scope should not emit the binary campaign."""
    h = _mk_scope(tmp_path, monkeypatch, """
## In-scope
### DOMAIN
*.example.com
""")
    r = fp_mod.fingerprint(h)
    triggers = [s.trigger for s in r.suggestions]
    assert not any("Binary" in t for t in triggers)
    assert not any("Source" in t for t in triggers)
