"""Tests for the bbcli workspace tools audit (/tools --bbcli)."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import bbcli_tools_audit


@pytest.fixture
def fake_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(bbcli_tools_audit, "BBCLI_TOOLS_ROOT",
                         tmp_path / "bbcli-tools")
    return tmp_path / "bbcli-tools"


def test_missing_root(fake_root: Path) -> None:
    a = bbcli_tools_audit.audit()
    assert a.missing is True


def test_classifies_named_h1_tools(fake_root: Path) -> None:
    fake_root.mkdir()
    for n in ("h1_idor_scanner.py", "h1_oauth_tester.py",
               "hackerone_api.py", "h1_run.sh"):
        (fake_root / n).write_text("")
    a = bbcli_tools_audit.audit()
    tags = {t.name: t.tag for t in a.tools}
    assert tags["h1_idor_scanner.py"] == "platform-h1"
    assert tags["h1_oauth_tester.py"] == "platform-h1"
    assert tags["hackerone_api.py"] == "platform-h1"
    assert tags["h1_run.sh"] == "platform-h1"


def test_new_target_sh_is_target_setup(fake_root: Path) -> None:
    fake_root.mkdir()
    (fake_root / "new_target.sh").write_text("")
    a = bbcli_tools_audit.audit()
    assert a.tools[0].tag == "target-setup"


def test_programs_and_scope_separation(fake_root: Path) -> None:
    fake_root.mkdir()
    (fake_root / "programs_db.py").write_text("")
    (fake_root / "scope_checker.py").write_text("")
    (fake_root / "target_rank.py").write_text("")
    (fake_root / "reports_db.py").write_text("")
    (fake_root / "intel_engine.py").write_text("")
    a = bbcli_tools_audit.audit()
    tags = {t.name: t.tag for t in a.tools}
    assert tags["programs_db.py"] == "programs-db"
    assert tags["scope_checker.py"] == "scope-mgmt"
    assert tags["target_rank.py"] == "target-picking"
    assert tags["reports_db.py"] == "reports"
    assert tags["intel_engine.py"] == "intel"


def test_subdirectory_falls_through_to_directory(fake_root: Path) -> None:
    fake_root.mkdir()
    (fake_root / "random-subdir").mkdir()
    a = bbcli_tools_audit.audit()
    assert a.tools[0].tag == "directory"
    assert a.tools[0].is_dir is True


def test_unknown_script_goes_to_misc(fake_root: Path) -> None:
    fake_root.mkdir()
    (fake_root / "random_helper.py").write_text("")
    a = bbcli_tools_audit.audit()
    assert a.tools[0].tag == "misc"


def test_hidden_entries_skipped(fake_root: Path) -> None:
    fake_root.mkdir()
    (fake_root / ".DS_Store").write_text("")
    (fake_root / "h1_race.py").write_text("")
    a = bbcli_tools_audit.audit()
    assert len(a.tools) == 1
    assert a.tools[0].name == "h1_race.py"


def test_by_tag_groups(fake_root: Path) -> None:
    fake_root.mkdir()
    for n in ("h1_idor_scanner.py", "h1_race.py", "scope_checker.py"):
        (fake_root / n).write_text("")
    a = bbcli_tools_audit.audit()
    buckets = a.by_tag
    assert set(buckets.keys()) == {"platform-h1", "scope-mgmt"}
    assert len(buckets["platform-h1"]) == 2
