"""Tests for the autopilot family — crash recovery, retro, picker, override
feedback, journal GC.

Each test stubs `SHARED_JOURNAL` to a tmp path on every affected module so
runs never touch the real ~/.claude-bug-bounty/hunt_journal.jsonl.

These mirror the ad-hoc smoke tests I was running inline during development,
so any regression on the TZ fix or on phase-timing logic will fail here
instead of silently returning wrong row counts in production.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from argus import (
    autopilot, retro, target_picker, override_feedback, journal_gc, digest,
)
from argus.stack_routing import resolve_phase_runtime


ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _iso(offset_s: float = 0.0) -> str:
    return time.strftime(ISO_FMT, time.gmtime(time.time() - offset_s))


def _write(path: Path, **fields) -> None:
    path.open("a").write(json.dumps({"schema_version": 2, **fields}) + "\n")


@pytest.fixture
def journal(tmp_path, monkeypatch):
    """Point every journal-reader at a fresh tmp JSONL."""
    j = tmp_path / "hunt_journal.jsonl"
    for mod in (autopilot, retro, target_picker,
                override_feedback, journal_gc):
        monkeypatch.setattr(mod, "SHARED_JOURNAL", j)
    return j


# ---------------------------------------------------------------------------
# dead_end_classes  (TZ-sensitive — regressions here = broken retro)
# ---------------------------------------------------------------------------

def test_dead_end_classes_flags_class_with_no_wins(journal):
    for _ in range(4):
        _write(journal, ts=_iso(), target="t", severity="informational",
               vuln_class="xss", technique="brain:claude")
    assert autopilot.dead_end_classes("t") == {"xss"}


def test_dead_end_classes_spares_class_with_any_win(journal):
    for _ in range(4):
        _write(journal, ts=_iso(), target="t", severity="informational",
               vuln_class="xss", technique="brain:claude")
    _write(journal, ts=_iso(), target="t", severity="high",
           vuln_class="xss", technique="brain:claude")
    assert "xss" not in autopilot.dead_end_classes("t")


def test_dead_end_classes_respects_30d_window(journal):
    for _ in range(4):
        _write(journal, ts=_iso(offset_s=60 * 86400), target="t",
               severity="informational", vuln_class="xss",
               technique="brain:claude")
    assert autopilot.dead_end_classes("t") == set()


# ---------------------------------------------------------------------------
# crashed_phases_for
# ---------------------------------------------------------------------------

def test_crashed_phase_detected_when_phase_start_overdue(journal):
    # recon timeout = 900s; a 20-min-old phase-start with no end should flag.
    _write(journal, ts=_iso(offset_s=20 * 60), target="t",
           action="phase-start", technique="auto:recon")
    assert autopilot.crashed_phases_for("t") == ["recon"]


def test_crashed_phase_not_flagged_when_phase_still_within_timeout(journal):
    # code-audit timeout = 1800s; 10 min old is still live.
    _write(journal, ts=_iso(offset_s=10 * 60), target="t",
           action="phase-start", technique="auto:code-audit")
    assert "code-audit" not in autopilot.crashed_phases_for("t")


def test_crashed_phase_cleared_when_later_end_exists(journal):
    _write(journal, ts=_iso(offset_s=50 * 60), target="t",
           action="phase-start", technique="auto:chain-build")
    _write(journal, ts=_iso(offset_s=40 * 60), target="t",
           action="phase-end", technique="auto:chain-build")
    assert autopilot.crashed_phases_for("t") == []


# ---------------------------------------------------------------------------
# load_target_config
# ---------------------------------------------------------------------------

def test_load_target_config_round_trips(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: home)
    cfg_dir = home / ".argus" / "targets"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "h.toml").write_text(
        'phases = ["recon", "code-audit"]\n'
        "budget_s = 3600\n"
        "max_findings = 10\n\n"
        "[runtime_overrides]\n"
        'code-audit = "claude"\n'
    )
    cfg = autopilot.load_target_config("h")
    assert cfg["phases"] == ("recon", "code-audit")
    assert cfg["budget_s"] == 3600
    assert cfg["max_findings"] == 10
    assert cfg["runtime_overrides"]["code-audit"] == "claude"


def test_load_target_config_empty_for_missing_or_corrupt(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: home)
    (home / ".argus" / "targets").mkdir(parents=True)
    (home / ".argus" / "targets" / "bad.toml").write_text("this is not [toml")
    assert autopilot.load_target_config("nonexistent") == {}
    assert autopilot.load_target_config("bad") == {}


# ---------------------------------------------------------------------------
# retro.compute
# ---------------------------------------------------------------------------

def test_retro_classifies_worked_and_dead(journal):
    for _ in range(2):
        _write(journal, ts=_iso(), target="t", severity="high",
               vuln_class="ssti", technique="brain:claude")
    for _ in range(4):
        _write(journal, ts=_iso(), target="t", severity="informational",
               vuln_class="xss", technique="brain:claude")
    r = retro.compute("t")
    assert r.total_wins == 2
    assert r.total_attempts == 6
    assert [c.vuln_class for c in r.worked] == ["ssti"]
    assert [c.vuln_class for c in r.dead] == ["xss"]
    assert "xss" not in r.try_next
    assert "rce" in r.try_next or "ssrf" in r.try_next


# ---------------------------------------------------------------------------
# target_picker.rank
# ---------------------------------------------------------------------------

def test_picker_ranks_high_payout_above_cold_target(journal):
    # hot: 2 highs in 1 pilot-hour
    for _ in range(2):
        _write(journal, ts=_iso(), target="hot", severity="high",
               vuln_class="rce", technique="brain:claude")
    _write(journal, ts=_iso(), target="hot", action="pilot-end",
           duration_s=3600, technique="auto:pilot")
    # cold: 4 informationals, same pilot time, no wins
    for _ in range(4):
        _write(journal, ts=_iso(), target="cold", severity="informational",
               vuln_class="sqli", technique="brain:claude")
    _write(journal, ts=_iso(), target="cold", action="pilot-end",
           duration_s=3600, technique="auto:pilot")

    ranked = target_picker.rank()
    handles = [r.handle for r in ranked]
    assert handles[0] == "hot"
    assert "cold" in handles


# ---------------------------------------------------------------------------
# override_feedback.analyze
# ---------------------------------------------------------------------------

def test_override_feedback_classifies_pays_vs_not_helpful(journal):
    now = time.time()

    def write_override_block(target, token, win_in_window):
        ts_o = time.strftime(ISO_FMT, time.gmtime(now))
        _write(journal, ts=ts_o, target=target, action="runtime-override",
               matched_token=token, runtime="claude", technique="auto:code-audit")
        if win_in_window:
            ts_w = time.strftime(ISO_FMT, time.gmtime(now + 60))
            _write(journal, ts=ts_w, target=target, severity="high",
                   vuln_class="ssti", technique="brain:claude")

    for t in ("a", "b", "c"):
        write_override_block(t, "rails", True)
    for t in ("d", "e", "f"):
        write_override_block(t, "go", False)

    stats = {s.matched_token: s for s in override_feedback.analyze()}
    assert stats["rails"].verdict == "pays"
    assert stats["go"].verdict == "not-helpful"
    assert ("go", "code-audit") in override_feedback.recommended_removals()


# ---------------------------------------------------------------------------
# journal_gc.run
# ---------------------------------------------------------------------------

def test_gc_keeps_medium_plus_and_tail_per_target(journal):
    # 30 old informationals + 1 old high + 5 recent lows + 1 malformed
    for _ in range(30):
        _write(journal, ts=_iso(offset_s=120 * 86400), target="t1",
               severity="informational", vuln_class="xss",
               technique="brain:claude")
    _write(journal, ts=_iso(offset_s=120 * 86400), target="t1",
           severity="high", vuln_class="rce", technique="brain:codex")
    for _ in range(5):
        _write(journal, ts=_iso(offset_s=10 * 86400), target="t2",
               severity="low", vuln_class="cors", technique="brain:lmstudio")
    journal.open("a").write("this is not json\n")

    res = journal_gc.run(before_days=90, keep_per_target=20, dry_run=False)
    assert res.dropped > 0
    survived = journal.read_text().splitlines()
    assert any(json.loads(l).get("severity") == "high"
               for l in survived if l.startswith("{"))
    assert "this is not json" in survived


def test_gc_dry_run_does_not_mutate_file(journal):
    for _ in range(10):
        _write(journal, ts=_iso(offset_s=120 * 86400), target="t",
               severity="informational", vuln_class="x", technique="brain:c")
    before = journal.read_text()
    res = journal_gc.run(before_days=90, keep_per_target=5, dry_run=True)
    after = journal.read_text()
    assert res.dry_run is True
    assert before == after


def test_gc_drops_garbage_handle_rows(journal):
    # Mix of legit and garbage-handle targets. All recent (within keep
    # window), all informational — the only reason to drop them is the
    # sanity filter on `target`.
    _write(journal, ts=_iso(offset_s=86400), target="mapbox",
           severity="informational", vuln_class="xss", technique="brain:c")
    _write(journal, ts=_iso(offset_s=86400), target="acme",
           severity="informational", vuln_class="xss", technique="brain:c")
    _write(journal, ts=_iso(offset_s=86400),
           target='{"query":"{__typename}"}',
           severity="informational", vuln_class="xss", technique="brain:c")
    _write(journal, ts=_iso(offset_s=86400),
           target='aura.context={"mode":"proxy"}',
           severity="informational", vuln_class="xss", technique="brain:c")
    _write(journal, ts=_iso(offset_s=86400), target="local",
           severity="informational", vuln_class="xss", technique="brain:c")

    res = journal_gc.run(before_days=90, keep_per_target=20, dry_run=False)
    assert res.reason_counts.get("garbage-handle") == 2
    survived = [json.loads(l) for l in journal.read_text().splitlines()
                if l.startswith("{")]
    survived_targets = {e.get("target") for e in survived}
    assert "mapbox" in survived_targets
    assert "acme" in survived_targets
    assert "local" in survived_targets  # legit sentinel, not garbage
    assert '{"query":"{__typename}"}' not in survived_targets
    assert 'aura.context={"mode":"proxy"}' not in survived_targets


def test_gc_preserves_garbage_when_flag_disabled(journal):
    _write(journal, ts=_iso(offset_s=86400),
           target='{"query":"{__typename}"}',
           severity="informational", vuln_class="xss", technique="brain:c")
    res = journal_gc.run(before_days=90, keep_per_target=20, dry_run=False,
                          drop_garbage_handles=False)
    assert res.reason_counts.get("garbage-handle", 0) == 0
    survived = [json.loads(l) for l in journal.read_text().splitlines()
                if l.startswith("{")]
    survived_targets = [e.get("target") for e in survived]
    assert '{"query":"{__typename}"}' in survived_targets


def test_gc_does_not_rescue_garbage_via_keep_tail(journal):
    """A garbage-handle row near the end of the file must not get
    rescued by the per-target keep-tail pass just because it was
    recent."""
    for _ in range(3):
        _write(journal, ts=_iso(offset_s=3600),
               target='{"q":"__typename"}',
               severity="high", vuln_class="xss", technique="brain:c")
    res = journal_gc.run(before_days=90, keep_per_target=20, dry_run=False)
    assert res.reason_counts.get("garbage-handle") == 3
    assert "__typename" not in journal.read_text()


# ---------------------------------------------------------------------------
# stack_routing (no journal needed)
# ---------------------------------------------------------------------------

def test_stack_routing_longest_token_wins():
    # 'rails' (5) should beat 'ruby' (4) when both present
    runtime, token = resolve_phase_runtime("code-audit", {"ruby", "rails"})
    assert runtime == "claude" and token == "rails"


def test_stack_routing_returns_none_for_unknown_stack():
    assert resolve_phase_runtime("code-audit", {"nonsense"}) == (None, None)


def test_stack_routing_returns_none_for_phase_outside_rules():
    assert resolve_phase_runtime("recon", {"django"}) == (None, None)


# ---------------------------------------------------------------------------
# digest.build + format_compact
# ---------------------------------------------------------------------------

def test_digest_format_compact_builds_block(journal):
    _write(journal, ts=_iso(), target="alpha", severity="high",
           vuln_class="ssti", technique="brain:claude")
    rows = digest.build(limit=5)
    block = digest.format_compact(rows, limit=5)
    assert "## Current hunt landscape" in block
    assert "alpha" in block


def test_digest_format_compact_empty_rows_returns_empty_string():
    assert digest.format_compact([], limit=5) == ""


# ---------------------------------------------------------------------------
# digest cache
# ---------------------------------------------------------------------------

def test_digest_cache_reuses_within_ttl(journal, tmp_path, monkeypatch):
    monkeypatch.setattr(digest, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(digest, "CACHE_PATH", tmp_path / "cache" / "digest-compact.txt")
    _write(journal, ts=_iso(), target="x", severity="high",
           vuln_class="ssti", technique="brain:claude")
    first = digest.compact_cached(limit=3)
    # Second call should hit the cache — mutate the journal, expect same block.
    _write(journal, ts=_iso(), target="y", severity="high",
           vuln_class="rce", technique="brain:claude")
    second = digest.compact_cached(limit=3)
    assert first == second, "cache should serve stale block within TTL"
    # Invalidate; next call picks up new handle.
    digest.invalidate_cache()
    third = digest.compact_cached(limit=3)
    assert third != first
    assert "y" in third


def test_digest_cache_rebuilds_on_limit_change(journal, tmp_path, monkeypatch):
    monkeypatch.setattr(digest, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(digest, "CACHE_PATH", tmp_path / "cache" / "digest-compact.txt")
    _write(journal, ts=_iso(), target="x", severity="high",
           vuln_class="ssti", technique="brain:claude")
    a = digest.compact_cached(limit=3)
    b = digest.compact_cached(limit=5)  # different limit → rebuild
    # Same journal content, same handles, but the cache record now reflects limit=5.
    # The block content may match (small journal), so we check cache metadata:
    meta = (tmp_path / "cache" / "digest-compact.meta").read_text()
    assert meta.strip().split()[1] == "5"


# ---------------------------------------------------------------------------
# journal_gc.check
# ---------------------------------------------------------------------------

def test_journal_check_flags_schema_mismatch_and_malformed(journal):
    # Good row
    _write(journal, ts=_iso(), target="t", severity="high",
           vuln_class="ssti", technique="brain:claude")
    # Schema 1 — flagged
    journal.open("a").write(json.dumps({"schema_version": 1, "ts": _iso(),
                                         "target": "t"}) + "\n")
    # Malformed line
    journal.open("a").write("{not json\n")
    # Missing ts
    journal.open("a").write(json.dumps({"schema_version": 2, "target": "t"}) + "\n")
    res = journal_gc.check()
    kinds = {i.kind for i in res.issues}
    assert "schema-mismatch" in kinds
    assert "malformed-json" in kinds
    assert "missing-ts" in kinds
    assert not res.clean


def test_journal_check_clean_on_good_file(journal):
    for _ in range(3):
        _write(journal, ts=_iso(), target="t", severity="high",
               vuln_class="ssti", technique="brain:claude")
    res = journal_gc.check()
    assert res.clean
    assert res.scanned == 3


# ---------------------------------------------------------------------------
# cross_mode ring buffer
# ---------------------------------------------------------------------------

def test_cross_mode_records_and_formats(monkeypatch):
    from argus import cross_mode
    cross_mode.clear()
    cross_mode.record(["brain", "hunt", "mapbox"],
                       "finding: medium ssti\n", 0)
    cross_mode.record(["dedup", "mapbox"], "no duplicates\n", 0)
    block = cross_mode.format_for_ai(5)
    assert "brain hunt mapbox" in block
    assert "dedup mapbox" in block
    assert "## Recent bbcli-mode commands" in block


def test_cross_mode_ring_evicts_at_cap():
    from argus import cross_mode
    cross_mode.clear()
    for i in range(cross_mode.MAX_ENTRIES + 5):
        cross_mode.record([f"cmd{i}"], f"output {i}", 0)
    entries = cross_mode.recent(100)
    assert len(entries) == cross_mode.MAX_ENTRIES
    assert entries[0].cmd == [f"cmd{5}"]
    assert entries[-1].cmd == [f"cmd{cross_mode.MAX_ENTRIES + 4}"]


def test_cross_mode_empty_returns_empty_string():
    from argus import cross_mode
    cross_mode.clear()
    assert cross_mode.format_for_ai(5) == ""


# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------

def test_mcp_initialize_returns_server_info():
    from argus.mcp_server import _handle, PROTOCOL_VERSION
    res = _handle("initialize", {})
    assert res["protocolVersion"] == PROTOCOL_VERSION
    assert res["serverInfo"]["name"] == "argus-journal"
    assert "tools" in res["capabilities"]


def test_mcp_tools_list_shape():
    from argus.mcp_server import _handle
    res = _handle("tools/list", {})
    names = {t["name"] for t in res["tools"]}
    assert names == {"argus_digest", "argus_pick", "argus_retro",
                     "argus_journal_check", "argus_evidence_list",
                     "argus_scope_diff", "argus_lab_list",
                     "argus_workflow_list", "argus_capture",
                     "argus_evidence_delete"}
    for t in res["tools"]:
        assert "description" in t and "inputSchema" in t


def test_mcp_tools_call_journal_check(journal):
    from argus.mcp_server import _handle
    _write(journal, ts=_iso(), target="t", severity="high",
           vuln_class="ssti", technique="brain:claude")
    res = _handle("tools/call", {"name": "argus_journal_check",
                                   "arguments": {}})
    body = json.loads(res["content"][0]["text"])
    assert body["clean"] is True
    assert body["scanned"] == 1


def test_mcp_unknown_tool_raises():
    from argus.mcp_server import _handle
    with pytest.raises(ValueError, match="unknown tool"):
        _handle("tools/call", {"name": "does_not_exist", "arguments": {}})


def test_mcp_unknown_method_raises():
    from argus.mcp_server import _handle
    with pytest.raises(ValueError, match="unknown method"):
        _handle("resources/read", {})


# ---------------------------------------------------------------------------
# Tool registry wiring
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# workflow parser
# ---------------------------------------------------------------------------

def test_workflow_parse_skips_comments_and_blanks(tmp_path):
    from argus.workflow import parse
    wf = tmp_path / "x.wf"
    wf.write_text("# head\n\nretro mapbox\n# tail\nretro acme\n\n")
    steps = parse(wf)
    assert [s.kind for s in steps] == ["retro", "retro"]
    assert [s.args for s in steps] == [["mapbox"], ["acme"]]


def test_workflow_parse_expands_date_and_epoch(tmp_path):
    import datetime
    from argus.workflow import parse
    wf = tmp_path / "x.wf"
    wf.write_text("report mapbox --out /tmp/$DATE-$EPOCH.md\n")
    steps = parse(wf)
    today = datetime.date.today().isoformat()
    assert today in steps[0].args[-1]
    # Expansion replaced both markers, not left a literal $
    assert "$" not in steps[0].args[-1]


def test_workflow_parse_refuses_unknown_kind(tmp_path):
    from argus.workflow import parse
    wf = tmp_path / "x.wf"
    wf.write_text("badkind foo\n")
    with pytest.raises(SyntaxError, match="unknown step kind"):
        parse(wf)


def test_workflow_parse_joins_continuations(tmp_path):
    from argus.workflow import parse
    wf = tmp_path / "x.wf"
    wf.write_text("retro \\\n  mapbox\n")
    steps = parse(wf)
    assert steps == [steps[0]]  # exactly one
    assert steps[0].args == ["mapbox"]


def test_workflow_run_stops_on_error(tmp_path, monkeypatch):
    from argus import workflow
    wf = tmp_path / "x.wf"
    wf.write_text("retro winner\nbadbbcli\n")  # 2nd will be parse error
    # Use mixable successful step + a step we can intercept.
    wf.write_text("retro winner\nretro loser\n")

    calls = []

    def fake_retro(step):
        calls.append(step.args[0])
        if step.args[0] == "loser":
            return 1, "fail"
        return 0, "ok"

    monkeypatch.setitem(workflow.RUNNERS, "retro", fake_retro)
    monkeypatch.setattr(workflow, "SHARED_JOURNAL", tmp_path / "j.jsonl")
    res = workflow.run(wf)
    assert res.stopped_on_error is True
    assert len(res.steps_run) == 2
    assert calls == ["winner", "loser"]


def test_workflow_run_continue_on_error(tmp_path, monkeypatch):
    from argus import workflow
    wf = tmp_path / "x.wf"
    wf.write_text("retro loser\nretro winner\n")

    def fake_retro(step):
        return (1 if step.args[0] == "loser" else 0), "x"

    monkeypatch.setitem(workflow.RUNNERS, "retro", fake_retro)
    monkeypatch.setattr(workflow, "SHARED_JOURNAL", tmp_path / "j.jsonl")
    res = workflow.run(wf, continue_on_error=True)
    assert res.stopped_on_error is False
    assert len(res.steps_run) == 2


def test_workflow_journal_logs_each_step(tmp_path, monkeypatch):
    from argus import workflow
    j = tmp_path / "j.jsonl"
    monkeypatch.setattr(workflow, "SHARED_JOURNAL", j)
    monkeypatch.setitem(workflow.RUNNERS, "retro", lambda s: (0, "ok"))
    wf = tmp_path / "x.wf"
    wf.write_text("retro mapbox\nretro acme\n")
    workflow.run(wf)
    lines = [json.loads(l) for l in j.read_text().splitlines() if l]
    assert len(lines) == 2
    assert all(l["action"] == "workflow-step" for l in lines)
    assert all(l["technique"] == "workflow:retro" for l in lines)
    assert {l["target"] for l in lines} == {"mapbox", "acme"}


# ---------------------------------------------------------------------------
# journal_cli
# ---------------------------------------------------------------------------

def test_journal_cli_check_exit_code(journal, monkeypatch, capsys):
    from argus.journal_cli import main
    # Clean fixture
    _write(journal, ts=_iso(), target="t", severity="high",
           vuln_class="ssti", technique="brain:claude")
    assert main(["check"]) == 0
    out = capsys.readouterr().out
    assert "clean" in out

    # Dirty fixture
    journal.open("a").write("{not json\n")
    assert main(["check"]) == 1
    out = capsys.readouterr().out
    assert "issues" in out


def test_journal_cli_pick_json(journal, capsys):
    from argus.journal_cli import main
    # Empty journal path still parses, just prints the empty fallback.
    rc = main(["pick", "--limit", "3", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    # Either a JSON array or the fallback sentence — both valid.
    assert "[" in out or "no ranked handles" in out


# ---------------------------------------------------------------------------
# hooks
# ---------------------------------------------------------------------------

def test_hooks_missing_file_is_safe(tmp_path, monkeypatch):
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", tmp_path / "nothing.toml")
    mgr = HookManager()
    assert mgr.enabled() is False
    # Firing an event on a missing file is a no-op.
    assert mgr.fire("session_start", {}) == []


def test_hooks_corrupt_toml_is_safe(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    p.write_text("not toml at all {{{")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    assert mgr.enabled() is False


def test_hooks_fire_post_tool_use(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    sink = tmp_path / "trace.txt"
    p.write_text(f"""
[[post_tool_use]]
match = "rscan"
command = "echo fired >> {sink}"
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    assert mgr.enabled()
    runs = mgr.post_tool_use("rscan", {"args": ["example.com"]})
    assert len(runs) == 1
    assert runs[0].exit_code == 0
    assert sink.read_text().strip() == "fired"


def test_hooks_match_filter_excludes_non_matching(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    sink = tmp_path / "trace.txt"
    p.write_text(f"""
[[post_tool_use]]
match = "rscan"
command = "echo should_not_fire >> {sink}"
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    mgr.post_tool_use("bbcli", {})
    assert not sink.exists()


def test_hooks_variable_substitution(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    sink = tmp_path / "trace.txt"
    p.write_text(f"""
[[pilot_start]]
command = "echo target={{target}} budget={{budget_s}} >> {sink}"
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    mgr.fire("pilot_start", {"target": "mapbox", "budget_s": 3600})
    body = sink.read_text().strip()
    assert "target=mapbox" in body
    assert "budget=3600" in body


def test_hooks_pre_tool_use_blocks_on_nonzero(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    p.write_text(f"""
[[pre_tool_use]]
match = "bbcli"
command = "false"
on_nonzero = "block"
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    runs, blocked = mgr.pre_tool_use("bbcli", {"subcommand": "scope"})
    assert blocked is True
    assert runs[0].exit_code != 0


def test_hooks_pre_tool_use_warns_but_does_not_block(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    p.write_text(f"""
[[pre_tool_use]]
match = "bbcli"
command = "false"
on_nonzero = "warn"
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    runs, blocked = mgr.pre_tool_use("bbcli", {"subcommand": "scope"})
    assert blocked is False


def test_hooks_timeout_recorded_as_124(tmp_path, monkeypatch):
    p = tmp_path / "hooks.toml"
    p.write_text(f"""
[[pilot_end]]
command = "sleep 5"
timeout_s = 0.1
""")
    from argus.hooks import HookManager
    monkeypatch.setattr("argus.hooks.HOOKS_PATH", p)
    mgr = HookManager()
    runs = mgr.fire("pilot_end", {})
    assert runs[0].exit_code == 124


# ---------------------------------------------------------------------------
# CVSS 3.1 Base score
# ---------------------------------------------------------------------------

def test_cvss_known_vectors():
    from argus.cvss import compute
    cases = [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "High"),
        ("AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", 4.3, "Medium"),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "Medium"),
    ]
    for vec, score, sev in cases:
        r = compute(vec)
        assert abs(r.base_score - score) < 0.05, (vec, r.base_score)
        assert r.severity == sev, (vec, r.severity)


def test_cvss_parses_prefix_and_bare():
    from argus.cvss import compute
    with_prefix = compute("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    bare = compute("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert with_prefix.base_score == bare.base_score
    assert with_prefix.vector == bare.vector


def test_cvss_missing_metric_raises():
    from argus.cvss import compute, CvssError
    with pytest.raises(CvssError, match="missing"):
        compute("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")


def test_cvss_bad_value_raises():
    from argus.cvss import compute, CvssError
    with pytest.raises(CvssError, match="bad value"):
        compute("AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


# ---------------------------------------------------------------------------
# scope diff
# ---------------------------------------------------------------------------

def test_scope_diff_first_run_takes_snapshot(tmp_path, monkeypatch):
    from argus import scope_diff
    monkeypatch.setattr(scope_diff, "SNAP_ROOT", tmp_path / "snap")
    monkeypatch.setattr(scope_diff, "BBCLI_TARGETS", tmp_path / "targets")
    live = tmp_path / "targets" / "x" / "scope" / "scope.json"
    live.parent.mkdir(parents=True)
    live.write_text('{"in_scope": ["*.x.com"]}')
    d = scope_diff.diff("x")
    assert d.empty()
    assert "first snapshot" in d.baseline_ts


def test_scope_diff_detects_added_and_removed(tmp_path, monkeypatch):
    from argus import scope_diff
    monkeypatch.setattr(scope_diff, "SNAP_ROOT", tmp_path / "snap")
    monkeypatch.setattr(scope_diff, "BBCLI_TARGETS", tmp_path / "targets")
    live = tmp_path / "targets" / "x" / "scope" / "scope.json"
    live.parent.mkdir(parents=True)
    live.write_text('{"in_scope": ["a.com", "b.com"],'
                     ' "out_of_scope": ["z.com"]}')
    scope_diff.snapshot("x")
    live.write_text('{"in_scope": ["a.com", "c.com"],'
                     ' "out_of_scope": []}')
    d = scope_diff.diff("x")
    assert d.added_in == ["c.com"]
    assert d.removed_in == ["b.com"]
    assert d.removed_out == ["z.com"]
    assert not d.added_out


def test_scope_diff_handles_object_identifiers(tmp_path, monkeypatch):
    from argus import scope_diff
    monkeypatch.setattr(scope_diff, "SNAP_ROOT", tmp_path / "snap")
    monkeypatch.setattr(scope_diff, "BBCLI_TARGETS", tmp_path / "targets")
    live = tmp_path / "targets" / "x" / "scope" / "scope.json"
    live.parent.mkdir(parents=True)
    live.write_text(json.dumps({"in_scope": [
        {"asset_identifier": "api.x.com", "asset_type": "URL"},
        {"asset_identifier": "x.com", "asset_type": "URL"},
    ]}))
    scope_diff.snapshot("x")
    live.write_text(json.dumps({"in_scope": [
        {"asset_identifier": "api.x.com", "asset_type": "URL"},
    ]}))
    d = scope_diff.diff("x")
    assert d.removed_in == ["x.com"]


def test_scope_diff_missing_scope_file(tmp_path, monkeypatch):
    from argus import scope_diff
    monkeypatch.setattr(scope_diff, "SNAP_ROOT", tmp_path / "snap")
    monkeypatch.setattr(scope_diff, "BBCLI_TARGETS", tmp_path / "targets")
    d = scope_diff.diff("missing")
    assert d.empty()
    assert "no live scope.json" in d.baseline_ts


# ---------------------------------------------------------------------------
# tool registry picks up new tools
# ---------------------------------------------------------------------------

def test_cvss_and_searxng_tools_registered():
    from argus.tools.registry import all_tools
    tools = all_tools()
    assert "cvss_calc" in tools
    assert "searxng" in tools


# ---------------------------------------------------------------------------
# backend tuple contents
# ---------------------------------------------------------------------------

def test_backends_tuple_is_llama_and_lmstudio():
    """Only two LLM backends. exo-explore was removed in favor of the
    ego-browser tool — ego-lite is a browser-automation harness, not
    an LLM provider; the name collision tripped the earlier wiring."""
    from argus.config import BACKENDS, DEFAULT_URLS
    assert BACKENDS == ("llama", "lmstudio")
    assert set(DEFAULT_URLS) == {"llama", "lmstudio"}


# ---------------------------------------------------------------------------
# lab discovery
# ---------------------------------------------------------------------------

def test_lab_discover_empty_parent(tmp_path, monkeypatch):
    from argus import lab
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    assert lab.discover() == []


def test_lab_discover_name_matching(tmp_path, monkeypatch):
    from argus import lab
    (tmp_path / "bugbounty-lab101").mkdir()
    (tmp_path / "lab").mkdir()
    (tmp_path / "labs").mkdir()
    (tmp_path / "my-lab").mkdir()
    (tmp_path / "unrelated").mkdir()  # should NOT match
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    labs = lab.discover()
    names = {l.name for l in labs}
    assert "bugbounty-lab101" in names
    assert "lab" in names
    assert "labs" in names
    assert "my-lab" in names
    assert "unrelated" not in names


def test_lab_discover_collects_entry_points(tmp_path, monkeypatch):
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "docker-compose.yml").write_text("version: '3'")
    (d / "Makefile").write_text("default:\n\techo hi")
    (d / "README.md").write_text("# X Lab\n\nLine 2\nLine 3\n")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    labs = lab.discover()
    assert len(labs) == 1
    l = labs[0]
    assert "docker-compose.yml" in l.entry_points
    assert "Makefile" in l.entry_points
    assert "# X Lab" in l.readme_head


def test_lab_find_exact_wins_over_prefix(tmp_path, monkeypatch):
    from argus import lab
    (tmp_path / "lab").mkdir()
    (tmp_path / "labs").mkdir()
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    assert lab.find("lab").name == "lab"
    assert lab.find("labs").name == "labs"


def test_lab_find_unique_prefix(tmp_path, monkeypatch):
    from argus import lab
    (tmp_path / "vercel-zero-lab").mkdir()
    (tmp_path / "gitlab-lab").mkdir()
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    assert lab.find("vercel").name == "vercel-zero-lab"


def test_lab_find_ambiguous_returns_none(tmp_path, monkeypatch):
    from argus import lab
    (tmp_path / "lab-one").mkdir()
    (tmp_path / "lab-two").mkdir()
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    assert lab.find("lab") is None  # both match the prefix


def test_lab_pick_launch_prefers_docker_compose(tmp_path, monkeypatch):
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "docker-compose.yml").write_text("")
    (d / "Makefile").write_text("")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    l = lab.discover()[0]
    picked = lab.pick_launch(l)
    assert picked is not None
    entry, cmd = picked
    assert entry == "docker-compose.yml"
    assert cmd[:2] == ["docker", "compose"]


def test_lab_pick_launch_falls_back_to_makefile(tmp_path, monkeypatch):
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "Makefile").write_text("")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    l = lab.discover()[0]
    entry, cmd = lab.pick_launch(l)
    assert entry == "Makefile"
    assert cmd == ["make"]


def test_lab_pick_launch_returns_none_for_bare_shell(tmp_path, monkeypatch):
    """start.sh is NOT in the safe-entry allowlist on purpose."""
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "start.sh").write_text("#!/bin/sh\necho hi")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    l = lab.discover()[0]
    assert lab.pick_launch(l) is None


# ---------------------------------------------------------------------------
# HAR replay
# ---------------------------------------------------------------------------

def _har_fixture(bucket: Path, url: str, method: str = "GET",
                  prev_status: int = 200, prev_body: str = "ok",
                  headers: list | None = None) -> None:
    har = bucket / "request.har"
    bucket.mkdir(parents=True, exist_ok=True)
    har.write_text(json.dumps({"log": {"entries": [{
        "request": {"url": url, "method": method,
                     "headers": headers or []},
        "response": {"status": prev_status,
                      "content": {"size": len(prev_body), "text": prev_body}},
    }]}}))


def test_har_replay_empty_on_missing_har(tmp_path, monkeypatch):
    from argus import har_replay, evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path)
    report = har_replay.replay("missing", "abcdef")
    assert report.entries == []


def test_har_replay_rejects_finding_id_path_traversal(tmp_path):
    from argus import har_replay
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "request.har").write_text(json.dumps({"log": {"entries": []}}))

    with pytest.raises(ValueError, match="6 lowercase hexadecimal"):
        har_replay.replay("acme", "../../../outside", evidence_root=tmp_path / "ev")


def test_har_replay_classify_still_live(tmp_path, monkeypatch):
    """Monkeypatch _replay_one so we don't actually open a network socket."""
    from argus import har_replay, evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path)
    bucket = tmp_path / evidence._slugify("x") / "abc123"
    _har_fixture(bucket, "https://example.com/vuln", prev_status=200,
                  prev_body="exploited")

    def fake_replay(entry, timeout_s=10.0):
        return har_replay.ReplayResult(
            url="https://example.com/vuln", method="GET",
            status_before=200, status_after=200,
            length_before=9, length_after=9,
            body_similarity=0.99, verdict="still-live",
        )
    monkeypatch.setattr(har_replay, "_replay_one", fake_replay)
    report = har_replay.replay("x", "abc123")
    assert len(report.entries) == 1
    assert report.entries[0].verdict == "still-live"


def test_har_replay_classify_fixed_on_status_flip(tmp_path, monkeypatch):
    from argus import har_replay
    r = har_replay.ReplayResult(
        url="u", method="GET",
        status_before=200, status_after=403,
        length_before=10, length_after=0,
        body_similarity=0.0,
    )
    assert har_replay._classify(r) == "fixed"


def test_har_replay_classify_changed_on_body_shift(tmp_path, monkeypatch):
    from argus import har_replay
    r = har_replay.ReplayResult(
        url="u", method="GET",
        status_before=200, status_after=200,
        length_before=1000, length_after=50,
        body_similarity=0.2,
    )
    assert har_replay._classify(r) == "changed"


# ---------------------------------------------------------------------------
# AGENTS.md autoload
# ---------------------------------------------------------------------------

def test_agents_md_discover_walks_upward(tmp_path, monkeypatch):
    from argus import agents_md
    root = tmp_path / "proj"
    sub = root / "src" / "app"
    sub.mkdir(parents=True)
    (root / "AGENTS.md").write_text("project policy")
    (sub / "AGENTS.md").write_text("subdir policy")
    files = agents_md.discover(cwd=sub)
    names = [str(f.path) for f in files]
    # subdir first (most specific), root second
    assert str(sub / "AGENTS.md") in names[0]
    assert str(root / "AGENTS.md") in names[1]


def test_agents_md_discover_includes_home(tmp_path, monkeypatch):
    from argus import agents_md
    home = tmp_path / "home"
    (home / ".argus").mkdir(parents=True)
    (home / ".argus" / "AGENTS.md").write_text("user-wide policy")
    monkeypatch.setattr(Path, "home", lambda: home)
    files = agents_md.discover(cwd=tmp_path / "empty")
    paths = [str(f.path) for f in files]
    assert any(".argus/AGENTS.md" in p for p in paths)


def test_agents_md_truncates_large_file(tmp_path, monkeypatch):
    from argus import agents_md
    root = tmp_path / "proj"
    root.mkdir()
    (root / "AGENTS.md").write_text("x" * (agents_md.MAX_BYTES_PER_FILE + 500))
    files = agents_md.discover(cwd=root)
    assert files[0].truncated is True


def test_agents_md_render_block_empty_on_no_files():
    from argus.agents_md import render_block
    assert render_block([]) == ""


def test_agents_md_render_block_labels_each_file(tmp_path):
    from argus.agents_md import render_block, AgentsFile
    files = [
        AgentsFile(path=tmp_path / "a" / "AGENTS.md", body="rule A"),
        AgentsFile(path=tmp_path / "b" / "AGENTS.md", body="rule B"),
    ]
    out = render_block(files)
    assert "## Workspace policy" in out
    assert "rule A" in out and "rule B" in out


# ---------------------------------------------------------------------------
# @file / @folder expansion
# ---------------------------------------------------------------------------

def test_at_refs_expands_existing_file(tmp_path):
    from argus.at_refs import expand
    f = tmp_path / "hello.txt"
    f.write_text("hi there")
    rewritten, resolved = expand(f"Look at @{f}", cwd=tmp_path)
    assert "hi there" in rewritten
    assert resolved == [f.resolve()]


def test_at_refs_leaves_nonexistent_literal(tmp_path):
    from argus.at_refs import expand
    text = "@openapi is a product name"
    rewritten, resolved = expand(text, cwd=tmp_path)
    assert rewritten == text
    assert resolved == []


def test_at_refs_expands_folder_listing(tmp_path):
    from argus.at_refs import expand
    (tmp_path / "a.py").write_text("")
    (tmp_path / "b.py").write_text("")
    rewritten, resolved = expand(f"@{tmp_path}", cwd=tmp_path)
    assert "a.py" in rewritten and "b.py" in rewritten
    assert resolved == [tmp_path.resolve()]


def test_at_refs_truncates_large_file(tmp_path):
    from argus import at_refs
    f = tmp_path / "big.txt"
    f.write_text("y" * (at_refs.MAX_BYTES_PER_REF + 500))
    rewritten, resolved = at_refs.expand(f"@{f}", cwd=tmp_path)
    assert "(truncated to" in rewritten


def test_at_refs_respects_total_budget(tmp_path, monkeypatch):
    from argus import at_refs
    monkeypatch.setattr(at_refs, "MAX_BYTES_TOTAL", 500)
    f1 = tmp_path / "a.txt"; f1.write_text("x" * 400)
    f2 = tmp_path / "b.txt"; f2.write_text("y" * 400)
    rewritten, _ = at_refs.expand(f"@{f1} and @{f2}", cwd=tmp_path)
    assert "budget" in rewritten


# ---------------------------------------------------------------------------
# plan mode (unit test on Agent — needs full agent machinery)
# ---------------------------------------------------------------------------

def test_plan_mode_default_off_then_toggle(tmp_path, monkeypatch):
    """Minimal — just Agent.plan_mode attribute presence & default."""
    from argus.agent import Agent
    from argus.config import Config
    from argus.permissions import Permissions
    # Build the smallest possible agent that doesn't try to reach a backend.
    cfg = Config(home_dir=tmp_path, kv_dir=str(tmp_path / "kv"),
                 digest_in_context=False, shared_skill_dirs=[])
    # Skip real backend — just assert the attribute shape.
    class _NoClient:
        def count_tokens(self, t): return len(t) // 4
    perms = Permissions(cfg.auto_allow, lambda n, a: "n")
    agent = Agent(cfg, _NoClient(), perms)
    assert agent.plan_mode is False
    agent.plan_mode = True
    assert agent.plan_mode is True


def test_har_replay_summary_groups_verdicts(tmp_path, monkeypatch):
    from argus import har_replay
    rep = har_replay.ReplayReport(handle="x", finding_id="a",
                                    har_path=tmp_path / "x.har")
    rep.entries = [
        har_replay.ReplayResult(url="u", method="GET",
                                 status_before=200, status_after=200,
                                 length_before=1, length_after=1,
                                 body_similarity=1.0, verdict="still-live"),
        har_replay.ReplayResult(url="u", method="GET",
                                 status_before=200, status_after=404,
                                 length_before=1, length_after=1,
                                 body_similarity=0.0, verdict="fixed"),
    ]
    s = rep.summary()
    assert "entries=2" in s
    assert "fixed=1" in s
    assert "still-live=1" in s


# ---------------------------------------------------------------------------
# user commands (.md slash commands)
# ---------------------------------------------------------------------------

def test_user_commands_parses_frontmatter(tmp_path):
    from argus.user_commands import discover
    (tmp_path / "cvss.md").write_text("""---
name: cvss
description: Score a CVSS vector
mode: ai
---

Score the vector `$ARGS` and return the base metric.
""")
    cmds = discover(tmp_path)
    assert "cvss" in cmds
    cmd = cmds["cvss"]
    assert cmd.name == "cvss"
    assert cmd.description == "Score a CVSS vector"
    assert cmd.mode == "ai"
    assert "$ARGS" in cmd.body
    # Frontmatter is stripped from body.
    assert "name: cvss" not in cmd.body


def test_user_commands_missing_frontmatter_uses_stem(tmp_path):
    from argus.user_commands import discover
    (tmp_path / "quick.md").write_text("Just the body with `$ARGS`.")
    cmds = discover(tmp_path)
    assert "quick" in cmds
    assert cmds["quick"].mode == "ai"  # default
    assert cmds["quick"].body.startswith("Just")


def test_user_commands_render_substitutes_args_and_positionals():
    from argus.user_commands import UserCommand, render
    cmd = UserCommand(name="x", description="", body="full=$ARGS one=$1 two=$2",
                        mode="ai")
    rendered = render(cmd, "alpha beta gamma")
    assert "full=alpha beta gamma" in rendered
    assert "one=alpha" in rendered
    assert "two=beta" in rendered


def test_user_commands_render_missing_positional_becomes_empty():
    from argus.user_commands import UserCommand, render
    cmd = UserCommand(name="x", description="", body="a=$1 b=$2 c=$3",
                        mode="ai")
    rendered = render(cmd, "only")
    assert rendered == "a=only b= c="


def test_user_commands_install_starters(tmp_path):
    from argus.user_commands import install_starters, discover
    n = install_starters(tmp_path)
    assert n >= 3  # cvss + chain + intel at minimum
    assert (tmp_path / "cvss.md").exists()
    # Second call is a no-op.
    assert install_starters(tmp_path) == 0
    # Discovery picks them up.
    cmds = discover(tmp_path)
    assert "cvss" in cmds and "chain" in cmds and "intel" in cmds


def test_user_commands_install_preserves_user_edits(tmp_path):
    from argus.user_commands import install_starters, STARTERS_DIR
    (tmp_path / "cvss.md").write_text("MY custom cvss\n")
    install_starters(tmp_path)
    assert (tmp_path / "cvss.md").read_text() == "MY custom cvss\n"


# ---------------------------------------------------------------------------
# session export
# ---------------------------------------------------------------------------

def test_session_export_renders_messages_and_journal_slice(tmp_path, journal):
    from argus import session_export
    _write(journal, ts=_iso(), target="mapbox", severity="high",
           vuln_class="ssti", technique="brain:claude")
    body = session_export.build(
        session_id="abc12345", title="Test", created_ts=time.time() - 60,
        mode="ai", backend="llama", profile="general",
        system_prompt="You are argus.",
        messages=[
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "Hunt mapbox"},
            {"role": "assistant", "content": "Here's the plan."},
            {"role": "tool", "content": "search output line 1\nline 2"},
        ],
        journal_path=journal,
    )
    assert "# Session dossier" in body
    assert "Hunt mapbox" in body
    assert "Here's the plan." in body
    assert "Journal slice during this session" in body
    assert "mapbox" in body
    # System prompt is hidden by default.
    assert "You are argus." not in body


def test_session_export_include_system_prompt(journal):
    from argus import session_export
    body = session_export.build(
        session_id="x", title="", created_ts=time.time(), mode="ai",
        backend="llama", profile="general",
        system_prompt="You are argus.",
        messages=[{"role": "user", "content": "hi"}],
        journal_path=journal,
        include_system_prompt=True,
    )
    assert "You are argus." in body


def test_session_export_collapses_long_tool_output(journal):
    from argus import session_export
    body = session_export.build(
        session_id="x", title="", created_ts=time.time(), mode="ai",
        backend="llama", profile="general",
        system_prompt="",
        messages=[{"role": "tool", "content": "x" * 5000}],
        journal_path=journal,
    )
    assert "[truncated]" in body


# ---------------------------------------------------------------------------
# evidence bucket
# ---------------------------------------------------------------------------

def test_evidence_create_bucket_writes_meta(tmp_path):
    from argus import evidence
    f = evidence.create_bucket("mapbox", severity="high", vuln_class="ssti",
                                 title="Jinja2 SSTI", root=tmp_path)
    assert f.bucket(tmp_path).exists()
    meta = json.loads((f.bucket(tmp_path) / "meta.json").read_text())
    assert meta["handle"] == "mapbox"
    assert meta["severity"] == "high"
    assert meta["vuln_class"] == "ssti"


def test_evidence_capture_file_handles_dupe_names(tmp_path):
    from argus import evidence
    f = evidence.create_bucket("mapbox", root=tmp_path)
    p1 = evidence.capture(f, "screenshot.png", b"\x89PNG...1", root=tmp_path)
    p2 = evidence.capture(f, "screenshot.png", b"\x89PNG...2", root=tmp_path)
    assert p1 != p2
    assert p1.name == "screenshot.png"
    assert p2.name == "screenshot-1.png"


@pytest.mark.parametrize("name", ["../escape", "subdir/file", r"subdir\file", "", ".."])
def test_evidence_capture_rejects_unsafe_names(tmp_path, name):
    from argus import evidence
    f = evidence.create_bucket("mapbox", root=tmp_path)
    with pytest.raises(ValueError, match="single file name"):
        evidence.capture(f, name, "payload", root=tmp_path)


@pytest.mark.parametrize("finding_id", ["../abc", "ABC123", "abc12", "abc1234", ""])
def test_evidence_rejects_invalid_finding_ids(tmp_path, finding_id):
    from argus import evidence
    with pytest.raises(ValueError, match="6 lowercase hexadecimal"):
        evidence.create_bucket("mapbox", finding_id=finding_id, root=tmp_path)


def test_evidence_list_for_handle_returns_all(tmp_path):
    from argus import evidence
    evidence.create_bucket("acme", title="first", root=tmp_path)
    evidence.create_bucket("acme", title="second", root=tmp_path)
    buckets = evidence.list_for_handle("acme", root=tmp_path)
    assert len(buckets) == 2
    titles = {b["title"] for b in buckets}
    assert titles == {"first", "second"}


def test_evidence_slugify_normalizes_handle(tmp_path):
    from argus import evidence
    f = evidence.create_bucket("Weird Handle!", root=tmp_path)
    assert "weird-handle" in str(f.bucket(tmp_path))


def test_evidence_report_section_renders_or_empty(tmp_path):
    from argus import evidence
    assert evidence.report_section("nobucket", root=tmp_path) == ""
    evidence.create_bucket("real", severity="high", vuln_class="rce",
                             title="Real finding", root=tmp_path)
    section = evidence.report_section("real", root=tmp_path)
    assert "## Evidence" in section
    assert "rce" in section


# ---------------------------------------------------------------------------
# undo journal
# ---------------------------------------------------------------------------

def test_undo_restores_overwrite(tmp_path, monkeypatch):
    from argus import undo
    monkeypatch.setattr(undo, "UNDO_ROOT", tmp_path / "undo")
    target = tmp_path / "t.txt"
    target.write_text("original")
    j = undo.UndoJournal("sess1")
    j.capture("write_file", target)
    target.write_text("mutated")
    entry = j.pop_and_restore()
    assert entry.existed_before is True
    assert target.read_text() == "original"
    assert j.stack == []


def test_undo_removes_newly_created_file(tmp_path, monkeypatch):
    from argus import undo
    monkeypatch.setattr(undo, "UNDO_ROOT", tmp_path / "undo")
    target = tmp_path / "t.txt"
    j = undo.UndoJournal("sess1")
    j.capture("write_file", target)  # target doesn't exist yet
    target.write_text("new content")
    assert target.exists()
    entry = j.pop_and_restore()
    assert entry.existed_before is False
    assert not target.exists()


def test_undo_stack_order_lifo(tmp_path, monkeypatch):
    from argus import undo
    monkeypatch.setattr(undo, "UNDO_ROOT", tmp_path / "undo")
    j = undo.UndoJournal("sess1")
    for i in range(3):
        f = tmp_path / f"t{i}.txt"
        f.write_text(f"orig{i}")
        j.capture("edit_file", f)
        f.write_text(f"mut{i}")
    # Pop restores t2 first.
    e = j.pop_and_restore()
    assert e.path.name == "t2.txt"
    assert (tmp_path / "t2.txt").read_text() == "orig2"
    # Then t1.
    e = j.pop_and_restore()
    assert e.path.name == "t1.txt"
    assert len(j.stack) == 1


def test_undo_empty_stack_returns_none(tmp_path, monkeypatch):
    from argus import undo
    monkeypatch.setattr(undo, "UNDO_ROOT", tmp_path / "undo")
    j = undo.UndoJournal("sess1")
    assert j.pop_and_restore() is None


def test_rscan_and_last_bbcli_tools_registered():
    from argus.tools.registry import all_tools
    tools = all_tools()
    assert "rscan" in tools
    assert "bbcli_last_output" in tools
    # Schema sanity.
    assert tools["rscan"].parameters["properties"]["args"]["type"] == "array"
    assert tools["bbcli_last_output"].parameters["properties"]["n"]["type"] == "integer"


# ---------------------------------------------------------------------------
# evidence ↔ journal mirror
# ---------------------------------------------------------------------------

def test_evidence_create_bucket_mirrors_to_journal(tmp_path, monkeypatch):
    from argus import evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL",
                        tmp_path / "hunt_journal.jsonl")
    f = evidence.create_bucket("acme", severity="high", vuln_class="ssti",
                                title="SSTI in /render")
    assert f.bucket().exists()
    # Journal row written.
    rows = [json.loads(l) for l in evidence.SHARED_JOURNAL.read_text().splitlines()]
    assert len(rows) == 1
    r = rows[0]
    assert r["target"] == "acme"
    assert r["severity"] == "high"
    assert r["vuln_class"] == "ssti"
    assert r["action"] == "finding"
    assert r["source"] == "argus-evidence"
    assert r["finding_id"] == f.finding_id
    assert r["evidence_bucket"] == str(f.bucket())


def test_evidence_create_bucket_opt_out_no_journal(tmp_path, monkeypatch):
    from argus import evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL",
                        tmp_path / "hunt_journal.jsonl")
    evidence.create_bucket("acme", title="x", mirror_to_journal=False)
    assert not evidence.SHARED_JOURNAL.exists()


def test_evidence_mirror_survives_missing_journal_dir(tmp_path, monkeypatch):
    from argus import evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL",
                        tmp_path / "deep" / "nested" / "path" / "j.jsonl")
    f = evidence.create_bucket("acme", title="x")
    assert f.bucket().exists()
    assert evidence.SHARED_JOURNAL.exists()


# ---------------------------------------------------------------------------
# hooks starter installer
# ---------------------------------------------------------------------------

def test_hooks_install_starter_copies_when_absent(tmp_path, monkeypatch):
    from argus import hooks
    target = tmp_path / "hooks.toml"
    copied, path = hooks.install_starter(target)
    assert copied is True
    assert path == target
    assert target.exists()
    assert "[[session_start]]" in target.read_text()


def test_hooks_install_starter_refuses_overwrite(tmp_path, monkeypatch):
    from argus import hooks
    target = tmp_path / "hooks.toml"
    target.write_text("my edits")
    copied, path = hooks.install_starter(target)
    assert copied is False
    assert target.read_text() == "my edits"


# ---------------------------------------------------------------------------
# workflow starter installer
# ---------------------------------------------------------------------------

def test_workflow_install_starters_copies_when_absent(tmp_path, monkeypatch):
    from argus import workflow
    n = workflow.install_starters(tmp_path)
    assert n >= 1
    # Expect at least the three starters shipped in-tree.
    names = {p.stem for p in tmp_path.glob("*.wf")}
    assert {"morning", "retest-cycle", "nightly-sweep"}.issubset(names)


def test_workflow_install_starters_skips_existing(tmp_path, monkeypatch):
    from argus import workflow
    (tmp_path / "morning.wf").write_text("my morning")
    workflow.install_starters(tmp_path)
    assert (tmp_path / "morning.wf").read_text() == "my morning"


# ---------------------------------------------------------------------------
# MCP expansion
# ---------------------------------------------------------------------------

def test_mcp_evidence_list_empty_without_root(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "empty")
    res = _handle("tools/call", {"name": "argus_evidence_list",
                                   "arguments": {}})
    body = json.loads(res["content"][0]["text"])
    assert body["buckets"] == []


def test_mcp_evidence_list_shows_buckets(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL",
                        tmp_path / "hunt_journal.jsonl")
    evidence.create_bucket("acme", severity="high", title="SSTI")
    res = _handle("tools/call", {"name": "argus_evidence_list",
                                   "arguments": {"handle": "acme"}})
    body = json.loads(res["content"][0]["text"])
    assert body["handle"] == "acme"
    assert len(body["buckets"]) == 1
    assert body["buckets"][0]["title"] == "SSTI"


def test_mcp_lab_list_shape(tmp_path, monkeypatch):
    from argus import lab
    from argus.mcp_server import _handle
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "docker-compose.yml").write_text("")
    res = _handle("tools/call", {"name": "argus_lab_list",
                                   "arguments": {}})
    body = json.loads(res["content"][0]["text"])
    assert len(body["labs"]) == 1
    l = body["labs"][0]
    assert l["name"] == "x-lab"
    assert l["launchable"] is True


def test_mcp_workflow_list_shape(tmp_path, monkeypatch):
    from argus import workflow
    from argus.mcp_server import _handle
    monkeypatch.setattr(workflow, "WORKFLOWS_DIR", tmp_path / "wf")
    (tmp_path / "wf").mkdir()
    (tmp_path / "wf" / "alpha.wf").write_text("retro $1\nrscan $1\n")
    res = _handle("tools/call", {"name": "argus_workflow_list",
                                   "arguments": {}})
    body = json.loads(res["content"][0]["text"])
    names = [w["name"] for w in body["workflows"]]
    assert "alpha" in names


# ---------------------------------------------------------------------------
# dashboard
# ---------------------------------------------------------------------------

def test_dashboard_empty_when_no_sources(tmp_path, monkeypatch):
    from argus import dashboard, evidence
    monkeypatch.setattr(dashboard, "SHARED_JOURNAL", tmp_path / "nope.jsonl")
    monkeypatch.setattr(dashboard, "SNAPSHOT_ROOT", tmp_path / "snaps")
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    data = dashboard.collect()
    assert data.rows == []
    assert data.aggregate_wins == 0


def test_dashboard_aggregates_journal_and_evidence(tmp_path, monkeypatch):
    from argus import dashboard, evidence
    journal = tmp_path / "hunt.jsonl"
    _write(journal, ts=_iso(), target="acme", severity="high",
           vuln_class="ssti", technique="brain:claude", action="finding")
    _write(journal, ts=_iso(), target="acme", severity="low",
           vuln_class="ssrf", technique="brain:claude", action="attempt")
    _write(journal, ts=_iso(), target="bravo", severity="medium",
           vuln_class="idor", technique="brain:claude", action="finding")
    monkeypatch.setattr(dashboard, "SHARED_JOURNAL", journal)
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL", journal)
    evidence.create_bucket("acme", title="SSTI PoC", severity="high",
                            vuln_class="ssti", mirror_to_journal=False)
    data = dashboard.collect()
    handles = {r.handle: r for r in data.rows}
    assert "acme" in handles and "bravo" in handles
    assert handles["acme"].wins == 1
    assert handles["acme"].attempts == 2
    assert handles["acme"].evidence_buckets == 1
    assert handles["acme"].sev_mix["high"] == 1
    assert handles["bravo"].wins == 1
    assert data.aggregate_wins == 2
    assert data.aggregate_evidence == 1


def test_dashboard_sev_mix_formatting():
    from argus.dashboard import _fmt_sev_mix
    from collections import Counter
    assert _fmt_sev_mix(Counter()) == "—"
    assert "H2" in _fmt_sev_mix(Counter({"high": 2}))
    s = _fmt_sev_mix(Counter({"critical": 1, "high": 2, "low": 3}))
    assert "C1" in s and "H2" in s and "L3" in s


def test_dashboard_fmt_age_buckets():
    from argus.dashboard import _fmt_age
    now = 1_000_000.0
    assert _fmt_age(0, now) == "—"
    assert _fmt_age(now - 30, now).endswith("s")
    assert _fmt_age(now - 300, now).endswith("m")
    assert _fmt_age(now - 7200, now).endswith("h")
    assert _fmt_age(now - 2 * 86400, now).endswith("d")


# ---------------------------------------------------------------------------
# smart engine router
# ---------------------------------------------------------------------------

def test_smart_no_evidence_picks_recon(tmp_path, monkeypatch):
    from argus import smart, evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(smart, "_has_scope_drift", lambda h: False)
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "llama")
    p = smart.plan("acme")
    assert p.phase == "recon"
    assert p.runtime == "llama"
    assert "no evidence" in p.rationale


def test_smart_scope_drift_wins(tmp_path, monkeypatch):
    from argus import smart
    monkeypatch.setattr(smart, "_has_scope_drift", lambda h: True)
    monkeypatch.setattr(smart, "_has_evidence", lambda h: True)
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "lmstudio")
    p = smart.plan("acme")
    assert p.phase == "scope-diff"
    assert p.runtime == "lmstudio"


def test_smart_retro_try_next_used(tmp_path, monkeypatch):
    from argus import smart
    monkeypatch.setattr(smart, "_has_scope_drift", lambda h: False)
    monkeypatch.setattr(smart, "_has_evidence", lambda h: True)
    monkeypatch.setattr(smart, "_try_next_class", lambda h: ("ssrf", []))
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "claude")
    p = smart.plan("acme")
    assert p.phase == "ssrf"
    assert "try_next[0]" in p.rationale


def test_smart_dead_classes_fallback_to_code_audit(tmp_path, monkeypatch):
    from argus import smart
    monkeypatch.setattr(smart, "_has_scope_drift", lambda h: False)
    monkeypatch.setattr(smart, "_has_evidence", lambda h: True)
    monkeypatch.setattr(smart, "_try_next_class",
                        lambda h: (None, ["ssti", "ssrf", "idor", "xss"]))
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "claude")
    p = smart.plan("acme")
    assert p.phase == "code-audit"


def test_smart_override_phase_respected(tmp_path, monkeypatch):
    from argus import smart
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "claude")
    p = smart.plan("acme", override_phase="xss", override_runtime="llama")
    assert p.phase == "xss"
    assert p.runtime == "llama"
    assert p.argv == ["bbcli", "brain", "hunt", "acme",
                       "--phase", "xss", "--runtime", "llama"]


# ---------------------------------------------------------------------------
# MCP capture write-tool
# ---------------------------------------------------------------------------

def test_mcp_capture_creates_bucket_and_journal_row(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL",
                        tmp_path / "hunt_journal.jsonl")
    res = _handle("tools/call", {"name": "argus_capture",
                                   "arguments": {
                                       "handle": "acme",
                                       "title": "RCE in /render",
                                       "severity": "high",
                                       "vuln_class": "ssti",
                                       "notes": "payload: {{7*7}} -> 49",
                                   }})
    body = json.loads(res["content"][0]["text"])
    assert body["handle"] == "acme"
    assert body["severity"] == "high"
    assert body["vuln_class"] == "ssti"
    assert Path(body["bucket"]).exists()
    assert "payload" in (Path(body["bucket"]) / "notes.md").read_text()
    rows = evidence.SHARED_JOURNAL.read_text().splitlines()
    assert len(rows) == 1
    r = json.loads(rows[0])
    assert r["target"] == "acme" and r["severity"] == "high"


def test_mcp_evidence_delete_tombstones_bucket(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL", tmp_path / "j.jsonl")
    f = evidence.create_bucket("acme", title="X", mirror_to_journal=False)
    res = _handle("tools/call", {"name": "argus_evidence_delete",
                                   "arguments": {"handle": "acme",
                                                  "finding_id": f.finding_id,
                                                  "reason": "duplicate"}})
    body = json.loads(res["content"][0]["text"])
    assert body["deleted"] is True
    assert (f.bucket() / "_deleted.json").exists()
    assert evidence.is_deleted(f.bucket())
    # Default listing hides it; include_deleted shows it.
    assert evidence.list_for_handle("acme") == []
    assert len(evidence.list_for_handle("acme", include_deleted=True)) == 1


def test_mcp_evidence_delete_requires_both_ids():
    from argus.mcp_server import _handle
    with pytest.raises(ValueError, match="handle and finding_id"):
        _handle("tools/call", {"name": "argus_evidence_delete",
                                 "arguments": {"handle": "acme"}})


def test_mcp_evidence_delete_rejects_path_traversal(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    root = tmp_path / "ev"
    (root / "acme").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", root)

    with pytest.raises(ValueError, match="6 lowercase hexadecimal"):
        _handle("tools/call", {"name": "argus_evidence_delete",
                                 "arguments": {
                                     "handle": "acme",
                                     "finding_id": "../../../outside",
                                 }})

    assert not (outside / "_deleted.json").exists()


def test_mcp_evidence_delete_valid_missing_id_is_not_found(tmp_path, monkeypatch):
    from argus import evidence
    from argus.mcp_server import _handle
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    res = _handle("tools/call", {"name": "argus_evidence_delete",
                                   "arguments": {
                                       "handle": "acme",
                                       "finding_id": "abcdef",
                                   }})
    body = json.loads(res["content"][0]["text"])
    assert body["deleted"] is False
    assert body["tombstone"] is None


def test_mcp_server_validation_error_omits_traceback(monkeypatch):
    import io
    from argus import mcp_server
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "argus_evidence_delete",
            "arguments": {"handle": "acme", "finding_id": "../escape"},
        },
    }
    stdin = io.StringIO(json.dumps(request) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr(mcp_server.sys, "stdin", stdin)
    monkeypatch.setattr(mcp_server.sys, "stdout", stdout)

    assert mcp_server.serve() == 0
    response = json.loads(stdout.getvalue())
    assert response["error"]["code"] == -32603
    assert "6 lowercase hexadecimal" in response["error"]["message"]
    assert "data" not in response["error"]


def test_mcp_capture_missing_title_raises():
    from argus.mcp_server import _handle
    with pytest.raises(ValueError, match="title is required"):
        _handle("tools/call", {"name": "argus_capture",
                                 "arguments": {"handle": "acme"}})


def test_mcp_tool_count_ten():
    from argus.mcp_server import _handle
    res = _handle("tools/list", {})
    names = {t["name"] for t in res["tools"]}
    assert names == {"argus_digest", "argus_pick", "argus_retro",
                     "argus_journal_check", "argus_evidence_list",
                     "argus_scope_diff", "argus_lab_list",
                     "argus_workflow_list", "argus_capture",
                     "argus_evidence_delete"}


# ---------------------------------------------------------------------------
# AGENTS.md @-ref expansion
# ---------------------------------------------------------------------------

def test_agents_md_expands_at_refs_relative_to_file(tmp_path):
    from argus import agents_md
    root = tmp_path / "proj"
    root.mkdir()
    (root / "scope.md").write_text("# Scope\n\nin: *.acme.com")
    (root / "AGENTS.md").write_text("Always consult @scope.md before acting.")
    files = agents_md.discover(cwd=root)
    assert len(files) == 1
    assert "in: *.acme.com" in files[0].body


# ---------------------------------------------------------------------------
# lab stop
# ---------------------------------------------------------------------------

def test_lab_pick_stop_compose_only(tmp_path, monkeypatch):
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "docker-compose.yml").write_text("")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    l = lab.discover()[0]
    picked = lab.pick_stop(l)
    assert picked is not None
    entry, cmd = picked
    assert entry == "docker-compose.yml"
    assert cmd == ["docker", "compose", "down"]


def test_lab_pick_stop_none_for_makefile_lab(tmp_path, monkeypatch):
    from argus import lab
    d = tmp_path / "x-lab"
    d.mkdir()
    (d / "Makefile").write_text("")
    monkeypatch.setattr(lab, "LAB_PARENTS", (tmp_path,))
    l = lab.discover()[0]
    assert lab.pick_stop(l) is None


# ---------------------------------------------------------------------------
# /share dossier evidence section
# ---------------------------------------------------------------------------

def test_share_body_includes_evidence_section(tmp_path, monkeypatch):
    from argus import session_export, evidence
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL", tmp_path / "j.jsonl")
    f = evidence.create_bucket("acme", severity="high",
                                vuln_class="ssti", title="SSTI PoC")
    evidence.capture(f, "notes.md", "see payload")
    journal = tmp_path / "wf.jsonl"
    _write(journal, ts=_iso(), target="acme", severity="high",
           vuln_class="ssti", technique="brain:claude", action="finding")
    md = session_export.build(
        session_id="s1", title="t", created_ts=0.0,
        mode="ai", backend="llama", profile="coding",
        system_prompt="...", messages=[],
        journal_path=journal,
    )
    assert "## Evidence buckets" in md
    assert "SSTI PoC" in md
    assert f.finding_id in md


# ---------------------------------------------------------------------------
# argus-journal capture subcommand
# ---------------------------------------------------------------------------

def test_journal_cli_capture_creates_bucket(tmp_path, monkeypatch, capsys):
    from argus import evidence, journal_cli
    monkeypatch.setattr(evidence, "EVIDENCE_ROOT", tmp_path / "ev")
    monkeypatch.setattr(evidence, "SHARED_JOURNAL", tmp_path / "j.jsonl")
    code = journal_cli.main([
        "capture", "acme",
        "--title", "SSTI",
        "--severity", "high",
        "--vuln-class", "ssti",
        "--notes", "x",
    ])
    assert code == 0
    body = json.loads(capsys.readouterr().out)
    assert body["handle"] == "acme"
    assert body["severity"] == "high"
    assert Path(body["bucket"]).exists()


# ---------------------------------------------------------------------------
# vulnx + searchsploit tools registered
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# target scaffolding
# ---------------------------------------------------------------------------

def test_target_add_creates_all_files_and_subdirs(tmp_path):
    from argus import targets
    td = targets.add("acme.com", program="acme", platform="hackerone",
                      root=tmp_path)
    assert td.handle == "acme.com"
    assert td.existed is False
    for name in ("SCOPE.md", "RULES.md", "INTEL.md"):
        assert (td.path / name).exists()
    for sub in targets.SUBDIRS:
        assert (td.path / sub).is_dir()
    scope_json = td.path / "scope" / "scope.json"
    assert scope_json.exists()
    data = json.loads(scope_json.read_text())
    assert "acme.com" in data["in_scope"]


def test_target_add_idempotent_preserves_edits(tmp_path):
    from argus import targets
    td = targets.add("acme.com", root=tmp_path)
    scope_md = td.path / "SCOPE.md"
    scope_md.write_text("my scope edits")
    td2 = targets.add("acme.com", root=tmp_path)
    assert td2.existed is True
    assert "SCOPE.md" not in td2.files_created  # not re-written
    assert scope_md.read_text() == "my scope edits"


def test_target_list_returns_rows(tmp_path):
    from argus import targets
    targets.add("alpha", root=tmp_path)
    targets.add("bravo", root=tmp_path)
    rows = targets.list_all(root=tmp_path)
    handles = {r["handle"] for r in rows}
    assert handles == {"alpha", "bravo"}
    for r in rows:
        assert r["has_scope"] and r["has_rules"] and r["has_intel"]


def test_target_show_returns_scope_json(tmp_path):
    from argus import targets
    targets.add("acme", root=tmp_path)
    data = targets.show("acme", root=tmp_path)
    assert data["handle"] == "acme"
    assert "scope_json" in data
    assert data["scope_json"]["in_scope"] == ["acme"]
    assert "scope_md_head" in data


# ---------------------------------------------------------------------------
# workflow starter README
# ---------------------------------------------------------------------------

def test_workflow_install_writes_readme(tmp_path):
    from argus import workflow
    workflow.install_starters(tmp_path)
    readme = tmp_path / "README.md"
    assert readme.exists()
    text = readme.read_text()
    assert "$1" in text and "morning.wf mapbox.com" in text


# ---------------------------------------------------------------------------
# smart engine threads active campaign
# ---------------------------------------------------------------------------

def test_smart_plan_no_campaign_no_flag(tmp_path, monkeypatch):
    """Vanilla plan does not add --campaign-id."""
    from argus import smart
    monkeypatch.setattr(smart, "_has_scope_drift", lambda h: False)
    monkeypatch.setattr(smart, "_has_evidence", lambda h: False)
    monkeypatch.setattr(smart, "_pick_runtime", lambda: "claude")
    p = smart.plan("acme")
    assert "--campaign-id" not in p.argv


def test_vulnx_and_searchsploit_tools_registered():
    from argus.tools.registry import all_tools
    tools = all_tools()
    assert "vulnx" in tools
    assert "searchsploit" in tools
    assert "ego_browser" in tools
    # Schema sanity
    v = tools["vulnx"]
    assert "mode" in v.parameters["properties"]
    assert set(v.parameters["required"]) == {"mode", "query"}
    s = tools["searchsploit"]
    assert "mode" in s.parameters["properties"]


def test_mcp_scope_diff_first_run_returns_empty(tmp_path, monkeypatch):
    """First call for a handle writes a baseline and returns an empty diff."""
    from argus import scope_diff
    from argus.mcp_server import _handle
    monkeypatch.setattr(scope_diff, "SNAP_ROOT", tmp_path / "snap")
    # bbcli scope path — emulate with a scope.json under cwd.
    monkeypatch.setattr(scope_diff, "_live_scope_path",
                        lambda h: tmp_path / "live.json")
    (tmp_path / "live.json").write_text(json.dumps(
        {"in_scope": ["*.acme.com"], "out_of_scope": ["admin.acme.com"]}))
    res = _handle("tools/call", {"name": "argus_scope_diff",
                                   "arguments": {"handle": "acme"}})
    body = json.loads(res["content"][0]["text"])
    assert body["handle"] == "acme"
    assert body["added_in"] == [] and body["removed_in"] == []
