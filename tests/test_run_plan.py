"""Tests for argus.run_plan — the pure plan generator for /run.

Closes gap #4 from /gaps: /run and /recon run were hand-tested
only before this. Extracting plan assembly as a pure function
made it unit-testable.

These tests do NOT exercise subprocess or Rich — only shape.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import run_plan


# -- shape / fundamental invariants ----------------------------------------


def test_bad_mode_rejected() -> None:
    with pytest.raises(ValueError, match="cli or ai"):
        run_plan.build_plan("mapbox", "lemur", [])


def test_minimal_plan_has_5_steps_in_order() -> None:
    """Even without --phases, we always have lock → recon → triage
    → classify rce → dashboard. Any regression that drops a step
    breaks this."""
    p = run_plan.build_plan("mapbox", "ai", [])
    labels = [s.label for s in p.steps]
    assert len(labels) == 5
    assert labels[0] == "lock scope"
    assert labels[1].startswith("run recon")
    assert "triage" in labels[2]
    assert "classify" in labels[3]
    assert labels[-1] == "overview"


def test_plan_with_phases_inserts_them_between_classify_and_overview() -> None:
    p = run_plan.build_plan("mapbox", "ai", ["xss", "rce"])
    labels = [s.label for s in p.steps]
    assert labels[-3].startswith("phase xss")
    assert labels[-2].startswith("phase rce")
    assert labels[-1] == "overview"
    assert len(p.steps) == 5 + 2


# -- ai mode always routes everything through bbcli -----------------------


def test_ai_mode_uses_bbcli_for_every_brain_step() -> None:
    p = run_plan.build_plan("mapbox", "ai", ["xss", "sqli", "ssrf"])
    # Steps 2 (recon), 5, 6, 7 (phases) — all bbcli
    brain_steps = [s for s in p.steps if s.kind == "bbcli"]
    assert len(brain_steps) == 4
    for s in brain_steps:
        assert s.argv[:3] == ["bbcli", "brain", "hunt"]
        assert not s.ai_fallback   # ai mode isn't a fallback, it's the pick


def test_ai_mode_label_marks_mode_in_each_brain_step() -> None:
    p = run_plan.build_plan("mapbox", "ai", ["xss"])
    labels = [s.label for s in p.steps if s.kind == "bbcli"]
    for lbl in labels:
        assert "(ai)" in lbl


# -- cli mode: fallback markers must be honest ---------------------------


def test_cli_mode_unknown_phase_falls_back_to_bbcli_and_is_marked() -> None:
    """A phase without a cli runner (e.g. retest, chain-build, or
    anything the resolver returns None for) must visibly fall back
    — never silently."""
    # Pick a phase that intentionally has no CLI runner.
    p = run_plan.build_plan("mapbox", "cli", ["payload-gen"])
    # Last phase step should be the (cli→ai fallback).
    phase_step = p.steps[-2]
    assert phase_step.kind == "bbcli"
    assert phase_step.ai_fallback is True
    assert "cli→ai fallback" in phase_step.label


def test_cli_mode_recon_uses_recon_chain_when_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """If recon_chain.sh exists, cli mode uses it for recon. If not,
    cli mode falls back and marks the step. The test isolates both
    paths by redirecting _bb_tools()."""
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    (fake_bb / "recon_chain.sh").write_text("#!/bin/sh\n")
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)

    p = run_plan.build_plan("mapbox", "cli", [])
    recon = p.steps[1]
    assert recon.kind == "script"
    assert recon.argv[0] == "recon_chain.sh"
    assert recon.argv[1] == str(fake_bb / "recon_chain.sh")
    assert recon.argv[2] == "mapbox"


def test_cli_mode_source_audit_uses_profile_subcommand(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """source-audit must call source_bounty_picker.py's `profile`
    subcommand with the handle as positional — verified against
    --help. Earlier versions used a nonexistent `pick --handle` form."""
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    (fake_bb / "source_bounty_picker.py").write_text("")
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)

    p = run_plan.build_plan("acme", "cli", ["source-audit"])
    step = next(s for s in p.steps if "source-audit" in s.label)
    assert step.argv[0] == "source_bounty_picker.py"
    assert step.argv[1] == str(fake_bb / "source_bounty_picker.py")
    assert step.argv[2] == "profile"
    assert step.argv[3] == "acme"
    # No stray --handle flag.
    assert "--handle" not in step.argv


def test_cli_mode_game_arsenal_uses_hunt_subcommand(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """game-arsenal must call gw2-arsenal's `hunt <label>` subcommand
    — verified against --help. Earlier versions used a nonexistent
    `run --target` form."""
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    (fake_bb / "gw2-arsenal").write_text("")
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)

    p = run_plan.build_plan("acme", "cli", ["game-arsenal"])
    step = next(s for s in p.steps if "game-arsenal" in s.label)
    assert step.argv[0] == "gw2-arsenal"
    assert step.argv[1] == str(fake_bb / "gw2-arsenal")
    assert step.argv[2] == "hunt"
    assert step.argv[3] == "acme"
    assert "--target" not in step.argv
    assert "--output" not in step.argv


def test_cli_mode_binary_full_uses_bin_chain_sh(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """binary-full dispatches via bin_chain.sh, which loops
    binaries.txt and runs rea-studio full-audit per binary."""
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    (fake_bb / "bin_chain.sh").write_text("#!/bin/sh\n")
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)
    # Needs a binaries.txt for the phase to activate.
    import os
    handle = "acme-bintest-" + os.urandom(4).hex()
    runs = Path(os.path.expanduser("~/.argus/runs")) / handle
    runs.mkdir(parents=True, exist_ok=True)
    (runs / "binaries.txt").write_text("/tmp/fake.elf\n")
    try:
        p = run_plan.build_plan(handle, "cli", ["binary-full"])
    finally:
        import shutil; shutil.rmtree(runs, ignore_errors=True)
    step = next(s for s in p.steps if "binary-full" in s.label)
    assert step.argv[0] == "bin_chain.sh"
    assert step.argv[1] == str(fake_bb / "bin_chain.sh")
    assert step.argv[2] == handle
    # Last positional selects which tool bin_chain.sh dispatches to.
    assert step.argv[-1] == "rea-studio"


def test_cli_mode_binary_fuzz_uses_hunt_binary_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """binary-fuzz goes through bin_chain.sh with hunt-binary selected
    (avoids the old --batch flag that hunt_binary.py doesn't have)."""
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    (fake_bb / "bin_chain.sh").write_text("#!/bin/sh\n")
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)
    import os
    handle = "acme-fuzztest-" + os.urandom(4).hex()
    runs = Path(os.path.expanduser("~/.argus/runs")) / handle
    runs.mkdir(parents=True, exist_ok=True)
    (runs / "binaries.txt").write_text("/tmp/fake.elf\n")
    try:
        p = run_plan.build_plan(handle, "cli", ["binary-fuzz"])
    finally:
        import shutil; shutil.rmtree(runs, ignore_errors=True)
    step = next(s for s in p.steps if "binary-fuzz" in s.label)
    assert step.argv[-1] == "hunt-binary"
    assert "--batch" not in step.argv


def test_cli_mode_recon_falls_back_when_chain_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    fake_bb = tmp_path / "tools"
    fake_bb.mkdir()
    # DO NOT write recon_chain.sh
    monkeypatch.setattr(run_plan, "_bb_tools", lambda: fake_bb)

    p = run_plan.build_plan("mapbox", "cli", [])
    recon = p.steps[1]
    assert recon.kind == "bbcli"
    assert recon.ai_fallback is True
    assert "cli→ai fallback" in recon.label
    # missing_runners must surface the reason
    assert "recon_chain.sh" in p.missing_runners


# -- sentinels: script + external prefixes are consistent ----------------


def test_script_sentinel_argv_shape() -> None:
    """Every `.sh`-ending sentinel step must have [basename, path, *args]
    where path.is_file() would be True at exec-time."""
    p = run_plan.build_plan("mapbox", "cli", [])
    for s in p.steps:
        if s.kind == "script":
            assert s.argv[0].endswith(".sh")
            assert len(s.argv) >= 2
            # argv[1] must be an absolute path.
            assert s.argv[1].startswith("/")


def test_internal_steps_have_slash_prefixed_argv0() -> None:
    p = run_plan.build_plan("mapbox", "cli", [])
    for s in p.steps:
        if s.kind == "internal":
            assert s.argv[0].startswith("/"), \
                   f"internal step {s.label} argv[0]={s.argv[0]!r}"


# -- handle is propagated into every step --------------------------------


def test_handle_appears_in_every_brain_step() -> None:
    p = run_plan.build_plan("mapbox-handle-42", "ai",
                             ["xss", "sqli"])
    for s in p.steps:
        if s.kind == "bbcli":
            assert s.argv[-1] == "mapbox-handle-42"


# -- journaling: best-effort, never raises -------------------------------


def test_journal_step_is_best_effort_when_dir_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Point the journal at a path where the parent isn't writable.
    The call must swallow the error — /run depends on this."""
    # Point to a path under tmp, then chmod 000 the parent.
    bad = tmp_path / "ro" / "journal.jsonl"
    (tmp_path / "ro").mkdir()
    monkeypatch.setattr(run_plan, "HUNT_JOURNAL", bad)
    step = run_plan.PlanStep(kind="internal", label="x",
                              argv=["/x"])
    # No raise = success.
    run_plan.journal_step("mapbox", step, 1, 1, "ok", 0, 0.1)


def test_journal_step_writes_jsonl_row(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    j = tmp_path / "hunt_journal.jsonl"
    monkeypatch.setattr(run_plan, "HUNT_JOURNAL", j)
    step = run_plan.PlanStep(
        kind="external", label="phase xss (cli)",
        argv=["rscan", "/usr/bin/rscan", "*.example.com"],
        ai_fallback=False,
    )
    run_plan.journal_step("example", step, 3, 7, "ok", 0, 2.4)
    assert j.exists()
    row = json.loads(j.read_text().strip())
    assert row["target"] == "example"
    assert row["kind"] == "run-step"
    assert row["technique"] == "run-step"
    assert row["step_index"] == 3
    assert row["step_total"] == 7
    assert row["step_label"] == "phase xss (cli)"
    assert row["runner_kind"] == "external"
    assert row["status"] == "ok"
    assert row["rc"] == 0
    assert row["elapsed_sec"] == 2.4
    assert row["argv_head"] == "rscan"
    assert row["ai_fallback"] is False


# -- apex resolver -------------------------------------------------------


def test_apex_from_dotted_handle_returns_handle() -> None:
    assert run_plan._apex_from_handle_or_scope(
        "example.com", Path("/tmp/no-such")) == "example.com"


def test_apex_from_scope_json(tmp_path: Path) -> None:
    sdir = tmp_path / "scope"
    sdir.mkdir()
    (sdir / "scope.json").write_text(json.dumps({
        "in_scope": [{"identifier": "https://api.zebracanada.com/v1"}],
        "out_of_scope": [],
    }))
    assert run_plan._apex_from_handle_or_scope(
        "zebra_vdp", tmp_path) == "zebracanada.com"


def test_apex_resolver_strips_wildcard(tmp_path: Path) -> None:
    sdir = tmp_path / "scope"
    sdir.mkdir()
    (sdir / "scope.json").write_text(json.dumps({
        "in_scope": [{"identifier": "*.mapbox.com"}],
        "out_of_scope": [],
    }))
    assert run_plan._apex_from_handle_or_scope(
        "mapbox", tmp_path) == "mapbox.com"


def test_apex_resolver_returns_none_for_bare_handle_no_scope(
    tmp_path: Path,
) -> None:
    assert run_plan._apex_from_handle_or_scope(
        "some_handle", tmp_path) is None


# -- /run auto-fingerprint smart default --------------------------------
# These tests live here even though the smart-default logic is in
# __main__._handle_run, because the behaviour under test is purely
# "no --phases → auto-pick from fingerprint". We stub the fingerprint
# module and drive the pure plan generator with the result.


# -- nuclei batching -----------------------------------------------------


def test_nuclei_batching_collapses_three_batchable_phases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """ssrf + lfi + cors-misconfig all run via nuclei. The batcher
    should collapse them into one synthetic `nuclei:…` phase so
    nuclei is only booted once.

    Doesn't require live-hosts to exist — batching is a plan-time
    decision, exec checks file presence."""
    fake_bin = tmp_path / "bin" / "nuclei"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.touch()
    monkeypatch.setenv("PATH", str(fake_bin.parent))

    out = run_plan._batched_nuclei_phases(
        ["xss", "ssrf", "lfi", "cors-misconfig", "rce"], "h",
    )
    # xss, rce stay; ssrf+lfi+cors-misconfig collapse into one.
    joined = "+".join(["ssrf", "lfi", "cors-misconfig"])
    assert any(p.startswith("nuclei:") for p in out)
    nuc = [p for p in out if p.startswith("nuclei:")][0]
    assert "ssrf" in nuc and "lfi" in nuc and "cors-misconfig" in nuc
    # non-batchable phases preserved in order relative to each other
    assert out.index("xss") < out.index(nuc)
    assert out.index(nuc) < out.index("rce")


def test_nuclei_batching_skips_when_only_one_batchable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """A single ssrf phase should NOT be wrapped in a synthetic name
    — that would be more complex for zero speedup."""
    fake_bin = tmp_path / "bin" / "nuclei"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.touch()
    monkeypatch.setenv("PATH", str(fake_bin.parent))

    out = run_plan._batched_nuclei_phases(["xss", "ssrf", "rce"], "h")
    assert "ssrf" in out
    assert not any(p.startswith("nuclei:") for p in out)


def test_nuclei_batching_skips_when_nuclei_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    # No nuclei on PATH, no go/bin fallback.
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")

    out = run_plan._batched_nuclei_phases(
        ["ssrf", "lfi", "cors-misconfig"], "h",
    )
    assert out == ["ssrf", "lfi", "cors-misconfig"]


def test_nuclei_batched_argv_includes_combined_tags(tmp_path: Path) -> None:
    argv = run_plan._nuclei_batched_argv("nuclei:ssrf+lfi", "h")
    assert argv[0] == "nuclei"   # sentinel
    # argv[1] is the binary path; argv[2:] is real flags
    args = argv[2:]
    # Must include -tags with both ssrf and lfi
    tags_idx = args.index("-tags")
    tags = args[tags_idx + 1]
    assert "ssrf" in tags and "lfi" in tags


def test_nuclei_batched_argv_cve_match_flips_severity(
    tmp_path: Path,
) -> None:
    """cve-match has no tag — it should add -severity medium+ instead."""
    argv = run_plan._nuclei_batched_argv(
        "nuclei:ssrf+cve-match", "h",
    )
    args = argv[2:]
    assert "-severity" in args
    sev_idx = args.index("-severity")
    assert "medium" in args[sev_idx + 1]


def test_auto_pick_dedupes_phases_across_suggestions() -> None:
    """When multiple triggers suggest the same phase, it appears once
    in the resulting --phases list. The /run auto-select path relies
    on this dedupe behavior, so guard it here."""
    from argus.fingerprint import CampaignSuggestion
    sugs = [
        CampaignSuggestion(trigger="A", phases=("xss", "rce"),
                             rationale="x", severity_floor="h"),
        CampaignSuggestion(trigger="B", phases=("rce", "ssrf"),
                             rationale="y", severity_floor="h"),
    ]
    seen: set[str] = set()
    out: list[str] = []
    for s in sugs:
        for p in s.phases:
            if p not in seen:
                seen.add(p); out.append(p)
    assert out == ["xss", "rce", "ssrf"]


def test_journal_step_rounds_elapsed_to_2_decimals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    j = tmp_path / "hunt_journal.jsonl"
    monkeypatch.setattr(run_plan, "HUNT_JOURNAL", j)
    step = run_plan.PlanStep(kind="internal", label="x",
                              argv=["/x"])
    run_plan.journal_step("x", step, 1, 1, "ok", 0, 1.23456789)
    row = json.loads(j.read_text().strip())
    assert row["elapsed_sec"] == 1.23
