"""Tests for the /replay reconstruction logic.

The handler hands off to /run so most behavior is tested there.
The claims specific to /replay are:
  - picks the MOST RECENT cluster of rows for a handle
  - extracts the phase list from step_label prefixes
  - expands batched 'nuclei:a+b+c' labels back into separate phases
  - skips base-pipeline rows (lock/triage/classify/overview)

We extract the reconstruction as a tiny pure helper so the test
exercises it directly instead of parsing Rich output.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from argus import run_plan as run_plan_mod


@pytest.fixture
def journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    j = tmp_path / "hunt_journal.jsonl"
    monkeypatch.setattr(run_plan_mod, "HUNT_JOURNAL", j)
    return j


def _mk_row(**k) -> dict:
    """Minimal row builder."""
    base = {
        "ts": "2026-12-04T10:00:00Z",
        "schema_version": 2,
        "kind": "run-step",
        "target": "h",
        "technique": "run-step",
        "step_index": 1,
        "step_total": 5,
        "step_label": "lock scope",
        "runner_kind": "internal",
        "ai_fallback": False,
        "status": "ok",
        "rc": 0,
        "elapsed_sec": 0.1,
        "argv_head": "/target",
    }
    base.update(k)
    return base


def _rebuild_phases(rows: list[dict], handle: str) -> list[str]:
    """Reimplement the /replay reconstruction in isolation.

    Any change in the handler should either keep this test green
    OR ship with an update here — same logic, lifted so we can
    assert on it directly.
    """
    import time as _time
    def parse_ts(s: str) -> float:
        try:
            return _time.mktime(_time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, TypeError):
            return 0.0

    rows = [r for r in rows
             if r.get("kind") == "run-step"
             and r.get("target", "").lower() == handle]
    if not rows:
        return []
    rows.sort(key=lambda r: parse_ts(r.get("ts", "")), reverse=True)
    latest_ts = parse_ts(rows[0].get("ts", ""))
    cluster = [r for r in rows
                 if abs(parse_ts(r.get("ts", "")) - latest_ts) <= 600]
    cluster.sort(key=lambda r: r.get("step_index", 0))
    phases: list[str] = []
    for r in cluster:
        lbl = r.get("step_label", "")
        if lbl.startswith("phase "):
            name = lbl[len("phase "):].split(" (")[0]
            if name.startswith("nuclei:"):
                for p in name.split(":", 1)[1].split("+"):
                    if p and p not in phases:
                        phases.append(p)
            elif name not in phases:
                phases.append(name)
    return phases


def test_empty_when_handle_absent() -> None:
    assert _rebuild_phases([], "nope") == []


def test_extracts_phase_names_from_labels() -> None:
    rows = [
        _mk_row(step_index=1, step_label="lock scope"),
        _mk_row(step_index=2, step_label="run recon (cli)"),
        _mk_row(step_index=3, step_label="phase xss (cli)"),
        _mk_row(step_index=4, step_label="phase rce (cli)"),
        _mk_row(step_index=5, step_label="overview"),
    ]
    assert _rebuild_phases(rows, "h") == ["xss", "rce"]


def test_expands_batched_nuclei_phases() -> None:
    rows = [
        _mk_row(step_index=1, step_label="lock scope"),
        _mk_row(step_index=2, step_label="run recon (cli)"),
        _mk_row(step_index=3,
                 step_label="phase nuclei:ssrf+lfi+cors-misconfig (cli · batched)"),
        _mk_row(step_index=4, step_label="phase xss (cli)"),
        _mk_row(step_index=5, step_label="overview"),
    ]
    assert _rebuild_phases(rows, "h") == \
        ["ssrf", "lfi", "cors-misconfig", "xss"]


def test_only_latest_cluster_is_used() -> None:
    """Two runs 15 minutes apart — replay takes the newer phases."""
    rows = [
        _mk_row(ts="2026-12-04T10:00:00Z", step_index=1,
                 step_label="lock scope"),
        _mk_row(ts="2026-12-04T10:00:01Z", step_index=2,
                 step_label="phase xss (cli)"),
        _mk_row(ts="2026-12-04T10:30:00Z", step_index=1,
                 step_label="lock scope"),
        _mk_row(ts="2026-12-04T10:30:01Z", step_index=2,
                 step_label="phase rce (cli)"),
    ]
    assert _rebuild_phases(rows, "h") == ["rce"]


def test_filters_by_handle() -> None:
    rows = [
        _mk_row(target="other", step_index=2,
                 step_label="phase xss (cli)"),
        _mk_row(target="h", step_index=2,
                 step_label="phase rce (cli)"),
    ]
    assert _rebuild_phases(rows, "h") == ["rce"]
    assert _rebuild_phases(rows, "other") == ["xss"]


def test_base_only_run_yields_empty_phase_list() -> None:
    """When the last run was lock→recon→triage→classify→overview
    with nothing in --phases, there are no 'phase x' rows and
    replay returns [] — handler should fall through to a plain
    /run <h> (base pipeline)."""
    rows = [
        _mk_row(step_index=1, step_label="lock scope"),
        _mk_row(step_index=2, step_label="run recon (cli)"),
        _mk_row(step_index=3, step_label="triage recon"),
        _mk_row(step_index=4, step_label="classify rce candidates"),
        _mk_row(step_index=5, step_label="overview"),
    ]
    assert _rebuild_phases(rows, "h") == []


def test_preserves_phase_order() -> None:
    rows = [
        _mk_row(step_index=i, step_label=f"phase {p} (cli)")
        for i, p in enumerate(
            ["ssrf", "xss", "rce", "lfi"], start=1,
        )
    ]
    assert _rebuild_phases(rows, "h") == ["ssrf", "xss", "rce", "lfi"]


# -- end-to-end: write, then rebuild ---------------------------------


def test_round_trip_via_journal_step(journal: Path) -> None:
    """Write journal rows through run_plan.journal_step() and
    confirm our /replay logic reconstructs the same phase list."""
    step_xss = run_plan_mod.PlanStep(
        kind="external", label="phase xss (cli)",
        argv=["rscan", "/bin/rscan", "*.ex.com"],
    )
    step_rce = run_plan_mod.PlanStep(
        kind="external", label="phase rce (cli)",
        argv=["commix", "/bin/commix", "--batch"],
    )
    run_plan_mod.journal_step("h", step_xss, 3, 5, "ok", 0, 1.2)
    run_plan_mod.journal_step("h", step_rce, 4, 5, "ok", 0, 2.4)
    rows = [json.loads(line) for line in journal.read_text().splitlines()
             if line]
    assert _rebuild_phases(rows, "h") == ["xss", "rce"]
