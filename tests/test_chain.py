"""Tests for the /chain plan planner — real-data over generic ladders."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import chain, recon_summary


@pytest.fixture
def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Seed a target with recon + a tiny journal + a stubbed reports DB."""
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(chain, "TARGETS_ROOT", tmp_path / "targets")
    # Fake journal.
    journal = tmp_path / "hunt_journal.jsonl"
    rows = [
        {"schema_version": 2, "ts": "2026-11-15T10:00:00Z",
         "target": "essity", "severity": "high", "vuln_class": "ssrf",
         "title": "SSRF via image proxy"},
        {"schema_version": 2, "ts": "2026-11-20T10:00:00Z",
         "target": "essity", "severity": "medium", "vuln_class": "xss",
         "title": "Reflected XSS on contact form"},
        {"schema_version": 2, "ts": "2026-11-20T10:00:00Z",
         "target": "other-handle", "severity": "high", "vuln_class": "rce",
         "title": "unrelated"},
        {"schema_version": 2, "ts": "2024-01-01T00:00:00Z",
         "target": "essity", "severity": "high", "vuln_class": "lfi",
         "title": "ancient — outside window"},
    ]
    with journal.open("w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    monkeypatch.setattr(chain, "SHARED_JOURNAL", journal)

    # Stub reports_db.
    monkeypatch.setattr(chain, "_query_reports_db",
                         lambda handle, timeout_s=15.0: [
                             {"id": 1, "vuln_class": "xss",
                              "url": "hackerone.com/reports/42",
                              "title": "Public XSS report"},
                         ])

    # Seed recon folder with hits that /recon pivot will surface.
    recon = tmp_path / "targets" / "essity" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text("https://a.com/exec?cmd=\n")
    (recon / "cdc-hits.txt").write_text("Set-Cookie: track=\n" * 50)
    (recon / "SCOPE_marker").write_text("")  # ensures dir isn't empty
    (tmp_path / "targets" / "essity" / "SCOPE.md").write_text("# essity scope")
    return tmp_path


def test_plan_inputs_gathers_journal_within_window(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    titles = [j.title for j in inputs.journal_findings]
    # Within-window essity findings included, other handles excluded,
    # out-of-window excluded.
    assert "SSRF via image proxy" in titles
    assert "Reflected XSS on contact form" in titles
    assert "unrelated" not in titles
    assert "ancient — outside window" not in titles


def test_plan_inputs_includes_prior_reports(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    assert len(inputs.prior_reports) == 1
    assert inputs.prior_reports[0]["vuln_class"] == "xss"


def test_plan_inputs_includes_pivot_candidates(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    classes = {c["class"] for c in inputs.pivot_candidates}
    # XSS has a prior report → pivot excludes it. RCE and CDC signals
    # surface because they're not reported yet.
    assert "xss" not in classes
    assert "rce" in classes
    assert "info-disclosure-cdc" in classes


def test_plan_inputs_detects_scope_md(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    assert inputs.scope_md_present is True


def test_plan_inputs_rejects_garbage_handle() -> None:
    with pytest.raises(ValueError):
        chain.plan_inputs('{"query":"X"}', "ssrf")


def test_render_prompt_cites_actual_inputs(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    prompt = chain.render_plan_prompt(inputs)
    # Prompt must include the specific journal title, report URL, and
    # pivot class — so the model has grounded inputs, not generic ones.
    assert "SSRF via image proxy" in prompt
    assert "hackerone.com/reports/42" in prompt
    assert "info-disclosure-cdc" in prompt
    # Prior class "xss" must appear in the AVOID list.
    assert "Prior classes to AVOID" in prompt
    assert "xss" in prompt
    # User's IDOR rule must be transcribed.
    assert "IDOR" in prompt or "second account" in prompt


def test_render_prompt_notes_missing_scope(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch,
                                            seeded: Path) -> None:
    # Remove SCOPE.md and re-gather.
    (tmp_path / "targets" / "essity" / "SCOPE.md").unlink()
    inputs = chain.plan_inputs("essity", "ssrf")
    prompt = chain.render_plan_prompt(inputs)
    assert "SCOPE.md MISSING" in prompt


def test_render_prompt_handles_empty_state(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """A fresh target with no journal, no reports, no recon — prompt
    must still render meaningfully, not crash."""
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(chain, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(chain, "SHARED_JOURNAL", tmp_path / "nothing.jsonl")
    monkeypatch.setattr(chain, "_query_reports_db",
                         lambda handle, timeout_s=15.0: [])
    inputs = chain.plan_inputs("fresh-target", "ssrf")
    prompt = chain.render_plan_prompt(inputs)
    assert "fresh-target" in prompt
    # Empty-state messages fire.
    assert "fresh ground" in prompt
    assert "no prior findings from us" in prompt
    assert "SCOPE.md MISSING" in prompt


def test_summary_line_format(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    line = inputs.summary_line
    assert "handle=essity" in line
    assert "from=ssrf" in line
    assert "journal_findings=2" in line
    assert "prior_reports=1" in line


def test_journal_findings_sorted_newest_first(seeded: Path) -> None:
    inputs = chain.plan_inputs("essity", "ssrf")
    timestamps = [j.ts for j in inputs.journal_findings]
    assert timestamps == sorted(timestamps, reverse=True)
