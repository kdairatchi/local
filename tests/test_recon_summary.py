"""Tests for the recon summarizer — classification + priority surfacing."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import recon_summary


@pytest.fixture
def fake_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Build a realistic recon folder matching the essity layout the user
    actually has on disk."""
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "essity" / "recon"
    recon.mkdir(parents=True)
    # Priority-0, non-empty — these should surface in priority_files.
    (recon / "gf-rce.txt").write_text("https://x.com/exec?cmd=\n" * 3)
    (recon / "gf-xss.txt").write_text("https://x.com/?q=<\n" * 5)
    (recon / "cdc-hits.txt").write_text("Set-Cookie: s=\n" * 100)
    (recon / "cgi-reflections.txt").write_text("hit1\nhit2\n")
    (recon / "sap_commerce_backends.txt").write_text("sap1\n")
    # Priority-0 but empty — should NOT appear in priority_files.
    (recon / "gf-ssrf.txt").write_text("")
    # Priority-1.
    (recon / "params.txt").write_text("id\ntoken\n")
    (recon / "js.txt").write_text("https://x.com/app.js\n")
    # Priority-2 — raw ingest.
    (recon / "all.txt").write_text("\n" * 500)
    # Unknown name — falls into "other".
    (recon / "weirdname.foo").write_text("x\n")
    return recon


def test_summarize_classifies_known_files(fake_target: Path) -> None:
    s = recon_summary.summarize("essity")
    assert not s.missing
    cats = {f.name: f.category for f in s.files}
    assert cats["gf-rce.txt"] == "classifier:rce"
    assert cats["gf-xss.txt"] == "classifier:xss"
    assert cats["gf-ssrf.txt"] == "classifier:ssrf"
    assert cats["cgi-reflections.txt"] == "reflections"
    assert cats["cdc-hits.txt"] == "cdc-hits"
    assert cats["sap_commerce_backends.txt"] == "cms-signal"
    assert cats["params.txt"] == "params"
    assert cats["js.txt"] == "js-urls"
    assert cats["all.txt"] == "urls:all"
    # Unknown name → "other".
    assert cats["weirdname.foo"] == "other"


def test_priority_files_excludes_empty_classifier_output(fake_target: Path) -> None:
    s = recon_summary.summarize("essity")
    priority_names = {f.name for f in s.priority_files}
    # Non-empty priority-0 files surface.
    assert "gf-rce.txt" in priority_names
    assert "gf-xss.txt" in priority_names
    assert "cdc-hits.txt" in priority_names
    assert "cgi-reflections.txt" in priority_names
    assert "sap_commerce_backends.txt" in priority_names
    # Empty priority-0 does NOT.
    assert "gf-ssrf.txt" not in priority_names
    # Priority-1 and 2 never show here.
    assert "params.txt" not in priority_names
    assert "all.txt" not in priority_names


def test_priority_files_sorted_by_line_count_desc(fake_target: Path) -> None:
    s = recon_summary.summarize("essity")
    lines = [f.lines for f in s.priority_files]
    assert lines == sorted(lines, reverse=True)
    # cdc-hits has 100 lines, the most of the priority-0 group.
    assert s.priority_files[0].name == "cdc-hits.txt"


def test_summarize_missing_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    s = recon_summary.summarize("nonexistent")
    assert s.missing is True
    assert s.files == []


def test_summarize_empty_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "emptyone" / "recon"
    recon.mkdir(parents=True)
    s = recon_summary.summarize("emptyone")
    assert s.missing is False
    assert s.files == []


def test_handle_normalized_lowercase(fake_target: Path) -> None:
    # Fixture made "essity"; mixed-case input should resolve to it.
    s = recon_summary.summarize("ESSITY")
    assert s.handle == "essity"
    assert len(s.files) > 0


def test_line_count_matches_newlines(fake_target: Path) -> None:
    s = recon_summary.summarize("essity")
    cdc = next(f for f in s.files if f.name == "cdc-hits.txt")
    assert cdc.lines == 100


def test_subdirectories_are_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "withsub" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text("hit\n")
    (recon / "nested").mkdir()  # nested dir — must be ignored
    (recon / "nested" / "data.txt").write_text("ignored\n")
    s = recon_summary.summarize("withsub")
    names = {f.name for f in s.files}
    assert names == {"gf-rce.txt"}


# -- Dup check tests -------------------------------------------------------


def _stub_reports(monkeypatch: pytest.MonkeyPatch, rows: list[dict]) -> None:
    """Replace _query_reports_db with a fixed reply."""
    monkeypatch.setattr(recon_summary, "_query_reports_db",
                         lambda handle, timeout_s=15.0: rows)


def test_dupcheck_flags_overlap(fake_target: Path,
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_reports(monkeypatch, [
        {"id": 1, "vuln_class": "xss", "url": "hackerone.com/reports/1",
         "title": "Stored XSS in login", "upvotes": 42},
        {"id": 2, "vuln_class": "sqli", "url": "hackerone.com/reports/2",
         "title": "SQLi in search", "upvotes": 100},
    ])
    s = recon_summary.summarize("essity")
    dups = recon_summary.dupcheck(s)
    files = {d.file: d for d in dups}
    # gf-xss.txt has 5 hits in the fixture → should flag.
    assert "gf-xss.txt" in files
    assert files["gf-xss.txt"].vuln_class == "xss"
    assert files["gf-xss.txt"].hits_in_file == 5
    assert len(files["gf-xss.txt"].priors) == 1
    # gf-sqli.txt was NOT in the fixture → the SQLi prior has nothing to
    # collide with and is correctly skipped.
    assert "gf-sqli.txt" not in files


def test_dupcheck_empty_when_no_priors(fake_target: Path,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_reports(monkeypatch, [])
    s = recon_summary.summarize("essity")
    assert recon_summary.dupcheck(s) == []


def test_dupcheck_skips_empty_classifier_files(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "foo" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-xss.txt").write_text("")  # 0 hits → should not collide
    _stub_reports(monkeypatch, [
        {"id": 1, "vuln_class": "xss", "url": "x", "title": "y"}
    ])
    s = recon_summary.summarize("foo")
    assert recon_summary.dupcheck(s) == []


def test_dupcheck_ignores_unknown_vuln_class(fake_target: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    # A prior with an exotic class we have no classifier for → ignored.
    _stub_reports(monkeypatch, [
        {"id": 1, "vuln_class": "exotic-weirdness-999", "url": "x", "title": "y"}
    ])
    s = recon_summary.summarize("essity")
    assert recon_summary.dupcheck(s) == []


# -- Pivot tests -----------------------------------------------------------


def test_pivot_surfaces_classes_without_prior_reports(
    fake_target: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """XSS has a prior report → suppress. RCE and SAP signals don't → surface."""
    _stub_reports(monkeypatch, [
        {"id": 1, "vuln_class": "xss", "url": "hackerone.com/reports/1",
         "title": "Stored XSS"},
    ])
    s = recon_summary.summarize("essity")
    cands = recon_summary.pivot(s)
    classes = {c.vuln_class for c in cands}
    # XSS had hits (gf-xss.txt) but is reported → excluded.
    assert "xss" not in classes
    # RCE has 1 hit with no prior → included.
    assert "rce" in classes
    # CDC-hits and sap_commerce signals surface.
    assert "info-disclosure-cdc" in classes
    assert "cms-sap-commerce" in classes
    assert "reflection-injection" in classes


def test_pivot_empty_when_everything_reported(
    fake_target: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_reports(monkeypatch, [
        {"id": 1, "vuln_class": "xss", "url": "x", "title": "y"},
        {"id": 2, "vuln_class": "rce", "url": "x", "title": "y"},
        {"id": 3, "vuln_class": "info-disclosure-cdc", "url": "x",
         "title": "y"},
        {"id": 4, "vuln_class": "cms-sap-commerce", "url": "x",
         "title": "y"},
        {"id": 5, "vuln_class": "reflection-injection", "url": "x",
         "title": "y"},
    ])
    s = recon_summary.summarize("essity")
    assert recon_summary.pivot(s) == []


def test_pivot_sorted_by_hit_count_desc(
    fake_target: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No prior reports — every signal surfaces, sorted by hits.
    _stub_reports(monkeypatch, [])
    s = recon_summary.summarize("essity")
    cands = recon_summary.pivot(s)
    hits = [c.hits_in_file for c in cands]
    assert hits == sorted(hits, reverse=True)
    # cdc-hits.txt has 100 lines in the fixture — top of the list.
    assert cands[0].source_file == "cdc-hits.txt"


def test_pivot_does_not_double_emit_same_class(
    fake_target: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_reports(monkeypatch, [])
    s = recon_summary.summarize("essity")
    cands = recon_summary.pivot(s)
    classes = [c.vuln_class for c in cands]
    assert len(classes) == len(set(classes))


def test_pivot_reason_uses_singular_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Grammar polish: '1 live hit', 'N live hits'."""
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "foo" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text("x\n")      # 1 hit
    (recon / "gf-xss.txt").write_text("a\nb\n")   # 2 hits
    _stub_reports(monkeypatch, [])
    s = recon_summary.summarize("foo")
    reasons = {c.vuln_class: c.reason for c in recon_summary.pivot(s)}
    assert "1 live hit · no prior report" in reasons["rce"]
    assert "2 live hits · no prior report" in reasons["xss"]


def test_pivot_skips_empty_signal_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "foo" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text("")  # 0 lines
    (recon / "sap_commerce_backends.txt").write_text("")  # 0 lines
    _stub_reports(monkeypatch, [])
    s = recon_summary.summarize("foo")
    assert recon_summary.pivot(s) == []
