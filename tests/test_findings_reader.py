"""Tests for findings_reader — parses tool outputs that /run writes.

The handler (_handle_findings in __main__) is Rich-heavy; what we
test here is the pure parser + the walker in findings_reader.py.
Six parsers (nuclei/dalfox/ffuf/sqlmap/commix/semgrep) × a top-
level read() = small surface, high value.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import findings_reader as fr


@pytest.fixture
def tree(tmp_path: Path,
          monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point BOTH the sift-owned root and the bbcli-owned root at
    tmp_path, then return the sift-owned handle dir (where /run's
    tools write)."""
    sift = tmp_path / "sift-runs"
    bbcli = tmp_path / "bbcli-targets"
    (sift / "h").mkdir(parents=True)
    monkeypatch.setattr(fr, "SIFT_RUNS_ROOT", sift)
    monkeypatch.setattr(fr, "TARGETS_ROOT", bbcli)
    return sift / "h"


def test_empty_tree_returns_empty_report(tree: Path) -> None:
    rep = fr.read("h")
    assert rep.is_empty
    assert rep.buckets == []
    assert rep.total == 0


def test_absent_target_returns_empty(tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch,
                                       ) -> None:
    sift = tmp_path / "sift-runs"
    bbcli = tmp_path / "bbcli-targets"
    sift.mkdir()
    bbcli.mkdir()
    monkeypatch.setattr(fr, "SIFT_RUNS_ROOT", sift)
    monkeypatch.setattr(fr, "TARGETS_ROOT", bbcli)
    rep = fr.read("nope")
    assert rep.is_empty


# -- nuclei ----------------------------------------------------------


def test_nuclei_jsonl_parsed(tree: Path) -> None:
    (tree / "nuclei-batched.jsonl").write_text("\n".join([
        json.dumps({"info": {"severity": "high", "name": "CVE-2024-X"},
                     "matched-at": "https://api.ex.com"}),
        json.dumps({"info": {"severity": "medium", "name": "SSRF"},
                     "matched-at": "https://ex.com/endpoint"}),
        "",
        "not-json",
    ]))
    rep = fr.read("h")
    assert rep.total == 2
    assert rep.by_severity == {"high": 1, "medium": 1}
    n = next(b for b in rep.buckets if b.tool == "nuclei")
    assert n.files_scanned == 1
    assert len(n.findings) == 2
    assert n.findings[0].name == "CVE-2024-X"
    assert n.findings[0].target == "https://api.ex.com"


def test_nuclei_multiple_files_aggregated(tree: Path) -> None:
    (tree / "nuclei-ssrf.jsonl").write_text(
        json.dumps({"info": {"severity": "high", "name": "ssrf-cve"},
                     "matched-at": "https://a.com"}) + "\n"
    )
    (tree / "nuclei-lfi.jsonl").write_text(
        json.dumps({"info": {"severity": "critical",
                                 "name": "lfi-arbitrary"},
                     "matched-at": "https://b.com"}) + "\n"
    )
    rep = fr.read("h")
    assert rep.total == 2
    n = next(b for b in rep.buckets if b.tool == "nuclei")
    assert n.files_scanned == 2


# -- dalfox ----------------------------------------------------------


def test_dalfox_array_shape(tree: Path) -> None:
    (tree / "dalfox.json").write_text(json.dumps([
        {"type": "V", "url": "https://ex.com/?q=<x>", "data": "payload"},
        {"type": "G", "url": "https://ex.com/?p=<y>"},
    ]))
    rep = fr.read("h")
    assert rep.total == 2
    sev = {f.severity for f in rep.buckets[0].findings}
    assert "high" in sev   # V (verify) → high
    assert "low" in sev    # G (grep) → low


def test_dalfox_object_with_pocs(tree: Path) -> None:
    (tree / "dalfox.json").write_text(json.dumps({
        "pocs": [{"type": "R", "url": "https://ex.com/"}],
    }))
    rep = fr.read("h")
    assert rep.total == 1
    assert rep.buckets[0].findings[0].severity == "medium"   # R → medium


def test_dalfox_empty_file_tolerated(tree: Path) -> None:
    (tree / "dalfox.json").write_text("")
    rep = fr.read("h")
    assert rep.total == 0


# -- ffuf ------------------------------------------------------------


def test_ffuf_json_parsed(tree: Path) -> None:
    ffuf_dir = tree / "ffuf"
    ffuf_dir.mkdir()
    (ffuf_dir / "api_ex_com.json").write_text(json.dumps({
        "results": [
            {"url": "https://api.ex.com/admin", "status": 200},
            {"url": "https://api.ex.com/backup", "status": 403},
            {"url": "https://api.ex.com/x", "status": 500},
        ],
    }))
    rep = fr.read("h")
    assert rep.total == 3
    f = next(b for b in rep.buckets if b.tool == "ffuf")
    # 200 → info, 403 → low, 500 → unknown
    sevs = [row.severity for row in f.findings]
    assert sevs == ["info", "low", "unknown"]


# -- sqlmap ----------------------------------------------------------


def test_sqlmap_log_parsed(tree: Path) -> None:
    sqlmap_dir = tree / "sqlmap" / "example.com"
    sqlmap_dir.mkdir(parents=True)
    (sqlmap_dir / "log").write_text(
        "[12:34:00] [INFO] testing connection\n"
        "[12:34:05] [INFO] Parameter: 'id' (GET)\n"
        "    Type: boolean-based blind\n"
        "[12:34:10] [INFO] Parameter: 'name' (POST)\n"
    )
    rep = fr.read("h")
    s = next(b for b in rep.buckets if b.tool == "sqlmap")
    assert len(s.findings) == 2
    assert all(f.severity == "high" for f in s.findings)


# -- commix ----------------------------------------------------------


def test_commix_log_parsed(tree: Path) -> None:
    commix_dir = tree / "commix" / "target1"
    commix_dir.mkdir(parents=True)
    (commix_dir / "log.txt").write_text(
        "Starting commix test\n"
        "The parameter 'cmd' is injectable.\n"
        "The parameter 'IP' is Injectable.\n"
    )
    rep = fr.read("h")
    c = next(b for b in rep.buckets if b.tool == "commix")
    assert len(c.findings) == 2
    assert {f.target for f in c.findings} == {"cmd", "IP"}


# -- semgrep ---------------------------------------------------------


def test_semgrep_parsed(tree: Path) -> None:
    (tree / "semgrep.json").write_text(json.dumps({
        "results": [
            {"check_id": "python.xss",
              "extra": {"severity": "HIGH"},
              "path": "app.py",
              "start": {"line": 42}},
            {"check_id": "python.sqli",
              "extra": {"severity": "critical"},
              "path": "db.py",
              "start": {"line": 10}},
        ],
    }))
    rep = fr.read("h")
    s = next(b for b in rep.buckets if b.tool == "semgrep")
    assert len(s.findings) == 2
    assert s.findings[0].target == "app.py:42"


# -- mixed + severity_order -----------------------------------------


def test_mixed_tools_aggregate(tree: Path) -> None:
    (tree / "nuclei.jsonl").write_text(json.dumps({
        "info": {"severity": "critical", "name": "rce-cve"},
        "matched-at": "https://ex.com"}) + "\n")
    (tree / "dalfox.json").write_text(json.dumps([
        {"type": "V", "url": "https://ex.com/?q=<x>"},
    ]))
    rep = fr.read("h")
    assert rep.total == 2
    assert len(rep.buckets) == 2
    assert {b.tool for b in rep.buckets} == {"nuclei", "dalfox"}


def test_severity_order_known_values() -> None:
    assert fr.severity_order("critical") < fr.severity_order("high")
    assert fr.severity_order("high") < fr.severity_order("medium")
    assert fr.severity_order("medium") < fr.severity_order("low")
    assert fr.severity_order("low") < fr.severity_order("info")
    assert fr.severity_order("info") < fr.severity_order("unknown")


def test_severity_order_unknown_sorts_last() -> None:
    assert fr.severity_order("bananas") == fr.severity_order("unknown")


def test_hunt_binary_findings_parsed(tree: Path) -> None:
    (tree / "hunt_binary.json").write_text(json.dumps({
        "findings": [
            {"title": "DLL hijack via uxtheme",
              "severity": "high",
              "binary": "C:/Program Files/App/app.exe"},
            {"title": "unsigned update endpoint",
              "severity": "medium",
              "binary": "updater.exe"},
        ],
        "crashes": [
            {"signal": "SIGSEGV", "binary": "parser.exe",
              "input": "crash-input-01"},
        ],
    }))
    rep = fr.read("h")
    hb = next(b for b in rep.buckets if b.tool == "hunt_binary")
    assert len(hb.findings) == 3
    # crash cluster becomes a finding at severity high
    sev_map = {f.severity for f in hb.findings}
    assert "high" in sev_map
    assert any("SIGSEGV" in f.name for f in hb.findings)


def test_hunt_binary_real_schema_top_findings(tree: Path) -> None:
    """Real hunt_binary.py --output shape: top_findings (not findings).

    Verified at hunt_binary.py:293-307 — stage_report produces
    `{scan_summary, detection, critical_chains, top_findings}`, and
    fuzzer crashes are already merged into top_findings by
    stage_rank (check='fuzzer', severity='High').
    """
    (tree / "hunt_binary.json").write_text(json.dumps({
        "scan_summary": {"total": 4},
        "detection": {"platform": "windows"},
        "critical_chains": 1,
        "top_findings": [
            {"title": "Chain: strcpy -> argv -> RCE (5 steps)",
              "severity": "Critical",
              "description": "Auto-chain reach confirmed.",
              "check": "chain_analysis"},
            {"title": "Fuzz crash: parse_header (SIGSEGV)",
              "severity": "High",
              "check": "fuzzer"},
        ],
    }))
    rep = fr.read("h")
    hb = next(b for b in rep.buckets if b.tool == "hunt_binary")
    assert len(hb.findings) == 2
    # Severity gets lowercased by the parser.
    sevs = sorted(f.severity for f in hb.findings)
    assert sevs == ["critical", "high"]
    assert any("Fuzz crash" in f.name for f in hb.findings)


def test_hunt_binary_subdir_walked(tree: Path) -> None:
    """bin_chain.sh writes per-binary JSON under <runs>/hunt_binary/
    as <idx>-<safe>.json. The reader must walk that subdir."""
    sub = tree / "hunt_binary"
    sub.mkdir()
    (sub / "1-usr_bin_app.json").write_text(json.dumps({
        "top_findings": [
            {"title": "Taint sink in argv",
              "severity": "High", "check": "static"},
        ],
    }))
    (sub / "2-usr_bin_other.json").write_text(json.dumps({
        "top_findings": [
            {"title": "Nothing","severity": "low","check": "static"},
        ],
    }))
    rep = fr.read("h")
    hb = next(b for b in rep.buckets if b.tool == "hunt_binary")
    # Two files scanned, two findings — one per binary.
    assert hb.files_scanned == 2
    assert len(hb.findings) == 2


def test_rea_studio_real_schema_findings_parsed(tree: Path) -> None:
    """rea-studio full-audit --output shape. Verified against
    ~/reaStudio/rea_studio/cli/main.py:589-603 — top-level keys
    are binary, campaign_id, artifact_id, risk_grade, summary,
    findings. Each finding has title + severity + source."""
    sub = tree / "rea-studio"
    sub.mkdir()
    (sub / "1-usr_bin_target.json").write_text(json.dumps({
        "binary": "/usr/bin/target",
        "campaign_id": "c1",
        "artifact_id": "sha-1",
        "kind": "elf",
        "arch": "x86_64",
        "risk_grade": "C",
        "risk_score": 55,
        "summary": {"finding_total": 2,
                     "severity_counts": {"high": 1, "medium": 1}},
        "findings": [
            {"title": "Exec stack segment detected",
              "severity": "high",
              "source": "bench", "category": "mitigation"},
            {"title": "sprintf sink reaches argv",
              "severity": "medium",
              "source": "intel", "category": "taint"},
        ],
        "fuzz_targets": 3,
    }))
    rep = fr.read("h")
    rs = next(b for b in rep.buckets if b.tool == "rea-studio")
    assert rs.files_scanned == 1
    assert len(rs.findings) == 2
    sevs = sorted(f.severity for f in rs.findings)
    assert sevs == ["high", "medium"]
    # The finding's target falls back to the binary path when
    # source is empty — pin the behavior.
    names = {f.name for f in rs.findings}
    assert "Exec stack segment detected" in names


def test_rea_studio_tolerates_empty_findings(tree: Path) -> None:
    """A clean binary → `findings: []`. Reader must not crash and
    must still count the file as scanned (so operator sees it ran)."""
    sub = tree / "rea-studio"
    sub.mkdir()
    (sub / "1-clean.json").write_text(json.dumps({
        "binary": "/usr/bin/clean",
        "risk_grade": "A",
        "findings": [],
    }))
    rep = fr.read("h")
    rs = next(b for b in rep.buckets if b.tool == "rea-studio")
    assert rs.files_scanned == 1
    assert len(rs.findings) == 0


def test_source_profile_cache_counted_without_fake_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """source_bounty_picker.py profile --json writes a cache file
    under ~/.claude-bug-bounty/source-bounty-cache/. The reader
    must count it as scanned (so operator knows the profile ran)
    but MUST NOT invent FindingRows from past_findings — those are
    DISCLOSED prior-art, not new sift results. Counting them as
    findings would create fake severity totals."""
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "bugcrowd_target-a.json").write_text(json.dumps({
        "handle": "target-a",
        "platform": "bugcrowd",
        "past_findings": [
            {"title": "stored xss on /profile",
              "severity": "High",
              "vuln_class": "xss"},
            {"title": "ssrf on /callback",
              "severity": "Critical",
              "vuln_class": "ssrf"},
        ],
        "vuln_classes": ["xss", "ssrf"],
    }))
    monkeypatch.setattr(fr, "SOURCE_PROFILE_CACHE", cache)

    runs = tmp_path / "runs" / "target-a"
    runs.mkdir(parents=True)
    monkeypatch.setattr(fr, "SIFT_RUNS_ROOT", tmp_path / "runs")

    rep = fr.read("target-a")
    sp = next(b for b in rep.buckets if b.tool == "source-profile")
    assert sp.files_scanned == 1
    assert len(sp.findings) == 0, (
        "past_findings must NOT become FindingRows — they are "
        "disclosed prior-art, not sift results")
    # Severity totals must be empty (no fake 'Critical' showing up).
    assert rep.by_severity == {}


def test_source_profile_cache_other_handles_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the active handle's profile cache counts. A profile
    for a different target that happens to sit in the same cache
    dir must not inflate this target's scanned count."""
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "h1_other-target.json").write_text("{}")
    (cache / "bugcrowd_target-a.json").write_text("{}")
    monkeypatch.setattr(fr, "SOURCE_PROFILE_CACHE", cache)
    monkeypatch.setattr(fr, "SIFT_RUNS_ROOT", tmp_path / "runs")

    rep = fr.read("target-a")
    sp = next((b for b in rep.buckets if b.tool == "source-profile"), None)
    assert sp is not None
    assert sp.files_scanned == 1  # only target-a's, not other-target's


def test_rea_studio_handles_malformed_json(tree: Path) -> None:
    """Partial write / disk-full / interrupted run → malformed JSON.
    Reader must count the file (operator sees it happened) but emit
    zero findings instead of throwing."""
    sub = tree / "rea-studio"
    sub.mkdir()
    (sub / "1-truncated.json").write_text('{"binary": "/x", "find')
    rep = fr.read("h")
    rs = next(b for b in rep.buckets if b.tool == "rea-studio")
    assert rs.files_scanned == 1
    assert len(rs.findings) == 0


def test_gw2_arsenal_findings_parsed(tree: Path) -> None:
    (tree / "gw2-arsenal.json").write_text(json.dumps({
        "findings": [
            {"title": "memory patch via DX11 hook",
              "severity": "high",
              "target": "Gw2-64.exe"},
        ],
    }))
    rep = fr.read("h")
    g = next(b for b in rep.buckets if b.tool == "gw2-arsenal")
    assert len(g.findings) == 1
    assert g.findings[0].severity == "high"


def test_gw2_arsenal_tolerates_list_shape(tree: Path) -> None:
    """When gw2-arsenal emits a bare JSON array, read it."""
    (tree / "gw2-arsenal.json").write_text(json.dumps([
        {"title": "a", "severity": "medium"},
        {"title": "b", "severity": "low"},
    ]))
    rep = fr.read("h")
    g = next(b for b in rep.buckets if b.tool == "gw2-arsenal")
    assert len(g.findings) == 2


def test_reads_from_both_sift_and_bbcli_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sift-owned ~/.argus/runs/<h>/ AND bbcli-owned
    targets/<h>/findings/ both contribute to the report — sift
    doesn't WRITE to bbcli's dir but STILL READS from it."""
    sift = tmp_path / "sift-runs"
    bbcli = tmp_path / "bbcli-targets"
    (sift / "h").mkdir(parents=True)
    (bbcli / "h" / "findings").mkdir(parents=True)
    monkeypatch.setattr(fr, "SIFT_RUNS_ROOT", sift)
    monkeypatch.setattr(fr, "TARGETS_ROOT", bbcli)

    (sift / "h" / "nuclei-sift.jsonl").write_text(json.dumps({
        "info": {"severity": "high", "name": "sift-side"},
        "matched-at": "https://sift.ex"}) + "\n")
    (bbcli / "h" / "findings" / "nuclei-bbcli.jsonl").write_text(json.dumps({
        "info": {"severity": "medium", "name": "bbcli-side"},
        "matched-at": "https://bbcli.ex"}) + "\n")

    rep = fr.read("h")
    assert rep.total == 2
    names = {f.name for f in rep.buckets[0].findings}
    assert names == {"sift-side", "bbcli-side"}


def test_corrupt_json_is_tolerated(tree: Path) -> None:
    (tree / "nuclei.jsonl").write_text("not-json\n{bad\n")
    (tree / "dalfox.json").write_text("{not valid json")
    rep = fr.read("h")
    assert rep.is_empty
    # Files were scanned, but produced no findings — we don't crash.
    for b in rep.buckets:
        assert b.files_scanned >= 1
