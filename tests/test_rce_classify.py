"""Tests for the RCE URL classifier — signatures + probe rendering."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus import rce_classify


def _cls(url: str) -> str:
    return rce_classify.classify_one(url).sub_class


def test_cgi_path_classified_as_cgi_cmd_inj() -> None:
    assert _cls("https://x.com/cgi/tm?code=abc") == "cgi-cmd-inj"
    assert _cls("https://x.com/cgi-bin/foo?x=1") == "cgi-cmd-inj"
    assert _cls("https://x.com/legacy.cgi?q=1") == "cgi-cmd-inj"


def test_server_eval_requires_both_extension_and_eval_param() -> None:
    assert _cls("https://x.com/app.php?exec=id") == "server-eval"
    assert _cls("https://x.com/report.jsp?cmd=ls") == "server-eval"
    # .php alone without the param shape doesn't trip server-eval.
    assert _cls("https://x.com/about.php?lang=en") != "server-eval"


def test_command_injection_generic_param() -> None:
    assert _cls("https://x.com/api?cmd=ls") == "command-injection"
    assert _cls("https://x.com/api?Exec=id") == "command-injection"
    assert _cls("https://x.com/api?argument=whoami") == "command-injection"


def test_template_injection_params() -> None:
    assert _cls("https://x.com/?template=index.html") == "template-inject"
    assert _cls("https://x.com/?view=main") == "template-inject"
    assert _cls("https://x.com/?page=home") == "template-inject"


def test_deserialization_markers() -> None:
    assert _cls("https://x.com/?_VIEWSTATE=xxx") == "deserialization"
    assert _cls("https://x.com/download/payload.ser") == "deserialization"
    assert _cls("https://x.com/jsf/foo?j_security_check=1") == "deserialization"


def test_ssrf_adjacent_demotes_url_params() -> None:
    """gf-rce false-positives url/redirect/callback — classify as SSRF."""
    assert _cls("https://x.com/?url=http://y.com") == "ssrf-adjacent"
    assert _cls("https://x.com/?redirect=http://y.com") == "ssrf-adjacent"
    assert _cls("https://x.com/?callback=cb") == "ssrf-adjacent"


def test_unknown_falls_through() -> None:
    c = rce_classify.classify_one("https://x.com/health?v=1")
    assert c.sub_class == "unknown"
    assert "No automated probe" in c.probe


def test_priority_order_cgi_beats_command_injection() -> None:
    """A URL with both /cgi/ and ?cmd= should be cgi-cmd-inj (more
    specific), not command-injection."""
    assert _cls("https://x.com/cgi/foo?cmd=ls") == "cgi-cmd-inj"


def test_rendered_probe_substitutes_url_and_param(tmp_path: Path) -> None:
    c = rce_classify.classify_one("https://x.com/api?cmd=ls")
    probe = c.rendered_probe(oob_url="deadbeef.oast.pro")
    assert "https://x.com/api" in probe
    assert "deadbeef.oast.pro" in probe
    assert "<OOB-URL-UNSET>" not in probe


def test_rendered_probe_leaves_placeholder_without_oob() -> None:
    c = rce_classify.classify_one("https://x.com/api?cmd=ls")
    probe = c.rendered_probe(oob_url=None)
    assert "<OOB-URL-UNSET>" in probe


def test_classify_handle_reads_gf_rce(tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rce_classify, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "foo" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text(
        "https://x.com/cgi/tm?code=1\n"
        "\n"                                  # blank line → skipped
        "https://y.com/?url=http://z.com\n"
        "https://w.com/upload?_VIEWSTATE=x\n"
    )
    rows = rce_classify.classify_handle("foo")
    assert [c.sub_class for c in rows] == [
        "cgi-cmd-inj", "ssrf-adjacent", "deserialization",
    ]


def test_classify_handle_missing_returns_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rce_classify, "TARGETS_ROOT", tmp_path / "targets")
    assert rce_classify.classify_handle("nonexistent") == []


def test_handle_normalized_lowercase(tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rce_classify, "TARGETS_ROOT", tmp_path / "targets")
    recon = tmp_path / "targets" / "essity" / "recon"
    recon.mkdir(parents=True)
    (recon / "gf-rce.txt").write_text("https://x.com/cgi/tm?code=1\n")
    assert len(rce_classify.classify_handle("ESSITY")) == 1
