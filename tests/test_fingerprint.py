"""Tests for the tech fingerprint + campaign suggester."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from argus import fingerprint


@pytest.fixture
def fake_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(fingerprint, "TARGETS_ROOT", tmp_path)
    return tmp_path


def _write_recon(root: Path, handle: str, **files: str) -> None:
    recon = root / handle / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (recon / name).write_text(content)


def test_empty_result_when_nothing_present(fake_tree: Path) -> None:
    r = fingerprint.fingerprint("nothere")
    assert r.is_empty
    assert r.signals == []
    assert r.suggestions == []
    assert r.sources_present["tech.json"] is False


def test_tech_json_graphql_triggers_graphql_campaign(
    fake_tree: Path,
) -> None:
    _write_recon(fake_tree, "h", **{
        "tech.json": json.dumps([
            {"url": "https://api.h.com/graphql",
             "tech": ["Apollo", "GraphQL"]},
        ]),
    })
    r = fingerprint.fingerprint("h")
    triggers = [s.trigger for s in r.suggestions]
    assert "GraphQL API" in triggers
    gql = next(s for s in r.suggestions if s.trigger == "GraphQL API")
    assert "doc-attack" in gql.phases
    assert gql.severity_floor == "high"


def test_headers_actuator_triggers_infra_exposure(
    fake_tree: Path,
) -> None:
    _write_recon(fake_tree, "h", **{
        "headers.txt": "x-application-context: my-app:1.0\n"
                        "/actuator/env detected\n",
    })
    r = fingerprint.fingerprint("h")
    triggers = [s.trigger for s in r.suggestions]
    assert "Exposed internal infra" in triggers


def test_wordpress_signals_trigger_wp_campaign(fake_tree: Path) -> None:
    _write_recon(fake_tree, "h", **{
        "live-hosts.txt": "https://blog.h.com/wp-content/plugins/\n",
    })
    r = fingerprint.fingerprint("h")
    triggers = [s.trigger for s in r.suggestions]
    assert "WordPress" in triggers


def test_multiple_campaigns_dedupe_by_trigger(fake_tree: Path) -> None:
    """Two WordPress hits shouldn't produce two WordPress entries."""
    _write_recon(fake_tree, "h", **{
        "live-hosts.txt": "wp-content wp-json wp-includes\n",
    })
    r = fingerprint.fingerprint("h")
    wp_count = sum(1 for s in r.suggestions
                     if s.trigger == "WordPress")
    assert wp_count == 1


def test_cloudflare_cdn_triggers_cdn_campaign(fake_tree: Path) -> None:
    _write_recon(fake_tree, "h", **{
        "headers.txt": "server: cloudflare\ncf-ray: deadbeef\n",
    })
    r = fingerprint.fingerprint("h")
    triggers = [s.trigger for s in r.suggestions]
    assert "CDN/WAF present" in triggers


def test_aws_signals_trigger_aws_campaign(fake_tree: Path) -> None:
    _write_recon(fake_tree, "h", **{
        "tech.json": json.dumps([
            {"url": "https://s3.amazonaws.com/h-assets/",
             "tech": ["Amazon S3"]},
        ]),
    })
    r = fingerprint.fingerprint("h")
    triggers = [s.trigger for s in r.suggestions]
    assert "AWS surface" in triggers


def test_no_match_returns_no_suggestions(fake_tree: Path) -> None:
    _write_recon(fake_tree, "h", **{
        "tech.json": json.dumps([
            {"url": "https://h.com/", "tech": ["Something-Obscure-4.2"]},
        ]),
    })
    r = fingerprint.fingerprint("h")
    assert not r.is_empty             # we have a signal
    # Some campaigns may match the raw string, so check only the
    # tech-specific dedicated campaigns are absent.
    triggers = {s.trigger for s in r.suggestions}
    assert "GraphQL API" not in triggers
    assert "WordPress" not in triggers
    assert "AWS surface" not in triggers


def test_malformed_tech_json_falls_back_to_blob_scan(
    fake_tree: Path,
) -> None:
    _write_recon(fake_tree, "h", **{
        "tech.json": "{not-json-at-all",
        "headers.txt": "server: nginx/1.0\nx-powered-by: nextjs\n",
    })
    r = fingerprint.fingerprint("h")
    # Should still match from headers.
    triggers = [s.trigger for s in r.suggestions]
    assert "Node/JS framework" in triggers


def test_sources_present_reflects_actual_files(fake_tree: Path) -> None:
    _write_recon(fake_tree, "h", **{
        "tech.json": "[]",
        "headers.txt": "a: b",
    })
    r = fingerprint.fingerprint("h")
    assert r.sources_present["tech.json"] is True
    assert r.sources_present["headers.txt"] is True
    assert r.sources_present["live-hosts.txt"] is False
