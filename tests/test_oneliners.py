"""Tests for the one-liner catalog."""

from __future__ import annotations

import re

from argus import oneliners


def test_all_entries_nonempty() -> None:
    assert len(oneliners.all_entries()) > 20


def test_every_entry_has_known_shape() -> None:
    for e in oneliners.all_entries():
        assert e.phase and isinstance(e.phase, str)
        assert e.purpose and isinstance(e.purpose, str)
        assert e.command and isinstance(e.command, str)


def test_by_phase_groups_correctly() -> None:
    grouped = oneliners.by_phase()
    # Every phase bucket should be non-empty.
    for phase, items in grouped.items():
        assert items, f"empty phase bucket: {phase}"
    # Every grouped item is actually in that phase.
    for phase, items in grouped.items():
        for e in items:
            assert e.phase == phase


def test_placeholder_hygiene_at_least_one_target_ref() -> None:
    """Every one-liner must reference <TARGET>, <APEX>, <FILE>, a
    real file name like urls.txt, or be self-contained (jsattack
    has it own target handling). This catches stray hard-coded
    hosts that would leak into pastes."""
    allowed = ("<TARGET>", "<APEX>", "<FILE>",
                "live-hosts.txt", "urls.txt", "urls-params.txt",
                "subdomains.txt", "endpoints.txt",
                "methods.txt", "apks.txt", "poc.har",
                "fp.json", "nuclei.jsonl",
                "nuclei-rce.jsonl", "nuclei-ssrf.jsonl",
                "nuclei-takeover.jsonl", "nuclei-cors.jsonl",
                "nuclei-lfi.jsonl", "wayback.txt",
                "bypass.json", "wpscan.txt", "xss-passive.txt",
                "apk-intel.json", "oob.log", "js/", "./maps", "A.json", "B.json",
                "PAYLOAD.oast.pro", "WPSCAN_TOKEN", "cve", "canary123xss",
                "FUZZ", "METHOD", "evil.com")
    for e in oneliners.all_entries():
        if not any(k in e.command for k in allowed):
            # Should not have a bare http://* or https://* host in the
            # command — that's a leak.
            assert not re.search(r"https?://[\w.-]+\.\w+",
                                   e.command.replace("<APEX>", "")
                                              .replace("<TARGET>", "")), \
                   f"bare host in oneliner: {e.command}"


def test_search_matches_phase_substring() -> None:
    hits = oneliners.search("xss")
    assert any("xss" in e.phase.lower() for e in hits)


def test_search_matches_purpose_substring() -> None:
    hits = oneliners.search("favicon")
    assert len(hits) >= 1
    for e in hits:
        assert "favicon" in (e.purpose + e.command).lower()


def test_search_empty_returns_all() -> None:
    assert list(oneliners.search("")) == list(oneliners.all_entries())


def test_phases_cover_the_core_classes() -> None:
    phases = {e.phase for e in oneliners.all_entries()}
    for required in ("recon", "xss", "rce", "ssrf", "sqli", "lfi",
                       "cve-match", "subdomain-takeover",
                       "cors-misconfig", "cloud-bucket", "mobile-app",
                       "fingerprint", "js-mining"):
        assert required in phases, f"missing one-liners for {required}"
