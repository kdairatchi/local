"""Tests for the /oob interactsh integration — process + state only.

We don't spawn a real interactsh-client in tests (that would hit a
public OAST server). Instead:
  - monkeypatch CLIENT_BIN resolution + subprocess.Popen so we can
    assert the argv shape and simulate startup-log output
  - monkeypatch OOB_ROOT to tmp_path so tests are isolated
"""

from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path
from typing import Any

import pytest

from argus import oob


class _FakeProc:
    """Enough of subprocess.Popen for our wrapper."""
    def __init__(self, pid: int = 99999, rc: int | None = None) -> None:
        self.pid = pid
        self.returncode = rc
        self._terminated = False

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self._terminated = True
        self.returncode = -15


@pytest.fixture
def oob_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(oob, "OOB_ROOT", tmp_path / "oob")
    return tmp_path / "oob"


def test_start_raises_when_client_missing(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(oob, "_has_client", lambda: False)
    with pytest.raises(FileNotFoundError, match="interactsh-client"):
        oob.start()


def test_start_parses_payload_url_from_startup_log(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(oob, "_has_client", lambda: True)

    captured_argv: list[list[str]] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        captured_argv.append(argv)
        # Simulate interactsh-client's startup log.
        out_file = kwargs["stdout"]
        out_file.write(
            b"[INF] Listing 1 payload for OOB Testing\n"
            b"[c7a1b2c3d4e5f6a7b8c9.oast.pro] "
            b"[2026-12-04 12:00:00] [INF] Payload issued\n"
        )
        out_file.flush()
        return _FakeProc(pid=12345)

    monkeypatch.setattr(oob.subprocess, "Popen", fake_popen)
    s = oob.start(count=3, server="oast.pro")

    assert s.pid == 12345
    assert s.url == "c7a1b2c3d4e5f6a7b8c9.oast.pro"
    assert s.sid  # non-empty
    assert s.session_dir.exists()
    # The argv passed to Popen should carry our flags.
    assert captured_argv, "subprocess.Popen not invoked"
    argv = captured_argv[0]
    assert argv[0] == oob.CLIENT_BIN
    assert "-o" in argv and "-json" in argv
    assert "-n" in argv and "3" in argv
    assert "-s" in argv and "oast.pro" in argv
    # Metadata files written.
    assert (s.session_dir / "pid").read_text().strip() == "12345"
    assert (s.session_dir / "url").read_text().strip() == s.url


def test_start_raises_when_client_exits_before_url(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(oob, "_has_client", lambda: True)

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        kwargs["stdout"].write(b"[FTL] auth failed\n")
        kwargs["stdout"].flush()
        return _FakeProc(pid=0, rc=1)

    monkeypatch.setattr(oob.subprocess, "Popen", fake_popen)
    with pytest.raises(RuntimeError, match="exited rc=1"):
        oob.start()


def test_start_timeout_when_no_url_emitted(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(oob, "_has_client", lambda: True)

    def fake_popen(argv: list[str], **kwargs: Any) -> _FakeProc:
        # Write nothing matching the URL pattern.
        kwargs["stdout"].write(b"[INF] starting up\n")
        kwargs["stdout"].flush()
        return _FakeProc(pid=99999, rc=None)

    monkeypatch.setattr(oob.subprocess, "Popen", fake_popen)
    with pytest.raises(RuntimeError, match="did not emit"):
        oob.start(startup_timeout_s=0.5)


def _write_meta(sdir: Path, pid: int, url: str = "x.oast.pro",
                 started_at: str = "2026-12-04T12:00:00Z") -> None:
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "pid").write_text(str(pid))
    (sdir / "url").write_text(url)
    (sdir / "started_at").write_text(started_at)


def test_status_lists_sessions_and_counts_hits(oob_root: Path) -> None:
    sdir = oob_root / "sess-a"
    _write_meta(sdir, os.getpid())  # alive (our own PID)
    (sdir / "interactions.jsonl").write_text(
        json.dumps({"protocol": "dns", "full-id": "x1",
                     "timestamp": "2026-12-04T12:00:00Z"}) + "\n"
        + json.dumps({"protocol": "http", "full-id": "x2",
                       "timestamp": "2026-12-04T12:01:00Z"}) + "\n"
    )
    sdir2 = oob_root / "sess-b"
    _write_meta(sdir2, 1)  # PID 1 almost certainly not ours

    rows = oob.status()
    by_sid = {r.sid: r for r in rows}
    assert "sess-a" in by_sid
    assert by_sid["sess-a"].alive is True
    assert by_sid["sess-a"].hit_count == 2
    assert "sess-b" in by_sid
    assert by_sid["sess-b"].hit_count == 0


def test_hits_returns_newest_first(oob_root: Path) -> None:
    sdir = oob_root / "s"
    _write_meta(sdir, 1)
    (sdir / "interactions.jsonl").write_text(
        json.dumps({"timestamp": "2026-12-04T10:00:00Z",
                     "protocol": "dns", "full-id": "old"}) + "\n"
        + json.dumps({"timestamp": "2026-12-04T12:00:00Z",
                       "protocol": "http", "full-id": "new"}) + "\n"
    )
    hits = oob.hits()
    assert [h.full_id for h in hits] == ["new", "old"]


def test_hits_filter_by_sid(oob_root: Path) -> None:
    a = oob_root / "a"
    b = oob_root / "b"
    _write_meta(a, 1)
    _write_meta(b, 1)
    (a / "interactions.jsonl").write_text(
        json.dumps({"timestamp": "t", "protocol": "dns",
                     "full-id": "A"}) + "\n"
    )
    (b / "interactions.jsonl").write_text(
        json.dumps({"timestamp": "t", "protocol": "dns",
                     "full-id": "B"}) + "\n"
    )
    only_a = oob.hits("a")
    assert [h.full_id for h in only_a] == ["A"]


def test_stop_returns_false_for_missing_session(oob_root: Path) -> None:
    assert oob.stop("nonexistent") is False


def test_stop_returns_false_when_process_already_dead(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_meta(oob_root / "s", 1)  # PID 1 we can't signal
    # Simulate "no such process" by making kill raise.
    def fake_kill(pid: int, sig: int) -> None:
        raise ProcessLookupError()
    monkeypatch.setattr(oob.os, "kill", fake_kill)
    assert oob.stop("s") is False


def test_stop_succeeds_when_signal_delivered(
    oob_root: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_meta(oob_root / "s", 12345)
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(oob.os, "kill",
                         lambda p, s: signals_sent.append((p, s)))
    assert oob.stop("s") is True
    assert signals_sent == [(12345, signal.SIGTERM)]


def test_chain_plan_mentions_live_oob_url(
    oob_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Integration: chain.plan_inputs should surface a live OOB URL into
    the prompt so the model names it as a kill-signal channel."""
    from argus import chain, recon_summary

    _write_meta(oob_root / "s1", os.getpid(), url="deadbeef.oast.pro")

    monkeypatch.setattr(recon_summary, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(chain, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(chain, "SHARED_JOURNAL", tmp_path / "nothing.jsonl")
    monkeypatch.setattr(chain, "_query_reports_db",
                         lambda handle, timeout_s=15.0: [])
    # Re-bind the chain module's view of oob.status to our patched root.
    monkeypatch.setattr(chain, "_oob_status", oob.status)

    inputs = chain.plan_inputs("fresh", "ssrf")
    assert "deadbeef.oast.pro" in inputs.oob_urls
    assert "deadbeef.oast.pro" in chain.render_plan_prompt(inputs)
