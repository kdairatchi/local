"""Out-of-band interaction channel — wraps interactsh-client.

Blind SSRF, blind RCE, and blind XSS primitives need an OOB listener to
confirm they fired. interactsh-client (ProjectDiscovery) is the standard
tool. This module spawns it as a managed background process, parses the
payload URL from its startup banner, and lets later commands tail hits
from the JSONL output file.

Session storage: ~/.argus/oob/<sid>/
  pid           int, PID of the running client
  url           str, the payload URL (e.g. c7af....oast.pro)
  started_at    ISO-8601 UTC
  interactions.jsonl   interactsh-client -o -json output

Public API:
    start()          → OobSession
    status()         → list[SessionStatus]
    hits(sid=None)   → list[Interaction]   (all live sessions or one)
    stop(sid)        → bool
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path


OOB_ROOT = Path.home() / ".argus" / "oob"
CLIENT_BIN = "interactsh-client"

# interactsh-client prints the payload URL on startup after "[INF] Listing".
# Example: "[a1b2c3....oast.pro] [...]" — capture the first host in brackets.
_URL_RE = re.compile(r"\[([a-z0-9]{10,}\.[a-z.]+)\]")


@dataclass
class OobSession:
    sid: str
    pid: int
    url: str
    started_at: str
    session_dir: Path

    @property
    def interactions_file(self) -> Path:
        return self.session_dir / "interactions.jsonl"


@dataclass
class SessionStatus:
    sid: str
    pid: int
    url: str
    alive: bool
    started_at: str
    hit_count: int


@dataclass
class Interaction:
    """One row from interactsh's JSONL output. The schema has grown over
    versions; only the fields we rely on are explicit, the rest kept in
    `raw` for display."""
    sid: str
    timestamp: str
    protocol: str                       # dns | http | smtp
    full_id: str                        # the hit's unique correlation id
    raw: dict = field(default_factory=dict)


def _ensure_root() -> None:
    OOB_ROOT.mkdir(parents=True, exist_ok=True)


def _session_dir(sid: str) -> Path:
    return OOB_ROOT / sid


def _write_meta(sdir: Path, pid: int, url: str, started_at: str) -> None:
    (sdir / "pid").write_text(str(pid))
    (sdir / "url").write_text(url)
    (sdir / "started_at").write_text(started_at)


def _read_meta(sdir: Path) -> tuple[int, str, str] | None:
    try:
        pid = int((sdir / "pid").read_text().strip())
        url = (sdir / "url").read_text().strip()
        started_at = (sdir / "started_at").read_text().strip()
        return pid, url, started_at
    except (OSError, ValueError):
        return None


def _is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ProcessLookupError):
        return False


def _has_client() -> bool:
    return shutil.which(CLIENT_BIN) is not None


def start(count: int = 1, server: str | None = None,
          startup_timeout_s: float = 8.0) -> OobSession:
    """Spawn interactsh-client in the background, wait for its payload
    URL to appear on stdout, and return an OobSession.

    Raises:
      FileNotFoundError  if interactsh-client isn't on PATH.
      RuntimeError       if the client exits before emitting a URL, or
                         the URL doesn't appear within startup_timeout_s.
    """
    if not _has_client():
        raise FileNotFoundError(
            f"{CLIENT_BIN} not found on PATH — install from "
            "github.com/projectdiscovery/interactsh"
        )
    _ensure_root()
    sid = f"{int(time.time())}-{os.getpid()}"
    sdir = _session_dir(sid)
    sdir.mkdir(parents=True, exist_ok=True)

    stdout_log = sdir / "startup.log"
    argv = [CLIENT_BIN,
            "-o", str(sdir / "interactions.jsonl"),
            "-json",
            "-session-file", str(sdir / "client.session"),
            "-n", str(count)]
    if server:
        argv.extend(["-s", server])
    # Detach so the client survives sift exits. stdin=null; stdout/err
    # merged into startup.log so we can parse the URL post-spawn.
    with stdout_log.open("wb") as out:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    # Poll for the URL to appear in the log.
    deadline = time.time() + startup_timeout_s
    url: str | None = None
    while time.time() < deadline:
        if proc.poll() is not None:
            # Client died — surface the last few log lines.
            tail = stdout_log.read_text()[-400:] if stdout_log.exists() else ""
            raise RuntimeError(
                f"{CLIENT_BIN} exited rc={proc.returncode} before emitting "
                f"a payload URL. Log tail: {tail}"
            )
        try:
            text = stdout_log.read_text(errors="replace")
        except OSError:
            text = ""
        m = _URL_RE.search(text)
        if m:
            url = m.group(1)
            break
        time.sleep(0.25)

    if not url:
        # Give up — kill the client so it doesn't leak.
        try:
            proc.terminate()
        except OSError:
            pass
        raise RuntimeError(
            f"{CLIENT_BIN} did not emit a payload URL within "
            f"{startup_timeout_s}s. Log: {stdout_log}"
        )

    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _write_meta(sdir, proc.pid, url, started_at)
    return OobSession(sid=sid, pid=proc.pid, url=url,
                       started_at=started_at, session_dir=sdir)


def _count_hits(sdir: Path) -> int:
    f = sdir / "interactions.jsonl"
    if not f.exists():
        return 0
    try:
        return sum(1 for line in f.read_text().splitlines() if line.strip())
    except OSError:
        return 0


def status() -> list[SessionStatus]:
    _ensure_root()
    out: list[SessionStatus] = []
    for sdir in sorted(OOB_ROOT.iterdir()):
        if not sdir.is_dir():
            continue
        meta = _read_meta(sdir)
        if meta is None:
            continue
        pid, url, started_at = meta
        out.append(SessionStatus(
            sid=sdir.name, pid=pid, url=url,
            alive=_is_alive(pid), started_at=started_at,
            hit_count=_count_hits(sdir),
        ))
    return out


def hits(sid: str | None = None) -> list[Interaction]:
    """Return every logged interaction, newest-first. Pass sid to filter."""
    _ensure_root()
    out: list[Interaction] = []
    dirs = [_session_dir(sid)] if sid else sorted(OOB_ROOT.iterdir())
    for sdir in dirs:
        if not sdir.is_dir():
            continue
        f = sdir / "interactions.jsonl"
        if not f.exists():
            continue
        try:
            for line in f.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                out.append(Interaction(
                    sid=sdir.name,
                    timestamp=str(row.get("timestamp") or row.get("ts") or ""),
                    protocol=str(row.get("protocol") or
                                  row.get("protocol-type") or "?"),
                    full_id=str(row.get("full-id") or row.get("unique-id") or ""),
                    raw=row,
                ))
        except OSError:
            continue
    # Newest-first.
    out.sort(key=lambda i: i.timestamp, reverse=True)
    return out


def stop(sid: str) -> bool:
    """Terminate the client process. Hits + metadata are preserved."""
    sdir = _session_dir(sid)
    if not sdir.exists():
        return False
    meta = _read_meta(sdir)
    if meta is None:
        return False
    pid, _, _ = meta
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except (OSError, ProcessLookupError):
        return False
