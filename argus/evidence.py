"""PoC evidence bucket.

Every finding ought to carry evidence a triager can click: the request
that proved it, the response that shocked them, a screenshot, a curl
one-liner. argus currently emits a Markdown finding and nothing else —
this module gives /auto report (and future /evidence capture) somewhere
durable to put the proof files.

Layout:

    ~/.argus/evidence/
      <handle>/
        <finding-id>/
          request.har       — raw HTTP capture (if captured via caido/burp)
          response.html     — rendered response body (optional)
          screenshot.png    — browser screenshot (optional)
          curl.sh           — one-liner that reproduces the request
          notes.md          — operator's narrative (optional)
          meta.json         — index of the above + severity, vuln_class, ts

The finding-id is a short base36 slug the Finding dataclass stamps at
creation. One bucket per finding; appending more evidence just drops
more files into the directory.

Non-goals (yet): no uploader, no signing, no server. Pure local
filesystem. /auto report reads the bucket to attach a link section
at the bottom of the generated markdown.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path


EVIDENCE_ROOT = Path.home() / ".argus" / "evidence"

_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_FINDING_ID_RE = re.compile(r"^[a-f0-9]{6}$")


def _slugify(handle: str) -> str:
    """Fold a handle to lowercase + strip anything that's not url-safe."""
    return _SLUG_RE.sub("-", handle.lower()).strip("-") or "unknown"


def new_finding_id() -> str:
    """Short base36-ish slug — 6 chars, lowercase, url-safe."""
    return secrets.token_hex(3)  # 6 hex chars; good enough as a per-day id


def validate_finding_id(finding_id: str) -> str:
    """Return a canonical finding id or reject unsafe/external input."""
    if not isinstance(finding_id, str) or not _FINDING_ID_RE.fullmatch(finding_id):
        raise ValueError("finding_id must be exactly 6 lowercase hexadecimal characters")
    return finding_id


@dataclass
class Finding:
    """Lightweight stub — not the full report, just enough to open a
    bucket. The full report body lives alongside as notes.md."""
    handle: str
    finding_id: str
    severity: str = "medium"
    vuln_class: str = ""
    title: str = ""
    ts: float = field(default_factory=time.time)

    def bucket(self, root: Path | None = None) -> Path:
        finding_id = validate_finding_id(self.finding_id)
        return (root or EVIDENCE_ROOT) / _slugify(self.handle) / finding_id

    def meta(self) -> dict:
        return {
            "handle": self.handle,
            "finding_id": self.finding_id,
            "severity": self.severity,
            "vuln_class": self.vuln_class,
            "title": self.title,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ts)),
        }


SHARED_JOURNAL = Path.home() / ".claude-bug-bounty" / "hunt_journal.jsonl"


def _mirror_to_journal(f: "Finding", technique: str = "argus:evidence") -> None:
    """Append one row to the shared v2 journal so the retro and
    picker see the finding. Mirrors the same schema the /finding
    slash and /auto pilot use. Best-effort; a missing journal path
    is silently ignored so evidence capture still succeeds on a
    machine without the workspace installed."""
    entry = {
        "schema_version": 2,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(f.ts)),
        "target": f.handle,
        "action": "finding",
        "result": "recorded",
        "technique": technique,
        "severity": f.severity,
        "vuln_class": f.vuln_class,
        "title": f.title,
        "source": "argus-evidence",
        "evidence_bucket": str(f.bucket()),
        "finding_id": f.finding_id,
    }
    try:
        SHARED_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        with SHARED_JOURNAL.open("a") as jf:
            jf.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def create_bucket(handle: str, finding_id: str | None = None,
                  severity: str = "medium", vuln_class: str = "",
                  title: str = "", root: Path | None = None,
                  mirror_to_journal: bool = True) -> Finding:
    """Make a fresh evidence bucket. Writes an initial meta.json and
    returns the Finding dataclass so callers can drop more files in.

    When mirror_to_journal=True (default), also appends a `finding`
    row to the shared v2 journal so the retro and picker see it. This
    closes the loop between /evidence and /auto report — a bucket
    created today shows up in tomorrow's /digest."""
    finding_id = new_finding_id() if finding_id is None else finding_id
    finding_id = validate_finding_id(finding_id)
    f = Finding(handle=handle, finding_id=finding_id, severity=severity,
                 vuln_class=vuln_class, title=title)
    b = f.bucket(root)
    b.mkdir(parents=True, exist_ok=True)
    (b / "meta.json").write_text(json.dumps(f.meta(), indent=2))
    if mirror_to_journal:
        _mirror_to_journal(f)
    return f


def capture(finding: Finding, name: str, payload: bytes | str,
            root: Path | None = None) -> Path:
    """Drop one file into the bucket. Returns its absolute path.
    `name` is the file name (request.har, response.html, screenshot.png, …);
    `payload` is bytes or str. A unique suffix is appended if the name
    already exists."""
    if (not isinstance(name, str) or not name or name in {".", ".."}
            or "/" in name or "\\" in name or Path(name).is_absolute()):
        raise ValueError("evidence name must be a single file name")
    b = finding.bucket(root)
    b.mkdir(parents=True, exist_ok=True)
    target = b / name
    if target.exists():
        stem = target.stem
        suf = target.suffix
        n = 1
        while target.exists():
            target = b / f"{stem}-{n}{suf}"
            n += 1
    if isinstance(payload, bytes):
        target.write_bytes(payload)
    else:
        target.write_text(payload)
    return target


def mark_deleted(handle: str, finding_id: str,
                  reason: str = "", root: Path | None = None) -> Path | None:
    """Tombstone a bucket — never a hard delete.

    Writes `_deleted.json` into the bucket with ts + reason, so
    list_for_handle can filter deleted buckets out of normal views
    while keeping the files on disk for later review/audit.
    Returns the tombstone path or None if the bucket doesn't exist.
    """
    root = root or EVIDENCE_ROOT
    finding_id = validate_finding_id(finding_id)
    handle_root = (root / _slugify(handle)).resolve()
    bucket = (handle_root / finding_id).resolve()
    if not bucket.is_relative_to(handle_root):
        raise ValueError("evidence bucket must remain within the handle directory")
    if not bucket.exists():
        return None
    tomb = bucket / "_deleted.json"
    tomb.write_text(json.dumps({
        "deleted_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "reason": reason,
    }, indent=2))
    return tomb


def is_deleted(bucket: Path) -> bool:
    return (bucket / "_deleted.json").exists()


def list_for_handle(handle: str, root: Path | None = None,
                     include_deleted: bool = False) -> list[dict]:
    """Return every bucket's meta.json for a given handle, newest first."""
    root = root or EVIDENCE_ROOT
    hroot = root / _slugify(handle)
    if not hroot.exists():
        return []
    out: list[dict] = []
    for bucket in sorted(hroot.iterdir()):
        meta = bucket / "meta.json"
        if not meta.exists():
            continue
        if not include_deleted and is_deleted(bucket):
            continue
        try:
            payload = json.loads(meta.read_text())
        except json.JSONDecodeError:
            continue
        payload["_bucket"] = str(bucket)
        payload["_files"] = sorted(p.name for p in bucket.iterdir()
                                     if p.name != "meta.json")
        payload["_deleted"] = is_deleted(bucket)
        out.append(payload)
    out.sort(key=lambda p: p.get("ts", ""), reverse=True)
    return out


def report_section(handle: str, root: Path | None = None) -> str:
    """Render a markdown section listing every evidence bucket for the
    handle, suitable for appending to /auto report output. Empty string
    when there's nothing to show."""
    buckets = list_for_handle(handle, root=root)
    if not buckets:
        return ""
    lines = ["## Evidence",
             "",
             "| severity | vuln_class | title | bucket |",
             "|---|---|---|---|"]
    for b in buckets[:20]:
        files = ", ".join(f"`{n}`" for n in b.get("_files", []))
        lines.append(f"| {b.get('severity', '')} | {b.get('vuln_class', '')} | "
                      f"{b.get('title', '')} | "
                      f"`{b.get('_bucket', '')}` — {files} |")
    return "\n".join(lines) + "\n"
