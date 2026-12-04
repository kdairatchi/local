"""HAR replay with response diffing.

A HAR file (HTTP Archive) is what Caido / Burp / DevTools export. One
entry records one request + response. `/retest <handle> <finding-id>`
reads the evidence bucket's `request.har`, replays each request against
the live target, and diffs the new response against what was captured
when the bug was reported.

A diff summary that says "status code changed 500 → 400 and body length
dropped 92%" is strong enough evidence to say a fix shipped. A diff of
"no change" says the bug is still live and worth re-reporting if it
hasn't been triaged yet.

httpx is already a dep (used by client.py). No new dependencies.
"""

from __future__ import annotations

import difflib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx


@dataclass
class ReplayResult:
    url: str
    method: str
    status_before: int
    status_after: int
    length_before: int
    length_after: int
    body_similarity: float      # 0.0..1.0; difflib ratio on first 4 KiB
    error: str = ""
    verdict: str = ""           # "fixed" | "still-live" | "changed" | "error"


@dataclass
class ReplayReport:
    handle: str
    finding_id: str
    har_path: Path
    entries: list[ReplayResult] = field(default_factory=list)

    def summary(self) -> str:
        verdicts = [r.verdict for r in self.entries]
        if not verdicts:
            return "no replay results"
        counts: dict[str, int] = {}
        for v in verdicts:
            counts[v] = counts.get(v, 0) + 1
        return f"entries={len(self.entries)} " + " · ".join(
            f"{k}={v}" for k, v in sorted(counts.items()))


def _parse_har(path: Path) -> list[dict]:
    """Return HAR entries as a list. Empty list on parse failure."""
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    return data.get("log", {}).get("entries", []) or []


def _body_similarity(a: str, b: str, cap: int = 4096) -> float:
    """SequenceMatcher ratio on the first `cap` chars of each body.
    Returns 1.0 for identical, 0.0 for completely different."""
    a_s = (a or "")[:cap]
    b_s = (b or "")[:cap]
    if not a_s and not b_s:
        return 1.0
    return difflib.SequenceMatcher(None, a_s, b_s).ratio()


def _classify(r: ReplayResult, threshold: float = 0.9) -> str:
    if r.error:
        return "error"
    if r.status_before != r.status_after:
        # Status flipped — either the fix landed or the endpoint moved.
        # "fixed" when a prior 2xx now returns 4xx/5xx or vice versa.
        if r.status_before < 400 <= r.status_after:
            return "fixed"
        if r.status_before >= 400 > r.status_after:
            return "still-live"
        return "changed"
    # Same status, big body change → changed (likely different content).
    if r.body_similarity < threshold:
        return "changed"
    return "still-live"


def _replay_one(entry: dict, timeout_s: float = 10.0) -> ReplayResult:
    req = entry.get("request", {})
    prev_resp = entry.get("response", {})
    url = req.get("url", "")
    method = req.get("method", "GET").upper()
    headers: dict[str, str] = {}
    for h in req.get("headers", []):
        name = h.get("name", "")
        val = h.get("value", "")
        if name and not name.lower().startswith("sec-") \
                and name.lower() not in ("content-length", "host"):
            headers[name] = val
    body: str | bytes | None = None
    post = req.get("postData", {})
    if post:
        body = post.get("text", "")
    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=False) as c:
            r = c.request(method, url, headers=headers, content=body)
        resp_body = r.text
        status_after = r.status_code
        length_after = len(resp_body)
        err = ""
    except httpx.HTTPError as e:
        resp_body = ""
        status_after = 0
        length_after = 0
        err = f"{type(e).__name__}: {e}"
    status_before = int(prev_resp.get("status", 0))
    prev_body = prev_resp.get("content", {}).get("text", "") or ""
    length_before = int(prev_resp.get("content", {}).get("size", len(prev_body)))
    r = ReplayResult(
        url=url, method=method,
        status_before=status_before, status_after=status_after,
        length_before=length_before, length_after=length_after,
        body_similarity=_body_similarity(prev_body, resp_body),
        error=err,
    )
    r.verdict = _classify(r)
    return r


def replay(handle: str, finding_id: str,
           evidence_root: Path | None = None,
           timeout_s: float = 10.0) -> ReplayReport:
    """Read the bucket's request.har, replay every entry, diff responses.

    Returns a ReplayReport. Empty entries list = either no HAR or an
    unparseable one; the caller prints a clear message either way.
    """
    from argus.evidence import EVIDENCE_ROOT, _slugify, validate_finding_id
    root = evidence_root or EVIDENCE_ROOT
    finding_id = validate_finding_id(finding_id)
    handle_root = (root / _slugify(handle)).resolve()
    bucket = (handle_root / finding_id).resolve()
    if not bucket.is_relative_to(handle_root):
        raise ValueError("evidence bucket must remain within the handle directory")
    har = bucket / "request.har"
    report = ReplayReport(handle=handle, finding_id=finding_id, har_path=har)
    if not har.exists():
        return report
    entries = _parse_har(har)
    for e in entries:
        report.entries.append(_replay_one(e, timeout_s=timeout_s))
    return report
