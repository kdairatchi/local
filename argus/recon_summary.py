"""Recon folder summarizer for a target.

Reads `~/claude-bug-bounty/targets/<handle>/recon/` and classifies each
file by its name + size so the operator can see at a glance what's
worth triaging first. Calling pattern:

    from argus.recon_summary import summarize
    summary = summarize("essity")

Returns a `ReconSummary` dataclass with per-file counts and a short list
of priority queues (gf-rce hits, non-empty cdc-hits, httpx 200s, etc.).
Pure read-only — never touches the files.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


TARGETS_ROOT = Path.home() / "claude-bug-bounty" / "targets"
# Same tool the pre-hunt gate uses — stay compatible so dup checks line up
# with what the gate shows at session start.
REPORTS_DB_TOOL = Path.home() / "claude-bug-bounty" / "tools" / "reports_db.py"

# Map a classifier filename → the vuln_class the reports DB uses.
# Extend when adding new gf-* patterns to _PATTERNS below.
_CLASSIFIER_TO_VC: dict[str, str] = {
    "gf-rce.txt":      "rce",
    "gf-xss.txt":      "xss",
    "gf-ssrf.txt":     "ssrf",
    "gf-sqli.txt":     "sqli",
    "gf-lfi.txt":      "lfi",
    "gf-idor.txt":     "idor",
    "gf-redirect.txt": "open-redirect",
}


# Known filename patterns → (category, priority). Priority 0 is "look
# first", 1 is "secondary", 2 is "raw/large ingest — no action yet".
_PATTERNS: list[tuple[str, str, int]] = [
    # Classifier output — these are the fast wins.
    ("gf-rce.txt",        "classifier:rce",   0),
    ("gf-xss.txt",        "classifier:xss",   0),
    ("gf-ssrf.txt",       "classifier:ssrf",  0),
    ("gf-sqli.txt",       "classifier:sqli",  0),
    ("gf-lfi.txt",        "classifier:lfi",   0),
    ("gf-idor.txt",       "classifier:idor",  0),
    ("gf-redirect.txt",   "classifier:redir", 1),
    ("gf-",               "classifier:other", 1),

    # Parameters + JS + endpoints — the next layer.
    ("params.txt",        "params",           1),
    ("cgi-params.txt",    "params:cgi",       1),
    ("cgi-reflections.txt", "reflections",    0),
    ("js.txt",            "js-urls",          1),
    ("js_urls.txt",        "js-urls",         1),
    ("cdc-hits.txt",      "cdc-hits",         0),
    ("sap_commerce",       "cms-signal",      0),

    # Scans / signals.
    ("httpx.jsonl",       "httpx:jsonl",      1),
    ("httpx.json",        "httpx:json",       2),
    ("subdomains.txt",    "subdomains",       1),
    ("hosts.txt",         "hosts",            1),
    ("roots.txt",         "roots",            2),
    ("nuclei",             "nuclei",          0),

    # Raw crawl output.
    ("all.txt",           "urls:all",         2),
    ("clean.txt",         "urls:clean",       2),
    ("urls.txt",          "urls:raw",         2),
    ("wayback",            "urls:wayback",    2),
    ("gau",                "urls:gau",        2),
    ("katana",             "urls:katana",     2),

    # Summaries + reports.
    ("summary.txt",       "summary",          2),
    ("report.",            "report",          2),
]


@dataclass
class ReconFile:
    name: str
    path: Path
    size: int
    lines: int
    category: str
    priority: int


@dataclass
class ReconSummary:
    handle: str
    recon_dir: Path
    files: list[ReconFile] = field(default_factory=list)
    missing: bool = False

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def priority_files(self) -> list[ReconFile]:
        """Non-empty priority-0 files, sorted by lines desc. These are
        the ones the operator should actually read."""
        hot = [f for f in self.files if f.priority == 0 and f.lines > 0]
        hot.sort(key=lambda f: f.lines, reverse=True)
        return hot


def _classify(name: str) -> tuple[str, int]:
    """Return (category, priority) for a filename."""
    lower = name.lower()
    for pattern, category, priority in _PATTERNS:
        if lower == pattern or (pattern.endswith("-") and lower.startswith(pattern)):
            return category, priority
        if pattern in lower and not pattern.endswith(".txt"):
            return category, priority
    return "other", 2


def _count_lines(path: Path) -> int:
    """Count newlines in a file. Bounded — 10 MiB max, enough for every
    recon artifact except the full crawl dump."""
    try:
        size = path.stat().st_size
        if size == 0:
            return 0
        if size > 10 * 1024 * 1024:
            # For very large files, estimate: read first 1MB and extrapolate.
            with path.open("rb") as f:
                head = f.read(1024 * 1024)
            lines_in_mb = head.count(b"\n") or 1
            return int(lines_in_mb * (size / len(head)))
        with path.open("rb") as f:
            return f.read().count(b"\n")
    except OSError:
        return 0


@dataclass
class DupHit:
    """One past-report collision — a classifier hit on this target with
    a vuln class that has already been reported here. User's rule is:
    'before testing a vuln class again, check whether there's already a
    report to avoid wasting time on dupes.'"""
    file: str                  # "gf-xss.txt"
    vuln_class: str            # "xss"
    priors: list[dict]         # raw report rows from reports_db
    hits_in_file: int          # live lines in the classifier file


def _query_reports_db(handle: str, timeout_s: float = 15.0) -> list[dict]:
    """Return [{id, title, url, vuln_class, upvotes, ...}] or []."""
    if not REPORTS_DB_TOOL.exists():
        return []
    try:
        proc = subprocess.run(
            ["python3", str(REPORTS_DB_TOOL), "search",
             "--program", handle, "--limit", "100"],
            capture_output=True, text=True, timeout=timeout_s,
            cwd=str(REPORTS_DB_TOOL.parent),
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = proc.stdout.strip()
    if not out or out == "[]":
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def _priors_by_vc(priors: list[dict]) -> dict[str, list[dict]]:
    by_vc: dict[str, list[dict]] = {}
    for r in priors:
        vc = (r.get("vuln_class") or "").strip().lower()
        if vc:
            by_vc.setdefault(vc, []).append(r)
    return by_vc


def dupcheck(summary: ReconSummary) -> list[DupHit]:
    """For each priority-0 classifier file with hits, check whether the
    reports DB has a past finding of that vuln_class on this target.

    Returns a list of DupHit — empty means no collisions, the operator
    can hunt those classes cleanly.
    """
    priors = _query_reports_db(summary.handle)
    if not priors:
        return []
    by_vc = _priors_by_vc(priors)
    hits: list[DupHit] = []
    for f in summary.files:
        if f.priority != 0 or f.lines <= 0:
            continue
        vc = _CLASSIFIER_TO_VC.get(f.name)
        if not vc:
            continue
        if vc in by_vc:
            hits.append(DupHit(file=f.name, vuln_class=vc,
                               priors=by_vc[vc], hits_in_file=f.lines))
    return hits


@dataclass
class PivotCandidate:
    """A vuln class with live recon signal and no prior report on this
    program. The operator's "hunt this next" queue."""
    vuln_class: str
    source_file: str            # "gf-rce.txt", "cdc-hits.txt", etc.
    hits_in_file: int
    reason: str                 # short "why" — "gf-* classifier with N hits"


# File patterns that signal a specific vuln class even when there's no
# gf-* classifier for it. Maps file-name substring → (vuln_class, reason
# template). When the matched file is non-empty we get a pivot candidate.
_SIGNAL_TO_VC: list[tuple[str, str, str]] = [
    ("sap_commerce_backends", "cms-sap-commerce",
     "SAP Commerce backend surface — rare in H1 reports, high-value"),
    ("cdc-hits", "info-disclosure-cdc",
     "CDC traffic detected — check for leaking sensitive fields"),
    ("cgi-reflections", "reflection-injection",
     "CGI reflections — primary surface for injection + XSS variants"),
    ("nuclei", "cve-match",
     "nuclei findings — verify PoC before trusting severity"),
]


def pivot(summary: ReconSummary) -> list[PivotCandidate]:
    """Return ranked 'hunt these next' candidates on this target.

    A candidate is a vuln class that has:
      (a) live signal in recon/ (non-empty classifier file OR a
          specific-signal file like sap_commerce_backends), AND
      (b) NO prior public report on this program (from reports DB).

    Ranked by hit count desc, so the strongest signal is first.
    """
    priors = _query_reports_db(summary.handle)
    reported_classes = set(_priors_by_vc(priors).keys())

    out: list[PivotCandidate] = []
    files_by_name = {f.name: f for f in summary.files}

    # Classifier gf-* files: priority-0 files that map to a known VC.
    for fname, vc in _CLASSIFIER_TO_VC.items():
        f = files_by_name.get(fname)
        if f is None or f.lines <= 0:
            continue
        if vc in reported_classes:
            continue
        plural = "hit" if f.lines == 1 else "hits"
        out.append(PivotCandidate(
            vuln_class=vc, source_file=fname, hits_in_file=f.lines,
            reason=f"classifier with {f.lines} live {plural} · no prior report",
        ))

    # Specific signals (sap_commerce, cdc-hits, reflections, nuclei) —
    # match on substring so sap_commerce_backends.txt counts even if the
    # exact name varies between recon toolchains.
    for substr, vc, reason in _SIGNAL_TO_VC:
        for name, f in files_by_name.items():
            if substr in name.lower() and f.lines > 0 and vc not in reported_classes:
                # Don't double-emit the same vuln_class.
                if any(c.vuln_class == vc for c in out):
                    continue
                out.append(PivotCandidate(
                    vuln_class=vc, source_file=name, hits_in_file=f.lines,
                    reason=f"{reason} ({f.lines} lines)",
                ))

    out.sort(key=lambda c: c.hits_in_file, reverse=True)
    return out


def summarize(handle: str) -> ReconSummary:
    """Scan a target's recon folder and return the summary."""
    handle = handle.strip().lower()
    recon_dir = TARGETS_ROOT / handle / "recon"
    if not recon_dir.exists() or not recon_dir.is_dir():
        return ReconSummary(handle=handle, recon_dir=recon_dir, missing=True)

    files: list[ReconFile] = []
    for p in sorted(recon_dir.iterdir()):
        if not p.is_file():
            continue
        try:
            size = p.stat().st_size
        except OSError:
            continue
        category, priority = _classify(p.name)
        # Skip line counting for binary-looking files (.json, .har) over 1 MiB.
        lines = 0 if (size > 1_000_000 and p.suffix in (".json", ".har",
                                                         ".bin")) else _count_lines(p)
        files.append(ReconFile(name=p.name, path=p, size=size, lines=lines,
                                category=category, priority=priority))
    return ReconSummary(handle=handle, recon_dir=recon_dir, files=files)
