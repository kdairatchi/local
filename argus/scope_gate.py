"""Deterministic scope verification — the hard gate the audit flagged.

The scope gate answers one question: "is <host> explicitly admitted by
the handle's recorded scope?" It does NOT paraphrase the question into
"is <host> probably ok" — a host without an explicit in-scope match is
`unknown`, not in-scope.

Data sources, in priority order:
  1. targets/<handle>/scope/scope.json (written by /csv)
  2. targets/<handle>/SCOPE.md         (parsed markers from /csv write)

Both are produced by argus.csv_import. If neither exists, every host
verdict is `no_scope_recorded` — not in-scope and not out-of-scope,
just unverifiable. A caller that enforces the gate MUST treat
no_scope_recorded as "do not run active operations."

This module is pure — no side-effects, no subprocess, no network.
Callers decide whether to block, warn, or override.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


TARGETS_ROOT = Path.home() / "claude-bug-bounty" / "targets"


# A host pattern can be an exact string ("api.example.com"), a wildcard
# ("*.example.com"), or an explicit "https?://" URL that we normalize
# to its host. Anything else (CIDR, IP range) is kept as literal and
# only matches exact-string.
_WILDCARD_RE = re.compile(r"^\*\.")
_HTTP_SCHEME_RE = re.compile(r"^https?://", re.I)


def _normalize_pattern(p: str) -> str:
    """Strip scheme, trim trailing path/colon-port, lowercase."""
    p = p.strip()
    p = _HTTP_SCHEME_RE.sub("", p)
    p = p.split("/", 1)[0]     # drop path
    p = p.split(":", 1)[0]     # drop port
    return p.lower()


def _normalize_host(h: str) -> str:
    return _normalize_pattern(h)


def _pattern_matches(host: str, pattern: str) -> bool:
    """Exact match or `*.domain` wildcard. No regex, no glob —
    deterministic so a caller can reason about its verdict."""
    if pattern == host:
        return True
    if _WILDCARD_RE.match(pattern):
        suffix = pattern[2:]   # drop "*."
        # "*.example.com" matches "a.example.com" and "x.y.example.com"
        # but NOT "example.com" itself.
        return host.endswith("." + suffix)
    return False


@dataclass(frozen=True)
class HostVerdict:
    host: str
    status: str                # "in_scope", "out_of_scope", "unknown",
                               # "no_scope_recorded"
    matched_pattern: str = ""  # the pattern (if any) that decided it
    source: str = ""           # "scope.json" or "SCOPE.md" or ""


@dataclass
class GateResult:
    handle: str
    scope_file: Path | None            # None = no scope recorded
    host_verdicts: list[HostVerdict] = field(default_factory=list)

    @property
    def any_out_of_scope(self) -> bool:
        return any(v.status == "out_of_scope" for v in self.host_verdicts)

    @property
    def any_unknown(self) -> bool:
        return any(v.status in ("unknown", "no_scope_recorded")
                    for v in self.host_verdicts)

    @property
    def all_in_scope(self) -> bool:
        return (bool(self.host_verdicts)
                and all(v.status == "in_scope"
                         for v in self.host_verdicts))

    @property
    def summary(self) -> str:
        counts: dict[str, int] = {}
        for v in self.host_verdicts:
            counts[v.status] = counts.get(v.status, 0) + 1
        return " · ".join(f"{k}={v}" for k, v in
                           sorted(counts.items(), key=lambda kv: -kv[1]))


def _load_scope_json(handle: str) -> tuple[list[str], list[str], Path | None]:
    """Returns (in_scope_patterns, out_of_scope_patterns, path).
    Both pattern lists are normalized. path is None if not found."""
    p = TARGETS_ROOT / handle / "scope" / "scope.json"
    if not p.exists():
        return [], [], None
    try:
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return [], [], None
    in_list = [_normalize_pattern(e.get("identifier", ""))
                for e in data.get("in_scope", [])
                if e.get("identifier")]
    out_list = [_normalize_pattern(e.get("identifier", ""))
                 for e in data.get("out_of_scope", [])
                 if e.get("identifier")]
    return in_list, out_list, p


def extract_mobile_assets(handle: str) -> list[str]:
    """Pull mobile app store identifiers out of SCOPE.md.

    bbcli's scope_sync.py fills three mobile asset types that get
    their own `### HEADING` blocks under `## In-scope`:

      ### GOOGLE_PLAY_APP_ID   — package name or play.google URL
      ### APPLE_STORE_APP_ID   — bundle id or apps.apple URL
      ### OTHER_APK            — direct APK download URL

    /target lock uses this to seed targets/<h>/apks.txt — closing the
    "mobile-app phase has no apks.txt bootstrap" gap from /gaps.

    Returns a deduped, order-preserving list of raw identifiers (URL
    or ID string) without leading backticks or the `· eligible`
    status suffix that scope_sync writes.
    """
    p = TARGETS_ROOT / handle / "SCOPE.md"
    if not p.exists():
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for heading in ("GOOGLE_PLAY_APP_ID", "APPLE_STORE_APP_ID",
                     "APPLE_STORE", "OTHER_APK", "ANDROID_APP"):
        m = re.search(
            rf"(?m)^###\s+{re.escape(heading)}\s*$", text,
        )
        if not m:
            continue
        start = m.end()
        m2 = re.search(r"(?m)^#{2,3}\s+", text[start:])
        end = start + m2.start() if m2 else len(text)
        for line in text[start:end].splitlines():
            bm = re.match(r"\s*[-*]\s*`?([^`\s]+)`?", line)
            if not bm:
                continue
            raw = bm.group(1).strip()
            if raw and raw not in seen:
                seen.add(raw)
                out.append(raw)
    return out


def extract_binary_assets(handle: str) -> list[str]:
    """Pull binary / executable identifiers out of SCOPE.md.

    Harvests asset paths and download URLs from these headings
    under `## In-scope`:

      ### EXECUTABLE         — .exe / .dmg / .pkg / .msi / .appimage path or URL
      ### BINARY             — generic shipped binary (ELF)
      ### DOWNLOADABLE       — bbcli-side convention for installers
      ### FIRMWARE           — .bin firmware image path
      ### OTHER_BIN          — catch-all binary identifier
      ### DESKTOP_APP        — desktop-client identifier

    /target lock uses this to seed ~/.argus/runs/<h>/binaries.txt —
    the mirror of apks.txt for the binary surface.
    """
    p = TARGETS_ROOT / handle / "SCOPE.md"
    if not p.exists():
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for heading in ("EXECUTABLE", "BINARY", "DOWNLOADABLE",
                      "FIRMWARE", "OTHER_BIN", "DESKTOP_APP"):
        m = re.search(
            rf"(?m)^###\s+{re.escape(heading)}\s*$", text,
        )
        if not m:
            continue
        start = m.end()
        m2 = re.search(r"(?m)^#{2,3}\s+", text[start:])
        end = start + m2.start() if m2 else len(text)
        for line in text[start:end].splitlines():
            bm = re.match(r"\s*[-*]\s*`?([^`\s]+)`?", line)
            if not bm:
                continue
            raw = bm.group(1).strip()
            if raw and raw not in seen:
                seen.add(raw)
                out.append(raw)
    return out


def _load_scope_md(handle: str) -> tuple[list[str], list[str], Path | None]:
    """Parse a SCOPE.md into (in_scope, out_of_scope) pattern lists.

    Two formats are supported in priority order:
      1. The HTML-marker sections /csv writes:
           <!-- csv-import:in-scope -->
           - `pattern`
           <!-- /csv-import:in-scope -->
      2. bbcli's `## In-scope` / `## Out-of-scope` heading sections,
         produced by `tools/scope_sync.py fill` from programs_db:
           ## In-scope
           ### APPLE_STORE_APP_ID
           - `https://pattern/...`

    Falls back to empty lists if neither format is found."""
    p = TARGETS_ROOT / handle / "SCOPE.md"
    if not p.exists():
        return [], [], None
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], [], None

    def _collect_patterns(block: str) -> list[str]:
        out: list[str] = []
        for line in block.splitlines():
            m = re.match(r"\s*[-*]\s*`?([^`\s]+)`?", line)
            if m:
                pat = _normalize_pattern(m.group(1))
                if pat:
                    out.append(pat)
        return out

    def _between(start: str, end: str) -> list[str]:
        idx1 = text.find(start)
        idx2 = text.find(end, idx1 + 1) if idx1 >= 0 else -1
        if idx1 < 0 or idx2 < 0:
            return []
        return _collect_patterns(text[idx1 + len(start):idx2])

    def _heading_block(title: str) -> list[str]:
        """Grab everything under `## <title>` until the next `## `."""
        m = re.search(rf"(?m)^##\s+{re.escape(title)}\s*$", text,
                       re.IGNORECASE)
        if not m:
            return []
        start = m.end()
        m2 = re.search(r"(?m)^##\s+", text[start:])
        end = start + m2.start() if m2 else len(text)
        return _collect_patterns(text[start:end])

    # Format 1: csv-import markers (most specific — prefer them when present).
    in_list = _between("<!-- csv-import:in-scope -->",
                        "<!-- /csv-import:in-scope -->")
    out_list = _between("<!-- csv-import:out-of-scope -->",
                         "<!-- /csv-import:out-of-scope -->")
    if in_list or out_list:
        return in_list, out_list, p

    # Format 2: bbcli heading-style. Try both "## In-scope" and
    # "## In Scope" / "## In-scope assets" — common variants.
    for title in ("In-scope", "In Scope", "In-scope Assets",
                   "In-scope assets"):
        in_list = _heading_block(title)
        if in_list:
            break
    for title in ("Out-of-scope", "Out of Scope", "Out-of-scope Assets",
                   "Out-of-scope assets"):
        out_list = _heading_block(title)
        if out_list:
            break
    return in_list, out_list, p


def check(hosts: list[str], handle: str) -> GateResult:
    """Return a per-host verdict against the handle's recorded scope."""
    handle = handle.strip().lower()
    in_list, out_list, path = _load_scope_json(handle)
    source_tag = "scope.json"
    if not in_list and not out_list:
        in_list, out_list, path = _load_scope_md(handle)
        source_tag = "SCOPE.md"

    if not in_list and not out_list:
        # No recorded scope at all.
        return GateResult(
            handle=handle,
            scope_file=None,
            host_verdicts=[HostVerdict(_normalize_host(h),
                                         "no_scope_recorded")
                            for h in hosts],
        )

    verdicts: list[HostVerdict] = []
    for raw_host in hosts:
        host = _normalize_host(raw_host)
        # Out-of-scope wins if both match — defensive.
        for pat in out_list:
            if _pattern_matches(host, pat):
                verdicts.append(HostVerdict(host, "out_of_scope",
                                              matched_pattern=pat,
                                              source=source_tag))
                break
        else:
            matched = ""
            for pat in in_list:
                if _pattern_matches(host, pat):
                    matched = pat
                    break
            if matched:
                verdicts.append(HostVerdict(host, "in_scope",
                                              matched_pattern=matched,
                                              source=source_tag))
            else:
                verdicts.append(HostVerdict(host, "unknown",
                                              source=source_tag))
    return GateResult(handle=handle, scope_file=path,
                       host_verdicts=verdicts)


# A permissive hostname regex — matches what the audit flagged as the
# risky pattern (active operations against arbitrary hosts). Used by
# extract_hosts() below for best-effort extraction from shell command
# strings. False negatives are acceptable; false positives (flagging
# something that isn't a host) are not, so this is deliberately tight.
_HOST_RE = re.compile(
    r"(?:https?://|//|@|\s|=|'|\")?"               # optional lead
    r"(?P<host>(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"  # at least one dot
    r"[a-z]{2,24})"                                 # TLD
    r"(?:/|:|\s|'|\"|$)",                            # optional trail
    re.I,
)


def extract_hosts(command: str) -> list[str]:
    """Best-effort hostname extraction from a shell command string.
    Deduplicates and lowercases. Caller feeds the result into check().

    Not a full URL parser — intentionally conservative. A tool that
    must be precise should parse its own args instead of relying on
    this heuristic."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _HOST_RE.finditer(command):
        host = _normalize_host(m.group("host"))
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out
