"""Read tool outputs that /run wrote.

Reads from BOTH locations, oldest to newest convention:
  ~/.argus/runs/<handle>/            — sift-dispatched tool outputs
  ~/claude-bug-bounty/targets/<h>/findings/  — bbcli-dispatched tool outputs

Each tool writes a different format:
  nuclei.jsonl         → JSONL rows with .info.severity, .info.name
  nuclei-batched.jsonl → same as nuclei.jsonl
  nuclei-ssrf.jsonl    → same
  ...                  → all nuclei outputs share the shape
  dalfox.json          → JSON array of DalfoxEntry dicts
  commix/              → directory tree; .txt logs under <target>/log
  sqlmap/              → directory tree; log + CSV
  ffuf/*.json          → ffuf JSON output with .results[]
  semgrep.json         → semgrep SARIF-ish JSON with .results[]
  <jsattack output>    → jsattack intel export JSON

This module parses each shape into a common `FindingRow` list so
/results and /report draft can render them uniformly.

Pure reader — never touches the network, never writes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


# Preserved so downstream tests / callers can monkey-patch it as
# the read-only bbcli location, but the authoritative sift root
# now lives under ~/.argus/runs/.
TARGETS_ROOT = Path.home() / "claude-bug-bounty" / "targets"
SIFT_RUNS_ROOT = Path.home() / ".argus" / "runs"
# source_bounty_picker.py profile <handle> --json writes its
# attack-plan cache here. Shape: <platform>_<handle>.json.
SOURCE_PROFILE_CACHE = Path.home() / ".claude-bug-bounty" / "source-bounty-cache"


@dataclass(frozen=True)
class FindingRow:
    """One finding surfaced from a tool output."""
    source_file: str       # relative path under findings/
    tool: str              # nuclei | dalfox | sqlmap | commix | ffuf | semgrep | jsattack
    severity: str          # info | low | medium | high | critical | unknown
    name: str              # finding title / template id
    target: str            # URL, host, or param the finding applies to


@dataclass
class ToolBucket:
    """All findings from one tool, for display grouping."""
    tool: str
    findings: list[FindingRow] = field(default_factory=list)
    files_scanned: int = 0
    scan_errors: list[str] = field(default_factory=list)


@dataclass
class FindingsReport:
    handle: str
    buckets: list[ToolBucket] = field(default_factory=list)
    total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    findings_root: Path | None = None

    @property
    def is_empty(self) -> bool:
        return self.total == 0


# -- per-tool parsers ----------------------------------------------------


def _parse_nuclei_jsonl(path: Path) -> list[FindingRow]:
    out: list[FindingRow] = []
    try:
        with path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                info = row.get("info") or {}
                sev = str(info.get("severity") or "unknown").lower()
                name = str(info.get("name") or
                             row.get("template-id") or "nuclei-hit")
                target = str(row.get("matched-at") or
                               row.get("host") or
                               row.get("url") or "")
                out.append(FindingRow(
                    source_file=path.name, tool="nuclei",
                    severity=sev, name=name, target=target,
                ))
    except OSError:
        pass
    return out


def _parse_dalfox_json(path: Path) -> list[FindingRow]:
    """Dalfox writes either a JSON array or an object with `pocs`
    key — tolerate both."""
    out: list[FindingRow] = []
    try:
        text = path.read_text()
        if not text.strip():
            return []
        data = json.loads(text)
    except (OSError, json.JSONDecodeError):
        return out
    if isinstance(data, dict):
        rows = data.get("pocs") or data.get("results") or []
    else:
        rows = data if isinstance(data, list) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        sev = str(row.get("severity") or "unknown").lower()
        # Dalfox stores type like "G" / "V" / "R" for grep/verify/reflect.
        # Translate the common ones to severity-ish labels.
        kind = row.get("type", "")
        if kind == "V":
            sev = "high"
        elif kind == "R":
            sev = "medium"
        elif kind == "G":
            sev = "low"
        out.append(FindingRow(
            source_file=path.name, tool="dalfox",
            severity=sev, name=f"xss ({kind or 'reflected'})",
            target=str(row.get("url") or row.get("data") or ""),
        ))
    return out


def _parse_ffuf_json(path: Path) -> list[FindingRow]:
    out: list[FindingRow] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    for row in data.get("results") or []:
        status = row.get("status", 0)
        if status in (200, 301, 302, 307):
            sev = "info"
        elif status == 401:
            sev = "low"
        elif status == 403:
            sev = "low"
        else:
            sev = "unknown"
        out.append(FindingRow(
            source_file=path.name, tool="ffuf",
            severity=sev,
            name=f"http-fuzz hit [{status}]",
            target=str(row.get("url") or ""),
        ))
    return out


def _parse_sqlmap_log(path: Path) -> list[FindingRow]:
    """sqlmap writes <output-dir>/<target>/log. We grep for the
    'the back-end DBMS is' + 'Parameter' lines. Heuristic — sqlmap
    doesn't produce clean JSON."""
    out: list[FindingRow] = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out
    # Look for vulnerability declarations.
    for m in re.finditer(
        r"Parameter:\s+'?([^'\s]+)'?\s*\(([^)]+)\)", text,
    ):
        param, method = m.group(1), m.group(2).strip()
        out.append(FindingRow(
            source_file=str(path.relative_to(path.parent.parent)),
            tool="sqlmap", severity="high",
            name=f"SQLi: {param} ({method})",
            target=param,
        ))
    return out


def _parse_commix_log(path: Path) -> list[FindingRow]:
    """commix log mode: look for 'The parameter' + 'is injectable'."""
    out: list[FindingRow] = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out
    for m in re.finditer(
        r"The parameter '([^']+)' is injectable", text, re.IGNORECASE,
    ):
        param = m.group(1)
        out.append(FindingRow(
            source_file=str(path.relative_to(path.parent.parent)),
            tool="commix", severity="high",
            name=f"Command injection: {param}",
            target=param,
        ))
    return out


def _parse_hunt_binary_json(path: Path) -> list[FindingRow]:
    """Parse hunt_binary.py output (--output <path>).

    Verified against hunt_binary.py:293-307 — the real schema is:

        {
          "scan_summary": {...},
          "detection": {...},
          "critical_chains": <int>,
          "top_findings": [
            {"title": ..., "severity": "Critical"|"High"|...,
             "description": ..., "check": "chain_analysis"|"fuzzer"|...}
          ]
        }

    Fuzzer crashes are already synthesized into top_findings
    (check="fuzzer", severity="High") by stage_rank, so we don't
    need a separate crashes[] pass. Older key names (`findings`,
    `crashes`) are still accepted so snapshots pre-schema-fix read
    correctly.
    """
    out: list[FindingRow] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    if not isinstance(data, dict):
        return out
    # Real schema first; legacy keys as backup.
    rows = (data.get("top_findings")
             or data.get("findings")
             or [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        out.append(FindingRow(
            source_file=path.name, tool="hunt_binary",
            severity=str(row.get("severity") or "unknown").lower(),
            name=str(row.get("title") or row.get("name")
                       or "binary-finding"),
            target=str(row.get("binary") or row.get("path") or ""),
        ))
    # Legacy crashes[] fallback — modern hunt_binary emits these
    # inside top_findings with check="fuzzer", so this is only
    # reached for older JSONs.
    for row in data.get("crashes") or []:
        if not isinstance(row, dict):
            continue
        out.append(FindingRow(
            source_file=path.name, tool="hunt_binary",
            severity="high",
            name=f"crash cluster: {row.get('signal', 'unknown signal')}",
            target=str(row.get("binary") or row.get("input") or ""),
        ))
    return out


def _parse_rea_studio_json(path: Path) -> list[FindingRow]:
    """Parse rea-studio full-audit --output JSON.

    Verified against ~/reaStudio/rea_studio/cli/main.py:589-603.
    Shape:

        {
          "binary": "<abs path>",
          "campaign_id": "...",
          "artifact_id": "<sha256>",
          "kind": "pe"|"elf"|"macho"|"apk"|...,
          "arch": "x86_64"|"arm64"|...,
          "risk_grade": "A"|"B"|...,
          "risk_score": 0-100,
          "summary": {"finding_total": N,
                      "severity_counts": {...}},
          "findings": [
            {"title": "...", "severity": "critical"|"high"|...,
             "source": "bench"|"intel"|<module>,
             "category": "..." , "detail": {...}}
          ],
          "fuzz_targets": N
        }

    Severities arrive already lowercased from the writer; we
    normalize anyway to match other parsers.
    """
    out: list[FindingRow] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    if not isinstance(data, dict):
        return out
    binary = str(data.get("binary") or "")
    for row in data.get("findings") or []:
        if not isinstance(row, dict):
            continue
        out.append(FindingRow(
            source_file=path.name, tool="rea-studio",
            severity=str(row.get("severity") or "unknown").lower(),
            name=str(row.get("title") or row.get("category")
                       or "rea-studio-finding")[:200],
            target=str(row.get("source") or binary or ""),
        ))
    return out


def _parse_gw2_arsenal_json(path: Path) -> list[FindingRow]:
    """Parse gw2-arsenal output — kdairatchi's own shape.

    Expected: top-level dict with `findings` (list) or `issues`
    (list). Minimum fields `title` + `severity`; optionally
    `target` / `module`.
    """
    out: list[FindingRow] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    rows = []
    if isinstance(data, dict):
        rows = data.get("findings") or data.get("issues") or []
    elif isinstance(data, list):
        rows = data
    for row in rows:
        if not isinstance(row, dict):
            continue
        out.append(FindingRow(
            source_file=path.name, tool="gw2-arsenal",
            severity=str(row.get("severity") or "unknown").lower(),
            name=str(row.get("title") or row.get("name")
                       or "gw2-arsenal-finding"),
            target=str(row.get("target") or row.get("module") or ""),
        ))
    return out


def _parse_semgrep_json(path: Path) -> list[FindingRow]:
    out: list[FindingRow] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    for row in data.get("results") or []:
        sev = str((row.get("extra") or {}).get("severity") or
                    "unknown").lower()
        name = str(row.get("check_id") or "semgrep-finding")
        target = f"{row.get('path', '?')}:{row.get('start', {}).get('line', '?')}"
        out.append(FindingRow(
            source_file=path.name, tool="semgrep",
            severity=sev, name=name, target=target,
        ))
    return out


# -- top-level reader ----------------------------------------------------


def read(handle: str) -> FindingsReport:
    """Walk both sift-owned and bbcli-owned output roots for `handle`.

    Primary root (sift-owned, where /run writes):
        ~/.argus/runs/<handle>/
    Secondary root (bbcli-owned, read-only to us):
        ~/claude-bug-bounty/targets/<handle>/findings/
    """
    sift_root = SIFT_RUNS_ROOT / handle
    bbcli_root = TARGETS_ROOT / handle / "findings"
    rep = FindingsReport(handle=handle, findings_root=sift_root)
    roots = [r for r in (sift_root, bbcli_root) if r.is_dir()]

    buckets: dict[str, ToolBucket] = {}
    def _b(tool: str) -> ToolBucket:
        if tool not in buckets:
            buckets[tool] = ToolBucket(tool=tool)
        return buckets[tool]

    for root in roots:
        # nuclei: any .jsonl file at the root
        for path in sorted(root.glob("nuclei*.jsonl")):
            bucket = _b("nuclei")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_nuclei_jsonl(path))

        # dalfox
        for path in sorted(root.glob("dalfox*.json")):
            bucket = _b("dalfox")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_dalfox_json(path))

        # ffuf (under ffuf/ subdir)
        ffuf_dir = root / "ffuf"
        if ffuf_dir.is_dir():
            for path in sorted(ffuf_dir.glob("*.json")):
                bucket = _b("ffuf")
                bucket.files_scanned += 1
                bucket.findings.extend(_parse_ffuf_json(path))

        # sqlmap (under sqlmap/<target>/log)
        sqlmap_dir = root / "sqlmap"
        if sqlmap_dir.is_dir():
            for log in sqlmap_dir.rglob("log"):
                bucket = _b("sqlmap")
                bucket.files_scanned += 1
                bucket.findings.extend(_parse_sqlmap_log(log))

        # commix (under commix/)
        commix_dir = root / "commix"
        if commix_dir.is_dir():
            for log in commix_dir.rglob("*.txt"):
                bucket = _b("commix")
                bucket.files_scanned += 1
                bucket.findings.extend(_parse_commix_log(log))

        # semgrep
        for path in sorted(root.glob("semgrep*.json")):
            bucket = _b("semgrep")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_semgrep_json(path))

        # hunt_binary.py output (binary surface).
        # bin_chain.sh writes per-binary JSON under <root>/hunt_binary/
        # as "<idx>-<safe>.json"; legacy direct <root>/hunt_binary.json
        # still matches. Walk both.
        hb_paths: list[Path] = []
        hb_paths.extend(root.glob("hunt_binary*.json"))
        hb_dir = root / "hunt_binary"
        if hb_dir.is_dir():
            hb_paths.extend(hb_dir.glob("*.json"))
        for path in sorted(set(hb_paths)):
            bucket = _b("hunt_binary")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_hunt_binary_json(path))

        # gw2-arsenal output (binary / game surface).
        for path in sorted(root.glob("gw2-arsenal*.json")):
            bucket = _b("gw2-arsenal")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_gw2_arsenal_json(path))

        # rea-studio full-audit output (binary surface) — per-binary
        # JSON lives under <root>/rea-studio/<idx>-<safe>.json from
        # bin_chain.sh. Schema verified against
        # ~/reaStudio/rea_studio/cli/main.py:589-603.
        rs_paths: list[Path] = []
        rs_paths.extend(root.glob("rea-studio*.json"))
        rea_dir = root / "rea-studio"
        if rea_dir.is_dir():
            rs_paths.extend(rea_dir.glob("*.json"))
        for path in sorted(set(rs_paths)):
            bucket = _b("rea-studio")
            bucket.files_scanned += 1
            bucket.findings.extend(_parse_rea_studio_json(path))

    # source_bounty_picker profile cache — pre-hunt attack plan for
    # this handle. We don't invent findings from it (past_findings
    # are DISCLOSED prior-art, not new sift results); we count the
    # cache file as scanned so the operator sees the profile was
    # pulled. The cache path is handle-indexed, not under a root we
    # walk above — check it separately.
    if SOURCE_PROFILE_CACHE.is_dir():
        for path in SOURCE_PROFILE_CACHE.glob(f"*_{handle}.json"):
            bucket = _b("source-profile")
            bucket.files_scanned += 1

    rep.buckets = sorted(buckets.values(), key=lambda b: b.tool)
    rep.total = sum(len(b.findings) for b in rep.buckets)
    for b in rep.buckets:
        for f in b.findings:
            rep.by_severity[f.severity] = \
                rep.by_severity.get(f.severity, 0) + 1
    return rep


def severity_order(sev: str) -> int:
    """Sort key for severity (lower = more urgent)."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3,
              "info": 4, "unknown": 5}
    return order.get(sev, 5)
