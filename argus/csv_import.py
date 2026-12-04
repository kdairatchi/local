"""CSV import — scope updates from HackerOne / Bugcrowd / Intigriti exports.

Named command: `/csv <path>`. Auto-detects the kind and handle from the
filename, writes `SCOPE.md` and `scope/scope.json`, preserves custom
sections in the existing SCOPE.md (Rewards, Testing Rules, anything the
operator wrote by hand).

Kinds recognized today:
  scope      HackerOne scopes_for_<handle>_at_<ts>.csv, Bugcrowd
             targets-export.csv, Intigriti scope export. Heuristic column
             match: identifier / target / url, eligibility, category.
  programs   programs_*.csv — one row per program (handle, url, platform,
             min, max). Currently prints a preview only — the programs DB
             sync is a bbcli concern.

Extend by adding a Parser dataclass and dispatching on detect().
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


# Column-name aliases, lower-case, stripped. Different platforms call
# the same field different names — normalize at read time instead of
# branching per-platform.
_COL_ALIASES: dict[str, tuple[str, ...]] = {
    "identifier": ("identifier", "target", "asset", "url", "domain",
                   "endpoint", "scope", "in_scope", "in scope"),
    "asset_type": ("asset_type", "asset type", "type", "category",
                   "target_category"),
    "instruction": ("instruction", "instructions", "notes",
                    "description", "details"),
    "eligible": ("eligible_for_submission", "eligible for submission",
                 "eligible", "in_scope", "in scope", "status"),
    "bounty": ("eligible_for_bounty", "eligible for bounty", "bounty",
               "rewards"),
    "severity": ("max_severity", "max severity", "severity",
                 "severity_rating"),
    "tags": ("system_tags", "system tags", "tags"),
}


@dataclass
class ScopeEntry:
    identifier: str
    asset_type: str = ""
    instruction: str = ""
    # Tri-state: True = in-scope, False = out-of-scope, None = unknown.
    # None is the safe default for rows without a recognized
    # eligibility column — a pentest workflow must confirm before
    # treating an unknown row as in-scope.
    eligible: bool | None = None
    bounty: bool = True
    severity: str = ""
    tags: str = ""
    raw: dict = field(default_factory=dict)


@dataclass
class ScopeImport:
    handle: str
    in_scope: list[ScopeEntry]
    out_of_scope: list[ScopeEntry]
    unknown: list[ScopeEntry]
    source_path: Path
    detected_kind: str = "scope"

    @property
    def summary(self) -> str:
        return (f"in={len(self.in_scope)} · out={len(self.out_of_scope)}"
                + (f" · unknown={len(self.unknown)}" if self.unknown else ""))


def _lc(s: str) -> str:
    return (s or "").strip().lower()


def _pick(row: dict, key: str) -> str:
    """Return the first value whose column header matches an alias for key."""
    aliases = _COL_ALIASES.get(key, ())
    for header, val in row.items():
        if _lc(header) in aliases:
            return (val or "").strip()
    return ""


def _is_truthy(v: str) -> bool:
    return _lc(v) in ("true", "yes", "y", "1", "eligible", "in-scope",
                       "in scope", "accepted", "open")


def _is_falsy(v: str) -> bool:
    return _lc(v) in ("false", "no", "n", "0", "ineligible", "out-of-scope",
                       "out of scope", "excluded", "rejected", "closed",
                       "retired")


def detect_handle(path: Path) -> str | None:
    """Pull the handle out of an export filename, with a parent-dir fallback.

    Filename patterns (checked first):
      scopes_for_<handle>_at_<ts>.csv       (HackerOne)
      <handle>-scope.csv                     (Bugcrowd variant)
      <handle>_targets.csv                   (generic)

    Parent-dir fallback (when filename is generic like `scope.csv`):
      .../claude-bug-bounty/targets/<handle>/scope.csv  → <handle>
      .../targets/<handle>/anything.csv                 → <handle>

    Returns None if neither path tells us the handle; the caller should
    then require --handle explicitly.
    """
    stem = path.stem
    m = re.match(r"scopes?_for_([a-z0-9][a-z0-9._-]{0,63})_at_", stem, re.I)
    if m:
        return m.group(1).lower()
    m = re.match(r"([a-z0-9][a-z0-9._-]{0,63})[-_](scope|targets?)", stem, re.I)
    if m:
        return m.group(1).lower()
    # Parent-dir fallback — infer from .../targets/<handle>/… layout.
    try:
        parts = path.resolve().parts
    except OSError:
        return None
    for i, part in enumerate(parts[:-1]):
        if part == "targets" and i + 1 < len(parts) - 1:
            candidate = parts[i + 1].lower()
            if re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", candidate):
                return candidate
    return None


def detect_kind(path: Path) -> str:
    stem = _lc(path.stem)
    if "scope" in stem or "target" in stem:
        return "scope"
    if "program" in stem:
        return "programs"
    return "unknown"


def parse_scope_csv(path: Path, handle: str | None = None) -> ScopeImport:
    """Parse a scope CSV — tolerates minor column renames via _pick."""
    if handle is None:
        handle = detect_handle(path) or path.stem
    handle = handle.strip().lower()

    text = path.read_text(encoding="utf-8", errors="replace")
    # Sniff the dialect so a semicolon-separated export still works.
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    in_scope: list[ScopeEntry] = []
    out_of_scope: list[ScopeEntry] = []
    unknown: list[ScopeEntry] = []
    for row in reader:
        ident = _pick(row, "identifier")
        if not ident:
            continue
        elig_raw = _pick(row, "eligible")
        bounty_raw = _pick(row, "bounty")
        # SAFETY: unresolved eligibility stays `None` — an entry that
        # didn't come with a recognized eligibility signal must NOT be
        # auto-promoted to in-scope. The bucket below decides routing.
        if elig_raw and _is_falsy(elig_raw):
            eligible_flag: bool | None = False
        elif elig_raw and _is_truthy(elig_raw):
            eligible_flag = True
        else:
            eligible_flag = None
        entry = ScopeEntry(
            identifier=ident,
            asset_type=_pick(row, "asset_type"),
            instruction=_pick(row, "instruction"),
            eligible=eligible_flag,
            bounty=_is_truthy(bounty_raw) if bounty_raw
                   else not _is_falsy(bounty_raw),
            severity=_pick(row, "severity"),
            tags=_pick(row, "tags"),
            raw={k: (v or "").strip() for k, v in row.items()},
        )
        if elig_raw and _is_falsy(elig_raw):
            out_of_scope.append(entry)
        elif elig_raw and _is_truthy(elig_raw):
            in_scope.append(entry)
        else:
            # Either an unknown-looking value (elig_raw present, neither
            # truthy nor falsy) OR no eligibility column at all. In BOTH
            # cases the safe default is unknown — a pentest workflow must
            # confirm eligibility before treating the asset as in-scope.
            # Reversal of prior behavior (which auto-admitted bare rows
            # as in-scope); flagged by the honest-audit review.
            unknown.append(entry)
    return ScopeImport(handle=handle, in_scope=in_scope,
                        out_of_scope=out_of_scope, unknown=unknown,
                        source_path=path, detected_kind="scope")


# -- SCOPE.md rendering ----------------------------------------------------

_SCOPE_MARK_IN = "<!-- csv-import:in-scope -->"
_SCOPE_MARK_END_IN = "<!-- /csv-import:in-scope -->"
_SCOPE_MARK_OUT = "<!-- csv-import:out-of-scope -->"
_SCOPE_MARK_END_OUT = "<!-- /csv-import:out-of-scope -->"


def _render_entries(entries: Iterable[ScopeEntry]) -> str:
    """One `- type: ident  (notes)` line per row, grouped by asset_type."""
    lines: list[str] = []
    by_type: dict[str, list[ScopeEntry]] = {}
    for e in entries:
        by_type.setdefault(e.asset_type or "other", []).append(e)
    for atype in sorted(by_type):
        rows = by_type[atype]
        lines.append(f"\n### {atype or 'other'} ({len(rows)})")
        for e in rows:
            bits = [f"`{e.identifier}`"]
            tags = [t for t in (e.tags, e.severity) if t]
            if tags:
                bits.append(f"[{' · '.join(tags)}]")
            if not e.bounty:
                bits.append("[vdp-only]")
            if e.instruction:
                short = e.instruction.replace("\n", " ").strip()
                if len(short) > 120:
                    short = short[:117] + "…"
                bits.append(f"— {short}")
            lines.append(f"- {' '.join(bits)}")
    return "\n".join(lines).strip()


def _apply_marked_block(text: str, start_mark: str, end_mark: str,
                         body: str, header: str) -> str:
    """Replace or append a CSV-managed block, keeping everything else.

    Finds `start_mark ... end_mark`. If present, swaps the inside. If
    absent, appends `## <header>\n<start><body><end>\n` to the document.
    Preserves any human-written sections above / below.
    """
    block = f"{start_mark}\n{body.strip()}\n{end_mark}"
    if start_mark in text and end_mark in text:
        pattern = re.compile(
            re.escape(start_mark) + r".*?" + re.escape(end_mark),
            re.DOTALL,
        )
        return pattern.sub(block, text, count=1)
    # Append at the end, under a new header.
    sep = "" if text.endswith("\n") else "\n"
    return f"{text}{sep}\n## {header}\n{block}\n"


def write_scope_md(imp: ScopeImport, targets_root: Path) -> tuple[Path, bool]:
    """Write/merge SCOPE.md. Returns (path, created)."""
    tdir = targets_root / imp.handle
    tdir.mkdir(parents=True, exist_ok=True)
    scope_md = tdir / "SCOPE.md"
    today = time.strftime("%Y-%m-%d")

    if scope_md.exists():
        text = scope_md.read_text(encoding="utf-8")
        created = False
    else:
        text = (f"# {imp.handle} — Scope Reference\n\n"
                f"**Verified:** {today} — re-verify before every session "
                "(programs update silently).\n")
        created = True

    in_body = (_render_entries(imp.in_scope)
               or "_(no in-scope rows in the CSV)_")
    out_body = (_render_entries(imp.out_of_scope)
                or "_(no out-of-scope rows in the CSV)_")

    text = _apply_marked_block(text, _SCOPE_MARK_IN, _SCOPE_MARK_END_IN,
                                in_body, "In Scope")
    text = _apply_marked_block(text, _SCOPE_MARK_OUT, _SCOPE_MARK_END_OUT,
                                out_body, "Out of Scope")
    # Freshness stamp: swap "Verified: <date>" if present, otherwise append.
    text = re.sub(r"\*\*Verified:\*\*\s+\d{4}-\d{2}-\d{2}",
                   f"**Verified:** {today}", text, count=1)
    if "**Verified:**" not in text:
        text = text.rstrip() + f"\n\n**Verified:** {today}\n"
    scope_md.write_text(text, encoding="utf-8")
    return scope_md, created


def write_scope_json(imp: ScopeImport, targets_root: Path) -> Path:
    """Dump a machine-readable scope.json alongside SCOPE.md."""
    tdir = targets_root / imp.handle / "scope"
    tdir.mkdir(parents=True, exist_ok=True)
    out = tdir / "scope.json"
    payload = {
        "handle": imp.handle,
        "source": str(imp.source_path),
        "imported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "in_scope": [
            {"id": e.identifier, "type": e.asset_type,
             "bounty": e.bounty, "severity": e.severity, "tags": e.tags,
             "instruction": e.instruction}
            for e in imp.in_scope
        ],
        "out_of_scope": [
            {"id": e.identifier, "type": e.asset_type,
             "instruction": e.instruction}
            for e in imp.out_of_scope
        ],
        "unknown": [
            {"id": e.identifier, "type": e.asset_type,
             "raw": e.raw}
            for e in imp.unknown
        ],
    }
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out
