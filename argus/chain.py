"""Chain planner — turn a proven primitive into a ranked next-hop plan.

Not a generic ladder like "SSRF → metadata → takeover." Instead, gathers
four pieces of real state for this target and hands them to the model:

  1. prior findings on this handle (from the shared v2 journal)
  2. prior public reports on this handle (from reports_db)
  3. adjacent recon signal (from /recon pivot)
  4. the proven primitive the operator passes in

The model then reasons over actual data — never the same output for
two different targets.

Public API:
  plan_inputs(handle, from_class) → ChainInputs
  render_plan_prompt(inputs)       → str (prompt body for the model)
"""

from __future__ import annotations

import calendar
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from argus.recon_summary import (TARGETS_ROOT, _query_reports_db,
                                   pivot, summarize)
from argus.target_picker import SHARED_JOURNAL, _is_sane_handle

try:
    from argus.oob import status as _oob_status
except Exception:  # pragma: no cover
    _oob_status = None  # type: ignore[assignment]


WINDOW_DAYS = 30


@dataclass
class JournalFinding:
    ts: str
    vuln_class: str
    severity: str
    title: str


@dataclass
class ChainInputs:
    handle: str
    from_class: str
    journal_findings: list[JournalFinding] = field(default_factory=list)
    prior_reports: list[dict] = field(default_factory=list)
    pivot_candidates: list[dict] = field(default_factory=list)
    recon_priority_files: list[str] = field(default_factory=list)
    scope_md_present: bool = False
    # Live OOB payload URLs — if the operator has a running interactsh
    # session, the chain plan should name it as the kill-signal channel
    # for any blind primitive. Populated from argus.oob.status().
    oob_urls: list[str] = field(default_factory=list)

    @property
    def summary_line(self) -> str:
        return (f"handle={self.handle} from={self.from_class} · "
                f"journal_findings={len(self.journal_findings)} · "
                f"prior_reports={len(self.prior_reports)} · "
                f"pivot_candidates={len(self.pivot_candidates)}")


def _parse_ts(iso: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


def _load_journal_findings(handle: str) -> list[JournalFinding]:
    """Pull medium+ findings on this handle within the window."""
    if not SHARED_JOURNAL.exists():
        return []
    cutoff = time.time() - WINDOW_DAYS * 86400
    out: list[JournalFinding] = []
    try:
        with SHARED_JOURNAL.open() as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    e = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if str(e.get("target", "")).strip().lower() != handle:
                    continue
                sev = str(e.get("severity", "")).lower()
                if sev not in ("medium", "high", "critical"):
                    continue
                ts = _parse_ts(str(e.get("ts", "")))
                if ts is None or ts < cutoff:
                    continue
                out.append(JournalFinding(
                    ts=str(e.get("ts", "")),
                    vuln_class=str(e.get("vuln_class", "")),
                    severity=sev,
                    title=str(e.get("title", "")),
                ))
    except OSError:
        return []
    out.sort(key=lambda j: j.ts, reverse=True)
    return out


def plan_inputs(handle: str, from_class: str) -> ChainInputs:
    """Gather every piece of local state the model will need. Pure
    read-only — never mutates journal, recon, or scope."""
    handle = handle.strip().lower()
    if not _is_sane_handle(handle):
        raise ValueError(f"invalid handle: {handle!r}")
    from_class = from_class.strip().lower()

    inputs = ChainInputs(handle=handle, from_class=from_class)
    inputs.journal_findings = _load_journal_findings(handle)
    inputs.prior_reports = _query_reports_db(handle) or []

    # Recon side — pivot candidates and priority-0 file list.
    s = summarize(handle)
    if not s.missing:
        inputs.recon_priority_files = [f.name for f in s.priority_files]
        for c in pivot(s):
            inputs.pivot_candidates.append({
                "class": c.vuln_class,
                "source": c.source_file,
                "hits": c.hits_in_file,
                "reason": c.reason,
            })

    inputs.scope_md_present = (TARGETS_ROOT / handle / "SCOPE.md").exists()

    # Pull live OOB payload URLs — any running interactsh session is a
    # valid kill-signal channel for a blind hop.
    if _oob_status is not None:
        try:
            for s in _oob_status():
                if s.alive:
                    inputs.oob_urls.append(s.url)
        except Exception:
            pass

    return inputs


def render_plan_prompt(inputs: ChainInputs) -> str:
    """Render the chain-plan prompt body — the thing we hand to the model.

    Structure forces specificity: every section is backed by real data,
    the model is told to cite which input each hop builds on.
    """
    def _bullet(items: list[str], empty: str) -> str:
        return "\n".join(f"  - {x}" for x in items) if items else f"  - {empty}"

    prior_classes = sorted({
        str(r.get("vuln_class", "") or "").lower()
        for r in inputs.prior_reports if r.get("vuln_class")
    })
    prior_lines = [
        f"{r.get('vuln_class', '?')} · {str(r.get('title', ''))[:90]} "
        f"({r.get('url', '')})"
        for r in inputs.prior_reports[:10]
    ]
    journal_lines = [
        f"{jf.severity} {jf.vuln_class}: {jf.title[:80]}"
        for jf in inputs.journal_findings[:10]
    ]
    pivot_lines = [
        f"{c['class']} ({c['hits']} hits in {c['source']}) — {c['reason']}"
        for c in inputs.pivot_candidates
    ]

    scope_note = ("SCOPE.md present — consult it before proposing any hop"
                  if inputs.scope_md_present
                  else "SCOPE.md MISSING — ask operator to confirm each "
                       "hop's asset is in-scope before probing")
    oob_note = (f"Live OOB payload(s): {', '.join(inputs.oob_urls)} — use "
                 "one of these for any blind hop's kill-signal channel"
                 if inputs.oob_urls
                 else "No live OOB session — start one with "
                      "`/oob start` before proposing a blind hop; without "
                      "an OOB channel a blind primitive can't be confirmed")

    return f"""Chain-plan the next hops on `{inputs.handle}` starting from a proven
`{inputs.from_class}` primitive.

### Proven primitive
`{inputs.from_class}` is confirmed on `{inputs.handle}`. Assume the
operator has a working PoC in hand; we're planning what it CHAINS to.

### Prior public reports on this program ({len(prior_lines)} shown)
{_bullet(prior_lines, "none yet — fresh ground, every hop is first-to-file")}

Prior classes to AVOID re-reporting: {', '.join(prior_classes) or '(none)'}

### Our own prior findings on this handle ({len(journal_lines)} within {WINDOW_DAYS}d)
{_bullet(journal_lines, "no prior findings from us — this primitive is our first")}

### Adjacent recon signal (pivot candidates)
{_bullet(pivot_lines, "no pivot candidates — run /recon first")}

### Priority-0 classifier files currently non-empty
{_bullet(inputs.recon_priority_files, "no classifier output — recon incomplete")}

### Scope check
{scope_note}

### OOB channel
{oob_note}

### Produce
List the 3 most-impactful chain hops, strongest first. For EACH hop:

1. **What hop** — specific primitive name (e.g. "SSRF → EC2 metadata
   IMDSv1 fetch", not "cloud compromise").
2. **Which input** — cite the exact journal line, report URL, pivot
   candidate, or classifier file you're building on. If you can't cite
   a specific input, say so and demote the hop.
3. **One-request probe** — the minimum HTTP request to verify
   feasibility (curl or Caido-style). Fail fast if this returns
   negative.
4. **Projected impact** — the CVSS vector CHANGE this hop would
   justify (e.g. from `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` to
   `…/S:C/C:H/I:H/A:H`). UNPROVEN until the hop lands.
5. **Kill signal** — one specific response that proves this hop is a
   dead end on THIS target (not generic "no response").

Skip anything in `Prior classes to AVOID` unless the hop materially
raises impact vs. the existing report. Skip anything that needs a
second account (user rule: IDOR/BOLA is last resort).

End with: "Hop #1 is backed by <specific input>. Running the probe
next." — one line, no hedging.
""".strip()
