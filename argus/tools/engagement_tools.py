"""Tools the agent uses to track test coverage and record findings.

These write to the per-session Engagement store (durable, survives compaction),
which is what keeps vulnerability coverage consistent across runs.
"""

from __future__ import annotations

from argus.engagement import COVERAGE_STATUSES, SEVERITIES
from argus.tools.registry import ToolContext, ToolError, tool


def _engagement(ctx: ToolContext):
    if ctx.engagement is None:
        raise ToolError("no engagement store is active in this session")
    return ctx.engagement


@tool("track",
      "Record or update a coverage item — one thing you plan to test or have tested "
      "(e.g. 'GET /api/users as low-priv'). Upserts by item text. Use it to build the "
      "endpoint/surface inventory up front and mark each item as you go, so nothing is missed.",
      {"item": {"type": "string", "description": "the thing being tested"},
       "status": {"type": "string", "description": f"one of {', '.join(COVERAGE_STATUSES)}"},
       "note": {"type": "string", "description": "short result/observation"}},
      ["item"])
def track(ctx: ToolContext, item: str, status: str = "todo", note: str = "") -> str:
    eng = _engagement(ctx)
    if status not in COVERAGE_STATUSES:
        raise ToolError(f"status must be one of {', '.join(COVERAGE_STATUSES)}")
    eng.track(item, status, note)
    todo = eng.todo()
    tail = f" · {len(todo)} item(s) still todo" if todo else " · all items resolved"
    return f"tracked [{status}] {item}{tail}"


@tool("finding",
      "Record a CONFIRMED vulnerability with the evidence that proves it. Call this the moment "
      "you confirm an issue — don't wait until the end, and don't stop testing after it.",
      {"title": {"type": "string"},
       "severity": {"type": "string", "description": f"one of {', '.join(SEVERITIES)}"},
       "evidence": {"type": "string", "description": "the proof: request/response, extracted data, error"},
       "repro": {"type": "string", "description": "exact steps/payload to reproduce"},
       "recommendation": {"type": "string", "description": "how to fix it"}},
      ["title", "severity", "evidence"])
def finding(ctx: ToolContext, title: str, severity: str, evidence: str,
            repro: str = "", recommendation: str = "") -> str:
    eng = _engagement(ctx)
    if severity not in SEVERITIES:
        raise ToolError(f"severity must be one of {', '.join(SEVERITIES)}")
    eng.add_finding(title, severity, evidence, repro, recommendation)
    return f"recorded finding [{severity}] {title} ({len(eng.findings)} total)"


@tool("coverage",
      "Review the coverage checklist and findings so far. Call this before concluding to make "
      "sure every tracked item is resolved (not left 'todo') and you've reported all findings.",
      {}, read_only=True)
def coverage(ctx: ToolContext) -> str:
    eng = _engagement(ctx)
    return eng.render_brief() or "nothing tracked yet — start by building the surface inventory with track"
