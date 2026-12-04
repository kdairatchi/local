"""Minimal MCP server exposing argus's journal-mining surface over stdio.

Why this exists:
  Claude Code and Claude Desktop both speak the MCP JSON-RPC-over-stdio
  protocol. Bringing argus's cross-target digest, target picker, retro
  compute, and journal-check into that surface means a Claude Code
  session can ask "what should I hunt today?" without launching argus
  and reading the output by eye, and it means other agents (not just
  the one talking through argus's own REPL) can share the same
  journal-mining view.

Scope deliberately narrow:
  No `auto start` or `campaign`. Most tools are read-only; `argus_capture`
  creates an evidence bucket and journal row, while `argus_evidence_delete`
  adds a recoverable tombstone to an existing bucket.

Launch:
  argus --mcp         # runs stdio MCP server, waits for host handshake
  or from Claude Code's config:
    { "argus-journal": {"command": "argus", "args": ["--mcp"]} }

Protocol: minimal subset of the MCP spec — initialize, tools/list,
tools/call. Transport: newline-delimited JSON on stdin/stdout. No SSE,
no notifications or resources — the ten tools below are the surface.
"""

from __future__ import annotations

import json
import sys
from typing import Any


SERVER_INFO = {"name": "argus-journal", "version": "1.0.0"}
PROTOCOL_VERSION = "2024-11-05"


# ---------------------------------------------------------------------------
# Tool implementations — each returns a plain dict JSON-serializable.
# ---------------------------------------------------------------------------

def _tool_digest(args: dict) -> dict:
    """Compact cross-target digest block (same one fed to ai-mode system prompt)."""
    from argus.digest import compact_cached
    limit = int(args.get("limit", 5))
    block = compact_cached(limit=limit)
    return {"content": [{"type": "text", "text": block or "(journal empty)"}]}


def _tool_pick(args: dict) -> dict:
    """Return the picker's top N handles with scores."""
    from argus.target_picker import rank
    limit = int(args.get("limit", 10))
    rows = rank()[:limit]
    if not rows:
        return {"content": [{"type": "text",
                             "text": "(no ranked handles; journal empty or picker cold-start fell through)"}]}
    lines = ["handle           score  pay/hr  fresh_h  wins"]
    for r in rows:
        lines.append(f"{r.handle:16} {r.score:5.1f}  {r.payout_rate:5.1f}  "
                     f"{r.freshness_h:6.1f}  {r.wins}")
    return {"content": [{"type": "text", "text": "\n".join(lines)}]}


def _tool_retro(args: dict) -> dict:
    """Return the retro summary for one handle."""
    from argus.retro import compute
    handle = args.get("handle")
    if not handle or not isinstance(handle, str):
        raise ValueError("handle is required (string)")
    r = compute(handle)
    body = {
        "target": handle,
        "total_attempts": r.total_attempts,
        "total_wins": r.total_wins,
        "worked": [c.vuln_class for c in r.worked],
        "dead": [c.vuln_class for c in r.dead],
        "try_next": list(r.try_next),
        "dupes": list(r.dupes),
        "phase_errors": list(r.phase_errors),
        "summary": r.summary(),
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_journal_check(args: dict) -> dict:
    """Run the non-destructive integrity scan and return the summary."""
    from argus.journal_gc import check
    res = check()
    body = {
        "clean": res.clean,
        "scanned": res.scanned,
        "summary": res.summary(),
        "issues": [
            {"line_no": i.line_no, "kind": i.kind, "detail": i.detail}
            for i in res.issues[:50]
        ],
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_evidence_list(args: dict) -> dict:
    """List evidence buckets for one handle or all handles."""
    from argus import evidence
    handle = args.get("handle", "")
    if handle:
        rows = evidence.list_for_handle(handle)
        body = {"handle": handle, "buckets": rows}
    else:
        rows = []
        root = evidence.EVIDENCE_ROOT
        if root.exists():
            for hroot in sorted(root.iterdir()):
                if not hroot.is_dir():
                    continue
                for b in evidence.list_for_handle(hroot.name):
                    rows.append(b)
        body = {"handle": None, "buckets": rows}
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_scope_diff(args: dict) -> dict:
    """Compare live scope against the last snapshot for a handle."""
    from argus.scope_diff import diff
    handle = args.get("handle")
    if not handle or not isinstance(handle, str):
        raise ValueError("handle is required (string)")
    d = diff(handle)
    body = {
        "handle": d.handle,
        "baseline_ts": d.baseline_ts,
        "current_ts": d.current_ts,
        "added_in": list(d.added_in),
        "removed_in": list(d.removed_in),
        "added_out": list(d.added_out),
        "removed_out": list(d.removed_out),
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_lab_list(args: dict) -> dict:
    """Discover local lab directories (read-only)."""
    from argus import lab
    labs = lab.discover()
    body = {"labs": [
        {"name": l.name, "path": str(l.path),
         "entry_points": l.entry_points,
         "launchable": lab.pick_launch(l) is not None,
         "readme_head": l.readme_head[:200]}
        for l in labs
    ]}
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_evidence_delete(args: dict) -> dict:
    """Tombstone an evidence bucket. Never a hard delete — files stay
    on disk; the bucket is marked `_deleted.json` and hidden from
    default listings. Pair MCP write-tool to argus_capture."""
    from argus import evidence
    handle = args.get("handle")
    finding_id = args.get("finding_id")
    reason = args.get("reason") or ""
    if not handle or not finding_id:
        raise ValueError("handle and finding_id are required")
    tomb = evidence.mark_deleted(handle, finding_id, reason=reason)
    body = {
        "deleted": tomb is not None,
        "tombstone": str(tomb) if tomb else None,
        "handle": handle,
        "finding_id": finding_id,
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_capture(args: dict) -> dict:
    """Write path — create an evidence bucket + mirror to the journal.

    The only MCP tool that mutates state. Mirrors /capture's slash shape
    so an agent on the other side of stdio can record a finding without
    needing a terminal session. Returns the bucket path + finding id.
    """
    from argus import evidence
    handle = args.get("handle")
    title = args.get("title")
    if not handle or not isinstance(handle, str):
        raise ValueError("handle is required (string)")
    if not title or not isinstance(title, str):
        raise ValueError("title is required (string)")
    severity = args.get("severity") or "medium"
    vuln_class = args.get("vuln_class") or ""
    f = evidence.create_bucket(handle, severity=severity,
                                vuln_class=vuln_class, title=title)
    notes = args.get("notes") or ""
    if notes:
        evidence.capture(f, "notes.md", notes)
    har = args.get("har_payload") or ""
    if har:
        evidence.capture(f, "request.har", har)
    body = {
        "finding_id": f.finding_id,
        "bucket": str(f.bucket()),
        "handle": handle,
        "severity": severity,
        "vuln_class": vuln_class,
        "title": title,
        "journal_mirrored": True,
    }
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


def _tool_workflow_list(args: dict) -> dict:
    """List workflow files installed under ~/.argus/workflows/."""
    from argus import workflow as wf_mod
    files = sorted(wf_mod.WORKFLOWS_DIR.glob("*.wf")) if wf_mod.WORKFLOWS_DIR.exists() else []
    body = {"workflows": [
        {"name": f.stem, "path": str(f),
         "head": "\n".join(f.read_text(errors="replace").splitlines()[:8])}
        for f in files
    ]}
    return {"content": [{"type": "text",
                         "text": json.dumps(body, indent=2)}]}


TOOLS = {
    "argus_digest": {
        "fn": _tool_digest,
        "schema": {
            "description": "Cross-target compact hunt-landscape block "
                           "mined from the shared v2 journal. Same block "
                           "argus's ai-mode injects into its system prompt. "
                           "Use for 'what should I hunt today' and "
                           "'what's my current state' questions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer",
                              "description": "Top N handles (default 5)."},
                },
                "additionalProperties": False,
            },
        },
    },
    "argus_pick": {
        "fn": _tool_pick,
        "schema": {
            "description": "Non-biased target picker. Ranks handles by "
                           "journal-evidence score (payout_rate*10 + "
                           "freshness/24 clamped - dead_classes*1.5). "
                           "Falls back to `bbcli target recommend --json` "
                           "on a cold journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer",
                              "description": "Top N (default 10)."},
                },
                "additionalProperties": False,
            },
        },
    },
    "argus_retro": {
        "fn": _tool_retro,
        "schema": {
            "description": "30-day retrospective for one target: which "
                           "vuln classes landed, which were retired after "
                           "no medium+ finding in ≥3 probes, what to try "
                           "next, duplicates reported by dedup.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string",
                               "description": "Program handle, e.g. 'mapbox'."},
                },
                "required": ["handle"],
                "additionalProperties": False,
            },
        },
    },
    "argus_journal_check": {
        "fn": _tool_journal_check,
        "schema": {
            "description": "Integrity scan of the shared v2 journal. "
                           "Non-destructive; flags malformed JSON, "
                           "schema-version mismatches, missing / future / "
                           "prehistoric timestamps. Returns a JSON summary "
                           "with up to 50 issues.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    },
    "argus_evidence_list": {
        "fn": _tool_evidence_list,
        "schema": {
            "description": "List evidence buckets. Pass handle for one "
                           "target; omit it for every target. Each bucket "
                           "has handle, finding_id, severity, vuln_class, "
                           "title, ts, _bucket path, and the files in it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string",
                                "description": "Program handle (omit for all)."},
                },
                "additionalProperties": False,
            },
        },
    },
    "argus_scope_diff": {
        "fn": _tool_scope_diff,
        "schema": {
            "description": "Diff live bbcli scope.json against the last "
                           "snapshot for a handle. Returns added/removed "
                           "in-scope and out-of-scope lists plus "
                           "baseline_ts and current_ts. First run writes a "
                           "baseline and returns an empty diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                },
                "required": ["handle"],
                "additionalProperties": False,
            },
        },
    },
    "argus_lab_list": {
        "fn": _tool_lab_list,
        "schema": {
            "description": "Discover local lab directories (dirs under ~ "
                           "matching /lab-ish/i). Read-only; does not "
                           "start services. Returns name, path, "
                           "entry_points, launchable flag, and README head.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    },
    "argus_capture": {
        "fn": _tool_capture,
        "schema": {
            "description": "Create an evidence bucket for a finding + "
                           "mirror a journal row. One of two MCP write-tools. "
                           "Pass handle + title (required), severity "
                           "(critical|high|medium|low|info, default "
                           "medium), vuln_class, optional notes text "
                           "and har_payload (raw HAR string). Returns "
                           "the bucket path + finding id so follow-up "
                           "uploads can target the same bucket.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string"},
                    "vuln_class": {"type": "string"},
                    "notes": {"type": "string"},
                    "har_payload": {"type": "string"},
                },
                "required": ["handle", "title"],
                "additionalProperties": False,
            },
        },
    },
    "argus_evidence_delete": {
        "fn": _tool_evidence_delete,
        "schema": {
            "description": "Tombstone an evidence bucket. Never a hard "
                           "delete — files stay on disk, bucket is "
                           "marked _deleted.json and hidden from default "
                           "listings. Pass handle + finding_id (both "
                           "required) and optional reason.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "finding_id": {
                        "type": "string",
                        "pattern": "^[a-f0-9]{6}$",
                        "description": "Six-character lowercase hexadecimal finding id.",
                    },
                    "reason": {"type": "string"},
                },
                "required": ["handle", "finding_id"],
                "additionalProperties": False,
            },
        },
    },
    "argus_workflow_list": {
        "fn": _tool_workflow_list,
        "schema": {
            "description": "List workflows installed at "
                           "~/.argus/workflows/*.wf, with the first 8 "
                           "lines of each so a caller can see what the "
                           "workflow does without opening the file.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    },
}


# ---------------------------------------------------------------------------
# Protocol loop
# ---------------------------------------------------------------------------

def _reply(id_: Any, result: dict | None = None,
           error: dict | None = None) -> str:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    return json.dumps(msg)


def _handle(method: str, params: dict) -> dict:
    if method == "initialize":
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "serverInfo": SERVER_INFO,
            "capabilities": {"tools": {}},
        }
    if method == "tools/list":
        return {"tools": [
            {"name": name, **TOOLS[name]["schema"]}
            for name in sorted(TOOLS)
        ]}
    if method == "tools/call":
        name = params.get("name", "")
        if name not in TOOLS:
            raise ValueError(f"unknown tool {name!r}")
        args = params.get("arguments") or {}
        return TOOLS[name]["fn"](args)
    raise ValueError(f"unknown method {method!r}")


def serve() -> int:
    """Run the stdio loop. Returns an exit code (0 on clean EOF)."""
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as e:
            sys.stdout.write(_reply(None, error={
                "code": -32700, "message": f"parse error: {e}",
            }) + "\n")
            sys.stdout.flush()
            continue
        id_ = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "notifications/initialized":
            continue  # notification, no reply expected
        try:
            result = _handle(method, params)
            sys.stdout.write(_reply(id_, result=result) + "\n")
        except Exception as e:
            sys.stdout.write(_reply(id_, error={
                "code": -32603,
                "message": f"{type(e).__name__}: {e}",
            }) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
