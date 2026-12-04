"""Standalone argus-journal CLI — the journal-mining surface without the REPL.

Exposed as `argus-journal` in pyproject.toml. Useful for CI contexts, cron
jobs, and lightweight agents that want digest/pick/retro/check/gc without
importing any LLM client, prompt_toolkit, or the Agent machinery.

Subcommands:
  digest       print the compact hunt-landscape block
  pick         print the picker's top N handles
  retro        print retro JSON for one handle
  check        integrity scan — exit 0 clean / 1 dirty (same contract as
               `argus --journal-check`)
  gc           prune aged-out entries, backup first
  mcp          run the stdio MCP server (same as `argus --mcp`)

Keeping the surface narrow deliberately; the full argus binary stays the
home for REPL commands, auto/campaign pilots, finding writes, etc. This
tool reads the journal and does not start sessions or write findings.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _cmd_digest(args: argparse.Namespace) -> int:
    from argus.digest import compact_cached
    block = compact_cached(limit=args.limit)
    print(block or "(journal empty)")
    return 0


def _cmd_pick(args: argparse.Namespace) -> int:
    from argus.target_picker import rank
    rows = rank()[: args.limit]
    if not rows:
        print("(no ranked handles; journal empty or picker cold-start fell through)")
        return 0
    if args.json:
        payload = [{"handle": r.handle, "score": r.score,
                    "payout_rate": r.payout_rate,
                    "freshness_h": r.freshness_h, "wins": r.wins,
                    "dead_classes": r.dead_classes} for r in rows]
        print(json.dumps(payload, indent=2))
        return 0
    print(f"{'handle':16} {'score':>6}  {'pay/hr':>6}  {'fresh_h':>7}  wins")
    for r in rows:
        print(f"{r.handle:16} {r.score:6.1f}  {r.payout_rate:6.1f}  "
              f"{r.freshness_h:7.1f}  {r.wins}")
    return 0


def _cmd_retro(args: argparse.Namespace) -> int:
    from argus.retro import compute
    r = compute(args.handle)
    payload = {
        "target": args.handle,
        "total_attempts": r.total_attempts,
        "total_wins": r.total_wins,
        "worked": [c.vuln_class for c in r.worked],
        "dead": [c.vuln_class for c in r.dead],
        "try_next": list(r.try_next),
        "dupes": list(r.dupes),
        "phase_errors": list(r.phase_errors),
        "summary": r.summary(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    from argus.journal_gc import check
    res = check()
    print(res.summary())
    if not res.clean:
        for issue in res.issues[: args.limit]:
            print(f"  line {issue.line_no}  {issue.kind}  {issue.detail}")
    return 0 if res.clean else 1


def _cmd_gc(args: argparse.Namespace) -> int:
    from argus.journal_gc import run as gc_run
    # Accept the same "90d" / "2w" / "N" shapes _journal_gc does, but keep
    # the parsing here so we don't import __main__ (that would drag in rich).
    raw = str(args.before)
    if raw.endswith("d"):
        before_days = int(raw[:-1])
    elif raw.endswith("w"):
        before_days = int(raw[:-1]) * 7
    else:
        before_days = int(raw)
    try:
        res = gc_run(before_days=before_days, keep_per_target=args.keep,
                     dry_run=args.dry_run)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(res.summary())
    if res.backup_path:
        print(f"backup: {res.backup_path}")
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    from argus.mcp_server import serve
    return serve()


def _cmd_capture(args: argparse.Namespace) -> int:
    """Shell parity for /capture — record a finding from a script."""
    from argus import evidence
    f = evidence.create_bucket(args.handle, severity=args.severity,
                                vuln_class=args.vuln_class, title=args.title)
    if args.notes:
        evidence.capture(f, "notes.md", args.notes)
    if args.har and Path(args.har).exists():
        evidence.capture(f, "request.har", Path(args.har).read_bytes())
    out = {
        "finding_id": f.finding_id,
        "bucket": str(f.bucket()),
        "handle": args.handle,
        "severity": args.severity,
        "vuln_class": args.vuln_class,
        "title": args.title,
    }
    print(json.dumps(out, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="argus-journal",
        description="Journal and evidence utility for argus. Most commands are "
                    "read-only; gc and capture write local state. No REPL or LLM, "
                    "suitable for cron and CI.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("digest", help="compact hunt-landscape block")
    sp.add_argument("--limit", type=int, default=5)
    sp.set_defaults(fn=_cmd_digest)

    sp = sub.add_parser("pick", help="picker's top N handles")
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=_cmd_pick)

    sp = sub.add_parser("retro", help="30-day retro JSON for one handle")
    sp.add_argument("handle")
    sp.set_defaults(fn=_cmd_retro)

    sp = sub.add_parser("check", help="integrity scan; exit 1 if dirty")
    sp.add_argument("--limit", type=int, default=30,
                    help="show at most N issue lines")
    sp.set_defaults(fn=_cmd_check)

    sp = sub.add_parser("gc", help="prune aged-out entries with backup")
    sp.add_argument("--before", default="90d",
                    help="drop entries older than this (e.g. 90d, 12w, 45). Default 90d.")
    sp.add_argument("--keep", type=int, default=20,
                    help="per-target tail to preserve regardless of age. Default 20.")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(fn=_cmd_gc)

    sp = sub.add_parser("mcp", help="run stdio MCP server")
    sp.set_defaults(fn=_cmd_mcp)

    sp = sub.add_parser("capture",
                         help="record a finding + evidence bucket from the shell")
    sp.add_argument("handle")
    sp.add_argument("--title", required=True)
    sp.add_argument("--severity", default="medium",
                     choices=("critical", "high", "medium", "low", "info"))
    sp.add_argument("--vuln-class", dest="vuln_class", default="")
    sp.add_argument("--har", default="",
                     help="path to a HAR file to inline as request.har")
    sp.add_argument("--notes", default="",
                     help="freeform notes to drop into notes.md")
    sp.set_defaults(fn=_cmd_capture)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
