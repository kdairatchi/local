"""Target management — fills ~/claude-bug-bounty/targets/<handle>/.

The bbcli workspace keeps per-target directories with a fixed shape:

    targets/<handle>/
      SCOPE.md         — markdown scope reference
      RULES.md         — frontmatter YAML + human prose rules
      INTEL.md         — intel + past findings notes
      scope/           — machine-readable scope dumps (bbcli managed)
      recon/           — scanner output
      findings/        — markdown finding drafts
      source-audit/    — code-audit notes
      testplans/       — reproducible test plans
      _logs/           — tool output logs

`sift target add <handle>` scaffolds every one of those with stub content
so an operator can jump straight to filling in scope. Idempotent:
everything that already exists is left alone.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path


TARGETS_ROOT = Path.home() / "claude-bug-bounty" / "targets"

SUBDIRS = ("scope", "recon", "findings", "source-audit", "testplans", "_logs")


SCOPE_TEMPLATE = """# {handle} — Scope Reference

**Verified:** {today} — re-verify before every session (programs update silently).

## In Scope
```
# TODO: fill in from the program's scope page
# Format examples:
#   api.{handle}
#   *.{handle}
#   GitHub: <org>/*
```

## Out of Scope
```
# TODO: list excluded assets + out-of-scope vuln classes (self-XSS, rate
# limits in isolation, missing security headers, user enumeration, etc.)
```

## Rewards
- Range: $? – $?
- Known bounty table URL:
"""


RULES_TEMPLATE = """---
target: {handle}
program: {program}
platform: {platform}
status: active
started: {today}
bounty_range: "$?–$?"
waf: unknown
scope:
  - "{handle}"
---

# {handle} — Hunt Rules

## Impact floor
Only report if you can answer YES to:
"Did I READ data I shouldn't have, or TAKE an action I shouldn't be able to?"

## Known-informative classes (never report)
- user enumeration
- rate limit standalone
- missing security headers
- open redirect without chain
- self-XSS
- blind SSRF DNS-only

## Preferred vuln classes for this target
- TODO

## Notes
- TODO
"""


INTEL_TEMPLATE = """# {handle} — Intel

## Prior hunter write-ups
- TODO: search HackerOne hacktivity, Medium, awesome-lists

## Tech stack
- TODO: run /intel {handle} to populate

## Past findings (this operator)
- none yet

## Watch list
- CVEs affecting this stack:
- OSINT hits worth chasing:
"""


@dataclass
class TargetDir:
    handle: str
    path: Path
    existed: bool                   # was the base dir there before?
    files_created: list[str]        # relative paths of new files
    subdirs_created: list[str]      # new subdirs


def _slug(handle: str) -> str:
    """Handles are kept as-is (including TLD) — bbcli keys on this
    exact folder name. Just strip whitespace."""
    return handle.strip()


def path_for(handle: str, root: Path | None = None) -> Path:
    root = root or TARGETS_ROOT
    return root / _slug(handle)


def exists(handle: str, root: Path | None = None) -> bool:
    return path_for(handle, root).exists()


def add(handle: str, *, program: str = "", platform: str = "",
        root: Path | None = None) -> TargetDir:
    """Scaffold targets/<handle>/ with stub SCOPE.md, RULES.md, INTEL.md,
    and the standard subdirs. Idempotent — leaves existing content alone."""
    handle = _slug(handle)
    root = root or TARGETS_ROOT
    target = root / handle
    existed = target.exists()
    target.mkdir(parents=True, exist_ok=True)
    today = time.strftime("%Y-%m-%d")

    files_created: list[str] = []
    for name, tmpl in (("SCOPE.md", SCOPE_TEMPLATE),
                        ("RULES.md", RULES_TEMPLATE),
                        ("INTEL.md", INTEL_TEMPLATE)):
        f = target / name
        if f.exists():
            continue
        f.write_text(tmpl.format(handle=handle, today=today,
                                   program=program or handle,
                                   platform=platform or "unknown"))
        files_created.append(name)

    subdirs_created: list[str] = []
    for d in SUBDIRS:
        sub = target / d
        if sub.exists():
            continue
        sub.mkdir(parents=True)
        subdirs_created.append(d)

    # Seed a minimal scope.json so the scope-diff module has something
    # to snapshot right away.
    scope_json = target / "scope" / "scope.json"
    if not scope_json.exists():
        scope_json.write_text(json.dumps({
            "in_scope": [handle],
            "out_of_scope": [],
            "_verified": today,
            "_source": "sift target add stub",
        }, indent=2))
        files_created.append("scope/scope.json")

    return TargetDir(handle=handle, path=target, existed=existed,
                      files_created=files_created,
                      subdirs_created=subdirs_created)


def list_all(root: Path | None = None) -> list[dict]:
    """Return a row per configured target: handle, path, has SCOPE/RULES/INTEL,
    recon_count, finding_count. Sorted alphabetically."""
    root = root or TARGETS_ROOT
    out: list[dict] = []
    if not root.exists():
        return out
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        out.append({
            "handle": child.name,
            "path": str(child),
            "has_scope": (child / "SCOPE.md").exists(),
            "has_rules": (child / "RULES.md").exists(),
            "has_intel": (child / "INTEL.md").exists(),
            "recon_files": (sum(1 for _ in (child / "recon").iterdir())
                             if (child / "recon").exists() else 0),
            "finding_files": (sum(1 for _ in (child / "findings").iterdir())
                               if (child / "findings").exists() else 0),
        })
    return out


def show(handle: str, root: Path | None = None) -> dict:
    """Richer single-target view: everything list() returns, plus
    scope.json contents + first lines of SCOPE.md + RULES.md."""
    target = path_for(handle, root)
    if not target.exists():
        return {}
    data: dict = {
        "handle": handle,
        "path": str(target),
        "exists": True,
    }
    for name, key in (("SCOPE.md", "scope_md_head"),
                        ("RULES.md", "rules_md_head"),
                        ("INTEL.md", "intel_md_head")):
        f = target / name
        if f.exists():
            data[key] = "\n".join(f.read_text(errors="replace").splitlines()[:20])
    scope_json = target / "scope" / "scope.json"
    if scope_json.exists():
        try:
            data["scope_json"] = json.loads(scope_json.read_text())
        except json.JSONDecodeError:
            pass
    return data
