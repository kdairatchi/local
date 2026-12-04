"""Named prompt templates — reusable attack methodologies.

Stored as markdown files under ~/.argus/prompts/<name>.md with a tiny
YAML frontmatter block for metadata (category, tags, created_at).
Plain files so you can edit them in a real editor or sync them across
machines.

    ~/.argus/prompts/
      recon-triage.md
      impact-escalation.md
      pivot-from-prior.md
      scope-verify.md
      cvss-justify.md

Use them via /prompts — the agent injects the rendered body as the
next user message. Lightweight templating: `{{var}}` placeholders are
substituted from --var key=value flags.

The starter pack `install` populates the folder with attack-method
prompts matching the user's rules about named methodologies.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path


PROMPTS_DIR = Path.home() / ".argus" / "prompts"

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass
class Prompt:
    name: str
    body: str
    path: Path
    category: str = ""
    tags: list[str] = field(default_factory=list)
    created_at: str = ""

    def short(self, limit: int = 60) -> str:
        """First non-blank non-frontmatter line of the body, for listings."""
        for line in self.body.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                return s[:limit] + ("…" if len(s) > limit else "")
        return ""


def _ensure_dir() -> None:
    PROMPTS_DIR.mkdir(parents=True, exist_ok=True)


def _is_valid_name(name: str) -> bool:
    return bool(_NAME_RE.match(name))


def _parse(path: Path) -> Prompt:
    """Parse frontmatter + body. Frontmatter is optional and bounded by
    `---` lines; keys are simple `key: value` or `key: [a, b]`."""
    raw = path.read_text(encoding="utf-8")
    category = ""
    tags: list[str] = []
    created_at = ""
    body = raw
    if raw.startswith("---\n"):
        end = raw.find("\n---\n", 4)
        if end != -1:
            frontmatter = raw[4:end]
            body = raw[end + 5:]
            for line in frontmatter.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k, v = k.strip(), v.strip()
                if k == "category":
                    category = v
                elif k == "tags":
                    v = v.strip("[]")
                    tags = [t.strip() for t in v.split(",") if t.strip()]
                elif k == "created_at":
                    created_at = v
    return Prompt(name=path.stem, body=body.strip() + "\n", path=path,
                  category=category, tags=tags, created_at=created_at)


def list_all() -> list[Prompt]:
    _ensure_dir()
    return sorted((_parse(p) for p in PROMPTS_DIR.glob("*.md")),
                   key=lambda pr: pr.name)


def get(name: str) -> Prompt | None:
    _ensure_dir()
    path = PROMPTS_DIR / f"{name}.md"
    if not path.exists():
        return None
    return _parse(path)


def save(name: str, body: str, *, category: str = "",
         tags: list[str] | None = None) -> Prompt:
    """Write (or overwrite) a prompt by name."""
    if not _is_valid_name(name):
        raise ValueError(f"invalid prompt name: {name!r} "
                          "(must match [a-z0-9][a-z0-9._-]{0,63})")
    _ensure_dir()
    tags = tags or []
    fm_lines = ["---"]
    if category:
        fm_lines.append(f"category: {category}")
    if tags:
        fm_lines.append(f"tags: [{', '.join(tags)}]")
    fm_lines.append(f"created_at: {time.strftime('%Y-%m-%d')}")
    fm_lines.append("---")
    out = "\n".join(fm_lines) + "\n" + body.strip() + "\n"
    path = PROMPTS_DIR / f"{name}.md"
    path.write_text(out, encoding="utf-8")
    return _parse(path)


def delete(name: str) -> bool:
    path = PROMPTS_DIR / f"{name}.md"
    if not path.exists():
        return False
    path.unlink()
    return True


def render(prompt: Prompt, variables: dict[str, str] | None = None) -> str:
    """Substitute `{{var}}` placeholders. Unknown placeholders are left
    in place so the user can see which values they need to pass."""
    text = prompt.body
    for k, v in (variables or {}).items():
        text = text.replace("{{" + k + "}}", v)
    return text.strip()


# -- Starter pack ---------------------------------------------------------

STARTER: list[tuple[str, str, list[str], str]] = [
    # (name, category, tags, body)
    ("recon-triage", "recon", ["triage", "surface"], """
Review the recon/ folder for `{{handle}}` — specifically the priority-0
classifier output (gf-rce, gf-xss, reflections, cdc-hits, cms signals).

For each non-empty priority-0 file:
1. Read the first 20 lines.
2. Pick the single most-promising entry.
3. Explain why it's the best lead in one sentence.

Finish with a `/recon pivot {{handle}}` recommendation — which class is
open AND has signal, ranked for value.
""".strip()),

    ("impact-escalation", "finding", ["impact", "severity"], """
Given this finding on `{{handle}}`:

```
{{finding}}
```

Walk the impact escalation ladder:
1. Confirm minimum reproducible scope (one account, no blockers).
2. Find the adjacent chain hop — what does this UNLOCK that costs the
   program money, time, or trust?
3. If no chain exists, name the ONE primitive that would move severity
   from Medium→High or High→Critical and whether we have it.
4. Suggest the specific CVSS 3.1 vector change the chain would justify.

Only cite primitives we can actually demonstrate — no theoretical
"could potentially."
""".strip()),

    ("pivot-from-prior", "recon", ["pivot", "dupe-check"], """
Prior public reports on `{{handle}}` cover these vuln classes:

```
{{priors}}
```

Recon signal in `targets/{{handle}}/recon/` surfaces:

```
{{signals}}
```

Name the 3 adjacent classes NOT in `priors` where `signals` suggests
live surface. For each: the one specific endpoint or param to probe
first, and whether impact would be auth-boundary or data-boundary
crossing. Skip anything where we'd need a second account.
""".strip()),

    ("scope-verify", "scope", ["gate"], """
Is `{{url}}` in scope for `{{handle}}`?

Steps:
1. Read `targets/{{handle}}/SCOPE.md` — the ONLY authority.
2. Match the host, path, and asset type against both In Scope and
   Out of Scope sections.
3. If VDP-only is marked for this asset, say so — bounty=false
   changes whether this is worth time right now.
4. If scope.json is present under scope/, cross-check against it;
   the live SCOPE.md wins if they disagree.

Answer in-scope | out-of-scope | ambiguous. For ambiguous, list the
one question whose answer would resolve it.
""".strip()),

    ("cvss-justify", "finding", ["cvss", "severity"], """
Justify a CVSS 3.1 Base vector for this finding:

```
{{finding}}
```

Walk every metric in order (AV, AC, PR, UI, S, C, I, A). For each:
- The chosen value.
- ONE sentence justification tied to evidence actually in the
  finding (not assumed capabilities).
- The counter-argument a triager would make, and why we hold our
  value.

Finish with the vector string and computed Base score using
`/cvss <vector>` for the authoritative compute.
""".strip()),

    ("js-mining", "recon", ["js", "secrets"], """
Mine every JS file under `targets/{{handle}}/recon/js.txt` for:
1. Hardcoded secrets (AWS, GCP, GitHub, Slack, JWT, Mapbox, Stripe).
2. Hidden API endpoints not in the main navigation.
3. postMessage handlers without origin checks.
4. Prototype pollution gadgets (`__proto__`, `Object.assign` of
   untrusted input).
5. Exposed source maps — if present, pull filenames of the
   original source tree.

For each hit: file URL + the exact matching line + severity
classification (Info / Medium / High) + one-line "worth reporting?"
verdict.
""".strip()),

    ("retest-plan", "testing", ["retest", "poc"], """
Given finding `{{finding_id}}` on `{{handle}}`:

Build a reproducible retest plan I can run from a fresh session:
1. The exact request (curl or Caido flow id).
2. Expected response that confirms the bug is still live.
3. Expected response that confirms the fix (what to watch for).
4. Any session/cookie primer steps needed.
5. If this was a chained finding, the preceding hops in order.

Keep it under 15 steps. Every step must be a command or a specific
inspection, not a free-form instruction.
""".strip()),
]


def install_starter(force: bool = False) -> list[str]:
    """Write every starter prompt to disk. Returns the names created.

    force=False preserves any file the user has already customized;
    force=True overwrites."""
    _ensure_dir()
    created: list[str] = []
    for name, category, tags, body in STARTER:
        path = PROMPTS_DIR / f"{name}.md"
        if path.exists() and not force:
            continue
        save(name, body, category=category, tags=tags)
        created.append(name)
    return created
