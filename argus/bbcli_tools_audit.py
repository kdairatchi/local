"""~/claude-bug-bounty/tools inventory — function-tag groupings.

Separate from ~/tools audit because these entries have a different
character: mostly first-party scripts and helpers (not external OSS
CLIs), many already wired into bbcli as subcommands. Grouping is by
*function* — what the script does for the hunt — rather than by hunt
phase.

Tags (first substring/prefix match wins):

    target-setup    new_target.sh, scaffolding helpers
    platform-h1     h1_*, hackerone_api.py           — H1 platform-specific
    platform-bc     bugcrowd_*, bc_*                 — Bugcrowd platform
    platform-intig  intigriti_*                      — Intigriti platform
    programs-db     program*, programs_*             — program metadata
    scope-mgmt      scope_*, scope-prober            — scope ingestion/check
    target-picking  target_*, targets.yaml
    reports         report*, reports_*               — report mgmt
    intel           intel_*, intel-*                 — intel engine, refresh
    dedup           dedup_*, dupcheck_*
    bench           *_bench_*, wp-bench, gitlab-bench
    sandbox         sandbox_*                        — sandbox infra
    scanners        scanner*, *_scanner_*
    jsattack        js_*, docattack, jsattack
    arsenal         arsenal*, *_arsenal_*            — curated primitives
    fuzz            fuzz_*, ps_fuzzer, *_fuzzer_*
    wrappers        wrappers/, forgotten/            — CLI wrappers
    directory       (subdirectory, non-script)
    misc            everything else
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


BBCLI_TOOLS_ROOT = Path.home() / "claude-bug-bounty" / "tools"


# Ordered list of (tag, predicate). First predicate that returns True
# decides the tag. Predicates operate on the lowercased entry name only
# — no disk reads — so audit() stays fast even on large dirs.
_RULES: list[tuple[str, callable]] = [
    # Platform-specific (highest priority — the h1_ prefix is distinctive)
    ("platform-h1",
     lambda n: n.startswith("h1_") or n == "hackerone_api.py"
                or n == "h1_run.sh"),
    ("platform-bc",
     lambda n: n.startswith("bc_") or n.startswith("bugcrowd_")
                or n == "bugcrowd_api.py"),
    ("platform-intig",
     lambda n: n.startswith("intigriti_")),
    # Workflow entry points
    ("target-setup",
     lambda n: n == "new_target.sh" or n == "new_target.py"
                or n.startswith("setup_target")),
    ("programs-db",
     lambda n: n.startswith("program") or n == "programs_sync.sh"),
    ("scope-mgmt",
     lambda n: n.startswith("scope_") or n.startswith("scope-")),
    ("target-picking",
     lambda n: n.startswith("target_") or n == "targets.yaml"
                or n == "target_selector.py"),
    ("reports",
     lambda n: n.startswith("report_") or n.startswith("reports_")
                or n == "report_generator.py"),
    ("intel",
     lambda n: n.startswith("intel_") or n.startswith("intel-")),
    # Specific primitives
    ("dedup",
     lambda n: n.startswith("dedup") or n.startswith("dupcheck")),
    ("bench",
     lambda n: "_bench" in n or n.endswith("-bench") or n == "wp-bench"
                or n == "gitlab-bench"),
    ("sandbox",
     lambda n: n.startswith("sandbox_") or n == "sandbox_image"),
    ("scanners",
     lambda n: n.startswith("scanner") or "scanner" in n
                or n == "scanners"),
    ("jsattack",
     lambda n: n.startswith("js_") or n == "docattack" or n == "jsattack"
                or n == "jsattack.py" or n == "js-attack.py"),
    ("arsenal",
     lambda n: n.startswith("arsenal") or "_arsenal" in n or "-arsenal" in n),
    ("fuzz",
     lambda n: n.startswith("fuzz_") or n == "ps_fuzzer" or "_fuzzer" in n),
    ("wrappers",
     lambda n: n == "wrappers" or n == "forgotten"),
]


@dataclass
class BbcliTool:
    name: str
    tag: str              # function tag from _RULES or "misc"/"directory"
    is_dir: bool


@dataclass
class BbcliAudit:
    root: Path
    missing: bool = False
    tools: list[BbcliTool] = field(default_factory=list)

    @property
    def by_tag(self) -> dict[str, list[BbcliTool]]:
        out: dict[str, list[BbcliTool]] = {}
        for t in self.tools:
            out.setdefault(t.tag, []).append(t)
        return out

    @property
    def misc(self) -> list[BbcliTool]:
        return [t for t in self.tools if t.tag == "misc"]


def _classify(name: str, is_dir: bool) -> str:
    lower = name.lower()
    for tag, pred in _RULES:
        try:
            if pred(lower):
                return tag
        except Exception:
            continue
    # A subdirectory that didn't match a function tag gets a special
    # bucket — the user usually looks for scripts, not source dirs.
    if is_dir:
        return "directory"
    return "misc"


def audit() -> BbcliAudit:
    if not BBCLI_TOOLS_ROOT.exists() or not BBCLI_TOOLS_ROOT.is_dir():
        return BbcliAudit(root=BBCLI_TOOLS_ROOT, missing=True)
    a = BbcliAudit(root=BBCLI_TOOLS_ROOT)
    for entry in sorted(BBCLI_TOOLS_ROOT.iterdir(),
                         key=lambda p: p.name.lower()):
        name = entry.name
        if name.startswith("."):
            continue
        tag = _classify(name, entry.is_dir())
        a.tools.append(BbcliTool(name=name, tag=tag, is_dir=entry.is_dir()))
    return a
