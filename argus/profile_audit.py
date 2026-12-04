"""Profile coverage audit — what each profile does NOT yet reference.

For each profile, a hand-curated "expected touch-points" list of tools
and skills it should naturally reach for. The audit() function scans
the profile's role + focus text for each reference, and reports which
expected touch-points aren't mentioned yet. The point is honest
visibility: a profile whose system prompt doesn't cite the specific
primitives available to it drifts into generic "use appropriate
tools" output.

Not a runtime gate — purely informational. Operators extend
EXPECTED_REFERENCES here when new primitives land.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from argus.profiles import PROFILES


# Per-profile expected references. Each entry is a (short_name,
# search_substring, category) tuple. search_substring is matched
# case-insensitively against the concatenated role+focus of the profile.
EXPECTED_REFERENCES: dict[str, list[tuple[str, str, str]]] = {
    "coding": [
        ("ruff / linters",        "lint",             "quality"),
        ("tests",                 "test",             "quality"),
        ("commit hygiene",        "commit",           "workflow"),
        ("semgrep",               "semgrep",          "quality"),
    ],
    "pentest": [
        ("/recon pivot",          "/recon pivot",     "sift"),
        ("/recon --dupcheck",     "--dupcheck",       "sift"),
        ("/rce classify",         "/rce classify",    "sift"),
        ("/oob (interactsh)",     "/oob",             "sift"),
        ("/chain plan",           "/chain plan",      "sift"),
        ("ego-browser",           "ego-browser",      "tool"),
        ("Caido alias testing",   "caido",            "tool"),
        ("herdr multi-pane",      "herdr",            "tool"),
        ("reports_db",            "reports_db",       "tool"),
    ],
    "recon": [
        ("subdomain enum tools",  "subfinder",        "tool"),
        ("httpx",                 "httpx",            "tool"),
        ("katana",                "katana",           "tool"),
        ("/js-attack",            "/js-attack",       "skill"),
        ("/doc-attack",           "/doc-attack",      "skill"),
        ("/recon pivot",          "/recon",           "sift"),
        ("gf-* patterns",         "gf-",              "classifier"),
        ("/recon --dupcheck",     "--dupcheck",       "sift"),
        ("reports_db",            "reports_db",       "tool"),
        ("nuclei informational",  "nuclei",           "tool"),
    ],
    "research": [
        ("SearXNG local",         "searxng",          "infra"),
        ("searxng_lookup.py",     "searxng_lookup",   "tool"),
        ("gap_researcher.py",     "gap_researcher",   "tool"),
        ("cve_deep_explain.py",   "cve_deep_explain", "tool"),
        ("local-deep-research",   "local-deep-research", "github"),
        ("/doc-attack",           "/doc-attack",      "skill"),
        ("/js-attack",            "/js-attack",       "skill"),
        ("patch-diff",            "patch",            "method"),
        ("CVE citation",          "cve",              "method"),
        ("variant hunting",       "variant",          "method"),
        ("minimal reproducible",  "reproducible",     "method"),
    ],
    "audit": [
        ("semgrep",               "semgrep",          "tool"),
        ("codeql",                "codeql",           "tool"),
        ("ghidra",                "ghidra",           "tool"),
        ("jadx (Android)",        "jadx",             "tool"),
        ("REA skill (reverse)",   "rea",              "skill"),
        ("Raptor templates",      "raptor",           "tool"),
        ("sink-on-source tracing", "sink",            "method"),
        ("file:line citation",    "file:line",        "method"),
        ("data-flow proof",       "data-flow",        "method"),
    ],
}


@dataclass
class RefCheck:
    name: str
    search: str
    category: str
    present: bool


@dataclass
class ProfileAudit:
    name: str
    role_focus: str
    refs: list[RefCheck] = field(default_factory=list)

    @property
    def missing(self) -> list[RefCheck]:
        return [r for r in self.refs if not r.present]

    @property
    def present(self) -> list[RefCheck]:
        return [r for r in self.refs if r.present]

    @property
    def coverage(self) -> float:
        if not self.refs:
            return 1.0
        return len(self.present) / len(self.refs)


def audit_one(name: str) -> ProfileAudit:
    p = PROFILES[name]
    haystack = (p.role + "\n" + p.focus).lower()
    expected = EXPECTED_REFERENCES.get(name, [])
    refs = [RefCheck(n, s, cat, s.lower() in haystack)
             for (n, s, cat) in expected]
    return ProfileAudit(name=name, role_focus=haystack, refs=refs)


def audit_all() -> list[ProfileAudit]:
    return [audit_one(n) for n in PROFILES]
