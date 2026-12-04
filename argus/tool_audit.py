"""~/tools inventory → phase mapping.

Reports which local security tools map to which hunt phase, which are
meta (helpers / wordlists / frameworks), and which are unmapped (worth
reviewing by hand). The mapping is a static dictionary — each entry
lives here so the catalog stays visible rather than hidden in some
scanner wrapper.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


TOOLS_ROOT = Path.home() / "tools"


# Canonical tool → phase mapping. Phases that aren't in /phases:
#   meta         framework helpers, installers, dirs (bin/, venv/)
#   wordlist     reference wordlists
#   mobile       mobile recon (apk2url) — phase candidate if pattern grows
#   payload      standalone payload generators (malicious-pdf)
#   mapped       integrated via a dedicated argus wrapper (rscan,
#                ego-lite → ego_browser tool)
#   unknown      tool exists, purpose not documented in this catalog
_MAPPING: dict[str, str] = {
    # ---- subdomain / asset enumeration ----
    "Sublist3r": "subdomain-enum",
    "knock": "subdomain-enum",
    "FetchDna": "subdomain-enum",
    "massdns": "subdomain-enum",
    "discover": "subdomain-enum",
    "virtual-host-discovery": "subdomain-enum",
    "RustScan": "subdomain-enum",
    "crtndstry": "subdomain-enum",
    # ---- subdomain takeover ----
    "SubOver": "subdomain-takeover",
    "karma_v2": "subdomain-takeover",
    # ---- generic recon / crawl / dirbust ----
    "lazyrecon": "recon",
    "reconftw": "recon",
    "Reconner": "recon",
    "spyhunt": "recon",
    "magicRecon": "recon",
    "Sn1per": "recon",
    "spiderfoot": "recon",
    "gobuster": "recon",
    "dirsearch": "recon",
    "paramspider": "recon",
    "dork-eye": "recon",
    "dorks-eye": "recon",
    "GitDorker": "recon",
    "robotScraper": "recon",
    "urldedupe": "recon",
    "lazyhunter": "recon",
    "AutoSecHunter": "recon",
    "Gsec": "recon",
    "CMSeeK": "recon",
    "EyeWitness": "recon",
    "ssl-checker": "recon",
    # ---- JS mining (passive, recon) vs js-attack (active exploit) ----
    "JSFinder": "js-mining",
    "JSFScan.sh": "js-mining",
    "JSNinja": "js-attack",       # SOURCE→SINK tracing beyond pure mining
    "JSParser": "js-mining",
    "LinkFinder": "js-mining",
    "WayBackupFinder": "js-mining",
    # ---- secret mining (separate from JS specifically) ----
    "secretfinder": "secret-mining",
    "Y-Leak-Scanner.go": "secret-mining",
    "Gemini-API-Key-Exposure-Scanner": "secret-mining",
    # ---- param discovery / HTTP fuzz ----
    "Arjun": "http-fuzz",
    "Bolt": "http-fuzz",
    "x8": "http-fuzz",
    # ---- vuln-class-specific ----
    "XSStrike": "xss",
    "XSS-LOADER": "xss",
    "xsser": "xss",
    "xssorRecon": "xss",
    "Lazyxss": "xss",
    "BlackWidow": "xss",
    "SSRFPwned": "ssrf",
    "SSRF-Scanner": "ssrf",
    "commix": "rce",
    "loxs": "rce",
    "SQLMap": "sqli",
    "sqlmap-dev": "sqli",
    "Corsy": "cors-misconfig",
    "wpscan": "cve-match",
    # ---- cloud buckets ----
    "S3BucketMisconf": "cloud-bucket",
    "lazys3": "cloud-bucket",
    "teh_s3_bucketeers": "cloud-bucket",
    "redamon": "cloud-bucket",
    # ---- CVE / nuclei ----
    "nuclei-templates": "cve-match",
    "templates": "cve-match",
    "NucleiAiFuzzer": "cve-match",
    "exp0s3d": "cve-match",
    "w3af": "cve-match",
    # ---- code audit ----
    "codeql": "code-audit",
    "ghidra": "source-audit",
    "ghidra_11.3.1_PUBLIC": "source-audit",
    "jadx-headless-mcp-0.7.1-all.jar": "source-audit",
    # ---- integrated via a dedicated argus wrapper ----
    "rscan": "mapped",
    "ego-lite": "mapped",
    "ego-lite-linux": "mapped",
    # ---- meta / helpers / dirs ----
    "hackingtool": "meta",
    "Interlace": "meta",
    "install.sh": "meta",
    "load-tools.sh": "meta",
    "bin": "meta",
    "venv": "meta",
    "results": "meta",
    "bashauto": "meta",
    "custom": "wordlist",
    "SecLists": "wordlist",
    # ---- other categories ----
    "apk2url": "mobile-app",       # catalogued under the mobile-app phase
    "malicious-pdf": "payload-gen",
    # ---- unknown-purpose (document if used) ----
    "basilisk": "unknown",
    "INtrack": "unknown",
    "UFX": "unknown",
    "RiftHound": "unknown",
    "FetchDna": "subdomain-enum",
}


@dataclass
class ToolEntry:
    name: str
    phase: str              # one of the catalog phases OR a meta bucket
    exists: bool


@dataclass
class ToolAudit:
    root: Path
    missing: bool = False
    tools: list[ToolEntry] = field(default_factory=list)

    @property
    def by_phase(self) -> dict[str, list[ToolEntry]]:
        out: dict[str, list[ToolEntry]] = {}
        for t in self.tools:
            out.setdefault(t.phase, []).append(t)
        return out

    @property
    def unmapped(self) -> list[ToolEntry]:
        """Tools that are on disk but have no entry in _MAPPING."""
        return [t for t in self.tools if t.phase == "unmapped"]


def _is_hidden(name: str) -> bool:
    return name.startswith(".")


def audit() -> ToolAudit:
    """Scan ~/tools, classify every entry against _MAPPING."""
    if not TOOLS_ROOT.exists() or not TOOLS_ROOT.is_dir():
        return ToolAudit(root=TOOLS_ROOT, missing=True)
    a = ToolAudit(root=TOOLS_ROOT)
    for entry in sorted(TOOLS_ROOT.iterdir(), key=lambda p: p.name.lower()):
        name = entry.name
        if _is_hidden(name):
            continue
        phase = _MAPPING.get(name, "unmapped")
        a.tools.append(ToolEntry(name=name, phase=phase, exists=True))
    return a
