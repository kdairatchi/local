"""Target fingerprinting + campaign suggestions.

Reads recon_chain.sh output (tech.json, headers.txt, live-hosts.txt)
and maps detected tech to the hunt phases that matter for it.

The point: phase selection shouldn't be a guess. If recon surfaced
GraphQL, the next phases are doc-attack + mass-assignment, not a
blanket xss/sqli sweep. If it surfaced Jenkins/Grafana/Actuator,
the campaign is infra-exposure (the Snapchat $10-25k pattern), not
IDOR. Codify this mapping so /run --phases picks itself.

Shape: a small, inspectable table of (signal regex) → (phase list,
one-liner suggestion, severity floor). A new tech match just adds a
row.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


TARGETS_ROOT = Path.home() / "claude-bug-bounty" / "targets"


@dataclass(frozen=True)
class TechSignal:
    """One detected piece of tech on this target."""
    name: str
    source: str          # tech.json | headers.txt | favicon
    evidence: str        # the string that matched


@dataclass(frozen=True)
class CampaignSuggestion:
    """A phase bundle for a detected tech class."""
    trigger: str              # friendly name of the match
    phases: tuple[str, ...]   # ordered phase list for /run --phases
    rationale: str            # why these phases, in one line
    severity_floor: str       # min severity the class typically pays


@dataclass
class FingerprintResult:
    handle: str
    signals: list[TechSignal] = field(default_factory=list)
    suggestions: list[CampaignSuggestion] = field(default_factory=list)
    sources_present: dict[str, bool] = field(default_factory=dict)
    surfaces: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        # Empty means "nothing to act on from recon". Surface
        # defaults to ("web",) when no SCOPE.md is present, so a
        # bare surface list doesn't count as content.
        return not self.signals and not self.suggestions


# -- tech → campaign table ---------------------------------------------
#
# Each row: (regex over the combined evidence blob, trigger name,
#            phase list, one-line rationale, severity floor).
# First-match-wins order: more specific signals come first.
_CAMPAIGNS: tuple[tuple[re.Pattern[str], CampaignSuggestion], ...] = (
    (re.compile(r"\b(graphql|apollo|hasura)\b", re.I),
     CampaignSuggestion(
         trigger="GraphQL API",
         phases=("doc-attack", "js-attack", "idor"),
         rationale="GraphQL exposes introspection, mass-assignment, and "
                    "BOLA/BFLA on resolvers more often than REST.",
         severity_floor="high")),
    (re.compile(r"\b(jenkins|grafana|kibana|elasticsearch|rabbitmq|"
                 r"actuator|/metrics|prometheus)\b", re.I),
     CampaignSuggestion(
         trigger="Exposed internal infra",
         phases=("cve-match", "auth-bypass"),
         rationale="Jenkins/Grafana/K8s/Actuator exposed to internet — "
                    "the Snapchat $10-25k pattern. CVE-match first, then "
                    "unauth paths.",
         severity_floor="high")),
    (re.compile(r"\b(wordpress|wp-content|wp-includes|wp-json)\b", re.I),
     CampaignSuggestion(
         trigger="WordPress",
         phases=("cve-match", "xss", "subdomain-takeover"),
         rationale="Plugin CVEs dominate WP payouts. Run wpscan + nuclei "
                    "wp-* templates before anything else.",
         severity_floor="medium")),
    (re.compile(r"\b(laravel|symfony|composer|codeigniter)\b", re.I),
     CampaignSuggestion(
         trigger="PHP framework",
         phases=("rce", "lfi", "sqli"),
         rationale="Laravel debug-mode + telescope → RCE, Symfony "
                    "_fragment → LFI/SSRF.",
         severity_floor="high")),
    (re.compile(r"\b(nodejs|express|next\.?js|nuxt|react|svelte)\b", re.I),
     CampaignSuggestion(
         trigger="Node/JS framework",
         phases=("js-attack", "ssrf", "doc-attack"),
         rationale="Prototype pollution, SSRF via url-fetch libs, and "
                    "Next.js API routes with weak auth are high-signal.",
         severity_floor="medium")),
    (re.compile(r"\b(vercel|netlify|cloudflare-pages)\b", re.I),
     CampaignSuggestion(
         trigger="Edge/serverless platform",
         phases=("js-attack", "cors-misconfig", "subdomain-takeover"),
         rationale="Edge functions mishandle headers + CORS; dangling "
                    "CNAMEs from preview envs are a known takeover vector.",
         severity_floor="medium")),
    (re.compile(r"\b(aws|amazonaws|s3|cloudfront)\b", re.I),
     CampaignSuggestion(
         trigger="AWS surface",
         phases=("cloud-bucket", "ssrf", "subdomain-takeover"),
         rationale="S3 misconfig + SSRF-to-169.254.169.254 + dangling "
                    "CloudFront are the three AWS wins.",
         severity_floor="high")),
    (re.compile(r"\b(azure|azurewebsites|azureedge)\b", re.I),
     CampaignSuggestion(
         trigger="Azure surface",
         phases=("cloud-bucket", "ssrf", "subdomain-takeover"),
         rationale="Azure Blob misconfigs + SSRF-to-IMDS + dangling "
                    "*.azurewebsites CNAMEs.",
         severity_floor="high")),
    (re.compile(r"\b(oauth|openid|keycloak|auth0|okta|cognito)\b", re.I),
     CampaignSuggestion(
         trigger="Auth / OAuth infra",
         phases=("auth-bypass", "doc-attack"),
         rationale="OAuth misconfigs — redirect_uri, state, PKCE — pay "
                    "high. Audit the flow before probing anything else.",
         severity_floor="high")),
    (re.compile(r"\b(swagger|openapi|redoc|postman)\b", re.I),
     CampaignSuggestion(
         trigger="API spec exposed",
         phases=("doc-attack", "idor", "auth-bypass"),
         rationale="A public Swagger/OpenAPI endpoint is the inventory "
                    "for IDOR/BOLA/BFLA work.",
         severity_floor="medium")),
    (re.compile(r"\b(android|play\.google|apk)\b", re.I),
     CampaignSuggestion(
         trigger="Android app surface",
         phases=("mobile-app", "js-attack"),
         rationale="jsattack mobile extracts JS + endpoints + secrets "
                    "from APKs; follow with js-attack on embedded webviews.",
         severity_floor="medium")),
    (re.compile(r"\b(cloudflare|akamai|fastly|incapsula|sucuri)\b", re.I),
     CampaignSuggestion(
         trigger="CDN/WAF present",
         phases=("subdomain-enum", "subdomain-takeover"),
         rationale="Origin-IP discovery + dangling CNAMEs behind the "
                    "CDN usually bypass the WAF entirely.",
         severity_floor="high")),
)


def detect_surfaces(handle: str) -> tuple[str, ...]:
    """Detect which surfaces this target exposes, from SCOPE.md.

    Returns a tuple of surface names: web, source, binary, mobile.
    Order matches catalog order; always includes "web" if any HTTP
    asset is present so the default web pipeline still fires for
    mixed scopes.
    """
    from argus.surfaces import Surface
    tdir = TARGETS_ROOT / handle
    scope_md = tdir / "SCOPE.md"
    if not scope_md.is_file():
        return (Surface.WEB.value,)
    text = scope_md.read_text()
    found: list[str] = []
    # Web: any http(s) URL, *. wildcard, or `com|net|org|io` TLD
    # in an in-scope block.
    if re.search(r"https?://|\*\.|\.com\b|\.net\b|\.org\b|\.io\b",
                   text):
        found.append(Surface.WEB.value)
    # Source: github.com / gitlab.com / SOURCE_CODE heading
    if re.search(r"(github\.com|gitlab\.com|bitbucket\.org|SOURCE_CODE)",
                   text, re.I):
        found.append(Surface.SOURCE.value)
    # Binary: desktop / exe / dmg / app / installer / firmware /
    # BINARY type. The .app pattern needs to guard against mobile
    # reverse-DNS package names (com.example.app) — require start-of-
    # path or whitespace before, not another dot.
    if re.search(r"((?:^|[\s/])[\w\-]+\.(exe|dmg|pkg|msi|app|deb|rpm|appimage)\b|"
                   r"desktop\s+(app|client|installer)|firmware|ota|"
                   r"EXECUTABLE|BINARY)", text, re.I | re.MULTILINE):
        found.append(Surface.BINARY.value)
    # Mobile: Play / App Store / APK / android/ios identifiers.
    if re.search(r"(\.apk\b|\.ipa\b|GOOGLE_PLAY|APPLE_STORE|OTHER_APK|"
                   r"android\.|play\.google|apps\.apple\.com)",
                   text, re.I):
        found.append(Surface.MOBILE.value)
    if not found:
        return (Surface.WEB.value,)
    return tuple(found)


def _collect_evidence(handle: str) -> tuple[str, list[TechSignal],
                                              dict[str, bool]]:
    """Read recon outputs and build a single evidence blob + signal
    list. Returns ("" if nothing present, empty signals, source map)."""
    tdir = TARGETS_ROOT / handle
    recon = tdir / "recon"
    blob_parts: list[str] = []
    signals: list[TechSignal] = []
    presence = {
        "tech.json": False,
        "headers.txt": False,
        "live-hosts.txt": False,
        "tech.txt": False,
    }

    tech_json = recon / "tech.json"
    if tech_json.is_file():
        presence["tech.json"] = True
        try:
            data = json.loads(tech_json.read_text())
            if isinstance(data, list):
                for row in data:
                    techs = row.get("tech") or row.get("technologies") or []
                    for t in techs:
                        name = str(t)
                        blob_parts.append(name)
                        signals.append(TechSignal(
                            name=name, source="tech.json",
                            evidence=row.get("url", "") or
                                        row.get("host", ""),
                        ))
        except (OSError, json.JSONDecodeError):
            pass

    for fname in ("tech.txt", "headers.txt"):
        f = recon / fname
        if f.is_file():
            presence[fname] = True
            try:
                text = f.read_text(errors="replace")
                blob_parts.append(text)
            except OSError:
                pass

    live = recon / "live-hosts.txt"
    if live.is_file():
        presence["live-hosts.txt"] = True
        try:
            blob_parts.append(live.read_text(errors="replace"))
        except OSError:
            pass

    return "\n".join(blob_parts), signals, presence


def fingerprint(handle: str) -> FingerprintResult:
    """Produce a FingerprintResult for `handle` based on whatever
    recon_chain.sh has already written. Purely a reader — never
    makes network requests. Exec runners are what fire tools."""
    blob, raw_signals, presence = _collect_evidence(handle)
    surfaces = detect_surfaces(handle)
    r = FingerprintResult(handle=handle, sources_present=presence,
                            surfaces=surfaces)

    # Surface-driven campaign suggestions — fire BEFORE tech-based
    # ones so a source-only / binary-only scope still gets a plan
    # even when recon_chain.sh hasn't run.
    if "source" in surfaces:
        r.suggestions.append(CampaignSuggestion(
            trigger="Source available",
            phases=("source-audit", "code-audit", "secret-mining"),
            rationale="Scope lists GitHub/GitLab or SOURCE_CODE — grep "
                       "the anti-pattern before probing, read auth, hunt "
                       "secrets.",
            severity_floor="medium"))
    if "binary" in surfaces:
        r.suggestions.append(CampaignSuggestion(
            trigger="Binary artifact",
            phases=("binary-ingest", "binary-analyze", "binary-fuzz"),
            rationale="Shipped executable in scope — rea-studio ingests, "
                       "analyzes mitigations, fuzzes for crashes before "
                       "any web surface is touched.",
            severity_floor="high"))

    if not blob:
        return r

    r.signals = list(raw_signals)
    seen: set[str] = set()
    for pat, sug in _CAMPAIGNS:
        if pat.search(blob) and sug.trigger not in seen:
            r.suggestions.append(sug)
            seen.add(sug.trigger)

    # Even without tech.json, surface common signals from raw headers
    # that didn't come through the structured reader.
    if not raw_signals:
        for m in re.finditer(
            r"(?i)server:\s*([^\r\n]+)|x-powered-by:\s*([^\r\n]+)",
            blob,
        ):
            server = (m.group(1) or m.group(2) or "").strip()
            if server and server not in seen:
                r.signals.append(TechSignal(
                    name=server, source="headers.txt",
                    evidence="header match",
                ))
                seen.add(server)
    return r
