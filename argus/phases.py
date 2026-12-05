"""Hunt phase catalog — the canonical, categorized set of phases that
`bbcli brain hunt --phase <name>`, autopilot, the smart router, and the
retro tracker all speak.

Not a config file: this is the authoritative reference for the hunt
model. New phases get added here first, then wired into smart.py /
autopilot.py as appropriate.

Four categories, matching the user's catalogued hunt order:
  recon       first-pass surface mapping (no probing)
  audit       source + static analysis (no probing)
  exploit     active probing by vuln class
  finalize    chain / retest / dedupe / report

Impact-floor-aware: each phase declares whether it CAN produce a
submittable finding (`produces_findings`), so autopilot can gate
non-producing phases differently from probing ones.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Phase:
    name: str
    category: str                      # recon | audit | exploit | finalize
    summary: str                       # one-line description
    produces_findings: bool            # can this phase land a Finding row?
    needs_auth: bool = False           # requires a logged-in session
    related_commands: tuple[str, ...] = field(default_factory=tuple)
    # Example: ("xss", "rce") — the retro try_next classes this phase
    # specifically resolves. Empty for non-probing phases.
    vuln_classes: tuple[str, ...] = field(default_factory=tuple)


# Authoritative catalog. Add new phases here; smart.py + autopilot.py
# are callers, not authorities.
PHASES: tuple[Phase, ...] = (
    # ------------------------------ recon ------------------------------
    Phase(
        name="scope-diff",
        category="recon",
        summary="Diff live scope against last snapshot — surface new "
                "/ dropped assets before anything else.",
        produces_findings=False,
        related_commands=("/scope snapshot", "/scope diff", "/csv"),
    ),
    Phase(
        name="recon",
        category="recon",
        summary="URL + subdomain surface mapping — url_harvest, katana, "
                "waybackurls, httpx, gf-* classifier.",
        produces_findings=False,
        related_commands=("/recon", "/recon snapshot", "/recon diff"),
    ),
    Phase(
        name="js-mining",
        category="recon",
        summary="Mine JS bundles for secrets, hidden endpoints, "
                "postMessage sinks, sourcemaps, proto-pollution gadgets.",
        produces_findings=True,
        related_commands=("/recon", "/prompts use js-mining"),
    ),
    Phase(
        name="subdomain-enum",
        category="recon",
        summary="Chaos / subfinder / assetfinder / dnsx / Sublist3r / "
                "massdns — resolve, then feed into recon.",
        produces_findings=False,
    ),
    Phase(
        name="secret-mining",
        category="recon",
        summary="Dedicated secret hunters — secretfinder, "
                "Y-Leak-Scanner, Gemini-API-Key-Exposure-Scanner. "
                "Complements js-mining; works on JS bundles AND other "
                "sources (CI configs, archives).",
        produces_findings=True,
    ),

    # ------------------------------ audit ------------------------------
    Phase(
        name="code-audit",
        category="audit",
        summary="Source-level static analysis — semgrep, flaw, custom "
                "greps for sinks on sources.",
        produces_findings=True,
    ),
    Phase(
        name="source-audit",
        category="audit",
        summary="Full-repo read for architecture understanding before "
                "hypothesis-driven testing.",
        produces_findings=False,
    ),

    # ----------------------------- exploit -----------------------------
    Phase(
        name="http-fuzz",
        category="exploit",
        summary="Parameter + path fuzzing with ffuf / custom wordlists — "
                "the default when no retro signal points elsewhere.",
        produces_findings=True,
    ),
    Phase(
        name="xss",
        category="exploit",
        summary="XSS hunt — reflected, stored, DOM. Driven by gf-xss "
                "classifier + cgi-reflections.",
        produces_findings=True,
        vuln_classes=("xss",),
    ),
    Phase(
        name="rce",
        category="exploit",
        summary="RCE hunt — command injection, SSTI, deserialization, "
                "expression-lang, file-upload-to-RCE.",
        produces_findings=True,
        vuln_classes=("rce", "ssti", "cmd-inj", "deserialization"),
    ),
    Phase(
        name="ssrf",
        category="exploit",
        summary="SSRF hunt — webhook, image-proxy, URL-fetch, cloud "
                "metadata (169.254.169.254).",
        produces_findings=True,
        vuln_classes=("ssrf",),
    ),
    Phase(
        name="sqli",
        category="exploit",
        summary="SQL injection — tested by hand first, sqlmap only after "
                "a reflection is confirmed.",
        produces_findings=True,
        vuln_classes=("sqli",),
    ),
    Phase(
        name="idor",
        category="exploit",
        summary="IDOR / BOLA / BFLA — object-id + function-id auth "
                "boundary tests. User rule: LAST resort (second-account "
                "blocker).",
        produces_findings=True,
        vuln_classes=("idor", "bola", "bfla"),
        needs_auth=True,
    ),
    Phase(
        name="auth-bypass",
        category="exploit",
        summary="Missing auth on privileged endpoints — the unauth path "
                "the user prefers to IDOR.",
        produces_findings=True,
        vuln_classes=("auth-bypass", "misconfiguration"),
    ),
    Phase(
        name="lfi",
        category="exploit",
        summary="LFI / path traversal — classifier-driven from gf-lfi.",
        produces_findings=True,
        vuln_classes=("lfi", "path-traversal"),
    ),
    Phase(
        name="cve-match",
        category="exploit",
        summary="Nuclei + vulnx + searchsploit — verify PoC before "
                "trusting severity.",
        produces_findings=True,
        related_commands=("/intel",),
    ),
    Phase(
        name="subdomain-takeover",
        category="exploit",
        summary="Dangling CNAME → external-service takeover. SubOver, "
                "karma_v2, nuclei takeover templates. Often missed, "
                "high-signal when found.",
        produces_findings=True,
        vuln_classes=("subdomain-takeover",),
    ),
    Phase(
        name="cors-misconfig",
        category="exploit",
        summary="CORS misconfiguration with credentials — Corsy + custom "
                "probes. User rule: only submit when proven chainable to "
                "a sensitive endpoint; standalone null-origin is info.",
        produces_findings=True,
        vuln_classes=("cors",),
    ),
    Phase(
        name="cloud-bucket",
        category="exploit",
        summary="S3 / GCS / Azure bucket enumeration + misconfig — "
                "S3BucketMisconf, lazys3, teh_s3_bucketeers, redamon. "
                "List/ReadACL bugs are the fast wins.",
        produces_findings=True,
        vuln_classes=("cloud-bucket-exposure",),
    ),
    Phase(
        name="mobile-app",
        category="exploit",
        summary="Mobile client audit — `jsattack mobile -f apks.txt` "
                "pulls + scans Android APKs (extracts JS, endpoints, "
                "secrets, manifest issues). jadx-headless for deeper "
                "decompile, Frida/objection for runtime. Target "
                "hardcoded secrets, insecure WebView, SSL pinning "
                "bypass, deep-link handlers, exported activities. "
                "Pairs with /js-attack when the app embeds a webview.",
        produces_findings=True,
        vuln_classes=("mobile-webview", "mobile-ipc",
                       "insecure-storage", "ssl-pinning"),
    ),
    Phase(
        name="js-attack",
        category="exploit",
        summary="JS bundle SOURCE→SINK tracing. Primary tool: "
                "`jsattack` (kdairatchi, Go) — single pipeline for "
                "recon → analyze → sourcemaps → libs (retire.js CVE) "
                "→ wayback → chain. Sub-commands used in order: "
                "`jsattack recon`, `jsattack secrets`, `jsattack sinks`, "
                "`jsattack postmsg`, `jsattack probe` (active CORS/"
                "JSONP/postMessage/prototype-pollution), "
                "`jsattack chain report.json`, `jsattack validate`. "
                "Hunts prototype pollution, postMessage abuse, DOM XSS, "
                "hidden routes, hardcoded tokens.",
        produces_findings=True,
        vuln_classes=("dom-xss", "prototype-pollution",
                       "postmessage-abuse", "client-side-logic"),
    ),
    Phase(
        name="doc-attack",
        category="exploit",
        summary="API spec discovery pipeline — /doc-attack skill. "
                "Finds Swagger/OpenAPI/GraphQL/Postman endpoints, "
                "OSS version matches, internal specs leaked to "
                "public. Produces the endpoint inventory for "
                "subsequent IDOR/BOLA/auth-bypass work.",
        produces_findings=True,
        vuln_classes=("api-doc-leak", "graphql-introspection",
                       "mass-assignment"),
    ),
    Phase(
        name="payload-gen",
        category="exploit",
        summary="Standalone payload generators — malicious-pdf, "
                "XSS-LOADER, ysoserial (deserialization gadgets), "
                "SQLi payload loaders. Use when the vuln class is "
                "proven and the remaining work is a working PoC.",
        produces_findings=False,
        vuln_classes=("deserialization", "stored-xss",
                       "file-upload-rce"),
    ),

    # ---------------------------- finalize -----------------------------
    Phase(
        name="chain-build",
        category="finalize",
        summary="Given a proven primitive, systematically test chain "
                "hops — each independently validated.",
        produces_findings=True,
        related_commands=("/chain",),
    ),
    Phase(
        name="retest",
        category="finalize",
        summary="Replay a captured request against the live target — "
                "verdicts: fixed / still-live / changed.",
        produces_findings=False,
        related_commands=("/retest", "/replay"),
    ),
    Phase(
        name="dedupe-check",
        category="finalize",
        summary="Cross-reference a lead against the reports DB before "
                "writing a report.",
        produces_findings=False,
        related_commands=("/dedup", "/recon --dupcheck"),
    ),
    Phase(
        name="report-draft",
        category="finalize",
        summary="Impact-first report. Only after 7-Question Gate + 4 "
                "validation gates. No 'could potentially'.",
        produces_findings=False,
        related_commands=("/report", "/auto report"),
    ),
    # ------------------------------ binary -------------------------------
    # Binary phases dispatch to kdairatchi's own rea-studio,
    # hunt_binary.py, and gw2-arsenal. They produce findings against
    # shipped executables (.exe / .app / ELF / APK / firmware).
    Phase(
        name="binary-ingest",
        category="audit",
        summary="rea-studio ingest — fingerprint a shipped binary, "
                "store it content-addressed. MANUAL: no sift runner "
                "(rea-studio takes a positional path per invocation; "
                "outputs a sha256 artifact id you then pass to analyze).",
        produces_findings=False,
        related_commands=("rea-studio ingest <path>",),
    ),
    Phase(
        name="binary-analyze",
        category="audit",
        summary="rea-studio analyze — static analysis against an "
                "ingested artifact (sha256). MANUAL: no sift runner "
                "(needs the sha256 from binary-ingest, which is "
                "operator state, not something sift tracks).",
        produces_findings=True,
        vuln_classes=("rce", "lpe", "memory-corruption"),
        related_commands=("rea-studio analyze <sha256>",),
    ),
    Phase(
        name="binary-fuzz",
        category="exploit",
        summary="rea-studio fuzz / hunt_binary.py — run fuzzers against "
                "ingested artifacts, triage crashes into clusters.",
        produces_findings=True,
        vuln_classes=("rce", "memory-corruption", "dos"),
        related_commands=("rea-studio fuzz", "hunt_binary.py"),
    ),
    Phase(
        name="binary-full",
        category="exploit",
        summary="rea-studio full-audit — ingest → bench → intel → "
                "fuzz harness → report, all for one target.",
        produces_findings=True,
        vuln_classes=("rce", "lpe", "memory-corruption"),
        related_commands=("rea-studio full-audit",),
    ),
    Phase(
        name="game-arsenal",
        category="exploit",
        summary="gw2-arsenal — kdairatchi's game-client offensive "
                "arsenal (binary-side). For game-target scopes where "
                "the owned-copy research track applies.",
        produces_findings=True,
        vuln_classes=("rce", "cheat", "memory-corruption"),
        related_commands=("gw2-arsenal",),
    ),
)

# Category display order — matches the natural hunt flow.
CATEGORY_ORDER = ("recon", "audit", "exploit", "finalize")

CATEGORY_DESCRIPTIONS = {
    "recon":    "First-pass surface mapping. No probing — just inventory.",
    "audit":    "Source + static analysis. No probing — reads only.",
    "exploit":  "Active probing by vuln class. Most phases here can produce findings.",
    "finalize": "Chain, retest, dedupe, report — turns a primitive into a submission.",
}


def by_category() -> dict[str, list[Phase]]:
    out: dict[str, list[Phase]] = {c: [] for c in CATEGORY_ORDER}
    for p in PHASES:
        out.setdefault(p.category, []).append(p)
    return out


def get(name: str) -> Phase | None:
    for p in PHASES:
        if p.name == name:
            return p
    return None


def names() -> list[str]:
    return [p.name for p in PHASES]
