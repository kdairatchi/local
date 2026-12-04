"""Attack-surface taxonomy for sift phases.

A target isn't just "a website". It can be a web app, a source
repository, a shipped binary, a mobile app, or a game — sometimes
several at once. Sift's phases now carry a `surface` tag so
/fingerprint can pick the right campaign for whatever the scope
actually exposes.

Surfaces:
  web      — HTTP(S) endpoints, DOM, JS bundles                → nuclei, rscan, ffuf, …
  source   — git repo URL or SOURCE_CODE scope asset           → semgrep, source_bounty_picker
  binary   — desktop client, agent, installer, firmware, game  → rea-studio, hunt_binary, gw2-arsenal
  mobile   — APK / IPA / Play / App-Store identifier           → jsattack mobile, apks.txt

A phase may belong to multiple surfaces — `js-mining` is useful on
both web and mobile scopes. The mapping is authoritative: callers
look up phases FROM surfaces here, not the other way around.
"""

from __future__ import annotations

from enum import Enum


class Surface(str, Enum):
    WEB = "web"
    SOURCE = "source"
    BINARY = "binary"
    MOBILE = "mobile"


# Phase → surfaces mapping. Any phase not listed defaults to WEB
# (kept lightweight — the catalog already has ~27 web phases).
PHASE_SURFACES: dict[str, tuple[Surface, ...]] = {
    # recon
    "scope-diff":          (Surface.WEB, Surface.SOURCE,
                              Surface.BINARY, Surface.MOBILE),
    "recon":               (Surface.WEB,),
    "js-mining":           (Surface.WEB, Surface.MOBILE),
    "subdomain-enum":      (Surface.WEB,),
    "secret-mining":       (Surface.SOURCE, Surface.WEB),

    # audit
    "code-audit":          (Surface.SOURCE,),
    "source-audit":        (Surface.SOURCE,),

    # exploit (web)
    "http-fuzz":           (Surface.WEB,),
    "xss":                 (Surface.WEB,),
    "rce":                 (Surface.WEB,),
    "ssrf":                (Surface.WEB,),
    "sqli":                (Surface.WEB,),
    "idor":                (Surface.WEB,),
    "auth-bypass":         (Surface.WEB,),
    "lfi":                 (Surface.WEB,),
    "cve-match":           (Surface.WEB,),
    "subdomain-takeover":  (Surface.WEB,),
    "cors-misconfig":      (Surface.WEB,),
    "cloud-bucket":        (Surface.WEB,),

    # mobile
    "mobile-app":          (Surface.MOBILE,),
    "js-attack":           (Surface.WEB,),
    "doc-attack":          (Surface.WEB,),
    "payload-gen":         (Surface.WEB,),

    # binary (NEW)
    "binary-ingest":       (Surface.BINARY,),
    "binary-analyze":      (Surface.BINARY,),
    "binary-fuzz":         (Surface.BINARY,),
    "binary-full":         (Surface.BINARY,),
    "game-arsenal":        (Surface.BINARY,),

    # finalize (surface-agnostic)
    "chain-build":         (Surface.WEB, Surface.SOURCE,
                              Surface.BINARY, Surface.MOBILE),
    "retest":              (Surface.WEB, Surface.SOURCE,
                              Surface.BINARY, Surface.MOBILE),
}


def surfaces_for(phase: str) -> tuple[Surface, ...]:
    """Return the surfaces a phase applies to (default: web)."""
    return PHASE_SURFACES.get(phase, (Surface.WEB,))


def phases_for(surface: Surface) -> tuple[str, ...]:
    """Return phases that apply to this surface, in catalog order."""
    out = [p for p, surfs in PHASE_SURFACES.items() if surface in surfs]
    return tuple(out)
