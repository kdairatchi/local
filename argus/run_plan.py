"""Pure plan generator for /run.

Lives outside __main__.py so it can be unit-tested without a Rich
console or subprocess. The honest-audit gap "no tests for /run" is
closed by extracting the plan assembly into pure functions here —
tests exercise build_plan() directly, assert argv shapes, never
need to touch the shell.

Vocabulary:
  - PlanStep: one line of the pipeline, with runner kind, display
    label, and the argv to execute.
  - RunnerKind: internal (sift /command), script (shell runner with
    sentinel+path+args), external (named binary with real path), or
    bbcli (brain hunt fallback when cli mode has no dedicated
    runner for a phase).

The display loop in __main__ consumes PlanStep.argv the same way
regardless of kind — a sentinel string at argv[0] disambiguates
script/external from a raw binary path.
"""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path


HUNT_JOURNAL = Path.home() / ".claude-bug-bounty" / "hunt_journal.jsonl"


# -- plan step model -------------------------------------------------------


@dataclass(frozen=True)
class PlanStep:
    """One step in the /run chain.

    kind:
      "internal" — argv[0] is a sift slash-command string ("/target",
        "/recon", "/rce", "/scope"); argv[1:] are the args to the
        handler. Dispatch via _run_internal.
      "script"   — argv[0] is the basename (sentinel), argv[1] is the
        real script path, argv[2:] are the args. Exec argv[1:].
      "external" — argv[0] is a binary name sentinel ("jsattack",
        "sqlmap", "dalfox"), argv[1] is the resolved path, argv[2:]
        are args. Exec argv[1:].
      "bbcli"    — argv[0] = "bbcli"; the real path is resolved at
        exec time. Exec [bbcli_path] + argv[1:].
    """
    kind: str
    label: str
    argv: list[str] = field(default_factory=list)
    # ai_fallback: True when we WANTED a cli runner but had to fall
    # back to bbcli brain hunt. Surfaced in the display as
    # "(cli→ai fallback)" so operators see when an LLM fires.
    ai_fallback: bool = False


@dataclass(frozen=True)
class RunPlan:
    """A /run's full execution plan, ready for dry-run or exec."""
    handle: str
    mode: str                     # "cli" | "ai"
    steps: tuple[PlanStep, ...]
    # Runners that couldn't be resolved at plan time — the display
    # surfaces these; exec will skip them. Keeps the plan an honest
    # pre-view of what will actually run.
    missing_runners: tuple[str, ...] = ()


# -- which cli runners exist for which phase -------------------------------


def _bb_tools() -> Path:
    return Path.home() / "claude-bug-bounty" / "tools"


def _targets_root() -> Path:
    return Path.home() / "claude-bug-bounty" / "targets"


# ---- runner resolution --------------------------------------------------
#
# Each phase has one or more candidate runners, tried in preference order.
# A resolver is a function that returns argv (sentinel-prefixed) when its
# binary + required inputs are present, or None when they aren't.
#
# Preference order deliberately favors the user's own installed tooling
# (rscan, jsattack, commix) ahead of generic nuclei templates — the user's
# rule: "existing local tooling reused before anything new is built."


def _apex_from_handle_or_scope(handle: str, tdir: Path) -> str | None:
    """Pick a usable apex domain for tools that want `*.domain`.

    Priority:
      1. If the handle itself looks like a domain (has a dot, final
         segment is alpha), use it as-is.
      2. Read scope.json's first in-scope identifier; strip any URL
         wrapper, path, wildcard prefix. Take its apex (last 2
         labels) so rscan's `*.<apex>` enumerates the whole brand.
      3. Return None on failure — caller falls back.
    """
    import re as _re
    if "." in handle and _re.search(r"\.[a-z]{2,}$", handle):
        return handle
    scope_json = tdir / "scope" / "scope.json"
    if scope_json.is_file():
        try:
            data = json.loads(scope_json.read_text())
        except (OSError, json.JSONDecodeError):
            return None
        for entry in data.get("in_scope", []):
            ident = (entry.get("identifier") or "").strip()
            if not ident:
                continue
            # Strip URL schemes + paths + wildcards.
            host = _re.sub(r"^https?://", "", ident)
            host = host.split("/", 1)[0]
            host = host.removeprefix("*.").strip().lower()
            if not host or not _re.search(r"\.[a-z]{2,}$", host):
                continue
            parts = host.split(".")
            if len(parts) < 2:
                continue
            # Return the last two labels as the apex — rscan's `*.`
            # enumeration handles the sub-levels.
            return ".".join(parts[-2:])
    return None


def _bin(name: str, *fallbacks: Path) -> str | None:
    """Resolve a binary: PATH first, then each fallback path."""
    p = shutil.which(name)
    if p:
        return p
    for f in fallbacks:
        if f.is_file():
            return str(f)
    return None


def _resolve_cli_runner(phase: str, handle: str) -> list[str] | None:
    """Return argv for a cli-mode runner for `phase`, or None.

    The argv uses the script/external sentinel convention
    (argv[0]=label, argv[1]=path, argv[2:]=args). First present
    runner wins.
    """
    from argus.paths import runs_root
    tdir = _targets_root() / handle
    bb = _bb_tools()
    recon_dir = tdir / "recon"
    # Sift-owned writable root. bbcli's targets/<h>/findings stays
    # untouched by sift; all our -o paths land under ~/.argus/runs/<h>/.
    findings = runs_root(handle)
    live_hosts = recon_dir / "live-hosts.txt"
    urls = recon_dir / "urls.txt"
    urls_params = recon_dir / "urls-params.txt"
    go_bin = Path.home() / "go" / "bin"
    local_bin = Path.home() / ".local" / "bin"

    # -- recon-family: one chained pipeline ---------------------------
    chain = bb / "recon_chain.sh"
    if phase in ("recon", "subdomain-enum", "js-mining") and chain.is_file():
        return ["recon_chain.sh", str(chain), handle]

    # -- js-attack: jsattack recon --------------------------------------
    if phase == "js-attack":
        jsa = _bin("jsattack", local_bin / "jsattack")
        if jsa:
            return ["jsattack", jsa, "recon", "-f", str(live_hosts),
                     "--silent"]

    # -- mobile-app: jsattack mobile with apks.txt --------------------
    # apks.txt is materialized into sift-owned runs/, from SCOPE.md.
    # bbcli's targets/<h>/apks.txt is still honored if it already
    # exists (a bbcli-side convention), but sift does not create it.
    if phase == "mobile-app":
        jsa = _bin("jsattack", local_bin / "jsattack")
        if not jsa:
            return None
        apks_bbcli = tdir / "apks.txt"
        apks_sift = findings / "apks.txt"
        if apks_sift.is_file():
            return ["jsattack", jsa, "mobile", "-f", str(apks_sift)]
        if apks_bbcli.is_file():
            return ["jsattack", jsa, "mobile", "-f", str(apks_bbcli)]
        # Fall through: SCOPE.md materialization happens in /target
        # lock when it extracts mobile assets; without one, this
        # phase has nothing to scan.

    # -- xss: rscan (passive by default — user's primary) -------------
    if phase == "xss":
        rscan = _bin("rscan", go_bin / "rscan")
        if rscan:
            # rscan accepts `<URL>` or `*.<domain>`; wildcard pulls
            # subs from CT + passive DNS, probes live, and scans each
            # with reflection detection. Default is harmless probes
            # (no payloads sent) per rscan's own docs.
            #
            # Derive the apex: if the handle itself has a dot, use
            # it. Otherwise pick the first in-scope pattern from
            # scope.json. Either way we end up with `*.<domain>`
            # which is what rscan wants.
            apex = _apex_from_handle_or_scope(handle, tdir)
            if apex:
                return ["rscan", rscan, f"*.{apex}"]
        # fallback: dalfox batch mode against the recon urls file.
        dalfox = _bin("dalfox", go_bin / "dalfox")
        if dalfox:
            out = findings / "dalfox.json"
            return ["dalfox", dalfox, "file", str(urls),
                     "-o", str(out), "--silence", "--no-color",
                     "--format", "json"]

    # -- rce: commix (command injection, user's installed) ------------
    if phase == "rce":
        commix = _bin("commix", local_bin / "commix")
        if commix:
            return ["commix", commix, "--batch",
                     "-m", str(urls_params),
                     "--output-dir", str(findings / "commix")]
        # fallback: nuclei with command-injection templates
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei-rce.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-tags", "rce,cmdi,ssti", "-jsonl",
                     "-o", str(out), "-silent"]

    # -- sqli: sqlmap batch, risk/level 1 (fast first pass) -----------
    if phase == "sqli":
        sqlmap = _bin("sqlmap")
        if sqlmap:
            out_dir = findings / "sqlmap"
            return ["sqlmap", sqlmap, "-m", str(urls_params),
                     "--batch", "--random-agent",
                     "--output-dir", str(out_dir), "--risk=1",
                     "--level=1"]

    # -- ssrf: nuclei ssrf templates (non-interactive) ----------------
    if phase == "ssrf":
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei-ssrf.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-tags", "ssrf", "-jsonl", "-o", str(out),
                     "-silent"]
        # fallback: interactive arsenal menu
        arsenal = bb / "ssrf_arsenal.sh"
        if arsenal.is_file():
            return ["ssrf_arsenal.sh", str(arsenal)]

    # -- lfi: nuclei lfi templates -----------------------------------
    if phase == "lfi":
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei-lfi.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-tags", "lfi,traversal", "-jsonl",
                     "-o", str(out), "-silent"]

    # -- cve-match: nuclei medium+ -----------------------------------
    if phase == "cve-match":
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-jsonl", "-o", str(out),
                     "-severity", "medium,high,critical", "-silent"]

    # -- subdomain-takeover: bbcli takeover_scanner.sh + nuclei fb ---
    if phase == "subdomain-takeover":
        scanner = bb / "takeover_scanner.sh"
        if scanner.is_file():
            return ["takeover_scanner.sh", str(scanner), handle]
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei-takeover.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-tags", "takeover", "-jsonl",
                     "-o", str(out), "-silent"]

    # -- cors-misconfig: nuclei cors templates -----------------------
    if phase == "cors-misconfig":
        nuclei = _bin("nuclei", go_bin / "nuclei")
        if nuclei:
            out = findings / "nuclei-cors.jsonl"
            return ["nuclei", nuclei, "-l", str(live_hosts),
                     "-tags", "cors", "-jsonl", "-o", str(out),
                     "-silent"]

    # -- cloud-bucket: bbcli s3_takeover_scan.sh ---------------------
    if phase == "cloud-bucket":
        s3 = bb / "s3_takeover_scan.sh"
        if s3.is_file():
            return ["s3_takeover_scan.sh", str(s3), handle]

    # -- http-fuzz: ffuf_chain.sh loops live-hosts under ffuf -------
    if phase == "http-fuzz":
        chain_ffuf = bb / "ffuf_chain.sh"
        if chain_ffuf.is_file():
            return ["ffuf_chain.sh", str(chain_ffuf), handle,
                     str(findings / "ffuf")]

    # -- code-audit: semgrep against local source (if cloned) --------
    if phase == "code-audit":
        semgrep = _bin("semgrep")
        src = tdir / "source"
        if semgrep and src.is_dir():
            out = findings / "semgrep.json"
            return ["semgrep", semgrep, "--config=auto",
                     "--json", "-o", str(out), str(src)]

    # -- source-audit: kdairatchi's source_bounty_picker ---------------
    # Reads programs_db to score the target as a source-available
    # bounty and emit an attack plan. Pure read on sift side.
    if phase == "source-audit":
        picker = bb / "source_bounty_picker.py"
        if picker.is_file():
            return ["source_bounty_picker.py",
                     str(picker), "pick", "--handle", handle]

    # ---------------------- binary surface ----------------------------
    # The binary phases dispatch to kdairatchi's own rea-studio and
    # hunt_binary.py. Inputs come from an artifacts list at
    # targets/<h>/binaries.txt OR ~/.argus/runs/<h>/binaries.txt
    # (one path per line). Each runner is scoped to "run once with
    # whatever's on the list"; sift doesn't iterate here — rea-studio
    # ingests multiple paths per invocation.
    rea_studio = _bin("rea-studio", local_bin / "rea-studio")
    hunt_bin = bb / "hunt_binary.py"
    gw2 = bb / "gw2-arsenal"
    bins_sift = findings / "binaries.txt"
    bins_bbcli = tdir / "binaries.txt"
    binaries_list = (bins_sift if bins_sift.is_file()
                      else bins_bbcli if bins_bbcli.is_file() else None)

    if phase == "binary-ingest" and rea_studio:
        if binaries_list:
            return ["rea-studio", rea_studio, "ingest",
                     "--from-list", str(binaries_list)]

    if phase == "binary-analyze" and rea_studio:
        # Analyze by artifact handle = this target's handle (rea-studio
        # uses its own content-addressed id, but it also accepts a
        # project name). Operator points rea-studio at the project
        # that matches this bounty handle.
        return ["rea-studio", rea_studio, "analyze",
                 "--project", handle]

    if phase == "binary-fuzz":
        if rea_studio and binaries_list:
            return ["rea-studio", rea_studio, "fuzz",
                     "--project", handle, "--from-list",
                     str(binaries_list)]
        if hunt_bin.is_file() and binaries_list:
            # hunt_binary.py takes one path at a time. Dispatch the
            # list-wrapping shell loop via bash.
            return ["hunt_binary.py", str(hunt_bin),
                     "--batch", str(binaries_list),
                     "--output", str(findings / "hunt_binary.json")]

    if phase == "binary-full" and rea_studio:
        if binaries_list:
            return ["rea-studio", rea_studio, "full-audit",
                     "--project", handle, "--from-list",
                     str(binaries_list)]

    if phase == "game-arsenal" and gw2.is_file():
        return ["gw2-arsenal", str(gw2), "run",
                 "--target", handle,
                 "--output", str(findings / "gw2-arsenal.json")]

    # -- doc-attack: /doc-attack skill is sift-side only; no cli ----
    # -- payload-gen: generators, nothing to RUN without a target ---
    # -- chain-build / retest / dedupe-check / report-draft: internal
    return None


# -- plan assembly ---------------------------------------------------------


def build_plan(
    handle: str,
    mode: str,
    phases: list[str],
) -> RunPlan:
    """Build the full /run plan as pure data.

    No subprocess, no filesystem writes. Readers of the resulting
    RunPlan see exactly what exec will dispatch, step by step, in
    both modes. Unit tests use this directly.
    """
    if mode not in ("cli", "ai"):
        raise ValueError(f"mode must be cli or ai, got {mode!r}")

    steps: list[PlanStep] = []
    missing: list[str] = []

    # step 1: /target lock — same in both modes.
    steps.append(PlanStep(
        kind="internal", label="lock scope",
        argv=["/target", "lock", handle],
    ))

    # step 2: recon.
    if mode == "cli":
        argv = _resolve_cli_runner("recon", handle)
        if argv:
            steps.append(PlanStep(
                kind="script", label="run recon (cli)",
                argv=argv,
            ))
        else:
            missing.append("recon_chain.sh")
            steps.append(PlanStep(
                kind="bbcli", label="run recon (cli→ai fallback)",
                argv=["bbcli", "brain", "hunt", "--phase", "recon",
                       handle],
                ai_fallback=True,
            ))
    else:
        steps.append(PlanStep(
            kind="bbcli", label="run recon (ai)",
            argv=["bbcli", "brain", "hunt", "--phase", "recon", handle],
        ))

    # step 3: triage.
    steps.append(PlanStep(
        kind="internal", label="triage recon",
        argv=["/recon", handle, "--dupcheck"],
    ))

    # step 4: rce classification — pure sift-side, no subprocess.
    steps.append(PlanStep(
        kind="internal", label="classify rce candidates",
        argv=["/rce", "classify", handle],
    ))

    # Batch nuclei phases: ssrf/lfi/cve-match/cors-misconfig/
    # subdomain-takeover all dispatch the same nuclei binary with
    # different -tags. Running them separately boots nuclei N times
    # (template-load alone takes ~5s each). Collapse into one call
    # with combined tags — 4-5× faster when the operator selected
    # three or more of them.
    if mode == "cli":
        phases = _batched_nuclei_phases(phases, handle)

    # step N: each phase, picking cli runner or fallback.
    for ph in phases:
        # Batched-nuclei synthetic phase: name like
        # "nuclei:ssrf+lfi+cors-misconfig" tells build_plan it's
        # already resolved; we just emit it directly.
        if ph.startswith("nuclei:"):
            steps.append(PlanStep(
                kind="external",
                label=f"phase {ph} (cli · batched)",
                argv=_nuclei_batched_argv(ph, handle),
            ))
            continue

        if mode == "cli":
            argv = _resolve_cli_runner(ph, handle)
            if argv:
                sentinel = argv[0]
                kind = "script" if sentinel.endswith(".sh") else "external"
                steps.append(PlanStep(
                    kind=kind, label=f"phase {ph} (cli)",
                    argv=argv,
                ))
            else:
                steps.append(PlanStep(
                    kind="bbcli",
                    label=f"phase {ph} (cli→ai fallback)",
                    argv=["bbcli", "brain", "hunt", "--phase", ph,
                           handle],
                    ai_fallback=True,
                ))
        else:
            steps.append(PlanStep(
                kind="bbcli", label=f"phase {ph} (ai)",
                argv=["bbcli", "brain", "hunt", "--phase", ph, handle],
            ))

    # final step: dashboard.
    steps.append(PlanStep(
        kind="internal", label="overview",
        argv=["/target", "dashboard", handle],
    ))

    return RunPlan(
        handle=handle,
        mode=mode,
        steps=tuple(steps),
        missing_runners=tuple(missing),
    )


# -- nuclei batching -----------------------------------------------------
#
# Multiple phases use nuclei with different -tags. Boot nuclei once for
# the whole set — this is a ~4× speedup when the operator picks three
# or more of ssrf/lfi/cve-match/subdomain-takeover/cors-misconfig.
#
# Phases that ONLY nuclei can serve in cli mode (no better runner for
# that phase). If a phase has a dedicated runner — e.g. takeover has
# takeover_scanner.sh preferred over nuclei — we don't batch it; the
# dedicated runner runs on its own.
_NUCLEI_BATCHABLE: tuple[str, ...] = (
    "ssrf", "lfi", "cors-misconfig", "cve-match",
)

# Phase → nuclei -tags value. Keep aligned with _resolve_cli_runner.
_NUCLEI_TAGS: dict[str, str] = {
    "ssrf":          "ssrf",
    "lfi":           "lfi,traversal",
    "cve-match":     "",   # no -tags; -severity filter does the picking
    "cors-misconfig": "cors",
}


def _batched_nuclei_phases(phases: list[str], handle: str) -> list[str]:
    """Collapse batchable nuclei phases into one synthetic
    `nuclei:tag1+tag2+…` phase name that build_plan emits as a single
    external step. Non-batchable phases pass through untouched, in
    order.
    """
    if not phases:
        return phases
    nuclei = _bin("nuclei", Path.home() / "go" / "bin" / "nuclei")
    # Only require nuclei at plan time. live-hosts.txt doesn't need
    # to exist yet — /run chains recon → exploit so it WILL exist by
    # the time the batched step fires. Gating on it here would skip
    # batching on the very first /run of a target.
    if not nuclei:
        return phases
    batchable = [p for p in phases if p in _NUCLEI_BATCHABLE]
    if len(batchable) < 2:
        return phases
    other = [p for p in phases if p not in batchable]
    synthetic = "nuclei:" + "+".join(batchable)
    # Preserve original relative order: the nuclei batch slots where
    # the first batchable phase was, non-batchable phases stay in
    # their original positions (minus the batched ones).
    out: list[str] = []
    inserted = False
    for p in phases:
        if p in batchable:
            if not inserted:
                out.append(synthetic)
                inserted = True
        else:
            out.append(p)
    return out


def _nuclei_batched_argv(synthetic: str, handle: str) -> list[str]:
    """Build the argv for a `nuclei:tag1+tag2+…` synthetic phase."""
    from argus.paths import runs_root
    tdir = _targets_root() / handle
    nuclei = _bin("nuclei", Path.home() / "go" / "bin" / "nuclei") \
                 or "nuclei"
    live = tdir / "recon" / "live-hosts.txt"
    findings = runs_root(handle)
    tag_phase = synthetic.split(":", 1)[1].split("+")
    tags: list[str] = []
    include_severity = False
    for p in tag_phase:
        v = _NUCLEI_TAGS.get(p, "")
        if v:
            tags.append(v)
        else:
            # cve-match has no tag — flip -severity instead.
            include_severity = True
    argv = ["nuclei", nuclei, "-l", str(live), "-jsonl",
             "-o", str(findings / "nuclei-batched.jsonl"), "-silent"]
    if tags:
        argv.extend(["-tags", ",".join(tags)])
    if include_severity:
        argv.extend(["-severity", "medium,high,critical"])
    return argv


# -- journaling ------------------------------------------------------------


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def journal_step(
    handle: str,
    step: PlanStep,
    index: int,
    total: int,
    status: str,
    rc: int | None,
    elapsed: float,
) -> None:
    """Append one row per /run step to the shared v2 journal.

    Closes gap #3 from /gaps (important): /run didn't write to
    hunt_journal.jsonl before, so failed steps were invisible to
    payout-analyst and /journal-tail. Each step now writes a row
    tagged with technique=run-step so retrospectives can filter
    them from real finding rows.

    Best-effort — never raises; a journal write that fails stays
    silent so the run itself isn't affected.
    """
    entry = {
        "ts": _now_iso(),
        "schema_version": 2,
        "kind": "run-step",
        "target": handle,
        "technique": "run-step",
        "step_index": index,
        "step_total": total,
        "step_label": step.label,
        "runner_kind": step.kind,
        "ai_fallback": step.ai_fallback,
        "status": status,
        "rc": rc,
        "elapsed_sec": round(elapsed, 2),
        "argv_head": step.argv[0] if step.argv else "",
    }
    try:
        HUNT_JOURNAL.parent.mkdir(parents=True, exist_ok=True)
        with HUNT_JOURNAL.open("a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass
