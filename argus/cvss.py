"""CVSS 3.1 Base score calculator — pure Python, no deps.

Formula source: FIRST CVSS 3.1 Specification Document §7.1 (Base Score).
Rounded with the "round_up" procedure defined in the spec (§7.4).

Used by the /cvss slash command and the `cvss_calc` ai-tool. Keeping the
math in Python (not in the LLM) means triagers get the same number
every time, and we can validate a vector before telling the model to
quote it in a report.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

# Metric value → numeric weight. AV/AC/UI/S follow the spec; PR has two
# tables (one for S:U, one for S:C) and we pick by scope.
_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S":  {"U": None, "C": None},  # structural; no weight, affects formula
    "C":  {"N": 0.0, "L": 0.22, "H": 0.56},
    "I":  {"N": 0.0, "L": 0.22, "H": 0.56},
    "A":  {"N": 0.0, "L": 0.22, "H": 0.56},
}
# PR weight depends on Scope — hence the pair.
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED   = {"N": 0.85, "L": 0.68, "H": 0.50}


@dataclass
class CvssScore:
    vector: str           # normalized "CVSS:3.1/AV:N/..."
    base_score: float     # 0.0..10.0
    severity: str         # "None" | "Low" | "Medium" | "High" | "Critical"
    exploitability: float
    impact: float


class CvssError(Exception):
    """Raised for an unparseable or incomplete Base vector."""


def _severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _round_up(x: float) -> float:
    """CVSS 3.1 §7.4 round_up — multiplies by 100000, ceil-divides."""
    n = int(round(x * 100000))
    if n % 10000 == 0:
        return n / 100000.0
    return (math.floor(n / 10000.0) + 1) / 10.0


def parse(vector: str) -> dict[str, str]:
    """Return {metric: value} for a CVSS 3.1 vector string.

    Accepts "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" or the shorter
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" without the prefix.
    """
    s = vector.strip()
    if s.upper().startswith("CVSS:"):
        _, _, s = s.partition("/")
    out: dict[str, str] = {}
    for token in s.split("/"):
        token = token.strip()
        if not token or ":" not in token:
            continue
        k, _, v = token.partition(":")
        k, v = k.strip().upper(), v.strip().upper()
        if k in BASE_METRICS:
            out[k] = v
    missing = [m for m in BASE_METRICS if m not in out]
    if missing:
        raise CvssError(f"missing Base metrics: {', '.join(missing)}")
    return out


def compute(vector: str) -> CvssScore:
    """Parse + score. Raises CvssError on bad input."""
    m = parse(vector)
    av = _WEIGHTS["AV"].get(m["AV"])
    ac = _WEIGHTS["AC"].get(m["AC"])
    ui = _WEIGHTS["UI"].get(m["UI"])
    scope = m["S"]
    pr_table = _PR_CHANGED if scope == "C" else _PR_UNCHANGED
    pr = pr_table.get(m["PR"])
    c = _WEIGHTS["C"].get(m["C"])
    i = _WEIGHTS["I"].get(m["I"])
    a = _WEIGHTS["A"].get(m["A"])
    for name, val in (("AV", av), ("AC", ac), ("UI", ui), ("PR", pr),
                      ("C", c), ("I", i), ("A", a)):
        if val is None:
            raise CvssError(f"bad value for {name}: {m[name]!r}")
    if scope not in ("U", "C"):
        raise CvssError(f"bad value for S: {m['S']!r} (expected U or C)")

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base = 0.0
    elif scope == "U":
        base = _round_up(min(impact + expl, 10.0))
    else:
        base = _round_up(min(1.08 * (impact + expl), 10.0))

    canonical = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in BASE_METRICS)
    return CvssScore(
        vector=canonical,
        base_score=base,
        severity=_severity(base),
        exploitability=round(expl, 2),
        impact=round(impact, 2),
    )
