"""Cross-target digest — one terminal view across every handle with recent
activity. Combines the picker's ranking formula with each target's retro:

  rank by target score (from target_picker)
  per-row summary: payout/hr, freshness, worked classes, dead classes,
                   try-next (top 3), unresolved phase errors

Used by /digest and by the end of a /campaign run.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from argus.retro import Retro, compute as compute_retro
from argus.target_picker import TargetScore, rank as rank_targets


@dataclass
class DigestRow:
    handle: str
    score: float
    payout_rate: float
    freshness_h: float
    wins: int
    worked: list[str] = field(default_factory=list)
    dead: list[str] = field(default_factory=list)
    try_next: list[str] = field(default_factory=list)
    dupes: list[str] = field(default_factory=list)
    phase_errors: list[tuple[str, int]] = field(default_factory=list)

    @classmethod
    def from_(cls, score: TargetScore, retro: Retro) -> "DigestRow":
        return cls(
            handle=score.handle,
            score=score.score,
            payout_rate=score.payout_rate,
            freshness_h=score.freshness_h,
            wins=score.wins,
            worked=[c.vuln_class for c in retro.worked],
            dead=[c.vuln_class for c in retro.dead],
            try_next=list(retro.try_next),
            dupes=list(retro.dupes),
            phase_errors=list(retro.phase_errors),
        )


def format_compact(rows: list["DigestRow"], limit: int = 5) -> str:
    """Render rows as a compact plain-text block suitable for a system prompt.
    Target shape (~400 tokens for 5 handles):

        ## Current hunt landscape (from ~/.claude-bug-bounty/hunt_journal.jsonl)
        - alpha  score=100.0 pay/hr=10.0  wins=2  worked=ssti,rce  dead=—  try-next=ssrf,sqli,idor
        - beta   score=20.0  pay/hr=2.0   wins=1  worked=xss      dead=—  try-next=rce,ssrf,sqli
        - gamma  score=-1.5  pay/hr=0.0   wins=0  worked=—         dead=sqli  try-next=rce,ssrf,idor

    Use this when arming the AI; the model can skim it to pick a target and
    the worked/dead breakdown steers it away from proven-dead classes.
    Returns empty string if rows is empty.
    """
    if not rows:
        return ""
    lines = [
        "## Current hunt landscape",
        "Journal-mined rank of recently-active handles. Prefer high `score`;"
        " do not re-hunt classes in `dead`; `try-next` is for cold/untried"
        " classes on that target.",
    ]
    for r in rows[:limit]:
        worked = ",".join(r.worked[:3]) or "—"
        dead = ",".join(r.dead[:3]) or "—"
        tn = ",".join(r.try_next[:3]) or "—"
        lines.append(
            f"- {r.handle} score={r.score:.1f} pay/hr={r.payout_rate:.1f} "
            f"wins={r.wins} worked={worked} dead={dead} try-next={tn}"
        )
    return "\n".join(lines)


def build(limit: int = 10) -> list[DigestRow]:
    """Top N handles (by picker score) with their retros stitched in."""
    rows: list[DigestRow] = []
    for s in rank_targets()[:limit]:
        try:
            r = compute_retro(s.handle)
        except Exception:
            # retro.compute is best-effort; keep the row with an empty retro
            r = Retro(target=s.handle, worked=[], dead=[], try_next=[],
                      dupes=[], phase_errors=[], total_attempts=0, total_wins=0)
        rows.append(DigestRow.from_(s, r))
    return rows
