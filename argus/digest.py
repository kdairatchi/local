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
