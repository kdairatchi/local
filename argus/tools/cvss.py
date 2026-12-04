"""cvss_calc tool — Python-side CVSS 3.1 Base score, never the LLM.

Scoring from the LLM is unreliable: a model sometimes rounds AC:H and
PR:H in a way that drifts by 0.1. Triagers compare vectors to the FIRST
calculator — one wrong decimal is enough to get a report sent back for
revision. Giving the model a tool to call means it can confidently cite
the number in a report body.
"""

from __future__ import annotations

from argus.cvss import compute, CvssError
from argus.tools.registry import ToolContext, ToolError, tool


@tool("cvss_calc",
      "Compute a CVSS 3.1 Base score for a vector string. Accepts "
      "'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' or the shorter "
      "form without the CVSS:3.1 prefix. Returns normalized vector, "
      "numerical score, severity rating, impact sub-score, and "
      "exploitability sub-score. Use this for every number you cite "
      "in a report body — never hand-score a vector.",
      {"vector": {"type": "string",
                   "description": "CVSS 3.1 Base vector string"}},
      ["vector"])
def cvss_calc(ctx: ToolContext, vector: str) -> str:
    try:
        r = compute(vector)
    except CvssError as e:
        raise ToolError(f"{e}")
    return (f"{r.vector}\n"
            f"score: {r.base_score}  ({r.severity})\n"
            f"impact: {r.impact}\n"
            f"exploitability: {r.exploitability}")
