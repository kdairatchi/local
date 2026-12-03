---
name: cvss
description: CVSS 3.1 Base score calculator
mode: ai
---

# CVSS 3.1 Base Score

Compute a CVSS 3.1 Base score for the vector:

    $ARGS

Return exactly:
1. The normalized vector string (fix any missing or malformed metrics).
2. The numerical Base score (0.0–10.0).
3. The qualitative severity rating (None / Low / Medium / High / Critical).
4. A one-line verdict on triager acceptability — specifically whether a
   bug-bounty platform (H1 / Bugcrowd / Intigriti) would accept this
   score given the vector's AC, PR, and UI values.

Use the Attack Complexity rule honestly: AC:L requires the attacker has
no special conditions to meet. If the vector is missing metrics, flag
them as "required to score" rather than defaulting.
