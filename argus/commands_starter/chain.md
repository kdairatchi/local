---
name: chain
description: Find chain candidates on a target starting from a proven finding
mode: ai
---

# Chain-build on `$ARGS`

The argument above is a proven finding (either a CVE, a bbcli dedup-ID,
or a one-line description). Starting from it:

1. Run `bbcli` journal to pull every other confirmed finding on the same
   target in the last 90 days.
2. List 3–5 realistic chain candidates (A → B → C) where this finding
   is A and B/C would independently need to pass the validator.
3. For each candidate, label projected impact as UNPROVEN — never report
   projected severity as current severity.
4. Point out which candidates could be tested with evidence already in
   the journal versus which would need fresh traffic capture.

Reach for the `red-team-reproducer` or `chain-builder` skill when it's
registered — those have the full 10-phase checklist.
