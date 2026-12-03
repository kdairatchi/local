---
name: intel
description: Pre-hunt intel surface for a target — picked-over verdict + dork pack
mode: ai
---

# Pre-hunt intel on `$1`

Before any recon runs, answer one question: **has someone already found
this bug class here?**

1. Call `bbcli intel $1` and attach the verdict (clear / caution /
   likely_picked_over).
2. Pull the reports-DB top-5 for this handle; flag any class that's
   been reported twice in the last 90 days.
3. Emit a dork pack for the first attack class in `$2` (if given):
   5 ready-to-paste Google/GitHub queries that search for exposed
   versions of this class on this handle without touching the target.
4. End with a one-line recommendation: proceed / pivot / skip.

This is cheaper than recon — a caution verdict saves hours.
