---
name: access-control-testing
description: Find broken access control / privilege escalation bugs in web apps (hidden admin UI vs unguarded API) using ego-browser. Use when asked to test authorization, find hidden features, or check if low-priv users can reach admin functionality.
metadata:
  version: "1.1.0"
---
# Access Control Testing

Methodology for testing a target web app's authorization (admin vs low-privilege) — adapt the
endpoints, roles, and credentials to your target.

## Steps

1. **Log in as admin** via ego-browser (email + password from user). Capture every nav item and feature visible only to admin. Note role names and which roles each section is gated to (check bundle `roles:[...]` arrays too).
2. **Log out, log in as low-priv user.** Compare nav items — anything missing there is a candidate admin-only feature. Do NOT treat those sections as "not applicable"; they are exactly what you must probe.
3. **Build the full endpoint inventory first** — enumerate routes from the client bundle AND server behavior before testing. For every route × method × resource type, write down the expected status for the low-priv token (403/404 = gated, 200 = intended read). Then verify actual responses against that matrix. Anything returning non-403 where the UI hides it = finding by default.
4. **Probe reads as well as writes** — GET list AND GET single-resource detail for every nav-hidden section. Reads leaking PII (customer emails, spend, tiers) past the UI gate were missed repeatedly until this was made explicit. Expect 403/404 for admin routes. A 200 with data = finding #1.
5. **Probe POST/PUT/PATCH/DELETE too** — this is where backdoors hide. Send empty bodies first; validation errors (400) mean the route exists but isn't role-gated. Then send realistic payloads (e.g. create user with `role: "admin"`). If it returns 201/200, that's privilege escalation. Verify whether changes actually persist (re-GET after PATCH) — an echo without persistence is informational only.
6. **Check client-supplied privileged fields** — e.g. `role`, `isAdmin`, `scopes`, `permissions` in request bodies. The server may trust them instead of forcing defaults. Also test login body injection (`{email, password, role:"admin"}`) and confirm the issued token still carries the real role.
7. **Token swap test**: capture an admin JWT (from admin session localStorage), drop it into the low-priv session's storage, reload — UI re-renders as admin and API calls succeed. Shows the frontend trusts whatever token sits in storage; note it honestly as expected bearer-token behavior, not itself a bug.
8. **Verify baseline**: confirm the same endpoints return 403 with the real low-priv token (proves the gap is specific to unguarded routes, not broken auth generally). Also verify admin functionality works for the actual admin user — BAC testing from the low-priv side alone misses functional breakage.
9. **Clean up any test artifacts you created if possible** (delete via authorized path or report what remains so the user can clean up). Note that many apps have no DELETE endpoint at all — even admin gets 404 — so check before assuming cleanup is possible. Revert any data mutations made during testing (e.g. restore original status values) immediately.

## Key signals
- Route responds with validation error (not 403) → likely missing role check.
- Response echoes attacker-controlled privileged field (e.g. `"role":"admin"`) → critical finding.
- Nav hides feature but endpoint serves data → hidden-feature bypass.
- PATCH returns 200 AND persists on re-GET → real write access, not just echo.
- Read of nav-hidden resource returns full records incl. PII → information disclosure.

## Notes
- Use ego-browser for all browser work; see its skill first. Capture per-role nav context directly in the browser (reload after setting session, snapshot visible labels) rather than relying solely on bundle grep.
- Only test apps the user owns/authorized (local lab or staging). Don't create accounts on production systems without explicit approval.
