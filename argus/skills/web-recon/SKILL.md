---
name: web-recon
description: Browser-first recon and attack-surface mapping for web apps using ego-browser. Use for SPA/JS-rendered apps, login/auth flows, enumerating routes from the client bundle, inspecting/swapping localStorage or session tokens, DOM/stored XSS, CSP, and diffing what each role can see. Builds the endpoint inventory with the track tool.
metadata:
  version: "1.0.0"
---
# Web recon (browser-first)

Use ego-browser, not just curl, whenever the target renders in JavaScript, has a login, or
hides behavior in the client bundle. curl sees only the initial HTML; the browser sees the
real app. Record every surface you find with `track` and every confirmed issue with `finding`
so coverage survives compaction and nothing is missed.

First run `ego-browser skill` once to load the current API, then:

## 1. Authenticate and capture state (per role)
- Log in through the real UI with ego-browser for EACH role the operator gives you (admin,
  low-priv, anonymous). Capture: the nav/menu items visible, the JWT/session token in
  `localStorage`/`sessionStorage`/cookies, and any `roles`/`scopes` in the token or app state.
- `track` each role as an item (e.g. "auth: admin login", status=tested).

## 2. Enumerate routes from the client bundle (don't rely on the visible UI)
- Pull the JS bundles the page loads; grep them for route tables and API calls:
  `fetch(`, `axios`, `/api/`, route definitions, `path:`/`route:` maps, feature flags.
- For every endpoint × method × role, `track` an item with the EXPECTED result for a low-priv
  token (403/404 = gated, 200 = intended). The UI hiding a feature is not protection — the
  endpoint is exactly what you must probe.

## 3. Diff roles
- Compare nav and reachable routes between admin and low-priv. Anything admin-only in the UI
  but reachable by the low-priv token is a candidate finding. (See the access-control-testing
  skill for the full read/write/field-injection matrix — load it for authz testing.)

## 4. Token and client-trust tests
- Inspect the token (decode the JWT) for client-trusted claims.
- Token swap: drop an admin token into the low-priv session's storage, reload — if the app
  re-renders privileged and API calls succeed, the frontend trusts storage (note honestly as
  expected bearer behavior unless the server also fails to re-check).

## 5. Client-side vulns the browser reveals
- DOM/stored XSS: inject into inputs and observe execution in the rendered DOM via
  `page.evaluate`, not just the HTTP response.
- CSP, mixed content, `postMessage` handlers, exposed secrets in the bundle, source maps.

## Recording
- `track(item, status)` as you plan and test — statuses: todo, tested, gated, vuln, na.
- `finding(title, severity, evidence, repro, recommendation)` the moment you confirm an issue.
- Before concluding, run `coverage` and clear every `todo`. Don't stop at the first finding.
