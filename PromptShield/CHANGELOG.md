# v2.1.0 — Security & evidence update

- Fixed embedded canary matching, composed Base64/leetspeak normalization, incomplete HTML extraction, blank requests, malformed audit data, and stale document/action results.
- Added bounded request-body time, provider total deadline/response cap and process-local expensive-operation admission control.
- Added two instruction-authority rule families, 30-case challenge dataset, dataset hashes and category error counts.
- Added an output-only proof control and exact leakage counts. Normalized authorization denial audit events.
- 88 automated tests and isolated Chromium passed; full browser transport blocked by policy. See VALIDATION.md.

# PromptShield 1.0.1 — bug-fix review

Reviewed the supplied 1.0 archive rather than replacing its architecture.

## Fixed

- Reject non-loopback Host names in unauthenticated local mode and reject cross-origin browser API requests; require JSON request bodies for POST. This reduces local browser access risks, including DNS rebinding. Use a gateway key for any nonlocal access.
- Raise the HTTP body cap from 64 KiB to 320 KiB so both valid 12,000-character chat fields fit even with escaped non-BMP Unicode. Keep field limits and reject malformed Unicode.
- Reject malformed, empty, safety-stopped or truncated Gemini output with a controlled 502. Mock transport tests exercise actual provider parsing without network calls. Strict STOP-only completion is deliberate; increase the output token budget if ordinary replies are truncated.
- Explicitly close SQLite connections, read dashboard aggregates in a consistent transaction, and perform blocking database work off the async chat event loop. Audit failure produces 503 rather than releasing an unaudited result.
- Detect supported synthetic credential formats ending with a hyphen or underscore (token boundary correction).
- Clear previous inspection and benchmark results when starting another operation, and replace them with explicit failure states on error; handle non-JSON error responses.

## Verification

- Original suite: 17/17 passed before modification. Revised suite: 34/34 passed using Python 3.13 and the installed pinned direct dependencies.
- JavaScript syntax: `node --check promptshield/static/app.js` passed.
- Original 50 synthetic fixtures: 23 TP, 19 TN, 5 FP, 3 FN; 84% accuracy, 88.46% recall. No claimed improvement in semantic detection. The same dataset was retained for comparability.
- Browser automation attempted; Chromium refused localhost navigation with ERR_BLOCKED_BY_ADMINISTRATOR. Browser smoke script included for local verification.
- Live Gemini, fresh dependency installation, dependency vulnerability audit, Docker, Safari and production load/security testing remain unverified. The shared environment's pip check also reported an unrelated moviepy/Pillow conflict; neither is a project dependency.

This is a local prototype. Remaining detector misses, lack of quotas/rate limiting, tenant isolation, and semantic leakage protections are material limitations.

## UI edition 1.1.0

- Refreshed responsive security console with new typography, layout, brand mark and dark/light themes.
- Added audit-driven decision donut and recent activity; risk progress bars, character count and clear action; benchmark confusion matrix and decision styling; client-side search and filters for the 50 recent audit events.
- Invalidated stale inspection results when inputs or access change; discarded superseded refresh/inspection/benchmark responses; cleared dashboard data on access failure.
- No change to gateway API or policy v1.0.1. All 34 backend tests and isolated Chromium UI checks passed. Actual HTTP browser smoke test blocked by administrator policy.

## UI maintenance edition 1.1.1
- Clear old telemetry immediately when applying a new gateway key; discard in-flight results using request generation IDs.
- Keep gateway, inspection and benchmark notices independent; show failure details in the corresponding result panels.
- Count Unicode code points consistently with the API for both input fields; reject text beyond the 12,000-character limit before submitting. The textarea's 24,000 UTF-16-unit cap permits 12,000 supplementary characters.
- Validate browser gateway keys as printable ASCII without spaces before applying; use randomly generated URL-safe keys.
- Label incorrect benchmark classifications FAIL, not MISS (false positives are also incorrect).
- Return a controlled 503 for malformed audit JSON instead of an unhandled error; reject unexpected non-text provider parts with 502.
- Policy rules and API contract remain v1.0.1. Added three backend regression cases and expanded isolated Chromium tests. 37 backend tests passed; isolated Chromium tests passed. Live Chromium HTTP navigation remains blocked by administrator policy. Live Gemini, Docker and dependency vulnerability audit were not tested.

## 2.0.0
- Added multilingual rules, bounded encoded-text variants and potential Indian PII detection.
- Added local document shield, optional Gemini judge, fresh canaries, action policy lab and opt-in live/offline proof lab.
- Expanded benchmark to 1,050 development fixtures, category and p95 metrics, JSON/CSV exports.
- Added 31 regression tests, extended isolated Chromium coverage, and updated operator instructions.
- No live Gemini or production deployment claim.
