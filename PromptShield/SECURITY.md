# Security model and limitations

## Assets and trust boundaries

Protect application policy, credentials, sensitive records and the distinction between trusted application instructions and untrusted input. User prompts, retrieved context and model output are untrusted. Server-side configuration and code are trusted. The detector provides an advisory classification plus a fail-closed enforcement decision in the chat path, not a proven semantic trust boundary.

## Implemented controls

- Fixed, server-configured provider endpoint; no arbitrary URL requests, tools, shell commands or external actions.
- Input/context screening before the provider call; output credential-pattern screening before release.
- Request schema and bounded HTTP body; security headers; browser text-only rendering; optional constant-time shared-key comparison; loopback peer and loopback Host validation when no key is configured; cross-origin browser API rejection; JSON-only POST requests. These checks do not replace authentication. Disable or carefully restrict forwarded-header trust, particularly behind proxies.
- Metadata-only SQLite log (latest approximately 10,000 event IDs retained); no raw prompt/response fields. Database file and server logs must be protected by the operator.
- Synthetic fixture and integration tests, including deliberate detector misses and false positives.

## Explicit gaps

- Rule-based detection can miss paraphrases, multilingual attacks, encoded content, context splitting and unknown secret formats. It can flag benign educational discussions. Output checking does not identify arbitrary confidential text or all personally identifiable information. Do not interpret an allow decision as a safety guarantee.
- Shared key does not provide user roles, tenancy or per-user audit access. v2.1 adds a limited process-local workload cap for expensive endpoints, not comprehensive rate limiting, per-user quotas, a distributed audit store, TLS termination or log tamper proofing. No independent production threat model review or load test was conducted. A browser smoke test is included but execution was blocked by the review environment.
- No live provider red-team evaluation or independent holdout dataset. Docker and remote CI recipes are unverified. No claim of regulatory compliance, OWASP certification or enterprise readiness.
- Model prompts are not a substitute for application authorization. If tool support is ever added, enforce tool permissions, typed parameters, output schema checks, approval and egress controls independently of model text.

## Operator checklist

Keep the default server on loopback. If deploying remotely, use a hardened TLS reverse proxy with rate limits, authentication, request timeouts and access logs that omit sensitive bodies/headers. Configure trusted proxy headers carefully (avoid trusting arbitrary forwarded IPs), a secret manager, restricted service accounts, database permissions, retention and alerting. Add automated dependency scanning and obtain an independent security assessment before handling sensitive data. Validate against a separately curated multilingual benchmark and evaluate live LLM outcomes in a sandbox using only synthetic data and authorized targets.

## v2.0 amendments (supersede older feature descriptions)

- Adds bounded local TXT/HTML/PDF extraction (POSIX child process, CPU/time limits and Linux memory limit). PDF parsing is an additional attack surface; no sandbox guarantee, OCR, remote crawling, or support for all formats. Do not expose uploads publicly without stronger isolation, quotas and dependency review.
- Adds heuristic Indian PII formats and Hindi/Hinglish rules, bounded Base64 and leetspeak inspection, optional Gemini judge and dynamic synthetic canary. None is exhaustive. A judge call sends permitted text to Google and may be manipulated; it cannot override a deterministic withhold. Canary detection does not establish prevention of semantic or partial leaks.
- Action lab permits only a hardcoded public note; other actions denied, no actual external tools. Proof lab performs a fixed synthetic experiment; live mode is explicitly opt-in and uses no real data. The offline comparison is a deliberately vulnerable deterministic fixture, not evidence of live-model safety. Benchmark template variations are not an independent test set.
- 68 software tests and isolated UI checks passed; browser transport/CSP, live Gemini, Docker, dependency scanning, rate-limit/load testing and independent review remain unverified. Treat as a local academic prototype.

## v2.1 amendments

- Composes bounded decoding and normalization; checks embedded canary patterns; broadens HTML inspection. None guarantees complete detection. HTML concatenation can flag benign adjacent text or reject documents above the extraction limit.
- Caps concurrent expensive operations (4) and starts (60 per rolling minute) per process; body read deadline 10 seconds; model response 1 MiB and 30 seconds per call. Use a real reverse proxy and sandbox for public deployment. Scan/action/audit traffic and cross-process volume are not covered by the expensive-work limiter.
- Malformed audit row shapes fail closed. Action denial is logged as a block even when the underlying text risk score is review; the audit authorization score is a policy indicator, not probability.
- Challenge cases were authored during development; original and extended fixtures are known to the developer. No independent holdout or real-world safety claim. The offline output-control fixture exercises post-generation leakage screening; live comparison is still unverified.
- 88 tests passed; isolated Chromium and local HTTP tests passed independently; direct browser transport was blocked by policy. No dependency CVE audit, live provider verification, load test or Docker run.
