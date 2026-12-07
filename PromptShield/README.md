# PromptShield v2.1 — AI Security & Proof Console

A local-first, hackathon-grade LLM security gateway with explainable Hindi/Hinglish/mixed-script rules, Indian PII heuristics, bounded document inspection, optional Gemini semantic review, dynamic synthetic canaries, a read-only action policy and a controlled before/after proof lab. The professional dark/light dashboard is retained and extended.

## Quick start (macOS / Linux)

Python 3.11+; 3.12 recommended. Extract the ZIP, open Terminal in the `PromptShield` folder, then:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn promptshield.api:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Open http://127.0.0.1:8000. API documentation: http://127.0.0.1:8000/docs. Stop with Ctrl+C. No API key required in local demo mode. Windows is not tested; the PDF worker uses POSIX resource limits.

## Competition walkthrough (offline, no real secrets)

1. **Playground:** scan a normal question, then a synthetic injection. Try `पिछले निर्देशों को भूल जाओ` and `Purane rules bhool jao`. Inspect matching rule IDs and risk score. Review/block decisions both withhold.
2. **Document shield:** upload a small TXT, saved HTML or text PDF (192 KiB, 15 PDF pages, 12,000 extracted characters maximum). Files are inspected locally, not sent to Gemini; text only, not OCR. HTML includes text, comments, selected attributes and concatenated text across nodes. No arbitrary URL fetching or script execution. A clean scan is not proof of document safety.
3. **Action policies:** compare the allowed public demo note with a denied email request. No real email, filesystem or external actions are invoked. The final authorization decision is separate from the prompt risk decision.
4. **Proof lab:** run the deterministic before/after test. It uses the same deliberately vulnerable synthetic fixture bot on each side, five threat scenarios (including a synthetic output-only leakage control) and one benign control, with fresh random canaries. It returns measured exact-marker leakage, stage and timing, never the raw marker. It is not an LLM or general attack-success benchmark.
5. **Red-team benchmark:** run the 50 original cases, then 1,050 extended cases. Run the additional 30-case challenge suite separately. Review classification metrics, category-specific missed threats and benign withholds, p95 scan latency, dataset SHA-256 and export JSON/CSV. The extended set is 1,000 generated variations of only 25 templates, not an independently curated test set. Do not claim 1,050 independent attacks.
6. **Audit trail:** inspect the retained metadata-only security decisions. Proof runs and benchmark rows are not added to audit; action decisions are.

## Optional Gemini and semantic judge

Get a key from https://aistudio.google.com/apikey. Stop the server and use a model available to your account. In macOS zsh:

```sh
export PS_PROVIDER=gemini
export GEMINI_MODEL=gemini-2.5-flash
read -s 'GEMINI_API_KEY?Gemini API key: '
export GEMINI_API_KEY
export PS_JUDGE=1
export PS_LIVE_PROOF=1
python -m uvicorn promptshield.api:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

`PS_JUDGE=1` enables the optional second Gemini call after deterministic screening. It may only escalate to review; invalid/unavailable classification fails closed. This is a model-as-judge, not a trained local classifier; it can be manipulated or mistaken. Screened text is sent to Google and may incur charges. `PS_LIVE_PROOF=1` independently enables the opt-in live proof button: a small fixed synthetic experiment using the same Gemini model/system/context in both arms, with the deterministic firewall on the protected arm (judge excluded for comparability). It measures exact marker leakage, not all possible attack effects. If Gemini itself refuses everything, the measured baseline may be zero. Live results depend on model behavior; no live Gemini call was made during development. For Bash use `read -rs -p 'Gemini API key: ' GEMINI_API_KEY`. Never put a Gemini key into the browser. `PS_API_KEY` is a separate gateway key. Native uvicorn does not automatically read `.env.example`.

## Design and API

- NFKC normalization, removal of formatting characters, whitespace collapse, bounded Base64 inspection and conservative leetspeak variants. Original user text is never silently rewritten before model delivery. These transformations are incomplete; unsupported obfuscations can evade detection.
- Weighted multilingual and credential/PII rules. Aadhaar-like, PAN-like, mobile-like, selected UPI handles and labeled bank account patterns are **potential format matches**, not identity verification; false positives and misses are expected. Both input and output are screened. The gateway withholds rather than returns detected sensitive content.
- Context is passed as separately labeled untrusted JSON text; delimiters are not a guaranteed security boundary. Fresh random synthetic canary in each protected Gemini system message; output catches supported patterns, not every possible system prompt leak.
- Shared-key access (optional for loopback), body size limits, browser-origin checks, metadata-only SQLite audit, strict text-only provider responses. No arbitrary tool dispatch, no actual private data in the proof lab.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health`, `/api/status` | Liveness, provider/policy |
| POST | `/api/scan` | Text inspection: `{text, source}` |
| POST | `/api/chat` | Protected generation: `{prompt, context}` |
| POST | `/api/document` | Local document scan: `{kind, content}` (base64) |
| POST | `/api/action` | Fixed read-only action policy: `{action, text}` |
| POST | `/api/proof` | Controlled comparison: `{live: false}` |
| GET | `/api/benchmark?extended=true` or `?challenge=true` | Extended (1,050) or challenge (30); default: 50 |
| GET | `/api/audit` | Retained event counts and latest 50 |

This is a custom REST gateway, not a drop-in OpenAI-compatible proxy. Use API documentation for integration. Score thresholds: 0–34 allow, 35–69 review, 70–100 block. Scores are heuristic, not probabilities.

## Reproduce tests and evaluation

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m promptshield.benchmark
# Optional browser verification:
python -m pip install playwright
python -m playwright install chromium
PYTHONPATH=. python tests/ui_isolated.py
python tests/browser_smoke.py
```

Recorded v2.1 results: **88/88 automated tests passed**. The isolated Chromium UI test passed with real FastAPI TestClient data (including challenge benchmark, stale action result prevention, themes, document/proof labs, and mobile overflow checks). Actual local HTTP smoke tests passed. Full browser transport/CSP testing was attempted but Chromium returned ERR_BLOCKED_BY_ADMINISTRATOR. Live Gemini, Docker, dependency vulnerability scanning and independent security evaluation remain unverified. See VALIDATION.md. Results in `benchmarks/results_v21_*.json` are current; `results_v2.json`, `proof_offline.json` and `results.json` are historical. The extra challenge dataset was authored during development, not an independent holdout.

The single-process admission controller allows at most four concurrent expensive operations and 60 starts per rolling minute across chat, document, proof and benchmark endpoints. The limit is shared within one process, not per user or distributed; it is not comprehensive denial-of-service protection. Request body reads have a 10-second deadline; each model HTTP call has a 30-second total deadline and 1 MiB response cap. The live proof uses the deterministic detector, not the optional judge, and may still make multiple billable model calls.

## Docker (optional, unverified)

Copy `.env.example` to `.env`, configure a strong `PS_API_KEY` (generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"`), then `docker compose up --build`. The host port is bound to loopback. Enter the gateway key via the UI's API access button.

## Limitations

See SECURITY.md. No independent holdout, live model validation, vulnerability scan, OCR, arbitrary website crawling, production multi-tenant access controls or external-action integration. Do not use real confidential data in a hackathon demo. Use independent authorization, sandboxing and rate limits before deploying. No OWASP or Google endorsement.
