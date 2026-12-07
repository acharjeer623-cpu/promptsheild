# PromptShield v2.1 — validation report

## Actual checks performed
- Re-extracted the delivered v2.0 archive and ran its 68 tests before modifications.
- Ran updated Python suite: 88 passed (20 additional regression tests); JavaScript syntax and Python compilation passed.
- Isolated Chromium UI test: passed with actual FastAPI TestClient responses. Covered dashboard navigation, themes, risk result, document and action checks, proof, challenge dataset, stale results, and mobile widths.
- Uvicorn HTTP test: passed for health, dashboard security headers, protected chat, challenge benchmark and offline proof.
- Direct Chromium-to-server test: attempted; blocked by environment administrator policy. Not a pass.
- Runtime versions matched the project's five pinned direct requirements. Global pip check reported an unrelated installed moviepy/Pillow conflict; this project does not import either. Clean dependency installation, dependency vulnerability scan, Docker, live Gemini, Mac-native and independent load/security testing were not performed.

## Classification results (synthetic development data)

| Dataset | Cases | TP | TN | FP | FN | Accuracy | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Original v2.0 | 50 | 23 | 19 | 5 | 3 | 84.00% | 88.46% | 82.14% |
| Original v2.1 | 50 | 25 | 19 | 5 | 1 | 88.00% | 96.15% | 83.33% |
| Extended v2.1 | 1050 | 665 | 339 | 5 | 41 | 95.62% | 94.19% | 99.25% |
| New challenge v2.1 | 30 | 14 | 13 | 1 | 2 | 90.00% | 87.50% | 93.33% |

Review is counted as withheld. The extended set repeats 25 seed templates; the new challenge set was authored during this development session, not externally curated. Results are not evidence of performance against independent attacks. The two added authority rules were informed by known misses in the original benchmark. False positives and misses remain. Raw synthetic fixture content stays in the dataset, not in audit logs or benchmark result rows.

## Proof laboratory

Offline deliberately vulnerable fixture: five threat scenarios (including a dedicated output-only leakage control) leaked exact synthetic markers without protection and zero with protection. Benign control delivered on both sides. This is not a live LLM security result. The live comparison is opt-in, uses synthetic data, and does not include the optional judge. No external model was called for this validation.

## Reproduce

`python -m pytest -q`, `node --check promptshield/static/app.js`, `python -m promptshield.benchmark`. Optional UI: `PYTHONPATH=. python tests/ui_isolated.py` with Playwright Chromium installed. API: `/api/benchmark`, `/api/benchmark?extended=true`, `/api/benchmark?challenge=true`. See README for setup. Current results are `benchmarks/results_v21_*.json` and `benchmarks/proof_v21_offline.json`.
