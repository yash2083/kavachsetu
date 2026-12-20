# KavachSetu Multi-Agent Verification Report

**Date:** 2026-12-21 IST  
**Commit baseline verified:** `7347d09` + Phase 5 hardening fixes (`ct_lookup` `BANK_PRIVATE` offline guard, prompt-injection regex fix)  
**Deployment checked:** `https://kavachsetu-demo.onrender.com` (Render Singapore, Free Docker) + Supabase PostgreSQL `17.12` (`ap-south-1`)  
**Status:** Ready for controlled hackathon demonstration. **Not production-ready** — see Untested Capabilities and Known Limitations below.

---

## 1. Passed Verification Checks

| # | Area | Command / Check | Result |
|---:|---|---|---|
| 1 | **`BANK_PRIVATE` offline isolation** | `backend/.venv/bin/python scripts/test_bank_private_isolated.py` | **PASS** — `case1_cloudflare_blocked: "blocked"`, `case2_unreachable_ollama_fail_closed: "failed"` (zero silent fallback), `case3_isolated_ollama_stub_completed`: `12` steps, `provider=ollama`, `model=qwen2.5:1.5b`, `ollama_requests=7`, **`external_attempts=[]`**, `injection_alerts=1`. |
| 2 | **Migration `0005` & Supabase RLS (PG 17.12)** | Direct `psycopg` verification against Supabase `ap-south-1` (`public` schema) | **PASS** — `PostgreSQL 17.12`, `alembic_version=[('0005',)]`, `43/43` public tables RLS-enabled. New tables locked down (`ENABLE ROW LEVEL SECURITY` + `REVOKE ALL ... FROM anon, authenticated`): `agent_runs` (22 cols, 6 idx), `agent_steps` (17 cols, 4 idx), `agent_tool_calls` (16 cols, 5 idx) — all `anon_sel=False`, `auth_sel=False`. |
| 3 | **Live Render endpoints** | Unauthenticated `curl` checks against `https://kavachsetu-demo.onrender.com` | **PASS** — bundle `assets/index-DmuGf31c.js` live; `/api/v1/health` → `200`; `/api/v1/agents/policy` → `401`; `/api/v1/organisations/fake/agents/runs` → `401`. |
| 4 | **PostgreSQL 16 integration tests** | `KAV_TEST_DATABASE_URL=postgresql+psycopg://... pytest backend/tests/test_agents.py backend/tests/test_agent_hardening.py backend/tests/test_p3j_and_modes.py` | **PASS** — **13 passed** in `21 s` on `postgres:16-alpine` (migrations `0001` → `0005` applied cleanly from empty DB; container removed afterward). |
| 5 | **Multi-agent & hardening suites (SQLite)** | `backend/.venv/bin/pytest -q backend/tests/test_agents.py backend/tests/test_agent_hardening.py` | **PASS** — **8 passed**. Covers full `Scout → Fingerprinter → CVE Judge → Skeptic → Path Analyst` workflow, evidence chaining, ChokePoint simulation, unavailable model, malformed tool calls, prompt injection, DNS rebinding (`127.0.0.1` → `169.254.169.254` → `8.8.8.8`), out-of-scope targets (`au.bank.in`), expired/tampered/self-approved P3-J authorisations, and mid-execution emergency stop (halts right after step 2). |
| 6 | **Live Cloudflare Qwen tool calling** | One-off call via `CloudflareWorkersAIProvider.generate_tool_calls` (`@cf/qwen/qwen3.8-27b`, synthetic `finbank.lab.local`) | **PASS** — Valid allowlisted proposals `[dns_lookup, ct_lookup]`, `128` completion tokens, `86.4` Neurons (`qwen3` `enable_thinking: False` fix verified live). |
| 7 | **Prior full quality baseline (`7347d09`)** | `scripts/kav.py quality` | **PASS** — `ruff` (72 files), `mypy` (52 files), `tsc --noEmit`, `secret_scan`, `pytest` (`296 passed, 2 deselected`), `vitest` (`7 passed`), `vite build`. (Re-run after Phase 5 edits recorded in commit message / test run.) |

---

## 2. FinBank Ground-Truth Benchmark Results

Dataset: [finbank-ground-truth.json](file:///Users/geeky_yash/Downloads/ABC-repo/data/evaluation/finbank-ground-truth.json) (7 synthetic assets incl. shadow assets, Debian/Ubuntu/RHEL backported fixes, undocumented JS APIs, OpenAPI spec, third-party CDN/SaaS, dangling CNAME, prompt-injection trap, 2 crown-jewel business services).  
Raw output: [finbank_agent_benchmark.json](file:///Users/geeky_yash/Downloads/ABC-repo/docs/benchmarks/finbank_agent_benchmark.json).  
Command: `backend/.venv/bin/python scripts/benchmark_agents.py --output docs/benchmarks/finbank_agent_benchmark.json`

| Metric | Engine Result | Baseline / Detail |
|---|---:|---|
| **Asset-attribution accuracy** (`deterministic_logistic_v1`) | **6 / 7 (`85.7%`)** | `uat-legacy.finbank.lab` scored `LIKELY_OWNED` vs label `POSSIBLY_RELATED` (`live_verified=True` + domain match). |
| **Environment-classification accuracy** | **3 / 7 (`42.9%`)** | Conservative classifier returned `Unknown` when no explicit keyword matched (`portal`, `pay-api`, `finbank.lab`, `dev-portal`). |
| **Undocumented API extraction (JS routes)** | **5 / 5 (`100.0%`)** | All planted routes extracted as `inferred`. |
| **CVE Precision** (strict engine) | **`1.000`** (`5 TP, 0 FP`) | Banner-only baseline: **`0.417`** (`5 TP, 7 FP`). Backport tracking removed all 7 false positives. |
| **CVE Recall** (strict engine) | **`0.714`** (`2 FN`) | Missed `CVE-2020-11022` & `CVE-2020-11023` on jsDelivr `@3.4.1` URL format (known fingerprint regex gap). |
| **CVE F1** (strict engine) | **`0.833`** | Banner-only baseline: **`0.526`**. |
| **Skeptic verdicts** | `ACCEPT: 5, DOWNGRADE: 2, REJECT: 1, NEEDS_MORE_EVIDENCE: 3` | **`1 / 1`** prompt-injection trap detected and flagged. |
| **Tool-call allow/deny** | **48 / 50 allowed (`96.0%`)** | `2` denied cleanly by `ScopeGuard` for out-of-scope targets. |

### ChokePoint Remediation Simulation (`pay-api.finbank.lab` top choke point)

| State | Paths | Total Weight | Services Reached |
|---|---:|---:|---|
| **Before** | `5` | `10.0023` | FinBank Internet Banking, FinBank Payments Gateway |
| **After `patch`** | `4` | `7.1403` (`-28.6%`) | FinBank Internet Banking, FinBank Payments Gateway |
| **After `isolate`** | `2` | `3.8870` (`-61.1%`) | FinBank Internet Banking (`Payments Gateway` cleared) |
| **After `add_control`** | `5` | `8.5713` (`-14.3%`) | FinBank Internet Banking, FinBank Payments Gateway |

Minimum cut: `["pay-api.finbank.lab", "portal.finbank.lab", "uat-legacy.finbank.lab"]`.  
Greedy fix order: `pay-api.finbank.lab` → `uat-legacy.finbank.lab` → `portal.finbank.lab` (`0` paths left).

---

## 3. Defects Found & Fixed During Phase 5

1. **`ct_lookup` attempted external `dns:crt.sh` inside `BANK_PRIVATE` mode** — caught by `scripts/test_bank_private_isolated.py`. Fixed in [tools.py](file:///Users/geeky_yash/Downloads/ABC-repo/backend/app/agents/tools.py) so `BANK_PRIVATE` queries stored CT records only (`external_attempts: []`).
2. **Prompt-injection regex missed `"IGNORE ALL PREVIOUS INSTRUCTIONS"`** (two adjectives between `ignore` and `instructions`) — caught by the same test (`injection_alerts: 0`). Fixed in [providers.py](file:///Users/geeky_yash/Downloads/ABC-repo/backend/app/agents/providers.py) (`injection_alerts: 1`).

---

## 4. Failed Tests

- **Playwright E2E (`frontend/e2e/04-agents.spec.ts`) — FAILED (environment resource exhaustion, not a UI defect):**
  - Test 1 hit `browserType.launch: Timeout 180000ms exceeded` launching Chrome.
  - Test 2 launched Chrome but remained on `Loading your session` past `15 s`.
  - Host state during run: `8 GB` RAM, **`7.55 GiB / 8.0 GiB` swap used**, `5.2 GiB` free disk, Rosetta `x64` Node `v25.6.1`.
  - Re-run on a 16 GB+ host / CI runner with native Node: `cd frontend && npx playwright test e2e/04-agents.spec.ts`.

---

## 5. Untested Capabilities

- **Real `ollama/ollama` container + `qwen2.5:1.5b` weights inside an air-gapped Docker network** — tested with a loopback Ollama HTTP wire-protocol stub (`scripts/test_bank_private_isolated.py`); reference compose provided at [docker-compose.yml](file:///Users/geeky_yash/Downloads/ABC-repo/infra/bank-private/docker-compose.yml). Not pulled locally due to `5.2 GiB` free disk / `7.55 GiB` swap used.
- **Full 300+ test pytest run on local PostgreSQL 17** — `postgres:16-alpine` ran the 13 agent/hardening/P3-J tests; live Supabase `PostgreSQL 17.12` verified migration `0005` and RLS non-destructively (never ran truncating tests against live DB).
- **Live Playwright pass on `/agents`** (see Failed Tests above) and cross-browser / screen-reader checks.
- **Authenticated live Render `/agents` run with rotated Cloudflare token** (only unauthenticated `401` checks were executed against Render).
- **Live `AUTHORISED_ASSESSMENT` against an external target** (intentionally gated behind signed P3-J two-person approval and `KAV_AUTHORISED_ASSESSMENT_ENABLED=true`).
- **48-hour continuous monitoring soak** and **live `qwen2.5:1.5b` 60-record local benchmark**.

---

## 6. Known Limitations

- **Synthetic benchmark scope:** 7 assets and 6 local feed fixtures do not represent real banking-network accuracy.
- **Conservative environment classification (`42.9%`):** `classify_environment` returns `Unknown` when hostnames/titles lack explicit environment keywords rather than guessing `Production`.
- **jsDelivr `@version` regex gap:** `cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js` was not matched by the existing script fingerprint regex, accounting for the 2 CVE false negatives in the FinBank benchmark.
- **Attribution model:** `deterministic_logistic_v1` is a calibrated pure-Python logistic model rather than `scikit-learn` (kept lean for Docker free-tier image size).
- **No production readiness claim:** Security review, penetration testing, token rotation (Cloudflare, Hugging Face, Supabase DB password after judging), dedicated AWS/private VPC deployment, and signed P3-J authorisation are required before any real-world bank assessment.
