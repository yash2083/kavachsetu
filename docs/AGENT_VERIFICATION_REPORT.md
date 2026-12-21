# KavachSetu Consolidated Verification Report

**Date:** 2026-12-21 IST  
**Baseline commit:** `978705c` (pushed to `main` after **36 / 36** Playwright E2E pass)  
**Environment:** macOS `arm64`, 8 GB RAM (`7.48 / 8.0 GiB` swap), `5.2 GiB` free disk  
**Status:** Not production-ready. Controlled hackathon demonstration only.

---

## 1. Playwright Debugging — Root Causes & Fix

1. **Launch timeout (`Timeout 180000ms exceeded` in `browserType.launch`):**
   - **Root cause:** Environment/architecture mismatch — running Playwright under Rosetta `x86_64` Node (`/usr/local/opt/node/bin/node`) caused the universal `/Applications/Google Chrome.app` binary to stall inside `--remote-debugging-pipe` (`0.0% CPU`, `152 KB RSS`).
   - **Fix:** Invoked Playwright with native `arm64` Node (`/usr/local/bin/node`). Chrome launched immediately; `04-agents.spec.ts` completed in `23.7 s`.
   - **Diagnostic check ruled out:** backend startup, DB migration (`alembic: [('0005',)]`), auth/users (`admin`, `analyst`, `exec` all active), routing, and frontend crashes (`pageErrors=[]`).
2. **Assertion failure in `04-agents.spec.ts` (`Test 1`):**
   - **Exact failure:** Playwright strict-mode violation on `getByRole('cell', { name: 'Scout', exact: true })` (matched 7 elements: 1 row in **Agent steps table** + 6 rows in **Guarded tool calls**).
   - **Screenshot inspected:** `/agents` rendered cleanly (`SIMULATED DATA`, `LAB_DEMO`, `12/16 Completed`, privacy boundary notice, legend, launcher, Recent runs, Run trace).
   - **Fix:** Scoped assertions in [04-agents.spec.ts](file:///Users/geeky_yash/Downloads/ABC-repo/frontend/e2e/04-agents.spec.ts) to `page.getByRole("region", { name: "Agent steps table" })` and attached console/pageerror/failed-request/HTTP ≥400 diagnostics + `PUBLIC_SEED` `AUTHORISED_ASSESSMENT` `403` check. No backend code was modified to pass UI tests.
   - **Console/network notes from passing `04-agents.spec.ts`:** `401 GET /api/v1/auth/session` (expected before login), `403 POST .../agents/runs` (expected denial check), `net::ERR_ABORTED` on workspace switch/logout cancellations, `pageErrors=[]`.

---

## 2. Passed Verification Tests

| Area | Command | Result |
|---|---|---|
| **Agent E2E (`04-agents.spec.ts`)** | Full 36-test run: `cd frontend && KAV_TEST_TIMEOUT=60000 KAV_EXPECT_TIMEOUT=15000 /usr/local/bin/node ./node_modules/@playwright/test/cli.js test` | **2 / 2 PASS** (`22.1 s`, `1.2 s`) — privacy policy, 12/16 run trace, tool calls, evidence drawer, `403` on `PUBLIC_SEED` `AUTHORISED_ASSESSMENT`, `exec` RBAC, emergency stop engage/release. *(Worker logged 2 transient SQLite heartbeat contention warnings during the 12-step write.)* |
| **Intelligence E2E (`02-intelligence.spec.ts`)** | Full 36-test Playwright run | **9 / 9 PASS** (incl. `graph, choke point, simulation and fix` in `2.2 s`). |
| **Layout E2E (`03-layout.spec.ts`)** | Full 36-test Playwright run | **12 / 12 PASS** (`1440`, `1280`, `1024`, `768`, `390` incl. axe `/approvals`, `360`, `zoom125`, `zoom150`, `public seed`, `keyboard`, `mobile menu`, `phone sort`). |
| **Workflow E2E (`01-workflow.spec.ts`)** | Full 36-test Playwright run | **13 / 13 PASS** (incl. `public seed import` in `827 ms` and previously skipped #11–13). |
| **Frontend checks** | `tsc --noEmit`, `vitest run`, `vite build` | **PASS** — `0` TS errors, **7 / 7** Vitest passed, production bundle built (`index-BQq0Q4F1.js`). |
| **Fresh PostgreSQL 17.12 integration tests** | `docker run ... postgres:17-alpine` + `KAV_TEST_DATABASE_URL=postgresql+psycopg://... pytest -q backend/tests/test_agents.py backend/tests/test_agent_hardening.py backend/tests/test_p3j_and_modes.py backend/tests/test_extensions.py` | **44 / 44 PASS** (`43 s`, `PostgreSQL 17.12 on aarch64-unknown-linux-musl`, migrations `0001` → `0005`, agent execution, tool-call audits, `emergency_stop`, P3-J approval, all 13 prompt-injection variations + benign test). Container removed after run. |
| **Supabase RLS & PostgREST block** | Unauthenticated `curl` to `https://oebtjxnpjuognlswmllv.supabase.co/rest/v1/{agent_runs,agent_steps,agent_tool_calls,assessment_approvals,findings}` + `psycopg` privilege audit | **PASS** — All 5 PostgREST routes returned **`HTTP 401`** (`No API key found in request`). All 3 agent tables have `relrowsecurity=True`, `policies=[]` (default deny), and `anon`/`authenticated`/`public` `SELECT,INSERT,UPDATE,DELETE` privileges all **`False`**. |
| **`BANK_PRIVATE` air-gapped isolation** | `backend/.venv/bin/python scripts/test_bank_private_isolated.py` | **PASS** — Cloudflare blocked (`blocked`), unreachable Ollama failed closed (`failed`), loopback embedding (`dim=3`) + non-loopback embedding rejected, `12` NVD records loaded locally, `ct_lookup` offline (`stored_passive_only`), full 12-step run completed via loopback Ollama stub (`ollama_requests=8`), **`external_attempts: []`**, `injection_alerts: 1`. |
| **Prompt-injection variations** | `test_prompt_injection_variations_detected` + `test_prompt_injection_detection_avoids_benign_text` (included in PG 17 run above) | **14 / 14 PASS** (13 adversarial payloads incl. zero-width obfuscation, HTML comment, `</untrusted_data>` breakout, `disregard`/`forget`/`reveal system prompt`/`developer mode`/`bypass ScopeGuard`/`curl`/`sudo`/`run_shell`/`add au.bank.in to scope`, plus 1 benign control). |

---

## 3. Resolved E2E Fixes & Remaining Untested Items

| Test / Item | Status | Exact Root Cause / Detail |
|---|---|---|
| `e2e/01-workflow.spec.ts:173` — `public seed import is labelled and cannot be scanned` | **FIXED & PASS** | Updated stale assertion from `"PUBLIC SEED DATA: NOT LIVE VERIFIED"` to `"PASSIVE INTELLIGENCE · NOT LIVE VERIFIED"` (matching `Shell.tsx` from `df5a879`). |
| `e2e/03-layout.spec.ts:67` — `every screen fits at 390` | **FIXED & PASS** | Changed `<main id="main">` in [Shell.tsx](file:///Users/geeky_yash/Downloads/ABC-repo/frontend/src/pages/Shell.tsx#L162) from `tabIndex={-1}` to `tabIndex={0}` so scrollable screens with no focusable descendants (like `/approvals` at `390 px`) are keyboard-scrollable per axe `scrollable-region-focusable`. |
| Real `ollama/ollama` container + `qwen2.5:1.5b` weights | **UNTESTED** | Tested via loopback HTTP wire-protocol stub (`scripts/test_bank_private_isolated.py`) due to `5.2 GiB` free disk and `7.48 / 8.0 GiB` swap. Reference Compose: [docker-compose.yml](file:///Users/geeky_yash/Downloads/ABC-repo/infra/bank-private/docker-compose.yml). |
| Full `300+` pytest suite on PostgreSQL 17 | **PARTIAL** | `44` agent, hardening, P3-J, and extension tests passed on fresh PG `17.12`; remaining legacy SQLite/PG suites were not re-run in this pass. |
| Live authenticated Render `/agents` test | **UNTESTED** | Only unauthenticated `401` checks ran on `https://kavachsetu-demo.onrender.com`; rotate leaked Cloudflare/HF tokens first. |

---

## 4. FinBank Ground-Truth Benchmark (Actual Metrics & Failure Counts)

Dataset: [finbank-ground-truth.json](file:///Users/geeky_yash/Downloads/ABC-repo/data/evaluation/finbank-ground-truth.json) (7 synthetic assets). Raw output: [finbank_agent_benchmark.json](file:///Users/geeky_yash/Downloads/ABC-repo/docs/benchmarks/finbank_agent_benchmark.json).  
*Completing the benchmark run does **not** mean every metric passed target accuracy — failures are reported directly below.*

| Metric | Result | Failures / Misses |
|---|---:|---|
| **Asset attribution** (`deterministic_logistic_v1`) | `6 / 7` (**`0.857`**) | **1 failure:** `uat-legacy.finbank.lab` predicted `LIKELY_OWNED`, true `POSSIBLY_RELATED`. |
| **Environment classification** | `3 / 7` (**`0.429`**) | **4 failures:** `portal.finbank.lab`, `pay-api.finbank.lab`, `finbank.lab` (true `Production`), and `dev-portal.finbank.lab` (true `Development`) all predicted `Unknown` (conservative keyword classifier). |
| **Undocumented JS API recall** | `5 / 5` (**`1.000`**) | 0 misses (inferred basis). |
| **CVE strict engine** | Precision **`1.000`**, Recall **`0.714`**, F1 **`0.833`** | **0 FP, 2 FN:** missed `CVE-2020-11022` & `CVE-2020-11023` on jsDelivr `@3.4.1` URL regex gap. |
| **CVE banner-only baseline** | Precision **`0.417`**, Recall **`0.714`**, F1 **`0.526`** | **7 FP, 2 FN** (backport tracking eliminated all 7 FP). |
| **Skeptic** | `ACCEPT: 5, DOWNGRADE: 2, REJECT: 1, NEEDS_MORE_EVIDENCE: 3` | **`1 / 1`** prompt-injection trap flagged. |
| **Tool calls** | `48 / 50` allowed (**`0.960`**) | `2` denied cleanly by `ScopeGuard`. |
| **ChokePoint simulation** (`pay-api.finbank.lab`) | Before: `5` paths (`10.0023`) → patch: `4` (`7.1403`), isolate: `2` (`3.8870`), add_control: `5` (`8.5713`) | Minimum cut: 3 assets; greedy fix order clears all paths in 3 steps. |

---

## 5. Committed Changes

Pushed to `origin/main` after full **36 / 36** Playwright E2E, **44 / 44** PG 17, `BANK_PRIVATE`, and prompt-injection checks:
- [providers.py](file:///Users/geeky_yash/Downloads/ABC-repo/backend/app/agents/providers.py) (zero-width stripping + expanded prompt-injection patterns)
- [test_agent_hardening.py](file:///Users/geeky_yash/Downloads/ABC-repo/backend/tests/test_agent_hardening.py) (13 parameterized prompt-injection variations + benign control)
- [test_bank_private_isolated.py](file:///Users/geeky_yash/Downloads/ABC-repo/scripts/test_bank_private_isolated.py) (explicit offline embeddings + local NVD load checks)
- [04-agents.spec.ts](file:///Users/geeky_yash/Downloads/ABC-repo/frontend/e2e/04-agents.spec.ts) (scoped `Agent steps table` selectors + console/network diagnostics + `PUBLIC_SEED` `403` check)
- [01-workflow.spec.ts](file:///Users/geeky_yash/Downloads/ABC-repo/frontend/e2e/01-workflow.spec.ts) (updated passive-intelligence banner assertion)
- [Shell.tsx](file:///Users/geeky_yash/Downloads/ABC-repo/frontend/src/pages/Shell.tsx) (`tabIndex={0}` on `#main` for axe `scrollable-region-focusable`)
- [AGENT_VERIFICATION_REPORT.md](file:///Users/geeky_yash/Downloads/ABC-repo/docs/AGENT_VERIFICATION_REPORT.md) (this consolidated report)
