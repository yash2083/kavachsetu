# Test results

## 21 December 2026 — P3-J approval workflow, three modes, TLS & passive DNS

| Suite / Check | Result |
|---|---|
| `scripts/kav.py quality` (Node `v25.6.1`) | Pass — exit 0 (`ruff` 64 files, `mypy` 46 files, `tsc`, `secret_scan`, `vite build`) |
| Backend `pytest -m "not lab"` (SQLite, incl. `test_p3j_and_modes.py`) | **286 passed**, 2 deselected (93.81 s) |
| Frontend `vitest run` (Node `v25.6.1`) | **7 passed** (3.17 s) |
| Alembic migration `0004` (`assessment_approvals`, `scopes.approval_id`) | Applied locally (`Database is up to date`) and tested in `test_p3j_and_modes.py` & `test_operations.py` |
| Backend `pytest -m lab` (Juice Shop on `127.0.0.1:3000`) | **2 passed** (6.64 s) |

---

## 20 December 2026 — Free hosted demo deployment (`DEPLOY-FREE`)

**Service:** `https://kavachsetu-demo.onrender.com` (Render free Docker web service, Singapore, commit `d323be4c7bdf`)
**Database:** Supabase free PostgreSQL `17.12.0.010` (`ap-south-1`, Session pooler IPv4, `sslmode=require`)
**Data:** `SYNTHETIC` workspace only (1 org, 22 assets, 28 findings, 5 third parties, 5 threat indicators, 2 users: `admin`, `viewer`). Scanning, worker, DNS and model are disabled in hosted mode.

| Check | Result |
|---|---|
| Render Docker build & `hosted-start` | Pass — live at `https://kavachsetu-demo.onrender.com` (`GET /api/v1/health` `200`, ~186–194 ms steady state) |
| Unauthenticated live security checks (12 checks) | **12/12 pass** — health `200`, React UI `200`, HSTS (`max-age=31536000`), CSP, `X-Robots-Tag: noindex`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, no CORS reflection, OpenAPI hidden (`404`), `/organisations` returns `401`, wrong password returns `401` |
| Supabase schema & trigger check | Pass — Alembic revision `0003`, `audit_append_only` trigger present on `audit_events` |
| Supabase Data API hardening | **Pass** — enabled RLS on all **39** `public` tables and ran `REVOKE ALL ON TABLE ... FROM anon, authenticated`; verified `SET LOCAL ROLE anon; SELECT count(*) FROM public.users` raises `InsufficientPrivilege`; Render health stayed `200 {"status":"healthy"}` |
| Authenticated `hosted_check.py` smoke test | **22/22 passed, 0 failed** (19 s) — viewer login accepted, `SYNTHETIC` workspace only, all 9 read routes `200`, hosted environment & release reported, all 3 write attempts (`scans`, `seed`, `scopes`) refused with `403` |

---

## 20 December 2026 — Apple Silicon 8 GB verification & Phase 2–3 extensions

**Machine:** macOS 26.1, Apple Silicon (`arm64`), 8 GB RAM (`8,589,934,592` bytes), ~12 GiB free disk. Python `3.12.15` (`uv`), Node `v25.6.1` (`x64` Homebrew; default `v22.14.0` `arm64` fails `vitest` due to `undici@8.14.1`), Docker `29.1.3`, Google Chrome.
**Data:** Local Juice Shop `v20.5.0` on loopback (`127.0.0.1:3000`), offline feed fixtures, synthetic demo data. No bank or vendor system was contacted.

| Suite / Check | Result |
|---|---|
| `scripts/kav.py setup` (Python `3.12.15`) | Pass (50 s) |
| `scripts/kav.py quality` (Node `v25.6.1`) | Pass — exit 0 |
| `ruff format --check` / `ruff check` | Pass (61 files) |
| `mypy` | Pass (45 source files) |
| `tsc --noEmit` | Pass |
| `scripts/secret_scan.py` | Pass (no findings) |
| Backend `pytest -m "not lab"` (SQLite, incl. `test_extensions.py`) | **281 passed**, 2 deselected (89.53 s) |
| Backend `pytest -m "not lab"` (**PostgreSQL 16**) | **279 passed, 2 skipped** (SQLite-only), **2 deselected** (lab) in 154.84 s |
| Live feed verification (`osv`, `ubuntu`, `redhat`) | **Pass:** `OSV: ok (2)`, `Ubuntu: ok (9)` (single-CVE endpoint), `Red Hat: ok (23)` (after PK dedup fix) |
| Soak test (`scripts/soak.py 2`) | **24,759 requests, 0 errors, 10 lab scans**; flat FDs (`api` 11→11, `worker` 6→6). Exited `1` (`Growing: ['worker', 'api']`): cold-to-warm RSS ramp (`worker` 47.8→81.8 MB, `api` 63.5→100.5 MB) |
| 60-record LLM benchmark (`benchmark.py`) | Ollama not installed (`8.4 GiB` free disk / `4.15 GiB` swap used); **60/60** records passed deterministic template fallback |
| Backend `pytest -m lab` (Juice Shop on `127.0.0.1:3000`) | **2 passed** (6.94 s) |
| Frontend `vitest run` (Node `v25.6.1`) | **7 passed** (3.04 s) |
| Frontend `vite build` | Pass (2.49 s) |
| Playwright E2E (`KAV_TEST_TIMEOUT=180000 KAV_EXPECT_TIMEOUT=20000`, Chrome) | **18 passed** (`01-workflow.spec.ts` **13/13** + first 5 of `02-intelligence.spec.ts`); test 19 (`graph`) timed out waiting for `.graph-canvas canvas`; `03-layout` hit 300s/20s timeouts under host swap + Rosetta `x64` Node (canceled after test 30); rerun pending on low-swap host / native Node 24 |

### Apple Silicon 8 GB resource & latency measurements

| Measure | Value |
|---|---|
| API RSS (idle + light load) | `172.4 MB` |
| Worker RSS | `72.8 MB` |
| Juice Shop container (`512 MiB` limit) | `117.4 MiB` (`22.93%`) |
| `POST /api/v1/auth/login` | `67.7 ms` |
| `GET /api/v1/organisations` | `6.1 ms` |
| `GET /api/v1/system-health` | `7.3 ms` |
| `GET /api/v1/organisations/{demo}/overview` (avg of 20 calls) | `6.1 ms` |

---

## 17 December 2026 — Prior run (Windows)

Run on 17 December 2026 by the coding agent (Claude Opus 5.5).

**Machine:** Windows 11, Intel i7-10610U, 16 GB. Python 3.12.7, Node 24.20, Docker 29.8.2, Chrome. This is not the target MacBook Air M1.
**Data:** a local fixture website, Juice Shop v20.5.0 on loopback, and one public-record file. No bank or vendor system was contacted.

## Phases 2 and 3

| Suite | Result |
|---|---|
| Backend on SQLite (intelligence, graph, schedule, DNS, reports added) | 258 passed before the final hardening tests; those 10 passed separately |
| Backend on PostgreSQL 16 | 256 of 258 passed; the two failures were test assumptions, corrected but not rerun on PostgreSQL |
| Browser | 34 passed, every screen at eight sizes |
| Hosted container with PostgreSQL (`scripts/hosted_check.py`) | 38 checks passed, 96 MB |
| AWS instance layout, emulated locally | Passed, 78 MB |
| Live download of NVD, KEV, EPSS and Debian data | Passed |

After eight layout fixes the browser suite was run again. The soak run and the full model benchmark are still open. A 12-record trial of `qwen2.5:1.5b` took a median of 12 seconds per remark on this PC, and the checks rejected 5 of 12 drafts, so the template matters.

## Phase 1 summary

| Suite | Command | Result |
|---|---|---|
| Clean clone, full setup | `setup` | Pass, 71 s |
| Lint, format, types, secret scan | `quality` | Pass |
| Backend unit, security, pipeline, API and operations | `test` | 163 passed |
| Lab ground truth | `test-lab` | 2 passed |
| Interface components | `test` | 7 passed |
| Browser workflows, layout and accessibility | `e2e` | 25 passed |
| Quality gate in CI on Linux, macOS (Apple Silicon) and Windows | [run 50013440935](https://github.com/Mish-atul/ABC-repo/actions/runs/50013440935) | Pass |
| Known vulnerabilities in dependencies | `pip-audit`, `npm audit` | None found |

## What each level covers

- **Unit:** host and URL parsing, redaction, fingerprints, environment rules, parsers, diff, CSV.
- **ScopeGuard:** allow and deny cases for hosts, ports, paths, addresses, dates, windows, kill switches and metadata addresses.
- **Pipeline, over real sockets:** blocks, server errors, latency, redirects, DNS rebinding, budgets, pause, stop, oversized content, worker crash, repeated absence.
- **API:** every route without a session, the role matrix, workspace isolation, unsafe scopes, idempotency, imports, exports, audit immutability.
- **Operations:** migrations up and down, backup, restore, corrupt backup, bad configuration.
- **Browser:** full workflows on the real API, worker and lab; API outage; expired session; keyboard-only use; every screen at eight sizes.

## Lab accuracy

One scan sent 50 requests in about 3 seconds. All nine known routes in the ground-truth list were found with the right basis, and 27 of 41 inferred routes answered. The other 14 returned a server error to a bare GET, so they stay inferred. Express was detected as the range `^4.22.1` and Angular with no version, which is what the lab reveals.

This list is small and was made from the same lab. It shows that nothing regressed; it is not a recall figure for real systems.

## Resource use

| Measure | Value |
|---|---|
| API and worker, idle | 162 MB (plus 21 MB for the launcher) |
| API and worker, peak during a lab scan | 172 MB |
| Juice Shop container | 113 MB, capped at 512 MB |
| Overview API, 100 calls | 10 ms median, 16 ms at p95 |
| Asset, endpoint and evidence lists, 100 calls each | 7 to 8 ms median, 8 to 9 ms at p95 |

The inventory was small (4 assets, 43 endpoints). Larger data sets have not been measured.

## Defects found by these tests and fixed

| Defect | Found by | Fix |
|---|---|---|
| A paused scan locked the database, so it could not be resumed or stopped | Pause test | Commit before waiting |
| `.dev` and `.test` domains were labelled Development or Testing | Unit test | Ignore the top-level domain |
| Confirmed routes were counted twice | First lab scan | Promote the existing row |
| Assets looked "active" after being seen twice in one scan | Code review | Compare by job |
| Closing a dialog lost keyboard focus | Keyboard test | Close natively before removal |
| Invisible sort buttons stayed in the tab order on phones | Covered-control check | Separate phone sort control |
| Mode banner sat outside any page landmark; links in text relied on colour | axe | Moved into the header; underlined |
| Menu button showed on desktop; dialog text touched the edge; permitted scopes showed a neutral dash; short URLs split across lines | Looking at screenshots | Fixed, with checks added |

Two early browser-test failures were mistakes in the tests themselves (an ambiguous link name, and typing before the page was ready).

## Lab isolation

`docker inspect` shows the port bound to 127.0.0.1 only, no mounts and all capabilities dropped. After `lab-down`, the container and network were gone and port 3000 was closed.

## Not tested

MacBook Air M1 memory, PostgreSQL, Safari and Firefox, screen readers, a human analyst walkthrough, long soak runs, a full disk, and data sets larger than the lab.
