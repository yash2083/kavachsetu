# Test strategy

KavachSetu treats tests as release gates. No feature, work package or deployment stage is marked accepted while a required test fails or has not been executed.

## Test levels

| Level | Command | Covers | Dependencies |
|---|---|---|---|
| Static checks & secret scan | `scripts/kav.py lint`, `scripts/kav.py secrets` | Formatting (`ruff`), lint rules, strict typing (`mypy`, `tsc`), credential/forbidden-file scan | None |
| Backend unit, security, pipeline & API | `pytest -m "not lab"` | Normalisation, redaction, ScopeGuard, DNS rebinding, redirects, circuit breakers, auth/RBAC/CSRF, workspace isolation, feeds (`nvd`, `kev`, `epss`, `debian`, `osv`, `ubuntu`, `redhat`), CVE matching & backports, URLhaus/MISP imports, LLM guard & fallback (`ollama`, `llamacpp`), graph/ChokePoint/simulation, schedules, storage/scheduler adapters, migrations, backup/restore, hosted-mode & full-disk hardening | SQLite (and PostgreSQL 16 when available) |
| Frontend component tests | `npm test` (`vitest`) | Formatting, untrusted-text rendering, list filter/URL/chip state, empty/filtered-empty/error states, CSRF & sign-out client handling | Node >=22.19 (or Node 24/25) |
| Lab integration tests | `scripts/kav.py test-lab` (`pytest -m lab`) | Ground-truth discovery against pinned OWASP Juice Shop on `127.0.0.1:3000` | Docker (loopback only) |
| Browser end-to-end & accessibility | `scripts/kav.py e2e` (`playwright`) | Full workflows on real API/worker/lab, emergency stop, scope refusal, public seed import, intelligence/graph/choke-point/simulation/schedule flows, layout overflow/overlap/clipping across 8 viewports, `axe` WCAG 2.0–2.2 checks, keyboard-only navigation | Docker lab + Chrome/Edge |
| Evaluation & benchmarks | `python -m app.manage evaluate`, `python -m app.intel.benchmark` | Labelled CVE applicability precision/recall/F1 vs banner-only baseline; local LLM schema validity, guard acceptance, prompt-injection resistance, latency | Offline fixtures (evaluation); optional local Ollama (benchmark) |
| Hosted smoke check | `scripts/hosted_check.py` | Container startup, security headers, read-only hosted enforcement, scan refusal | Docker / target URL |
| Soak test | `scripts/soak.py` | Extended API/worker stability and memory drift | Running local stack |

## Rules

- Never skip, `xfail`, delete or weaken a failing test to get a green result.
- Keep `backend/tests/test_lab.py` strictly loopback-only; never point tests at real third-party or bank infrastructure.
- Record actual commands, hardware, dates, results and open gaps in [TEST_RESULTS.md](TEST_RESULTS.md).
- Map every requirement and work package to concrete automated or manual evidence in [TEST_MATRIX.md](TEST_MATRIX.md).
