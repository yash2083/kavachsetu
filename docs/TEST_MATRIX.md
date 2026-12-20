# Test matrix

Maps each work package in the three-phase build plan to its concrete verification in this repository. Detailed requirement rows (`R01`–`R56`) remain in [REQUIREMENTS_TRACEABILITY.csv](REQUIREMENTS_TRACEABILITY.csv).

| Work Package | Primary Automated Tests | Additional Evidence / Status |
|---|---|---|
| P1-A Repo baseline | `.github/workflows/quality.yml`, `scripts/secret_scan.py`, `scripts/kav.py quality` | Verified on macOS `arm64` 8 GB (see `TEST_RESULTS.md`) |
| P1-B Data model & migrations | `backend/tests/test_operations.py`, `backend/tests/test_api.py::test_audit_is_append_only` | SQLite verified; PostgreSQL 16 rerun pending after 2 test fixes |
| P1-C ScopeGuard & controls | `backend/tests/test_scope_guard.py`, `backend/tests/test_scanner.py` | Non-lab scopes hard-disabled (`AUTHORISED_ASSESSMENT_AVAILABLE = False`) |
| P1-D Local lab | `backend/tests/test_lab.py`, `lab/docker-compose.yml` | Pinned Juice Shop on `127.0.0.1:3000`; crAPI optional/not added |
| P1-E Public seed import | `backend/tests/test_api.py`, `frontend/e2e/01-workflow.spec.ts` | `data/seed-imports/au-public-seed.json`; never contacts listed hosts |
| P1-F Controlled discovery | `backend/tests/test_scanner.py`, `backend/tests/test_units.py` | Live passive CT adapter not built (file export import supported) |
| P1-G Endpoints & APIs | `backend/tests/test_units.py`, `backend/tests/test_lab.py`, `frontend/e2e/01-workflow.spec.ts` | CSV export & filtering covered |
| P1-H Fingerprinting & env | `backend/tests/test_units.py`, `backend/tests/test_lab.py` | Versions never invented; TLD ignored for env labels |
| P1-I SOC dashboard (v1) | `frontend/tests/components.test.tsx`, `frontend/e2e/01-workflow.spec.ts`, `frontend/e2e/03-layout.spec.ts` | Human analyst walkthrough & screen-reader pass open |
| P1-J Hardening | `backend/tests/test_hardening.py`, `backend/tests/test_operations.py`, `scripts/soak.py` | Full-disk & hosted-refusal tests pass; soak run open |
| P2-A Feeds | `backend/tests/test_intel.py`, `backend/tests/test_extensions.py` | NVD, KEV, EPSS, Debian, OSV, Ubuntu, Red Hat parsers covered with fixtures |
| P2-B Tech-to-CVE matching | `backend/tests/test_intel.py`, `backend/tests/test_extensions.py` | Debian, Ubuntu & RHEL backport checks covered |
| P2-C False-positive reduction | `backend/tests/test_intel.py::test_labelled_evaluation_does_not_regress` | Deterministic Judge/Skeptic/Validator; 24-case synthetic set |
| P2-D False-negative measurement | `backend/app/intel/evaluate.py`, `docs/evidence/cve-evaluation.json` | Covers CVEs & lab routes; larger independent set open |
| P2-E Local LLM adapter | `backend/tests/test_intel.py`, `backend/tests/test_extensions.py`, `config/models.yaml` | Ollama + llama.cpp adapters tested with fakes; full 60-record benchmark open |
| P2-F Embeddings & retrieval | `backend/tests/test_api.py` (search) | Plain search only; vector store deferred by decision |
| P2-G Third-party exposure | `backend/tests/test_intel.py`, `frontend/e2e/02-intelligence.spec.ts` | Evidence-backed provider classification & review |
| P2-H Threat intelligence | `backend/tests/test_intel.py`, `backend/tests/test_extensions.py` | JSON, MISP, URLhaus JSON/CSV & lookalikes covered; OpenCTI/HIBP not built |
| P2-I Analyst remarks | `backend/tests/test_intel.py`, `backend/tests/test_decisions.py` | Strict JSON/fact guard, template fallback, human approval |
| P2-J Phase 2 acceptance | `backend/tests/test_intel.py`, `frontend/e2e/02-intelligence.spec.ts` | Full model benchmark & memory-pressure run with model open |
| P3-A Attack-surface graph | `backend/tests/test_decisions.py`, `frontend/e2e/02-intelligence.spec.ts` | Every edge carries basis/confidence/evidence |
| P3-B Risk prioritisation | `backend/tests/test_intel.py::test_risk_is_transparent_and_handles_missing_values` | Weights in `config/risk.json` |
| P3-C ChokePoint analysis | `backend/tests/test_decisions.py` | Minimum-cut verified against brute force |
| P3-D What-if simulation | `backend/tests/test_decisions.py`, `frontend/e2e/02-intelligence.spec.ts` | Non-mutating graph copy |
| P3-E 48-hour monitoring | `backend/tests/test_decisions.py`, `frontend/e2e/02-intelligence.spec.ts` | Simulated clock; real 48-hour run open |
| P3-F Final SOC dashboard | `frontend/e2e/03-layout.spec.ts` | Dedicated `/domains`, `/web-apps`, `/infrastructure` views added |
| P3-G Portability | `backend/tests/test_extensions.py`, `Dockerfile`, `scripts/hosted_check.py` | `storage.py` & `scheduler.py` adapters tested; S3/EventBridge not wired to cloud SDKs |
| P3-H/I AWS template | `infra/aws/template.yaml`, `docs/DEPLOYMENT_AWS.md` | Not applied to AWS; needs owner approval & account check |
| P3-J AU readiness gate | `docs/AU_PILOT_APPROVAL.md`, `backend/tests/test_scope_guard.py` | Blocked by design; two-person approval workflow not built |
| DEPLOY-FREE | `infra/free-demo/render.yaml`, `scripts/hosted_check.py` | Prepared only; not deployed |
