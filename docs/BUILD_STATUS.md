# Build status

Last updated 20 December 2026. Package names follow the owner's three-phase build plan.

**Accepted** means that every check that could run here has passed and is recorded in [TEST_RESULTS.md](TEST_RESULTS.md). **Open** lists what still has to happen; nothing is hidden behind an accepted label.

## Phase 1: foundation, safe discovery and inventory

| Package | State | Open |
|---|---|---|
| P1-A Repository baseline | Accepted; verified on macOS `arm64` 8 GB | None (note Node >=22.19 required for `vitest`) |
| P1-B Data model | Accepted on SQLite and PostgreSQL 16 (279 passed, 2 skipped) | None |
| P1-C to P1-H | Accepted; passive `crt.sh` adapter (`ct_adapter.py`) & UI added | Optional `crAPI` lab compose file added (not started on constrained disk) |
| P1-I Interface | Automated checks pass (`01-workflow` 13/13 on Mac M1) | Human analyst walkthrough, screen-reader pass |
| P1-J Hardening | Full-disk, hosted & lab tests pass; 2-min soak: 24,759 req, 0 errors, flat FDs | Post-warmup longer soak run, owner sign-off |

## Phase 2: intelligence

| Package | State | Open |
|---|---|---|
| P2-A Feeds | Accepted; live verified for NVD, KEV, EPSS, Debian, OSV, Ubuntu & Red Hat | Full scheduled sync job (manual/CLI today) |
| P2-B, P2-C Matching and false positives | Accepted with Debian, Ubuntu & RHEL backport checks | A larger, independent labelled set |
| P2-D False negatives | Measured for CVEs and lab routes | Other finding types |
| P2-E, P2-I Local model and remarks | Ollama & `llama.cpp` loopback adapters, `config/models.yaml`, strict guard & 60/60 template fallback | Live 60-record LLM benchmark (Ollama not installed; off by default) |
| P2-F Embeddings | `retrieval.py`: lexical ranked evidence search wired into `/search` + pluggable loopback `OllamaEmbeddingProvider` | Vector store deferred; embedding model unbenchmarked |
| P2-G Third parties | Accepted | None |
| P2-H Threat intelligence | Accepted for JSON, MISP and URLhaus JSON/CSV import | Live OpenCTI / HIBP feeds that need keys/approval |

## Phase 3: decisions, monitoring and deployment

| Package | State | Open |
|---|---|---|
| P3-A to P3-D Graph, risk, ChokePoint, what-if, remediation | Accepted | None |
| P3-E 48-hour schedule | Accepted with a simulated clock | A real 48-hour run |
| P3-F Interface | Dedicated `/domains`, `/web-apps`, `/infrastructure`, `/approvals` views, graph provenance legend (`live verified` / `passive` / `inferred` / `simulated`), evidence search dropdown & CT lookup panel | Full 34-test E2E rerun on non-swap-pressured host; human & screen-reader reviews |
| P3-G Portability | Container tested locally; `storage.py` wired into `store.py`/`inventory.py`, `scheduler.py` wired into `worker.py` | Wire live S3 / EventBridge only after AWS approval |
| P3-H, P3-I AWS | Template linted, layout emulated | Never applied; needs the account and approval |
| P3-J Approval workflow | Implemented (`assessment_approvals`, migration `0004`, SHA-256 `document_hash`, 15-item checklist, two-person separation, self-approval denial, revoke-kills-scope, API & `/approvals` UI); `KAV_AUTHORISED_ASSESSMENT_ENABLED` defaults to `false` and stays hard-disabled in hosted mode | Signed written authorisation from target owner before enabling on real targets |
| P3-K Handover | All required docs written (`TEST_STRATEGY`, `TEST_MATRIX`, `UI_ACCEPTANCE`, `KNOWN_LIMITATIONS`, `USER_GUIDE`) | Owner acceptance |

## Deployment

| Stage | State |
|---|---|
| Free demo | **Live & verified** at `https://kavachsetu-demo.onrender.com` (Render Singapore free tier + Supabase Mumbai `ap-south-1` PostgreSQL 17; RLS enabled, Data API grants revoked, `hosted_check.py` **22/22 passed**) |
| AWS | Prepared; only after the free demo is accepted |
| Assessment of real systems | Disabled in code |
