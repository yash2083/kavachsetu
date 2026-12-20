# Known limitations

Last updated 20 December 2026.

## Intentional safety boundaries

- **No unauthorised non-lab scanning:** `KAV_AUTHORISED_ASSESSMENT_ENABLED` defaults to `false` (and is forbidden in hosted mode). Even when enabled locally, `ScopeGuard` requires a valid, unexpired, untampered two-person P3-J `AssessmentApproval` record covering all 15 checklist items (`backend/app/scope_guard.py`). Public seed records and real bank/vendor domains are never automatically treated as authorised targets.
- **No exploitation or auto-remediation:** KavachSetu never runs exploit payloads, brute-force checks, WAF evasion, proxy rotation or automatic changes to infrastructure.
- **No signed AU authorisation on file:** The P3-J two-person approval workflow is implemented and tested, while `docs/AU_PILOT_APPROVAL.md` remains unsigned; AU Small Finance Bank stays strictly passive (`PUBLIC_SEED` / `PASSIVE_INTELLIGENCE`).
- **Hosted copies are read-only demos:** In `free-demo` and `aws-demo` modes, scanning, worker jobs, DNS lookups, schedules and local model inference are disabled.

## Technical and data gaps

- **PostgreSQL 16 rerun pending:** The backend suite passed 256/258 on PostgreSQL 16 previously; 2 test-assumption fixes have not yet been rerun against PostgreSQL.
- **Evaluation set is small:** `data/evaluation/cve-cases.json` contains 24 synthetic cases (56 CVE pairs). It verifies non-regression, not real-world accuracy.
- **Product catalogue scope:** `matching.CATALOGUE` currently covers 11 products (`nginx`, `Apache HTTP Server`, `Microsoft IIS`, `PHP`, `OpenSSL`, `Express`, `jQuery`, `Angular`, `Bootstrap`, `WordPress`, `Drupal`).
- **Feed & intel connectors:** Offline parsers and fixtures exist for NVD, KEV, EPSS, Debian, OSV, Ubuntu, Red Hat, MISP and URLhaus. Live OpenCTI, HIBP and live passive Certificate Transparency network adapters are not built.
- **Local LLM disabled by default:** `KAV_MODEL_PROVIDER` defaults to `"none"` (deterministic template remarks). Both `ollama` and `llamacpp` loopback adapters exist and are pinned in `config/models.yaml`, but the full 60-record benchmark and M1 8 GB memory test with an active model remain open.
- **No vector store / embeddings:** Plain search is used (`P2-F` deferred by decision).
- **Cloud storage / scheduler adapters are boundaries only:** `S3EvidenceStore` and `EventBridgeSchedulerSpec` define contracts without pulling AWS SDK dependencies or connecting to AWS.
- **Optional OWASP crAPI lab:** Only Juice Shop is configured in `lab/docker-compose.yml`.

## Runtime and verification gaps

- **Node version sensitivity:** `frontend/package-lock.json` pulls `undici@8.14.1` (via `jsdom@31.3.0`), which requires Node `>=22.19` (Node 24 recommended as in CI/Docker). Node `22.14.0` fails to run `vitest`.
- **Not yet executed:** Soak run (`scripts/soak.py`), real 48-hour monitoring cycle, full 60-record local model benchmark, Safari/Firefox checks, screen-reader pass and human analyst walkthrough.
- **Not deployed:** Neither the Render/Supabase free demo nor the AWS CloudFormation stack has been applied.
