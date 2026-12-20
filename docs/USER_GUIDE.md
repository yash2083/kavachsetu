# User guide

## Quick start (local)

Requirements: Python `3.12`, Node `22.19+` (Node `24` matches CI), and Docker for the isolated Juice Shop lab.

```bash
python3.12 scripts/kav.py setup     # installs deps, builds UI, migrates DB, creates admin
python3.12 scripts/kav.py lab-up    # starts Juice Shop on 127.0.0.1:3000 only
python3.12 scripts/kav.py demo      # optional: adds Synthetic Demo workspace
python3.12 scripts/kav.py dev       # serves UI + API at http://127.0.0.1:8000 and starts worker
```

`setup` prints a one-time `admin` password unless `KAV_NEW_PASSWORD` (12+ characters) is set beforehand.

## Workspaces and operating modes

- **Local Lab (`LOCAL LAB`):** The only workspace permitted to run scans, strictly targeting loopback/private lab addresses.
- **AU Public Seed (`PUBLIC SEED DATA: NOT LIVE VERIFIED`):** Holds lawfully sourced public records imported from JSON files. Never contacted.
- **Synthetic Demo (`SIMULATED DATA`):** An invented bank with findings, third parties, threat indicators, attack paths and business services for demonstrations.

Switching workspaces remounts the active page so data never leaks across workspaces.

## Common workflows

1. **Run a safe lab scan:** Open **Scope and controls** → **Start scan** → preview the exact target URLs and pinned IP → confirm. Follow progress under **Discovery jobs**.
2. **Stop scanning immediately:** Use **Stop** on a job, **Kill switch** on a scope (admin), or **Emergency stop** in the header (admin/analyst; admin required to release).
3. **Import passive records:** Open **Import** and upload a JSON or URLhaus CSV file (max 2 MB) for seed records (`data/seed-imports/au-public-seed.json`), Certificate Transparency (`crt.sh`) exports, OpenAPI specs, ASN/network registry records, or threat indicators (KavachSetu JSON, MISP event, or URLhaus JSON/CSV). Imports never send network traffic.
4. **Update vulnerability feeds:** Run `python3.12 scripts/kav.py feeds` (downloads official NVD, KEV, EPSS and Debian feeds), or upload offline advisory JSON via the API (`POST /api/v1/feeds/{name}` for `nvd`, `kev`, `epss`, `debian`, `osv`, `ubuntu`, `redhat`).
5. **Triage findings and remarks:** Open **Findings**, inspect supporting/contradicting/missing evidence, record a review transition with reason, and draft/edit/approve an analyst remark. Without a configured local model (`KAV_MODEL_PROVIDER=none`), remarks use deterministic templates.
6. **Explore attack paths and simulate fixes:** Open **Attack surface graph**, **ChokePoint analysis**, and **Remediation** to inspect modelled paths to business services and run non-mutating what-if simulations (`patch`, `isolate`, `restrict`, `add_control`, `remove_dependency`).
7. **Configure monitoring schedules:** Open **Monitoring** to create a schedule (default 48-hour cadence, jitter, quiet hours). A schedule automatically goes on hold after blocks or circuit-breaker trips.
8. **Review evidence & audit trail:** Click any evidence link to open the hashed, redacted content drawer. Administrators and auditors can inspect the append-only **Audit trail**.

## Roles

- `platform_admin`: full access, scope management, emergency stop release, user management.
- `security_analyst`: runs/stops scans, reviews assets/findings/remarks, engages emergency stop, imports data.
- `vulnerability_manager`: reviews findings, remarks and remediation plans.
- `third_party_analyst`: reviews third-party dependencies and vendor classifications.
- `executive_reader`: read-only access to dashboards, summaries and approved views.
- `auditor`: read-only access including the append-only audit trail.
