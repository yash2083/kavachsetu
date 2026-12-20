# UI acceptance checklist

Design rules live in [UI_DESIGN_SYSTEM.md](UI_DESIGN_SYSTEM.md). Automated checks run in `frontend/e2e/03-layout.spec.ts` at eight viewports (`1440x900`, `1280x800`, `1024x768`, `768x1024`, `390x844`, `360x800`, `1152x720` [125% zoom], `960x600` [150% zoom]) with `axe` checks at `1440` and `390`.

## Screen coverage

| Screen | Route | Automated Layout & axe | Human Walkthrough | Screen Reader |
|---|---|---|---|---|
| Sign in | `/` (unauthenticated) | E2E workflow | Open | Open |
| Overview | `/` | Yes (lab & demo) | Open | Open |
| Assets | `/assets` | Yes (lab & seed) | Open | Open |
| Domains & certificates | `/domains` | Yes (added to E2E) | Open | Open |
| Web applications | `/web-apps` | Yes (added to E2E) | Open | Open |
| Cloud & infrastructure | `/infrastructure` | Yes (added to E2E) | Open | Open |
| Asset detail & tabs | `/assets/:id` | Yes | Open | Open |
| Endpoints and APIs | `/endpoints` | Yes | Open | Open |
| Technologies | `/technologies` | Yes | Open | Open |
| Business services | `/services` | Yes | Open | Open |
| Findings & detail | `/findings`, `/findings/:id` | Yes | Open | Open |
| Third parties | `/third-parties` | Yes | Open | Open |
| Threat intelligence | `/threats` | Yes | Open | Open |
| Attack surface graph | `/graph` | Yes | Open | Open |
| ChokePoint analysis | `/choke-points` | Yes | Open | Open |
| Remediation | `/remediations` | Yes | Open | Open |
| Monitoring | `/monitoring` | Yes | Open | Open |
| Discovery jobs & detail | `/jobs`, `/jobs/:id` | Yes | Open | Open |
| Evidence centre & drawer | `/evidence`, `?evidence=<id>` | Yes | Open | Open |
| Reports & executive | `/reports`, `/reports/executive` | Yes | Open | Open |
| Passive import | `/import` | Yes | Open | Open |
| Intelligence sources | `/feeds` | Yes | Open | Open |
| Scope and controls | `/scopes` | Yes | Open | Open |
| Audit trail | `/audit` | Yes | Open | Open |
| System health | `/health` | Yes | Open | Open |
| Not found | `/missing` | Yes | Open | Open |

## Acceptance criteria

- Zero page/main overflow, zero clipped labels/buttons/tags, zero covered controls, and zero split short monospace links across all eight viewports.
- Status always uses shape plus text (colour only reinforces meaning); unknown backend values render a safe neutral label.
- Operating-mode banner (`LOCAL LAB`, `SIMULATED DATA`, `PUBLIC SEED DATA: NOT LIVE VERIFIED`, or `EMERGENCY STOP ENGAGED`) stays visible in the header.
- Core workflows succeed with keyboard navigation only.
- Reference screenshots are stored in `docs/evidence/ui/`.

## Open manual reviews

1. Human analyst walkthrough across all workflows (local lab, public seed, synthetic demo).
2. Screen-reader pass (VoiceOver / NVDA).
3. Safari and Firefox cross-browser verification (automated suite runs in Chrome).
