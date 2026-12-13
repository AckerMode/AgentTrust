# AgentTrust — Pre-Submission Checklist

## 1. Local Verification (Before Pushing / Deploying)
- [x] Run `.\scripts\lint.ps1` (Go vet, gofmt, TypeScript `tsc --noEmit`)
- [x] Run `.\scripts\build.ps1` (Open Agentic Web build, React `dist`, Go binary `bin\agenttrust.exe`)
- [x] Run `.\scripts\check-agentic-web.ps1` (`build_network.mjs --check` & `check_partner.mjs`)
- [x] Run `.\scripts\test.ps1` (Go unit/integration tests + Vitest frontend tests)
- [x] Run `.\scripts\test.ps1 -IncludeE2E` (Playwright full E2E including Sandbox & cross-origin caller)
- [x] Verify `git status` excludes `.env`, `data/*.db`, `bin/`, `node_modules/`, `frontend/dist/`, `frontend/public/runtime/`

## 2. Public GitHub Repository (H09)
- [x] Initialize Git in `Project/` (`git init`, `git add .`, `git commit`)
- [x] Create public GitHub repo and push (`https://github.com/AckerMode/AgentTrust`)
- [x] Confirm `LICENSE` (Apache-2.0) and `README.md` render cleanly on GitHub

## 3. Public HTTPS Deployment (H01, H02, H03, H13)
- [x] Deploy Render Docker service (`https://agenttrust-api-vbtk.onrender.com`) serving full React Workbench, Go API, `/mcp`, and CORS Open Agentic Web node (`GET /healthz` verified `200`)
- [x] Configure UptimeRobot HTTP monitor on `https://agenttrust-api-vbtk.onrender.com/healthz`
- [ ] *(Optional split-frontend mirror)* Build & deploy Vercel frontend (currently blocked by Vercel token `403` create-project scope; Render container already serves full UI + Open Agentic Web node over HTTPS)
- [x] Configure Render host security (`AGENTTRUST_ALLOWED_HOSTS=agenttrust-api-vbtk.onrender.com`, `AGENTTRUST_TRUST_PROXY=true`) — update `AGENTTRUST_ALLOWED_ORIGINS` if adding a separate Vercel domain later
- [x] Decide `AGENTTRUST_ACCESS_PASSWORD` mode for judging (unset during judging for frictionless H13 access + `AGENTTRUST_PUBLIC_DEMO_MODE=true`)
- [x] Run `node tools\upstream-agentic-web\skills\agentify-website\scripts\check_partner.mjs https://agenttrust-api-vbtk.onrender.com/agenttrust --origin https://caller.example` (passed)
- [x] Test live cross-origin interoperability against a second external public agentic website (`https://pricing-beacon-hub.github.io/pricing_beacon` scanned `COMPLETED` Trust Score 93 + Sandbox pre-flight passed on live HTTPS)

## 4. Visuals & Devpost Submission (H10, H11, H12)
- [x] Capture screenshots (`submission/screenshots/01` through `06-sandbox-consent-execution.png`):
  - Overview Dashboard & Trust Score distribution
  - Scan Report & Findings (with 6-category Trust Score breakdown)
  - Agent Identity & Capability Inspector
  - Interactive React Flow Trust Graph
  - Policy Lab & Sandbox pre-flight consent gate
- [ ] Record <2-minute spoken YouTube demo following `submission/demo-script-2min.md`
- [ ] Submit Devpost entry using `submission/devpost-submission.md` before January 11, 2027
