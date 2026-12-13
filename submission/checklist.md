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
- [x] Deploy Render Go API-only Docker service (`https://agenttrust-api-vbtk.onrender.com`, `docker/Dockerfile.api`, `/api/v1/*`, `/mcp`, `/healthz` verified `200`, no UI hosted)
- [x] Configure UptimeRobot HTTP monitor on `https://agenttrust-api-vbtk.onrender.com/healthz`
- [x] Deploy Vercel frontend + CORS Open Agentic Web node (`https://agenttrust-livid.vercel.app`, `VITE_API_BASE_URL` & `AGENTTRUST_BACKEND_URL` = `https://agenttrust-api-vbtk.onrender.com`)
- [x] Configure Render host & CORS security (`AGENTTRUST_ALLOWED_HOSTS=agenttrust-api-vbtk.onrender.com`, `AGENTTRUST_ALLOWED_ORIGINS=https://agenttrust-livid.vercel.app,...`, `AGENTTRUST_TRUST_PROXY=true`)
- [x] Decide `AGENTTRUST_ACCESS_PASSWORD` mode for judging (unset during judging for frictionless H13 access + `AGENTTRUST_PUBLIC_DEMO_MODE=true`)
- [x] Run `node tools\upstream-agentic-web\skills\agentify-website\scripts\check_partner.mjs https://agenttrust-livid.vercel.app/agenttrust --origin https://caller.example` (passed)
- [x] Test live cross-origin interoperability across Vercel -> Render (`CONFORMANT` self-scan + `browser-probe` + `https://pricing-beacon-hub.github.io/pricing_beacon` Sandbox pre-flight passed with zero console errors)

## 4. Visuals & Devpost Submission (H10, H11, H12)
- [x] Capture screenshots (`submission/screenshots/01` through `06-sandbox-consent-execution.png`):
  - Overview Dashboard & Trust Score distribution
  - Scan Report & Findings (with 6-category Trust Score breakdown)
  - Agent Identity & Capability Inspector
  - Interactive React Flow Trust Graph
  - Policy Lab & Sandbox pre-flight consent gate
- [ ] Record <2-minute spoken YouTube demo following `submission/demo-script-2min.md`
- [ ] Submit Devpost entry using `submission/devpost-submission.md` before January 11, 2027
