# AgentTrust — Pre-Submission Checklist

## 1. Local Verification (Before Pushing / Deploying)
- [x] Run `.\scripts\lint.ps1` (Go vet, gofmt, TypeScript `tsc --noEmit`)
- [x] Run `.\scripts\build.ps1` (Open Agentic Web build, React `dist`, Go binary `bin\agenttrust.exe`)
- [x] Run `.\scripts\check-agentic-web.ps1` (`build_network.mjs --check` & `check_partner.mjs`)
- [x] Run `.\scripts\test.ps1` (Go unit/integration tests + Vitest frontend tests)
- [x] Run `.\scripts\test.ps1 -IncludeE2E` (Playwright full E2E including Sandbox & cross-origin caller)
- [x] Verify `git status` excludes `.env`, `data/*.db`, `bin/`, `node_modules/`, `frontend/dist/`, `frontend/public/runtime/`

## 2. Public GitHub Repository (H09)
- [ ] Initialize Git in `Project/` (`git init`, `git add .`, `git commit`)
- [ ] Create public GitHub repo and push (`git remote add origin ...; git push -u origin main`)
- [ ] Confirm `LICENSE` (Apache-2.0) and `README.md` render cleanly on GitHub

## 3. Public HTTPS Deployment (H01, H02, H03, H13)
- [ ] Deploy Render Docker service (`render.yaml` / `docker/Dockerfile`) and verify `GET /healthz`
- [ ] Configure UptimeRobot HTTP monitor on `https://<render-app>.onrender.com/healthz` (5-min interval)
- [ ] Build & deploy Vercel frontend (`.\scripts\build-vercel.ps1 -BackendUrl https://<render-app>.onrender.com`)
- [ ] Set `AGENTTRUST_ALLOWED_HOSTS` and `AGENTTRUST_ALLOWED_ORIGINS` on Render to exact live domains
- [ ] Decide `AGENTTRUST_ACCESS_PASSWORD` mode for judging (provide judge password in Devpost notes or disable during judging window)
- [ ] Run `node tools\upstream-agentic-web\skills\agentify-website\scripts\check_partner.mjs https://<vercel-app>.vercel.app/agenttrust --origin https://caller.example`
- [ ] Test live cross-origin interoperability against a second external public agentic website

## 4. Visuals & Devpost Submission (H10, H11, H12)
- [ ] Capture screenshots:
  - Overview Dashboard & Trust Score distribution
  - Scan Report & Findings (with 6-category Trust Score breakdown)
  - Agent Identity & Capability Inspector
  - Interactive React Flow Trust Graph
  - Policy Lab & Sandbox pre-flight consent gate
- [ ] Record <2-minute spoken YouTube demo following `submission/demo-script-2min.md`
- [ ] Submit Devpost entry using `submission/devpost-submission.md` before January 11, 2027
