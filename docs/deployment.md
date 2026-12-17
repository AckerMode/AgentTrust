# Deployment Guide: Split Vercel + Render + UptimeRobot

AgentTrust supports both **single-binary local execution** (`bin\agenttrust.exe`) and **split public HTTPS deployment**:
- **Render (Free Tier Docker):** Runs the Go 1.26 backend (`/api/v1/*`, `/mcp`, `/healthz`, `/readyz`) + SQLite.
- **Vercel:** Runs the React 19 + TypeScript frontend (`frontend/dist`) and serves the public Open Agentic Web artifacts (`/agent-manifest.json`, `/agenttrust.network.json`, `/links.json`, `/runtime/`, `/bridge/`) with `Access-Control-Allow-Origin: *`.
- **UptimeRobot:** Pings `https://<your-render-service>.onrender.com/healthz` every 5 minutes to keep the Render free tier awake 24/7.

---

## 1. Deploy Go Backend on Render
1. Push the `Project/` repository to GitHub (see `git init` steps in `submission/checklist.md`).
2. Create a new **Web Service** on Render connected to your GitHub repo (using `render.yaml` / `docker/Dockerfile.api`, Go API + `/mcp` only, without building or hosting frontend UI assets on Render).
3. Set these Environment Variables on Render:
   - `AGENTTRUST_ENV=release`
   - `AGENTTRUST_LISTEN_ADDR=0.0.0.0:8787`
   - `AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN=true`
   - `AGENTTRUST_PUBLIC_DEMO_MODE=true` (disables server-side `.env` LLM keys so public visitors use browser BYOK only)
   - `AGENTTRUST_SCAN_ALLOW_LOOPBACK=false` (enforces full SSRF blocking in production)
   - `AGENTTRUST_ALLOWED_HOSTS=<your-render-service>.onrender.com`
   - `AGENTTRUST_ALLOWED_ORIGINS=https://<your-vercel-app>.vercel.app`
   - `AGENTTRUST_LILIGHT_API_KEY=<optional-server-hosted-lilight-key>` *(Optional: sets a backend-protected LiLight key on Render so judges can run `/api/v1/steps` crash-recovery and `/api/v1/guard` checks without registering their own `ll_live_...` key; never committed to Git or exposed to browser JS, rate-limited per IP.)*
   - `AGENTTRUST_ACCESS_PASSWORD=<optional-strong-password>` *(Note: when set, `/api/v1/*` requires unlocking via password in the UI; `/healthz`, `/mcp`, and `/open-agentic/*` stay open for UptimeRobot & Open Agentic Web peers. For public hackathon judging `H13`, either include a judge password in Devpost notes or leave unset during judging.)*
4. Verify health: `GET https://<your-render-service>.onrender.com/healthz` returns `{"status":"ok"}`.
5. Note on Render Free Tier disk: Render free tier does not persist local disk across restarts/redeploys (`data/agenttrust.db` resets on deploy).

## 2. Configure UptimeRobot (24/7 Keep-Alive)
1. Create an **HTTP(s)** monitor in UptimeRobot pointing to:
   `https://<your-render-service>.onrender.com/healthz`
2. Interval: **5 minutes**.
3. `/healthz` is intentionally unauthenticated and lightweight (does not hit SQLite or require `AGENTTRUST_ACCESS_PASSWORD`).

## 3. Deploy Frontend + Open Agentic Web Node on Vercel
1. Set Vercel Root Directory to `frontend`.
2. Set Vercel Environment Variable:
   - `VITE_API_BASE_URL=https://<your-render-service>.onrender.com`
   - `AGENTTRUST_BACKEND_URL=https://<your-render-service>.onrender.com`
3. Run `.\scripts\build-vercel.ps1 -BackendUrl https://<your-render-service>.onrender.com` locally (or configure Vercel's build step to stage `open-agentic/` into `frontend/public/` before `npm run build`).
4. Ensure `frontend/vercel.json` is committed so `/agent-manifest.json`, `/agenttrust.network.json`, `/links.json`, `/runtime/`, and `/bridge/` are served with `Access-Control-Allow-Origin: *` and are not rewritten to `/index.html`.
5. Update `AGENTTRUST_ALLOWED_ORIGINS` on Render to the exact final Vercel HTTPS domain.

## 4. Validate Public Interoperability
Run the official Open Agentic Web partner check against your live HTTPS deployment:
```powershell
node tools\upstream-agentic-web\skills\agentify-website\scripts\check_partner.mjs https://<your-vercel-app>.vercel.app/agenttrust --origin https://caller.example
```
