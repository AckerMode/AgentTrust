# Local Setup Guide (Windows 10/11)

1. Ensure Go 1.26+, Node.js 22+, and Git are installed.
2. Copy `.env.example` to `.env` if customizing settings (never commit `.env` or add LLM API keys there).
3. Run `.\scripts\build.ps1` to build `open-agentic`, `frontend\dist`, and `bin\agenttrust.exe`.
4. Run `.\scripts\dev.ps1` for interactive development (opens `http://127.0.0.1:8787` or Vite `http://127.0.0.1:5173`), or run `.\bin\agenttrust.exe` directly.
5. For scanning local test servers on `127.0.0.1` or `localhost`, set `AGENTTRUST_SCAN_ALLOW_LOOPBACK=true` in development mode only.
