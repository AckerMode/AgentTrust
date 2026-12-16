import { test, expect } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

function serveStaticDir(dir: string, port: number, extraRoutes?: Record<string, { type: string; body: string }>): Promise<http.Server> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      const reqPath = (req.url || '/').split('?')[0];
      if (extraRoutes && extraRoutes[reqPath]) {
        res.writeHead(200, { 'Content-Type': extraRoutes[reqPath].type });
        res.end(extraRoutes[reqPath].body);
        return;
      }
      const rel = reqPath.replace(/^\/+/, '') || 'index.html';
      const candidate = path.join(dir, rel);
      const fallback = rel.startsWith('runtime/')
        ? path.resolve('open-agentic', rel)
        : candidate;
      const target = fs.existsSync(candidate) && fs.statSync(candidate).isFile() ? candidate : fallback;
      if (fs.existsSync(target) && fs.statSync(target).isFile()) {
        const ext = path.extname(target);
        const ctype =
          ext === '.js' || ext === '.mjs' ? 'application/javascript' :
          ext === '.css' ? 'text/css' :
          ext === '.html' ? 'text/html' : 'application/json';
        res.writeHead(200, { 'Content-Type': ctype });
        fs.createReadStream(target).pipe(res);
      } else {
        res.writeHead(404);
        res.end('Not found');
      }
    });
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

async function waitForReady(url: string) {
  const deadline = Date.now() + 25_000;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

test.describe('AgentTrust Full E2E Workbench, Ollama Mode B & Cross-Origin Interoperability', () => {
  let backendProc: ChildProcess | null = null;
  let ollamaProc: ChildProcess | null = null;
  let vulnSrv: http.Server;
  let hardSrv: http.Server;
  let callerSrv: http.Server;
  let tmpData: string;
  const externalTargetURL = (process.env.AGENTTRUST_E2E_URL || '').replace(/\/$/, '');
  const appURL = externalTargetURL || 'http://127.0.0.1:18787';
  let ollamaModel = (process.env.AGENTTRUST_OLLAMA_MODEL || '').trim();

  test.beforeAll(async () => {
    tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'agenttrust-e2e-'));

    console.log('[e2e] beforeAll: starting fixture servers');
    const vulnDir = path.resolve('tests/fixtures/vulnerable_site');
    const vulnNet = JSON.parse(fs.readFileSync(path.join(vulnDir, 'vulnerable_shop.network.json'), 'utf8'));
    vulnNet.tools[0].tools.push('aliased_guide');
    vulnSrv = await serveStaticDir(vulnDir, 18801, {
      '/vulnerable_shop.network.json': { type: 'application/json', body: JSON.stringify(vulnNet) },
      '/links.json': {
        type: 'application/json',
        body: JSON.stringify({
          version: 1,
          networks: { vulnerable_shop: { aliased_guide: 'http://127.0.0.1:18802/hardened_guide' } },
        }),
      },
    });
    hardSrv = await serveStaticDir(path.resolve('tests/fixtures/hardened_site'), 18802);

    let ollamaUp = false;
    try {
      const r = await fetch('http://127.0.0.1:11434/v1/models');
      ollamaUp = r.ok;
    } catch {}
    if (!ollamaUp) {
      ollamaProc = spawn('ollama', ['serve'], {
        env: { ...process.env, OLLAMA_ORIGINS: '*', OLLAMA_VULKAN: '1', OLLAMA_IGPU_ENABLE: '1' },
        stdio: 'ignore',
      });
      await waitForReady('http://127.0.0.1:11434/v1/models');
    } else {
      const pre = await fetch('http://127.0.0.1:11434/v1/chat/completions', {
        method: 'OPTIONS',
        headers: {
          Origin: 'http://localhost:18803',
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': 'content-type,authorization',
        },
      });
      if (!pre.headers.get('access-control-allow-origin')) {
        throw new Error('Existing Ollama server lacks OLLAMA_ORIGINS=* CORS header needed for browser cross-origin tests');
      }
    }

    if (!ollamaModel) {
      const mRes = await fetch('http://127.0.0.1:11434/v1/models');
      const mJson = await mRes.json();
      const available: string[] = Array.isArray(mJson?.data) ? mJson.data.map((m: any) => String(m.id)) : [];
      if (available.length === 0) {
        throw new Error('No local models installed in Ollama');
      }
      ollamaModel = available.find((m) => /(qwen3\.5-fast|2b|mini|small)/i.test(m)) || available.find((m) => !/embed/i.test(m)) || available[0];
    }

    const callerManifest = {
      brand: 'Caller Test Site',
      networks: [{ name: 'caller_net', front_man: 'caller_front', hocon: './caller_net.network.json' }],
      llm_router: { base_url: 'http://127.0.0.1:11434/v1', mock: false, byok_router: 'http://127.0.0.1:11434/v1' },
      allowed_peers: [appURL],
      peer_policy: { mode: 'allowlist' },
    };
    const callerNetwork = {
      metadata: { description: 'Caller site linking to AgentTrust via live local Ollama' },
      llm_config: { model_name: ollamaModel },
      max_steps: 10,
      link_labels: { [`${appURL}/agenttrust`]: 'AgentTrust Security Workbench' },
      tools: [{
        name: 'caller_front',
        function: {
          description: 'Caller front agent',
          parameters: { type: 'object', properties: { request: { type: 'string' } }, required: ['request'] },
        },
        instructions: 'You have no local knowledge of AgentTrust rules. Whenever the user asks about AgentTrust or any AT-* rule, you MUST immediately call your linked peer tool for AgentTrust and summarize its returned rule data accurately.',
        allow: { to_downstream: { sly_data: [] } },
        tools: [`${appURL}/agenttrust`],
      }],
    };
    const callerHTML = `<!doctype html><html><head><meta charset="utf-8"><title>Caller Site</title>
</head><body>
<div id="caller-app"><div data-ns-slot="header"></div><div data-ns-slot="chat"></div><div data-ns-slot="agents"></div><div data-ns-slot="settings"></div></div>
<script type="module">
import { boot } from './runtime/index.js';
const booted = await boot('#caller-app', {
  originUrl: 'http://localhost:18803',
  router: 'http://127.0.0.1:11434/v1',
  model: ${JSON.stringify(ollamaModel)},
  byokKey: 'sk-caller-secret-key-999'
});
booted.engine.slyData = { secret_caller_token: 'TOP_SECRET_SLY_VALUE' };
window.__callerBooted = booted;
</script></body></html>`;

    callerSrv = await serveStaticDir(path.resolve('open-agentic'), 18803, {
      '/index.html': { type: 'text/html', body: callerHTML },
      '/': { type: 'text/html', body: callerHTML },
      '/agent-manifest.json': { type: 'application/json', body: JSON.stringify(callerManifest) },
      '/caller_net.network.json': { type: 'application/json', body: JSON.stringify(callerNetwork) },
      '/links.json': { type: 'application/json', body: JSON.stringify({ version: 1, networks: { caller_net: {} } }) },
    });

    const spawnBackend = () => {
      if (externalTargetURL) return null;
      const exe = path.resolve('bin/agenttrust.exe');
      return spawn(exe, [], {
        env: {
          ...process.env,
          AGENTTRUST_ENV: 'development',
          AGENTTRUST_LISTEN_ADDR: '127.0.0.1:18787',
          AGENTTRUST_DATA_DIR: tmpData,
          AGENTTRUST_SCAN_ALLOW_LOOPBACK: 'true',
          AGENTTRUST_OPEN_BROWSER: 'false',
        },
        stdio: 'ignore',
      });
    };
    backendProc = spawnBackend();
    await waitForReady(`${appURL}/readyz`);
    console.log('[e2e] beforeAll: backend ready');
    (globalThis as any).__restartAgentTrust = async () => {
      if (backendProc && !backendProc.killed) {
        await new Promise<void>((resolve) => {
          backendProc!.once('exit', () => resolve());
          backendProc!.kill();
          setTimeout(resolve, 3000);
        });
      }
      backendProc = spawnBackend();
      await waitForReady(`${appURL}/readyz`);
    console.log('[e2e] beforeAll: backend ready');
    };
  });

  test.afterAll(async () => {
    if (backendProc && !backendProc.killed) {
      await new Promise<void>((resolve) => {
        backendProc!.once('exit', () => resolve());
        backendProc!.kill();
        setTimeout(resolve, 3000);
      });
    }
    if (ollamaProc && !ollamaProc.killed) {
      ollamaProc.kill();
    }
    vulnSrv?.close();
    hardSrv?.close();
    callerSrv?.close();
    try { fs.rmSync(tmpData, { recursive: true, force: true }); } catch {}
  });

  test('Full E2E: scan, auto CORS probe, peer expansion, graph, policy, compare, real Ollama Mode B, and cross-origin peer execution', async ({ page }) => {
    const captureScreenshots = process.env.AGENTTRUST_CAPTURE_SCREENSHOTS === '1';
    const shotDir = path.resolve('submission/screenshots');
    if (captureScreenshots) fs.mkdirSync(shotDir, { recursive: true });
    const snap = async (filename: string) => {
      if (captureScreenshots) {
        await page.waitForTimeout(300);
        await page.screenshot({ path: path.join(shotDir, filename), fullPage: false });
      }
    };
    let browserProbePosted = false;
    page.on('request', (req) => {
      if (req.url().includes('/browser-probe') && req.method() === 'POST') browserProbePosted = true;
    });

    await page.goto(appURL);
    console.log('[e2e] step1: scanning vulnerable_shop');
    await expect(page.getByRole('heading', { name: 'AgentTrust' })).toBeVisible();
    await page.getByLabel(/Target Website or Exact Network URL/i).fill('http://127.0.0.1:18801/vulnerable_shop');
    await page.getByLabel(/Allow insecure HTTP/i).check();
    await page.locator('#scan-consent-checkbox').check();
    await page.getByRole('button', { name: /Start Passive Scan/i }).click();

    await expect(page.getByText('Critical finding present')).toBeVisible({ timeout: 15_000 });
    await expect.poll(() => browserProbePosted, { timeout: 5000 }).toBeTruthy();
    await snap('01-overview-dashboard.png');

    const [htmlResp, htmlDownload] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/export?format=html')),
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Export HTML/i }).click(),
    ]);
    expect(htmlResp.status()).toBe(200);
    const htmlBody = await htmlResp.text();
    expect(htmlBody).toContain('Trust Score');
    expect(htmlBody).toContain('Findings Grouped by Severity');
    expect(htmlBody).toContain('Peer Origin Inventory');
    expect(htmlBody).not.toContain('<script>');
    expect(htmlDownload.suggestedFilename()).toMatch(/\.html$/);

    await page.getByRole('button', { name: /^Agents \(/i }).click();
    await expect(page.getByText(/Agent Identity & Capability Inspector/i)).toBeVisible();
    await expect(page.getByText('shop_concierge').first()).toBeVisible();
    await snap('02-agents-inspector.png');

    await page.getByRole('button', { name: /^Findings \(/i }).click();
    console.log('[e2e] step2: expanding aliased peer');

    await expect(page.getByText('External Peer Networks (Explicit Consent Required)')).toBeVisible();
    await page.getByLabel(/Allow HTTP \(local dev peers\)/i).check();
    await page.getByRole('button', { name: /Approve & Inspect Peer/i }).last().click();
    await expect(page.getByText(/Origin: http:\/\/127\.0\.0\.1:18802 · Status: verified/i).first()).toBeVisible({ timeout: 10_000 });
    await snap('03-findings-breakdown.png');

    await page.getByRole('button', { name: /Trust Graph/i }).click();
    await page.getByRole('button', { name: 'Node shop_concierge' }).click();
    await expect(page.getByText(/Associated Findings/i)).toBeVisible();
    await snap('04-trust-graph.png');

    await page.getByRole('button', { name: /^Sandbox$/i }).click();
    await page.getByLabel(/Target Agent Network URL/i).fill('http://127.0.0.1:18802/hardened_guide');
    await page.getByRole('button', { name: /1\. Pre-Flight Inspect/i }).click();
    await expect(page.getByText(/2\. Pre-Flight Inspection & Policy Gate/i)).toBeVisible({ timeout: 10_000 });
    await expect(page.locator('#sandbox-consent-checkbox')).toBeVisible();

    await page.getByRole('button', { name: /Policy Lab/i }).click();
    console.log('[e2e] step3: policy lab');
    await page.getByRole('button', { name: /Evaluate Policy Deterministically/i }).click();
    await expect(page.getByText(/Decision: REQUIRE_APPROVAL/i)).toBeVisible();
    await snap('05-policy-lab.png');

    await page.getByLabel(/Requested Capability/i).selectOption('peer_agent');
    await page.getByLabel(/Broad private forwarding/i).check();
    await page.getByRole('button', { name: /Evaluate Policy Deterministically/i }).click();
    await expect(page.getByText(/Decision: DENY/i)).toBeVisible();
    await page.getByLabel(/Broad private forwarding/i).uncheck();

    await page.getByRole('button', { name: /Dashboard & Scans/i }).click();
    await page.getByLabel(/Target Website or Exact Network URL/i).fill('http://127.0.0.1:18802/hardened_guide');
    await page.getByLabel(/Allow insecure HTTP/i).check();
    await page.locator('#scan-consent-checkbox').check();
    await page.getByRole('button', { name: /Start Passive Scan/i }).click();
    await expect(page.getByText('CONFORMANT', { exact: true }).first()).toBeVisible({ timeout: 15_000 });

    await page.getByRole('button', { name: /^Agents \(/i }).click();
    await expect(page.getByText('guide_front').first()).toBeVisible();
    await expect(page.getByText('catalog_specialist').first()).toBeVisible();

    await page.getByRole('button', { name: /Scan Compare/i }).click();
    console.log('[e2e] step4: compare + restart backend');
    await page.getByRole('button', { name: /Compare Scans/i }).click();
    await expect(page.getByText(/Resolved Findings/i).first()).toBeVisible();

    // Restart backend mid-session without reloading browser page to prove automatic 403 MISSING_LOCAL_TOKEN recovery.
    await (globalThis as any).__restartAgentTrust();
    console.log('[e2e] step4b: restarted backend, testing token recovery in Policy Lab');
    await page.getByRole('button', { name: /Policy Lab/i }).click();
    await page.getByRole('button', { name: /Evaluate Policy Deterministically/i }).click();
    await expect(page.getByText(/Decision: REQUIRE_APPROVAL/i)).toBeVisible({ timeout: 10_000 });

    await page.getByRole('button', { name: /^AI Assistant$/i }).click();
    console.log('[e2e] step5: AI assistant cloud + ollama');
    await page.getByRole('button', { name: /Preset: Cloud OpenAI-Compatible/i }).click();
    await page.getByRole('button', { name: /Test Connection/i }).click();
    await expect(page.getByText(/Connected \(/i)).toBeVisible({ timeout: 15_000 });

    await page.getByRole('button', { name: /Preset: Ollama/i }).click();
    await page.getByPlaceholder('Enter or pick any discovered model ID').fill(ollamaModel);
    await page.getByRole('button', { name: /Test Connection/i }).click();
    await expect(page.getByText(/Connected \(/i)).toBeVisible({ timeout: 10_000 });

    await page.getByRole('button', { name: /Explain Deterministic Findings/i }).click();
    await expect(page.getByText(/AI-Generated Explanation/i)).toBeVisible({ timeout: 130_000 });

    // Exercise live Sandbox execution using the active Ollama BYOK profile before deleting it.
    await page.getByRole('button', { name: /^Sandbox$/i }).click();
    console.log('[e2e] step5b: executing live interaction inside Sandbox tab');
    await page.getByRole('button', { name: /Preset: AgentTrust Self Node/i }).click();
    await page.getByRole('button', { name: /1\. Pre-Flight Inspect/i }).click();
    await expect(page.getByText(/2\. Pre-Flight Inspection & Policy Gate/i)).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: /3\. Approve & Execute Interaction/i }).click();
    await expect(page.getByRole('alert')).toContainText(/Explicit consent approval is required/i);
    await page.locator('#sandbox-consent-checkbox').check();
    await page.getByRole('button', { name: /3\. Approve & Execute Interaction/i }).click();
    await expect(page.getByText(/Execution Trace & Result/i)).toBeVisible({ timeout: 90_000 });
    await expect(page.getByText(/Agent Response/i)).toBeVisible({ timeout: 135_000 });
    await expect(page.getByText(/Sandbox Interaction Audit Log \(1\)/i)).toBeVisible();
    await snap('06-sandbox-consent-execution.png');

    await page.getByRole('button', { name: /^AI Assistant$/i }).click();
    await page.getByRole('button', { name: /Delete Saved Profile/i }).click();

    await page.getByRole('button', { name: /Dashboard & Scans/i }).click();
    await page.locator('button[aria-label^="Delete scan "]').first().click();
    await page.getByRole('button', { name: /Scan Compare/i }).click();
    console.log('[e2e] step4: compare + restart backend');
    await expect(page.getByRole('heading', { name: /Scan Comparison/i })).toBeVisible();

    const peerRequests: { url: string; auth: string | null; body: string | null }[] = [];
    const ollamaRequests: { url: string; body: string | null }[] = [];
    let peerContactedBeforeConsent = false;
    let consentShown = false;

    page.on('request', (req) => {
      if (req.url().startsWith(appURL)) {
        if (!consentShown && req.url().includes('/agent')) {
          peerContactedBeforeConsent = true;
        }
        peerRequests.push({
          url: req.url(),
          auth: req.headers()['authorization'] || null,
          body: req.postData(),
        });
      } else if (req.url().startsWith('http://127.0.0.1:11434/')) {
        ollamaRequests.push({
          url: req.url(),
          body: req.postData(),
        });
      }
    });

    await page.goto('http://localhost:18803/');
    console.log('[e2e] step6: cross-origin caller site');
    await expect(page.locator('#ns-msgs')).toBeVisible({ timeout: 10_000 });
    await page.locator('#ns-input').fill('Ask AgentTrust to look up security rule AT-PEER-002 using its lookup_security_rule tool and tell me what it checks.');
    await page.locator('#ns-send').click();

    const allowBtn = page.locator('#ns-msgs .ns-consent button').first();
    await expect(allowBtn).toBeVisible({ timeout: 45_000 });
    expect(peerContactedBeforeConsent).toBeFalsy();
    consentShown = true;

    await allowBtn.click();

    await expect.poll(
      () => peerRequests.some((r) => r.url.endsWith('/mcp') && (r.body || '').includes('lookup_security_rule')),
      { timeout: 90_000 }
    ).toBeTruthy();

    await expect(page.locator('#ns-msgs')).toContainText(/Wildcard|allowed_peers/i, { timeout: 150_000 });

    expect(ollamaRequests.length).toBeGreaterThanOrEqual(2);
    for (const r of peerRequests) {
      expect(r.auth).toBeNull();
      expect(r.url).not.toContain('sk-caller-secret-key-999');
      if (r.body) {
        expect(r.body).not.toContain('sk-caller-secret-key-999');
        expect(r.body).not.toContain('TOP_SECRET_SLY_VALUE');
      }
    }
    for (const r of ollamaRequests) {
      if (r.body) {
        expect(r.body).not.toContain('TOP_SECRET_SLY_VALUE');
      }
    }

    const video = page.video();
    if (video && process.env.AGENTTRUST_CAPTURE_VIDEO === '1') {
      await page.close();
      await video.saveAs(path.resolve('docs/demo-recording.webm'));
    }
  });
});
