import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const frontendDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(frontendDir, '..');
const srcDir = path.join(repoRoot, 'open-agentic');
const publicDir = path.join(frontendDir, 'public');

if (!fs.existsSync(srcDir)) {
  console.error(`[stage-open-agentic] missing source directory: ${srcDir}`);
  process.exit(1);
}

fs.mkdirSync(publicDir, { recursive: true });

const rootFiles = [
  'agent-manifest.json',
  'agenttrust.network.json',
  'links.json',
  'agent-mcp.json',
  'site-actions.js',
  'site.js',
];
for (const file of rootFiles) {
  fs.copyFileSync(path.join(srcDir, file), path.join(publicDir, file));
}

for (const dir of ['.well-known', 'bridge', 'runtime']) {
  const dst = path.join(publicDir, dir);
  fs.rmSync(dst, { recursive: true, force: true });
  fs.cpSync(path.join(srcDir, dir), dst, { recursive: true });
}

const oaCopy = path.join(publicDir, 'open-agentic');
fs.rmSync(oaCopy, { recursive: true, force: true });
fs.cpSync(srcDir, oaCopy, { recursive: true });

const rawBackend = (process.env.AGENTTRUST_BACKEND_URL || process.env.VITE_API_BASE_URL || '').trim();
if (rawBackend) {
  let cleanBackend = '';
  try {
    const u = new URL(rawBackend);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      cleanBackend = u.origin + u.pathname.replace(/\/+$/, '');
    }
  } catch {
    console.error(`[stage-open-agentic] invalid backend URL: ${rawBackend}`);
    process.exit(1);
  }
  if (cleanBackend) {
    const mcpEndpoint = `${cleanBackend}/mcp`;
    console.log(`[stage-open-agentic] wiring public MCP endpoint -> ${mcpEndpoint}`);

    for (const rel of ['agent-mcp.json', path.join('open-agentic', 'agent-mcp.json')]) {
      const p = path.join(publicDir, rel);
      const doc = JSON.parse(fs.readFileSync(p, 'utf8'));
      doc.endpoint = mcpEndpoint;
      fs.writeFileSync(p, JSON.stringify(doc, null, 2) + '\n', 'utf8');
    }

    for (const rel of ['agent-manifest.json', path.join('open-agentic', 'agent-manifest.json')]) {
      const p = path.join(publicDir, rel);
      const doc = JSON.parse(fs.readFileSync(p, 'utf8'));
      if (doc.agent_mcp && typeof doc.agent_mcp === 'object') {
        doc.agent_mcp.endpoint = mcpEndpoint;
      }
      fs.writeFileSync(p, JSON.stringify(doc, null, 2) + '\n', 'utf8');
    }
  }
}

console.log(`[stage-open-agentic] staged Open Agentic Web files into ${publicDir}`);
