import React, { useEffect, useState } from 'react';
import { CheckCircle2, Lock, Play, ShieldAlert, ShieldCheck, Terminal, XCircle } from 'lucide-react';
import { api, parseApiKeys } from '../../api/client';
import type { ModelProfile, PolicyDecision, PolicyProfile } from '../../types/agenttrust';

interface RuntimeInspection {
  targetUrl: string;
  folderBase: string;
  origin: string;
  networkName: string;
  frontAgent: string;
  description: string;
  agents: string[];
  peers: string[];
  mcpCount: number;
  writeToolCount: number;
  maxSteps: number;
  maxExecSeconds: number;
  validationErrors: string[];
  validationWarnings: string[];
  policyDecision: PolicyDecision | null;
  policyWarning?: string;
}

function resolveNetworkTarget(rawUrl: string, decodedSegment: (s: string) => string): {
  parsed: URL;
  requestedNet: string;
  folderBase: string;
} {
  const trimmed = rawUrl.trim();
  let parsed = new URL(trimmed);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only https:// or http:// target URLs are allowed.');
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  parsed = new URL(`${parsed.origin}${normalizedPath || '/'}`);
  const segs = normalizedPath.split('/').filter(Boolean);
  const requestedNet = segs.length > 0 ? decodedSegment(segs[segs.length - 1]) : '';
  const folderBase = segs.length > 0
    ? `${parsed.origin}/${segs.slice(0, -1).join('/')}`.replace(/\/+$/, '')
    : parsed.origin;
  return { parsed, requestedNet, folderBase };
}

function isMcpToolEntry(entry: unknown): boolean {
  if (typeof entry === 'string') {
    return /^https?:\/\//i.test(entry) && entry.includes('mcp');
  }
  if (entry && typeof entry === 'object' && 'url' in entry) {
    const rawUrl = (entry as { url?: unknown }).url;
    return typeof rawUrl === 'string' && /^https?:\/\//i.test(rawUrl);
  }
  return false;
}

interface SandboxLogEntry {
  id: string;
  timestamp: string;
  targetUrl: string;
  origin: string;
  decision: string;
  status: 'SUCCEEDED' | 'DENIED' | 'FAILED';
  prompt: string;
  responsePreview: string;
  events: string[];
}

interface SandboxPanelProps {
  runtimeImporter?: (file: 'remote.js' | 'hocon.js' | 'kernel.js' | 'index.js') => Promise<any>;
  onOpenAssistant?: () => void;
}

function defaultRuntimeImporter(file: 'remote.js' | 'hocon.js' | 'kernel.js' | 'index.js') {
  const runtimeBase = `${window.location.origin}/open-agentic/runtime`;
  return import(/* @vite-ignore */ `${runtimeBase}/${file}`);
}

export const SandboxPanel: React.FC<SandboxPanelProps> = ({
  runtimeImporter = defaultRuntimeImporter,
  onOpenAssistant,
}) => {
  const defaultLocalTarget = typeof window !== 'undefined' ? `${window.location.origin}/agenttrust` : '';
  const [targetUrl, setTargetUrl] = useState(defaultLocalTarget);
  const [prompt, setPrompt] = useState('Look up security rule AT-PEER-002 and summarize how to remediate wildcard peer policies.');
  const [inspecting, setInspecting] = useState(false);
  const [running, setRunning] = useState(false);
  const [inspection, setInspection] = useState<RuntimeInspection | null>(null);
  const [consentGranted, setConsentGranted] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const [traceEvents, setTraceEvents] = useState<string[]>([]);
  const [replyText, setReplyText] = useState('');
  const [auditLog, setAuditLog] = useState<SandboxLogEntry[]>([]);
  const [policies, setPolicies] = useState<PolicyProfile[]>([]);
  const [showStandaloneFrame, setShowStandaloneFrame] = useState(false);

  useEffect(() => {
    api.listPolicies()
      .then((r) => setPolicies(r.policies || []))
      .catch((err: any) => {
        setErrMsg((prev) => prev || err?.message || 'Failed to load security policy profiles for pre-flight gate.');
      });
  }, []);

  function readByokProfile(): ModelProfile | null {
    try {
      const raw = sessionStorage.getItem('agenttrust_model_profile');
      if (raw) return JSON.parse(raw);
    } catch {}
    return null;
  }

  async function handleInspect(e: React.FormEvent) {
    e.preventDefault();
    setErrMsg('');
    setReplyText('');
    setTraceEvents([]);
    setConsentGranted(false);
    setInspection(null);

    let preParsed: URL;
    try {
      preParsed = new URL(targetUrl.trim());
      if (preParsed.protocol !== 'https:' && preParsed.protocol !== 'http:') {
        throw new Error('Only https:// or http:// target URLs are allowed.');
      }
    } catch (err: any) {
      setErrMsg(err?.message || 'Enter a valid agent network URL.');
      return;
    }

    setInspecting(true);
    try {
      const [{ RemoteRegistry }, { parseHocon }, { AgentNetwork, validateNetwork }] = await Promise.all([
        runtimeImporter('remote.js'),
        runtimeImporter('hocon.js'),
        runtimeImporter('kernel.js'),
      ]);

      const { parsed, requestedNet, folderBase } = resolveNetworkTarget(preParsed.href, RemoteRegistry.decodedSegment);

      const manResp = await fetch(`${folderBase}/agent-manifest.json`, { mode: 'cors', credentials: 'omit' });
      if (!manResp.ok) {
        throw new Error(`Manifest fetch failed with HTTP ${manResp.status} at ${folderBase}/agent-manifest.json`);
      }
      const manifest = await manResp.json();
      const nets: any[] = Array.isArray(manifest?.networks) ? manifest.networks : [];
      const entry = requestedNet ? nets.find((n) => n.name === requestedNet) : nets[0];
      if (!entry) {
        throw new Error(`Network '${requestedNet || '(default)'}' is not published in ${parsed.origin}'s agent-manifest.json.`);
      }

      const netHref = /^https?:\/\//i.test(entry.hocon)
        ? entry.hocon
        : `${folderBase}/${String(entry.hocon || '').replace(/^\.\//, '')}`;
      const netResp = await fetch(netHref, { mode: 'cors', credentials: 'omit' });
      if (!netResp.ok) {
        throw new Error(`Network definition fetch failed with HTTP ${netResp.status}`);
      }
      const rawText = await netResp.text();
      const configObj = parseHocon(rawText);
      const network = new AgentNetwork(configObj, entry.name);
      const validation = validateNetwork(network);

      const toolsList: any[] = Array.isArray(configObj?.tools) ? configObj.tools : [];
      const agentNames = toolsList.map((t) => String(t?.name || '')).filter(Boolean);
      const peers: string[] = Array.from(new Set(validation.externals || []));
      const mcpCount = toolsList.reduce((acc, t) => {
        const sub = Array.isArray(t?.tools) ? t.tools : [];
        return acc + sub.filter(isMcpToolEntry).length;
      }, 0);
      const writeToolCount = toolsList.filter((t) => /(write|submit|pay|delete|create|update)/i.test(String(t?.name || ''))).length;

      const isExternal = parsed.origin !== window.location.origin;
      let policyDecision: PolicyDecision | null = null;
      let policyWarning = '';
      try {
        const sim = await api.simulatePolicy({
          policy: policies[0],
          request: {
            caller_origin: window.location.origin,
            destination_origin: parsed.origin,
            caller_network_identity: 'agenttrust_sandbox',
            destination_network_identity: entry.name,
            agent_name: entry.front_man || agentNames[0] || '',
            tool_name: entry.name,
            operation_effect: writeToolCount > 0 ? 'WRITE' : 'READ',
            requested_capability: isExternal ? 'peer_agent' : 'site_action',
            data_classes_requested: [],
            is_remote: isExternal,
            origin_known: !isExternal,
            user_approved_origin: false,
            delegation_depth: 1,
            current_remote_calls: 0,
            concurrent_ops: 1,
            elapsed_seconds: 0,
            transfer_byok_key: false,
            override_caller_router: false,
            broad_private_forwarding: false,
          },
        });
        policyDecision = sim.decision;
      } catch (polErr: any) {
        policyWarning = polErr?.message
          ? `Policy service unavailable (${polErr.message}); explicit interactive consent remains required.`
          : 'Policy service unavailable; explicit interactive consent remains required.';
      }

      setInspection({
        targetUrl: `${folderBase}/${entry.name}`,
        folderBase,
        origin: parsed.origin,
        networkName: entry.name,
        frontAgent: entry.front_man || network.findFrontMan() || '',
        description: entry.description || configObj?.metadata?.description || '',
        agents: agentNames,
        peers,
        mcpCount,
        writeToolCount,
        maxSteps: Number(configObj?.max_steps || 12),
        maxExecSeconds: Number(configObj?.max_execution_seconds || 120),
        validationErrors: validation.errors || [],
        validationWarnings: validation.warnings || [],
        policyDecision,
        policyWarning,
      });
    } catch (err: any) {
      setErrMsg(err?.message || 'Pre-flight inspection failed (verify target CORS and valid Open Agentic Web artifacts).');
    } finally {
      setInspecting(false);
    }
  }

  async function handleExecute() {
    if (!inspection) return;
    setErrMsg('');
    setReplyText('');
    setTraceEvents([]);

    if (inspection.validationErrors.length > 0) {
      setErrMsg(`Fail-closed: Invalid network rejected before execution (${inspection.validationErrors.join('; ')})`);
      return;
    }

    if (inspection.policyDecision?.final_decision === 'DENY') {
      const deniedMsg = `Blocked by Security Policy (${inspection.policyDecision.reason})`;
      setErrMsg(deniedMsg);
      setAuditLog((prev) => [{
        id: `sbx_${Date.now()}`,
        timestamp: new Date().toISOString(),
        targetUrl: inspection.targetUrl,
        origin: inspection.origin,
        decision: 'DENY',
        status: 'DENIED',
        prompt,
        responsePreview: deniedMsg,
        events: ['[POLICY] DENY — execution halted before external contact.'],
      }, ...prev]);
      return;
    }

    if (!consentGranted) {
      setErrMsg('Explicit consent approval is required before connecting to and invoking this agent network.');
      return;
    }

    const byok = readByokProfile();
    const keys = byok ? parseApiKeys(byok.apiKey) : [];
    if (!byok?.baseUrl) {
      setErrMsg('Configure a browser BYOK model endpoint in the AI Assistant tab (e.g. Ollama, OpenRouter, or Gemini) before executing the browser runtime.');
      return;
    }

    setRunning(true);
    const localTrace: string[] = [];
    const pushTrace = (line: string) => {
      localTrace.push(line);
      setTraceEvents([...localTrace]);
    };

    try {
      const runtimeBase = `${window.location.origin}/open-agentic/runtime`;
      const { Engine, TraceBus } = await runtimeImporter('index.js');

      const trace = new TraceBus();
      trace.addEventListener('event', (evt: Event) => {
        const ev = (evt as CustomEvent).detail || {};
        if (ev.phase === 'update') return; // Skip high-frequency token-stream updates so trace stays concise
        pushTrace(`[${ev.phase || 'trace'}:${ev.kind || 'event'}] ${ev.name || ev.origin || ev.what || ev.status || ''}`.trim());
      });

      const originBase = inspection.folderBase;
      const isLoopbackRouter = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/i.test(byok.baseUrl);
      // open-agentic/runtime speaks OpenAI-compatible /chat/completions; normalize native Gemini base URL to /openai.
      const trimmedRouter = byok.baseUrl.replace(/\/+$/, '');
      const isGeminiNative =
        byok.providerMode === 'gemini' ||
        (trimmedRouter.toLowerCase().includes('generativelanguage.googleapis.com') && !trimmedRouter.toLowerCase().endsWith('/openai'));
      const effectiveRouter = isGeminiNative
        ? `${trimmedRouter.includes('generativelanguage.googleapis.com') ? trimmedRouter : 'https://generativelanguage.googleapis.com/v1beta'}/openai`
        : trimmedRouter;
      const engine = new Engine({
        originUrl: originBase,
        trace,
        sandboxWorkerUrl: `${runtimeBase}/sandbox-worker.js`,
        byokKey: keys[0] || (isLoopbackRouter ? 'ollama-local' : ''),
        routerOverride: effectiveRouter,
        modelOverride: byok.model || '',
      });

      // Enforce fail-closed private context isolation and explicit consent callbacks
      engine.slyData = {};
      engine.onConsent = async (info: any) => {
        pushTrace(`[CONSENT CHECK] Peer origin ${info.peerOrigin} -> ${consentGranted ? 'APPROVED' : 'DECLINED'}`);
        return consentGranted ? 'allow' : 'decline';
      };

      pushTrace(`[RUNTIME] Loading ${originBase}/agent-manifest.json with caller router ${byok.baseUrl}`);
      await engine.loadTop();
      if (!engine.top?.network) {
        throw new Error('Failed to compile target network in browser runtime.');
      }

      pushTrace(`[EXECUTION] Invoking front agent '${inspection.frontAgent}' (max_steps=${inspection.maxSteps}, sly_data=isolated)`);
      const res = await engine.runTurn(prompt, { slyData: {} });
      const output = res?.text || (typeof res === 'string' ? res : JSON.stringify(res, null, 2));
      setReplyText(output);
      pushTrace('[COMPLETED] Interaction finished within finite execution bounds.');

      setAuditLog((prev) => [{
        id: `sbx_${Date.now()}`,
        timestamp: new Date().toISOString(),
        targetUrl: inspection.targetUrl,
        origin: inspection.origin,
        decision: inspection.policyDecision?.final_decision || 'ALLOW_WITH_CONSENT',
        status: 'SUCCEEDED',
        prompt,
        responsePreview: output.slice(0, 280),
        events: localTrace,
      }, ...prev]);
    } catch (err: any) {
      const msg = err?.message || 'Sandbox runtime execution failed.';
      setErrMsg(msg);
      pushTrace(`[FAILED] ${msg}`);
      setAuditLog((prev) => [{
        id: `sbx_${Date.now()}`,
        timestamp: new Date().toISOString(),
        targetUrl: inspection.targetUrl,
        origin: inspection.origin,
        decision: inspection.policyDecision?.final_decision || 'REQUIRE_APPROVAL',
        status: 'FAILED',
        prompt,
        responsePreview: msg,
        events: localTrace,
      }, ...prev]);
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="at-subhead flex items-center gap-2">
              <Terminal className="w-5 h-5" /> Controlled Agent Interaction Sandbox
            </h2>
            <p className="at-meta">
              Inspects external or local Open Agentic Web targets, evaluates active security policies, enforces explicit user consent, isolates private <code className="at-code-inline">sly_data</code> &amp; BYOK keys, and executes inside the official browser runtime.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowStandaloneFrame((v) => !v)}
            className="at-btn-outline"
          >
            {showStandaloneFrame ? 'Hide Full Runtime Widget' : 'Open AgentTrust Standalone Widget'}
          </button>
        </div>

        <form onSubmit={handleInspect} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="md:col-span-2">
              <label htmlFor="sandbox-target-url" className="block text-sm font-medium mb-1">
                Target Agent Network URL (Origin + Network Name)
              </label>
              <input
                id="sandbox-target-url"
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://partner.example/travel_network"
                className="at-input font-mono"
              />
            </div>
            <div className="flex items-end gap-2">
              <button type="submit" disabled={inspecting} className="at-btn-primary w-full">
                <ShieldCheck className="w-4 h-4" />
                {inspecting ? 'Inspecting...' : '1. Pre-Flight Inspect'}
              </button>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setTargetUrl(defaultLocalTarget)}
              className="at-btn-outline"
            >
              Preset: AgentTrust Self Node
            </button>
          </div>
        </form>

        {errMsg && <div role="alert" className="at-alert at-alert--critical">{errMsg}</div>}
      </div>

      {inspection && (
        <div className="at-panel space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-3">
            <div>
              <h3 className="at-subhead">2. Pre-Flight Inspection &amp; Policy Gate</h3>
              <div className="at-meta mt-1">
                Origin: <code className="at-code-inline">{inspection.origin}</code> · Network: <code className="at-code-inline">{inspection.networkName}</code> · Front Agent: <code className="at-code-inline">{inspection.frontAgent}</code>
              </div>
            </div>
            {inspection.policyDecision && (
              <span className={`at-badge ${
                inspection.policyDecision.final_decision === 'DENY'
                  ? 'at-badge--critical'
                  : inspection.policyDecision.final_decision === 'REQUIRE_APPROVAL'
                    ? 'at-badge--medium'
                    : 'at-badge--safe'
              }`}>
                Policy: {inspection.policyDecision.final_decision}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="at-stat-card">
              <div className="at-meta-micro">Agents Declared</div>
              <div className="at-stat-value">{inspection.agents.length}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">External Peers / MCP</div>
              <div className="at-stat-value">{inspection.peers.length} / {inspection.mcpCount}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Write-Capable Tools</div>
              <div className="at-stat-value">{inspection.writeToolCount}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Execution Limits</div>
              <div className="at-stat-value">{inspection.maxSteps} steps</div>
              <div className="at-meta-micro">{inspection.maxExecSeconds}s max</div>
            </div>
          </div>

          <div className="at-panel--blue space-y-2">
            <div className="font-semibold text-sm flex items-center gap-2">
              <Lock className="w-4 h-4" /> Security Boundaries Enforced
            </div>
            <ul className="at-list-item list-disc list-inside space-y-1">
              <li>External agent instructions are treated as untrusted data and cannot alter local policies.</li>
              <li>Your BYOK API keys stay strictly in browser memory/session and are never sent to <code className="at-code-inline">{inspection.origin}</code>.</li>
              <li>Private context (<code className="at-code-inline">sly_data</code>) is denied by default (<code className="at-code-inline">{'{}'}</code>).</li>
              <li>Caller controls inference routing; target executes within finite bounds ({inspection.maxSteps} steps / {inspection.maxExecSeconds}s).</li>
            </ul>
          </div>

          {inspection.validationErrors.length > 0 && (
            <div className="at-alert at-alert--critical">
              <strong>Validation Errors (Fail-Closed):</strong> {inspection.validationErrors.join('; ')}
            </div>
          )}

          {inspection.policyDecision && (
            <div className="at-panel--chrome text-sm space-y-1">
              <div><strong>Policy Reason:</strong> {inspection.policyDecision.reason}</div>
              <div className="at-meta-micro">{inspection.policyDecision.enforcement_scope_notice}</div>
            </div>
          )}

          {inspection.policyWarning && (
            <div className="at-alert at-alert--warn text-sm">{inspection.policyWarning}</div>
          )}

          <div className="at-panel--chrome flex flex-wrap items-center justify-between gap-2 text-sm">
            <div>
              <strong>Caller BYOK Router:</strong>{' '}
              {readByokProfile()?.baseUrl ? (
                <code className="at-code-inline">{readByokProfile()?.baseUrl}</code>
              ) : (
                <span className="at-meta font-semibold">Not configured yet (required for Step 3 execution)</span>
              )}
            </div>
            {onOpenAssistant && (
              <button type="button" onClick={onOpenAssistant} className="at-btn-outline text-xs">
                {readByokProfile()?.baseUrl ? 'Change in AI Assistant' : 'Configure BYOK in AI Assistant'}
              </button>
            )}
          </div>

          <div className="space-y-3 border-t pt-3">
            <label className="flex items-start gap-2 text-sm cursor-pointer">
              <input
                id="sandbox-consent-checkbox"
                type="checkbox"
                checked={consentGranted}
                onChange={(e) => setConsentGranted(e.target.checked)}
                className="mt-1"
              />
              <span>
                I have reviewed origin <code className="at-code-inline">{inspection.origin}</code>, its declared capabilities, and policy decision, and explicitly approve running this interaction locally in my browser runtime.
              </span>
            </label>

            <div>
              <label htmlFor="sandbox-prompt-input" className="block text-sm font-medium mb-1">
                Interaction Prompt
              </label>
              <textarea
                id="sandbox-prompt-input"
                rows={2}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                className="at-textarea"
              />
            </div>

            <button
              type="button"
              onClick={handleExecute}
              disabled={running || inspection.validationErrors.length > 0}
              className="at-btn-primary"
            >
              <Play className="w-4 h-4" />
              {running ? 'Executing in Browser Runtime...' : '3. Approve & Execute Interaction'}
            </button>
          </div>
        </div>
      )}

      {(traceEvents.length > 0 || replyText) && (
        <div className="at-panel space-y-4">
          <h3 className="at-subhead">Execution Trace &amp; Result</h3>
          {traceEvents.length > 0 && (
            <pre className="at-code-block">{traceEvents.join('\n')}</pre>
          )}
          {replyText && (
            <div className="at-panel--blue">
              <div className="at-meta-micro font-semibold mb-1">Agent Response</div>
              <div className="text-sm whitespace-pre-wrap">{replyText}</div>
            </div>
          )}
        </div>
      )}

      {showStandaloneFrame && (
        <div className="at-panel space-y-3">
          <h3 className="at-subhead">AgentTrust Embedded Open Agentic Web Runtime</h3>
          <iframe
            title="AgentTrust Open Agentic Web Browser Runtime"
            src="/open-agentic/index.html"
            className="at-iframe-runtime"
          />
        </div>
      )}

      <div className="at-panel space-y-3">
        <h3 className="at-subhead">Sandbox Interaction Audit Log ({auditLog.length})</h3>
        {auditLog.length === 0 ? (
          <p className="at-meta">No sandbox interactions executed in this browser session yet.</p>
        ) : (
          <div className="space-y-2">
            {auditLog.map((entry) => (
              <div key={entry.id} className="at-panel--chrome space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {entry.status === 'SUCCEEDED' ? (
                      <CheckCircle2 className="w-4 h-4 at-icon--safe" />
                    ) : entry.status === 'DENIED' ? (
                      <ShieldAlert className="w-4 h-4 at-icon--warn" />
                    ) : (
                      <XCircle className="w-4 h-4 at-icon--critical" />
                    )}
                    <code className="at-code-inline">{entry.targetUrl}</code>
                    <span className="at-badge at-badge--neutral">{entry.decision}</span>
                  </div>
                  <span className="at-meta-micro">{entry.timestamp}</span>
                </div>
                <div className="at-meta">Prompt: {entry.prompt}</div>
                <div className="at-meta-micro">Outcome: {entry.responsePreview}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
