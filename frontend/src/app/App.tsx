import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  GitCompare,
  Lock,
  LogOut,
  Network,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
} from 'lucide-react';
import { api, apiUrl, ensureSessionToken, getStoredAuthToken, runBrowserCORSProbe, type SessionInfo } from '../api/client';
import { DEMO_MANIFEST_JSON, DEMO_NETWORK_JSON, DEMO_TOPOLOGY_ORIGIN } from '../constants/demoTopology';
import { ScanLauncher } from '../features/scans/ScanLauncher';
import type {
  AgentRecord,
  Artifact,
  CapabilityRecord,
  Finding,
  NormalizedGraph,
  ScanRun,
  ScanSummary,
} from '../types/agenttrust';

const AgentsPanel = React.lazy(() =>
  import('../features/agents/AgentsPanel').then((m) => ({ default: m.AgentsPanel }))
);
const FindingsPanel = React.lazy(() =>
  import('../features/findings/FindingsPanel').then((m) => ({ default: m.FindingsPanel }))
);
const GraphExplorer = React.lazy(() =>
  import('../features/graph/GraphExplorer').then((m) => ({ default: m.GraphExplorer }))
);
const PolicyLab = React.lazy(() =>
  import('../features/policies/PolicyLab').then((m) => ({ default: m.PolicyLab }))
);
const SandboxPanel = React.lazy(() =>
  import('../features/sandbox/SandboxPanel').then((m) => ({ default: m.SandboxPanel }))
);
const ScanComparison = React.lazy(() =>
  import('../features/comparison/ScanComparison').then((m) => ({ default: m.ScanComparison }))
);
const AssistantPanel = React.lazy(() =>
  import('../features/assistant/AssistantPanel').then((m) => ({ default: m.AssistantPanel }))
);
const SettingsPanel = React.lazy(() =>
  import('../features/settings/SettingsPanel').then((m) => ({ default: m.SettingsPanel }))
);

type TabKey =
  | 'scans'
  | 'agents'
  | 'findings'
  | 'graph'
  | 'policy'
  | 'sandbox'
  | 'compare'
  | 'assistant'
  | 'settings';

export function App() {
  const [tab, setTab] = useState<TabKey>('scans');
  const [scans, setScans] = useState<ScanRun[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRun | null>(null);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [capabilities, setCapabilities] = useState<CapabilityRecord[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [graph, setGraph] = useState<NormalizedGraph | null>(null);
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [staticPreview, setStaticPreview] = useState<{ label: string; summary: ScanSummary } | null>(null);
  const [passwordInput, setPasswordInput] = useState('');
  const [authError, setAuthError] = useState('');
  const [uiError, setUiError] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [quickActionBusy, setQuickActionBusy] = useState<'self' | 'demo' | ''>('');
  const eventSourceRef = useRef<EventSource | null>(null);
  const loadSeqRef = useRef(0);
  const streamingScanIdRef = useRef<string | null>(null);
  const [session, setSession] = useState<SessionInfo>({
    local_token: '',
    auth_required: false,
    authenticated: true,
    public_demo_mode: false,
    lilight_hosted_available: false,
    scanner_version: '0.3.0',
    profile_version: '0.3',
    allow_loopback: false,
    mcp_enabled: true,
  });

  const refreshScans = useCallback(async () => {
    try {
      const { scans: list } = await api.listScans();
      setScans(list);
      setUiError('');
    } catch (err: any) {
      setUiError(err?.message || 'Failed to load scans from backend.');
    }
  }, []);

  const loadScanDetails = useCallback(async (scanId: string) => {
    const seq = ++loadSeqRef.current;
    setStaticPreview(null);
    try {
      const [scanRes, fRes, gRes, aRes] = await Promise.all([
        api.getScan(scanId),
        api.getFindings(scanId),
        api.getGraph(scanId),
        api.getArtifacts(scanId),
      ]);
      if (seq !== loadSeqRef.current) return;
      setActiveScan(scanRes.scan);
      setAgents(scanRes.agents || []);
      setCapabilities(scanRes.capabilities || []);
      setFindings(fRes.findings);
      setGraph(gRes);
      setArtifacts(aRes.artifacts);
      setUiError('');
    } catch (err: any) {
      if (seq !== loadSeqRef.current) return;
      setUiError(err?.message || `Failed to load details for scan ${scanId}.`);
    }
  }, []);

  const initSession = useCallback(async () => {
    try {
      const s = await ensureSessionToken();
      setSession(s);
      setUiError('');
      if (!s.auth_required || s.authenticated) {
        await refreshScans();
      }
    } catch (err: any) {
      setUiError(err?.message || 'Failed to initialize AgentTrust session.');
    }
  }, [refreshScans]);

  useEffect(() => {
    initSession();
    return () => {
      eventSourceRef.current?.close();
      eventSourceRef.current = null;
    };
  }, [initSession]);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setAuthError('');
    setUnlocking(true);
    try {
      await api.unlock(passwordInput);
      setPasswordInput('');
      await initSession();
    } catch (err: any) {
      setAuthError(err?.message || 'Invalid access password.');
    } finally {
      setUnlocking(false);
    }
  }

  function clearActiveScanState() {
    ++loadSeqRef.current;
    eventSourceRef.current?.close();
    eventSourceRef.current = null;
    streamingScanIdRef.current = null;
    setQuickActionBusy('');
    setStaticPreview(null);
    setActiveScan(null);
    setAgents([]);
    setCapabilities([]);
    setFindings([]);
    setGraph(null);
    setArtifacts([]);
  }

  async function handleLogout() {
    await api.logout().catch(() => {});
    setScans([]);
    clearActiveScanState();
    await initSession();
  }

  function handleScanDeleted(scanId: string) {
    if (activeScan?.id === scanId || streamingScanIdRef.current === scanId) {
      clearActiveScanState();
    }
    refreshScans();
  }

  function handleScanStarted(scanId: string, opts?: { preserveTab?: boolean }) {
    eventSourceRef.current?.close();
    streamingScanIdRef.current = scanId;
    loadScanDetails(scanId);
    const authTok = getStoredAuthToken();
    const evPath = authTok
      ? `/api/v1/scans/${scanId}/events?auth_token=${encodeURIComponent(authTok)}`
      : `/api/v1/scans/${scanId}/events`;
    const es = new EventSource(apiUrl(evPath), { withCredentials: true });
    eventSourceRef.current = es;
    const closeStream = () => {
      es.close();
      if (eventSourceRef.current === es) {
        eventSourceRef.current = null;
      }
      if (streamingScanIdRef.current === scanId) {
        streamingScanIdRef.current = null;
      }
    };
    const onUpdate = () => {
      loadScanDetails(scanId);
      refreshScans();
    };
    es.addEventListener('scan_stage', onUpdate);
    es.addEventListener('scan_progress', onUpdate);
    es.addEventListener('scan_completed', async () => {
      closeStream();
      setQuickActionBusy('');
      try {
        const { artifacts: arts } = await api.getArtifacts(scanId);
        const urls = arts.filter((a) => a.http_status === 200).map((a) => a.final_url || a.source_url);
        if (urls.length > 0) {
          const probeResults = await runBrowserCORSProbe(urls);
          await api.submitBrowserProbe(scanId, probeResults);
        }
      } catch (err: any) {
        setUiError(err?.message || 'Browser CORS probe failed after scan completion.');
      }
      onUpdate();
      if (!opts?.preserveTab) {
        setTab('findings');
      }
    });
    es.addEventListener('scan_failed', () => {
      onUpdate();
      closeStream();
      setQuickActionBusy('');
      if (!opts?.preserveTab) {
        setTab('findings');
      }
    });
    es.addEventListener('scan_cancelled', () => {
      onUpdate();
      closeStream();
      setQuickActionBusy('');
    });
    es.onerror = () => {
      closeStream();
      setQuickActionBusy('');
      onUpdate();
    };
  }

  async function handleRunSelfScan() {
    if (typeof window === 'undefined') return;
    setUiError('');
    setQuickActionBusy('self');
    try {
      const res = await api.createScan({
        target_url: `${window.location.origin}/agenttrust`,
        mode: 'passive',
        options: {
          check_browser_cors: true,
          fetch_peer_networks: false,
          probe_mcp: false,
          allow_insecure_http: window.location.protocol === 'http:',
          retain_raw_artifacts: false,
        },
      });
      handleScanStarted(res.scan_id, { preserveTab: true });
    } catch (err: any) {
      setQuickActionBusy('');
      setUiError(err?.message || 'Failed to launch live self scan.');
    }
  }

  async function handleLoadDemoTopology() {
    const seq = ++loadSeqRef.current;
    setUiError('');
    setQuickActionBusy('demo');
    try {
      const res = await api.analyzeStatic(DEMO_MANIFEST_JSON, DEMO_NETWORK_JSON, '', DEMO_TOPOLOGY_ORIGIN);
      if (seq !== loadSeqRef.current) return;
      setActiveScan(null);
      setStaticPreview({ label: 'Demo Topology (Offline DemoVulnerableShop)', summary: res.summary });
      setAgents((res.networks || []).flatMap((n) => n.agents || []));
      setCapabilities((res.networks || []).flatMap((n) => n.capabilities || []));
      setFindings(res.findings || []);
      setGraph(res.graph);
      setArtifacts([]);
    } catch (err: any) {
      if (seq !== loadSeqRef.current) return;
      setUiError(err?.message || 'Failed to load offline demo topology.');
    } finally {
      setQuickActionBusy('');
    }
  }

  const navItems: { key: TabKey; label: string; icon: React.ReactNode }[] = [
    { key: 'scans', label: 'Dashboard & Scans', icon: <Activity className="w-4 h-4" /> },
    { key: 'agents', label: `Agents (${agents.length})`, icon: <Users className="w-4 h-4" /> },
    { key: 'findings', label: `Findings (${findings.length})`, icon: <ShieldAlert className="w-4 h-4" /> },
    { key: 'graph', label: 'Trust Graph', icon: <Network className="w-4 h-4" /> },
    { key: 'policy', label: 'Policy Lab', icon: <ShieldCheck className="w-4 h-4" /> },
    { key: 'sandbox', label: 'Sandbox', icon: <Terminal className="w-4 h-4" /> },
    { key: 'compare', label: 'Scan Compare', icon: <GitCompare className="w-4 h-4" /> },
    { key: 'assistant', label: 'AI Assistant', icon: <Bot className="w-4 h-4" /> },
    { key: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4" /> },
  ];

  const locked = Boolean(session.auth_required && !session.authenticated);

  return (
    <div className="at-app-shell">
      <header>
        <div className="at-chrome-bar">
          <div className="at-chrome-inner flex flex-wrap items-center justify-between gap-3 py-2">
            <div className="flex items-center gap-3">
              <ShieldCheck className="w-6 h-6 at-icon--primary" />
              <div>
                <h1 className="at-brand-title">AgentTrust</h1>
                <p className="at-brand-subtitle">
                  Open Agentic Web Security, Trust &amp; Interoperability Workbench · Profile {session.profile_version} · v{session.scanner_version}
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="at-badge at-badge--info">
                Deterministic Engine: Ready (No LLM Required)
              </span>
              {session.allow_loopback && (
                <span className="at-badge at-badge--medium">
                  Dev Loopback Enabled
                </span>
              )}
              {session.public_demo_mode && (
                <span className="at-badge at-badge--neutral">
                  Public Mode (Browser BYOK Only)
                </span>
              )}
              {session.auth_required && session.authenticated && (
                <button type="button" onClick={handleLogout} className="at-btn-outline">
                  <LogOut className="w-3.5 h-3.5" /> Lock Session
                </button>
              )}
            </div>
          </div>
        </div>

        {!locked && (
          <nav className="at-tab-rail" aria-label="Primary">
            <div className="at-container">
              <div className="at-tab-list">
                {navItems.map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setTab(item.key)}
                    className={`at-tab ${tab === item.key ? 'at-tab--active' : ''}`}
                  >
                    {item.icon}
                    <span>{item.label}</span>
                  </button>
                ))}
              </div>
            </div>
          </nav>
        )}
      </header>

      <main className="at-band at-band--canvas flex-1">
        <div className="at-container">
          {locked ? (
            <div className="max-w-md mx-auto at-modal space-y-4">
              <div className="flex items-center gap-2">
                <Lock className="w-5 h-5 at-icon--primary" />
                <h2 className="at-subhead">AgentTrust Workbench Locked</h2>
              </div>
              <p className="at-meta">
                This AgentTrust backend is protected by an access password. Public Open Agentic Web manifest/MCP discovery remains available; enter the workbench password to run scans or view stored results.
              </p>
              <form onSubmit={handleUnlock} className="space-y-3">
                <div>
                  <label htmlFor="unlock-password-input" className="block text-sm font-medium mb-1">
                    Access Password
                  </label>
                  <input
                    id="unlock-password-input"
                    type="password"
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="Enter backend access password"
                    className="at-input"
                    required
                  />
                </div>
                {authError && <div role="alert" className="at-alert at-alert--critical">{authError}</div>}
                <button type="submit" disabled={unlocking} className="at-btn-primary w-full">
                  {unlocking ? 'Verifying...' : 'Unlock Workbench'}
                </button>
              </form>
            </div>
          ) : (
            <>
              {uiError && (
                <div role="alert" className="at-alert at-alert--critical mb-4 flex items-center justify-between gap-3">
                  <span>{uiError}</span>
                  <button type="button" onClick={() => setUiError('')} className="at-btn-outline">
                    Dismiss
                  </button>
                </div>
              )}
              {tab === 'scans' && (
                <ScanLauncher
                  scans={scans}
                  activeScan={activeScan}
                  onScanStarted={handleScanStarted}
                  onSelectScan={(id) => {
                    loadScanDetails(id);
                    setTab('findings');
                  }}
                  onRefreshScans={refreshScans}
                  onScanDeleted={handleScanDeleted}
                  onStaticResult={(res) => {
                    ++loadSeqRef.current;
                    setActiveScan(null);
                    setStaticPreview({ label: res.label, summary: res.summary });
                    setAgents(res.agents || []);
                    setCapabilities(res.capabilities || []);
                    setFindings(res.findings);
                    setGraph(res.graph);
                    setArtifacts([]);
                    setTab('findings');
                  }}
                  onRunSelfScan={handleRunSelfScan}
                  onLoadDemoTopology={handleLoadDemoTopology}
                  busyAction={quickActionBusy}
                />
              )}
              {tab !== 'scans' && (
                <Suspense fallback={<div className="at-empty-state">Loading workspace module...</div>}>
                  {tab === 'agents' && (
                    <AgentsPanel
                      scan={activeScan}
                      staticLabel={staticPreview?.label}
                      agents={agents}
                      capabilities={capabilities}
                      edges={graph?.edges || []}
                      findings={findings}
                      onRunSelfScan={handleRunSelfScan}
                      onLoadDemoTopology={handleLoadDemoTopology}
                      busyAction={quickActionBusy}
                    />
                  )}
                  {tab === 'findings' && (
                    <FindingsPanel
                      scan={activeScan}
                      staticLabel={staticPreview?.label}
                      staticSummary={staticPreview?.summary}
                      findings={findings}
                      artifacts={artifacts}
                      edges={graph?.edges || []}
                      onExpandPeer={async (peerUrl, allowHttp) => {
                        if (!activeScan) return;
                        await api.expandPeer(activeScan.id, peerUrl, allowHttp);
                        await loadScanDetails(activeScan.id);
                        await refreshScans();
                      }}
                      onRunSelfScan={handleRunSelfScan}
                      onLoadDemoTopology={handleLoadDemoTopology}
                      busyAction={quickActionBusy}
                    />
                  )}
                  {tab === 'graph' && (
                    <GraphExplorer
                      graph={graph}
                      findings={findings}
                      scan={activeScan}
                      staticSummary={staticPreview?.summary}
                      onRunSelfScan={handleRunSelfScan}
                      onLoadDemoTopology={handleLoadDemoTopology}
                      busyAction={quickActionBusy}
                    />
                  )}
                  {tab === 'policy' && <PolicyLab activeScanId={activeScan?.id} />}
                  {tab === 'sandbox' && (
                    <SandboxPanel
                      liLightHostedAvailable={Boolean(session.lilight_hosted_available)}
                      onOpenAssistant={() => setTab('assistant')}
                    />
                  )}
                  {tab === 'compare' && <ScanComparison scans={scans} />}
                  {tab === 'assistant' && <AssistantPanel scan={activeScan} findings={findings} />}
                  {tab === 'settings' && <SettingsPanel />}
                </Suspense>
              )}
            </>
          )}
        </div>
      </main>

      <footer className="at-footer">
        <div className="at-container flex flex-wrap items-center justify-between gap-3">
          <span>
            AgentTrust · Open Agentic Web Trust &amp; Security Intelligence · Deterministic Engine (Formula v2.0.0)
          </span>
          <a href="/agent-manifest.json" target="_blank" rel="noreferrer" className="at-link">
            Published Manifest (/agent-manifest.json)
          </a>
        </div>
      </footer>
    </div>
  );
}

export default App;
