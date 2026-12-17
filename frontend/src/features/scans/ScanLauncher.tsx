import React, { Suspense, useEffect, useMemo, useState } from 'react';
import { FileCode2, Play, ShieldCheck, Trash2, XOctagon } from 'lucide-react';
import { api, runBrowserCORSProbe } from '../../api/client';
import { ConformanceBadge, TrustBadge } from '../../components/Badge';
import { SearchInput } from '../../components/SearchInput';
import { DEMO_MANIFEST_JSON, DEMO_NETWORK_JSON, DEMO_TOPOLOGY_ORIGIN } from '../../constants/demoTopology';
import type {
  AgentRecord,
  CapabilityRecord,
  Finding,
  NormalizedGraph,
  ScanRun,
  ScanSummary,
} from '../../types/agenttrust';

const OverviewCharts = React.lazy(() =>
  import('./OverviewCharts').then((m) => ({ default: m.OverviewCharts }))
);

interface Props {
  scans: ScanRun[];
  activeScan: ScanRun | null;
  onScanStarted: (scanId: string) => void;
  onSelectScan: (scanId: string) => void;
  onRefreshScans: () => void;
  onScanDeleted?: (scanId: string) => void;
  onStaticResult: (res: {
    summary: ScanSummary;
    graph: NormalizedGraph;
    findings: Finding[];
    agents: AgentRecord[];
    capabilities: CapabilityRecord[];
    label: string;
  }) => void;
  onRunSelfScan?: () => void;
  onLoadDemoTopology?: () => void;
  busyAction?: 'self' | 'demo' | '';
}

function normalizeTargetPreview(raw: string) {
  const s = raw.trim();
  if (!s) return null;
  try {
    const u = new URL(s);
    const p = u.pathname;
    let basePath = '';
    let network = '';
    if (p.endsWith('/agent-manifest.json')) {
      basePath = p.slice(0, -'/agent-manifest.json'.length);
    } else if (p === '' || p === '/' || p.endsWith('/')) {
      basePath = p.replace(/\/+$/, '');
    } else {
      const idx = p.lastIndexOf('/');
      basePath = p.slice(0, idx);
      network = decodeURIComponent(p.slice(idx + 1));
    }
    const base = `${u.origin}${basePath}`;
    return {
      origin: u.origin,
      scheme: u.protocol.replace(':', ''),
      network,
      requests: [`${base}/agent-manifest.json`, `${base}/<declared-network>.network.json`, `${base}/links.json`],
    };
  } catch {
    return { error: 'Enter a valid http:// or https:// URL (e.g. https://site.example/my_network)' };
  }
}

export const ScanLauncher: React.FC<Props> = ({
  scans,
  activeScan,
  onScanStarted,
  onSelectScan,
  onRefreshScans,
  onScanDeleted,
  onStaticResult,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [allowHttp, setAllowHttp] = useState(false);
  const [retainRaw, setRetainRaw] = useState(false);
  const [consentChecked, setConsentChecked] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [analyzingStatic, setAnalyzingStatic] = useState(false);
  const [probingScanId, setProbingScanId] = useState('');
  const [deletingScanId, setDeletingScanId] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [originFilter, setOriginFilter] = useState('');
  const [bandFilter, setBandFilter] = useState('');
  const [confFilter, setConfFilter] = useState('');

  const [showStatic, setShowStatic] = useState(false);
  const [manText, setManText] = useState('');
  const [netText, setNetText] = useState('');
  const [linksText, setLinksText] = useState('');
  const [chartColors, setChartColors] = useState({
    bar: 'currentColor',
    barDeep: 'currentColor',
    grid: 'currentColor',
    text: 'currentColor',
  });

  useEffect(() => {
    if (typeof window === 'undefined' || !document?.documentElement) return;
    const cs = getComputedStyle(document.documentElement);
    const primary = cs.getPropertyValue('--color-primary').trim();
    const deep = cs.getPropertyValue('--color-primary-deep').trim();
    const border = cs.getPropertyValue('--color-border-subtle').trim();
    const meta = cs.getPropertyValue('--color-ink-meta').trim();
    if (primary || deep || border || meta) {
      setChartColors({
        bar: primary || 'currentColor',
        barDeep: deep || primary || 'currentColor',
        grid: border || 'currentColor',
        text: meta || 'currentColor',
      });
    }
  }, []);

  const preview = useMemo(() => normalizeTargetPreview(urlInput), [urlInput]);

  // Real overview metrics strictly computed from persisted scans (zero-state when empty)
  const overview = useMemo(() => {
    const assessed = scans.filter((s) => !s.insufficient_evidence);
    const totalAgents = scans.reduce((acc, s) => acc + (s.summary?.agent_count || 0), 0);
    const criticalScans = scans.filter((s) => s.critical_present).length;
    const avgTrust = assessed.length > 0
      ? Math.round(assessed.reduce((acc, s) => acc + (s.trust_score ?? 0), 0) / assessed.length)
      : 0;
    const conformantCount = scans.filter((s) => s.conformance_status === 'CONFORMANT').length;

    const distribution = [
      { band: '90-100', count: assessed.filter((s) => s.trust_score >= 90).length },
      { band: '75-89', count: assessed.filter((s) => s.trust_score >= 75 && s.trust_score < 90).length },
      { band: '50-74', count: assessed.filter((s) => s.trust_score >= 50 && s.trust_score < 75).length },
      { band: '25-49', count: assessed.filter((s) => s.trust_score >= 25 && s.trust_score < 50).length },
      { band: '0-24', count: assessed.filter((s) => s.trust_score < 25).length },
    ];

    const categoryMap = new Map<string, { label: string; weight: number; totalScore: number; count: number }>();
    for (const s of assessed) {
      for (const cs of s.summary?.category_scores || []) {
        const cur = categoryMap.get(cs.key) || { label: cs.label, weight: cs.weight, totalScore: 0, count: 0 };
        cur.totalScore += cs.score;
        cur.count += 1;
        categoryMap.set(cs.key, cur);
      }
    }
    const categoryBreakdown = Array.from(categoryMap.values()).map((item) => ({
      category: item.label.split(' ')[0],
      fullLabel: item.label,
      avgPct: item.count > 0 && item.weight > 0 ? Math.round((item.totalScore / item.count / item.weight) * 100) : 0,
    }));

    return {
      networksAnalyzed: scans.length,
      totalAgents,
      criticalScans,
      avgTrust,
      assessedCount: assessed.length,
      conformantCount,
      distribution,
      categoryBreakdown,
    };
  }, [scans]);

  async function handleStartScan(e: React.FormEvent) {
    e.preventDefault();
    setErrMsg('');
    if (!urlInput.trim()) {
      setErrMsg('Target URL is required.');
      return;
    }
    if (!consentChecked) {
      setErrMsg('Explicit consent is required before AgentTrust sends public GET requests to the target origin.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.createScan({
        target_url: urlInput.trim(),
        mode: 'passive',
        options: {
          check_browser_cors: true,
          fetch_peer_networks: false,
          probe_mcp: false,
          allow_insecure_http: allowHttp,
          retain_raw_artifacts: retainRaw,
        },
      });
      onScanStarted(res.scan_id);
      setConsentChecked(false);
    } catch (err: any) {
      setErrMsg(err?.message || 'Failed to launch scan');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCancel(id: string) {
    try {
      await api.cancelScan(id);
      onRefreshScans();
    } catch (err: any) {
      setErrMsg(err?.message || 'Cancel failed');
    }
  }

  async function handleDelete(id: string) {
    setErrMsg('');
    setDeletingScanId(id);
    try {
      await api.deleteScan(id);
      if (onScanDeleted) onScanDeleted(id);
      else onRefreshScans();
    } catch (err: any) {
      setErrMsg(err?.message || 'Delete failed');
    } finally {
      setDeletingScanId('');
    }
  }

  async function handleBrowserProbe(scanId: string) {
    setErrMsg('');
    setProbingScanId(scanId);
    try {
      const { artifacts } = await api.getArtifacts(scanId);
      const urls = artifacts.filter((a) => a.http_status === 200).map((a) => a.final_url || a.source_url);
      if (urls.length === 0) {
        setErrMsg(`No HTTP 200 artifacts recorded for scan ${scanId} to probe.`);
        return;
      }
      const results = await runBrowserCORSProbe(urls);
      await api.submitBrowserProbe(scanId, results);
      onRefreshScans();
    } catch (err: any) {
      setErrMsg(err?.message || 'Browser CORS probe failed');
    } finally {
      setProbingScanId('');
    }
  }

  async function handleAnalyzeStatic() {
    setErrMsg('');
    if (!manText.trim() || !netText.trim()) {
      setErrMsg('Both agent-manifest.json and Resolved Network JSON are required for offline analysis.');
      return;
    }
    setAnalyzingStatic(true);
    try {
      const res = await api.analyzeStatic(manText, netText, linksText, DEMO_TOPOLOGY_ORIGIN);
      const agents = (res.networks || []).flatMap((n) => n.agents || []);
      const capabilities = (res.networks || []).flatMap((n) => n.capabilities || []);
      onStaticResult({
        summary: res.summary,
        graph: res.graph,
        findings: res.findings,
        agents,
        capabilities,
        label: 'Supplied Static Artifacts (Offline)',
      });
    } catch (err: any) {
      setErrMsg(err?.message || 'Static analysis failed');
    } finally {
      setAnalyzingStatic(false);
    }
  }

  const filteredScans = useMemo(() => {
    return scans.filter((s) => {
      if (originFilter && !s.target_origin.toLowerCase().includes(originFilter.toLowerCase())) return false;
      if (bandFilter && (s.trust_classification || s.risk_band) !== bandFilter) return false;
      if (confFilter && s.conformance_status !== confFilter) return false;
      return true;
    });
  }, [scans, originFilter, bandFilter, confFilter]);

  return (
    <div className="space-y-6">
      <section className="at-hero-navy px-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-2 max-w-2xl">
            <h2 className="text-2xl font-medium">Analyze an AI Agent Network Before Connecting</h2>
            <p className="text-sm opacity-90">
              Inspect public <code className="at-code-inline">agent-manifest.json</code>, resolved Neuro SAN network JSON, capabilities, peer delegations, and privacy boundaries deterministically.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowStatic((v) => !v)}
            className="at-btn-outline"
          >
            <FileCode2 className="w-4 h-4" />
            {showStatic ? 'Hide Offline Artifact Analyzer' : 'Analyze Supplied Artifacts (Offline)'}
          </button>
        </div>
      </section>

      <section aria-label="Security Overview Metrics" className="space-y-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="at-stat-card">
            <div className="at-meta-micro">Networks Analyzed</div>
            <div className="at-stat-value">{overview.networksAnalyzed}</div>
            <div className="at-meta-micro">{overview.conformantCount} conformant</div>
          </div>
          <div className="at-stat-card">
            <div className="at-meta-micro">Agents Discovered</div>
            <div className="at-stat-value">{overview.totalAgents}</div>
            <div className="at-meta-micro">From parsed networks</div>
          </div>
          <div className="at-stat-card">
            <div className="at-meta-micro">Critical Scans</div>
            <div className="at-stat-value">{overview.criticalScans}</div>
            <div className="at-meta-micro">Confirmed critical issues</div>
          </div>
          <div className="at-stat-card">
            <div className="at-meta-micro">Avg Trust Score</div>
            <div className="at-stat-value">{overview.assessedCount > 0 ? `${overview.avgTrust}` : '--'}</div>
            <div className="at-meta-micro">{overview.assessedCount > 0 ? 'Out of 100' : 'No assessed scans'}</div>
          </div>
        </div>

        {overview.assessedCount === 0 ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="at-panel">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-medium">Trust Score Distribution</h3>
                <span className="at-meta-micro">Observed scans</span>
              </div>
              <div className="at-empty-state space-y-3">
                <p>No persisted scans yet. Launch a quick scan to populate Trust Score telemetry.</p>
                {(onRunSelfScan || onLoadDemoTopology) && (
                  <div className="flex flex-wrap justify-center gap-2">
                    {onRunSelfScan && (
                      <button
                        type="button"
                        onClick={onRunSelfScan}
                        disabled={Boolean(busyAction)}
                        className="at-btn-primary"
                      >
                        <Play className="w-4 h-4" />
                        {busyAction === 'self' ? 'Running Live Self Scan...' : 'Run Live Self Scan'}
                      </button>
                    )}
                    {onLoadDemoTopology && (
                      <button
                        type="button"
                        onClick={onLoadDemoTopology}
                        disabled={Boolean(busyAction)}
                        className="at-btn-outline"
                      >
                        <FileCode2 className="w-4 h-4" />
                        {busyAction === 'demo' ? 'Loading Demo Topology...' : 'Load Demo Topology (Offline)'}
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
            <div className="at-panel">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-medium">6-Category Trust Breakdown (% of Weight)</h3>
                <span className="at-meta-micro">Across assessed scans</span>
              </div>
              <div className="at-empty-state">
                Run a scan or load AgentTrust&apos;s built-in offline demo topology to populate category posture scores.
              </div>
            </div>
          </div>
        ) : (
          <Suspense fallback={<div className="at-empty-state">Loading telemetry charts...</div>}>
            <OverviewCharts
              distribution={overview.distribution}
              categoryBreakdown={overview.categoryBreakdown}
              chartColors={chartColors}
            />
          </Suspense>
        )}
      </section>

      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="at-subhead">New Passive Security &amp; Interoperability Scan</h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => {
                if (typeof window !== 'undefined') {
                  setUrlInput(`${window.location.origin}/agenttrust`);
                  setAllowHttp(window.location.protocol === 'http:');
                  setConsentChecked(false);
                }
              }}
              className="at-btn-outline text-xs"
            >
              Preset: Scan AgentTrust Self Node
            </button>
            <button
              type="button"
              onClick={() => {
                setShowStatic(true);
                setManText(DEMO_MANIFEST_JSON);
                setNetText(DEMO_NETWORK_JSON);
              }}
              className="at-btn-outline text-xs"
            >
              Preset: Load Demo Artifacts
            </button>
          </div>
        </div>
        <form onSubmit={handleStartScan} className="space-y-4">
          <div>
            <label htmlFor="target-url-input" className="block text-sm font-medium mb-1">
              Target Website or Exact Network URL
            </label>
            <input
              id="target-url-input"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.org/agents/travel_guide"
              className="at-input font-mono"
            />
          </div>

          {preview && 'error' in preview && (
            <p className="at-alert at-alert--critical">{preview.error}</p>
          )}
          {preview && !('error' in preview) && (
            <div className="at-panel--chrome text-xs space-y-1">
              <div className="font-semibold">
                Planned Passive Requests · Origin: <code className="at-code-inline">{preview.origin}</code>
                {preview.network && <> · Requested network: <code className="at-code-inline">{preview.network}</code></>}
              </div>
              <ul className="list-disc list-inside font-mono at-meta">
                {preview.requests.map((r) => <li key={r}>{r}</li>)}
              </ul>
              <p className="at-meta-micro pt-1">
                SSRF protection blocks loopback/private/link-local/metadata IPs (unless explicitly enabled for local dev). No credentials or cookies are sent.
              </p>
            </div>
          )}

          <div className="flex flex-wrap gap-6 text-sm">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={allowHttp} onChange={(e) => setAllowHttp(e.target.checked)} />
              <span>Allow insecure HTTP (for non-HTTPS test sites)</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={retainRaw} onChange={(e) => setRetainRaw(e.target.checked)} />
              <span>Retain raw public JSON bodies locally</span>
            </label>
          </div>

          <div className="at-alert at-alert--warn flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-start gap-2 text-sm cursor-pointer">
              <input
                id="scan-consent-checkbox"
                type="checkbox"
                className="mt-1"
                checked={consentChecked}
                onChange={(e) => setConsentChecked(e.target.checked)}
              />
              <span>
                <strong>Confirm Consent:</strong> I authorize AgentTrust to send read-only passive HTTP GET requests to the target origin shown above.
              </span>
            </label>
            <button type="submit" disabled={submitting} className="at-btn-primary">
              <Play className="w-4 h-4" />
              {submitting ? 'Starting Scan...' : 'Start Passive Scan'}
            </button>
          </div>

          {errMsg && <div role="alert" className="at-alert at-alert--critical">{errMsg}</div>}
        </form>

        {showStatic && (
          <div className="pt-5 border-t space-y-3">
            <h3 className="text-sm font-semibold">Analyze Supplied Artifacts Locally (Zero Network Requests, Zero Persistence)</h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">agent-manifest.json</label>
                <textarea
                  rows={6}
                  value={manText}
                  onChange={(e) => setManText(e.target.value)}
                  placeholder='{"networks":[{"name":"demo","front_man":"front","hocon":"./demo.network.json"}]}'
                  className="at-textarea font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Resolved Network JSON</label>
                <textarea
                  rows={6}
                  value={netText}
                  onChange={(e) => setNetText(e.target.value)}
                  placeholder='{"tools":[{"name":"front","function":{"description":"..."},"instructions":"..."}]}'
                  className="at-textarea font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Optional links.json</label>
              <textarea
                rows={2}
                value={linksText}
                onChange={(e) => setLinksText(e.target.value)}
                placeholder='{"version":1,"networks":{}}'
                className="at-textarea font-mono"
              />
            </div>
            <button type="button" disabled={analyzingStatic} onClick={handleAnalyzeStatic} className="at-btn-primary">
              {analyzingStatic ? 'Analyzing...' : 'Run Deterministic Offline Analysis'}
            </button>
          </div>
        )}
      </div>

      {activeScan && !['COMPLETED', 'COMPLETED_WITH_WARNINGS', 'FAILED', 'CANCELLED'].includes(activeScan.status) && (
        <div className="at-panel--blue flex items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="text-sm font-semibold">
              Scan in progress: <code className="at-code-inline">{activeScan.id}</code> · Stage: <code className="at-code-inline">{activeScan.status}</code>
            </div>
            <div className="at-meta">{activeScan.target_url}</div>
          </div>
          <button type="button" onClick={() => handleCancel(activeScan.id)} className="at-btn-danger">
            <XOctagon className="w-4 h-4" />
            Cancel Scan
          </button>
        </div>
      )}

      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="at-subhead">Scan History ({filteredScans.length})</h2>
          <div className="flex flex-wrap gap-2">
            <SearchInput value={originFilter} onChange={setOriginFilter} placeholder="Filter by origin..." />
            <select value={bandFilter} onChange={(e) => setBandFilter(e.target.value)} className="at-select w-auto">
              <option value="">All trust levels</option>
              <option value="High confidence">High confidence</option>
              <option value="Generally trusted">Generally trusted</option>
              <option value="Caution">Caution</option>
              <option value="High risk">High risk</option>
              <option value="Critical risk">Critical risk</option>
              <option value="Insufficient evidence">Insufficient evidence</option>
            </select>
            <select value={confFilter} onChange={(e) => setConfFilter(e.target.value)} className="at-select w-auto">
              <option value="">All conformance</option>
              <option value="CONFORMANT">CONFORMANT</option>
              <option value="NON_CONFORMANT">NON_CONFORMANT</option>
              <option value="PARTIAL">PARTIAL</option>
              <option value="NOT_PROFILED">NOT_PROFILED</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="at-table">
            <thead>
              <tr>
                <th>Target</th>
                <th>Status</th>
                <th>Trust Score</th>
                <th>Coverage</th>
                <th>Conformance</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredScans.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center at-meta py-6">
                    No scans recorded yet. Launch a scan above or analyze supplied artifacts.
                  </td>
                </tr>
              ) : (
                filteredScans.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <button type="button" onClick={() => onSelectScan(s.id)} className="at-link text-left font-medium">
                        {s.target_url}
                      </button>
                      <div className="at-meta-micro font-mono">{s.id} · {s.network_name || 'default'}</div>
                    </td>
                    <td className="font-mono text-xs">{s.status}</td>
                    <td>
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold">{s.insufficient_evidence ? 'N/A' : `${s.trust_score}/100`}</span>
                        <TrustBadge score={s.trust_score} classification={s.trust_classification} insufficient={s.insufficient_evidence} />
                      </div>
                    </td>
                    <td className="font-mono">{s.coverage_percent.toFixed(1)}%</td>
                    <td><ConformanceBadge status={s.conformance_status} /></td>
                    <td className="text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        disabled={probingScanId === s.id}
                        onClick={() => handleBrowserProbe(s.id)}
                        title="Run live browser-side CORS probe from this origin"
                        className="at-btn-outline"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        {probingScanId === s.id ? 'Probing...' : 'CORS Probe'}
                      </button>
                      <button type="button" onClick={() => onSelectScan(s.id)} className="at-btn-primary">
                        Open
                      </button>
                      <button
                        type="button"
                        disabled={deletingScanId === s.id}
                        onClick={() => handleDelete(s.id)}
                        aria-label={`Delete scan ${s.id}`}
                        className="at-btn-danger"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
