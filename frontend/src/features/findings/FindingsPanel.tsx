import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AlertOctagon, Copy, Download } from 'lucide-react';
import { api } from '../../api/client';
import { ConformanceBadge, SeverityBadge, TrustBadge } from '../../components/Badge';
import { ScanEmptyState } from '../../components/ScanEmptyState';
import { SearchInput } from '../../components/SearchInput';
import type { Artifact, Finding, GraphEdge, ScanRun, ScanSummary } from '../../types/agenttrust';

interface Props {
  scan: ScanRun | null;
  staticLabel?: string;
  staticSummary?: ScanSummary | null;
  findings: Finding[];
  artifacts: Artifact[];
  edges?: GraphEdge[];
  onExpandPeer?: (peerUrl: string, allowInsecureHttp: boolean) => Promise<void>;
  onRunSelfScan?: () => void;
  onLoadDemoTopology?: () => void;
  busyAction?: 'self' | 'demo' | '';
}

type ReportSubTab = 'findings' | 'artifacts' | 'raw';

export const FindingsPanel: React.FC<Props> = ({
  scan,
  staticLabel,
  staticSummary,
  findings,
  artifacts,
  edges = [],
  onExpandPeer,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  const [subTab, setSubTab] = useState<ReportSubTab>('findings');
  const [sevFilter, setSevFilter] = useState('');
  const [catFilter, setCatFilter] = useState('');
  const [search, setSearch] = useState('');
  const [copiedKey, setCopiedKey] = useState('');
  const [peerAllowHttp, setPeerAllowHttp] = useState(false);
  const [expandingPeer, setExpandingPeer] = useState('');
  const [peerErr, setPeerErr] = useState('');
  const [exportErr, setExportErr] = useState('');
  const [exportingFormat, setExportingFormat] = useState<string>('');
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setSubTab('findings');
  }, [scan?.id]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const sum = scan?.summary || staticSummary;

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (sevFilter && f.severity !== sevFilter) return false;
      if (catFilter && f.category !== catFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        const hay = `${f.rule_id} ${f.title} ${f.affected_resource} ${f.explanation} ${f.evidence_redacted}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, sevFilter, catFilter, search]);

  const categories = useMemo(() => Array.from(new Set(findings.map((f) => f.category))).sort(), [findings]);

  const externalPeerEdges = useMemo(() => {
    const byTarget = new Map<string, GraphEdge>();
    for (const e of edges) {
      if (e.edge_type !== 'external_delegation' || (!e.capability && !e.destination_node)) continue;
      const peerTarget = e.destination_node.startsWith('peer:') ? e.destination_node.slice(5) : (e.capability || '');
      const prev = byTarget.get(peerTarget);
      if (!prev || (prev.resolved_status !== 'verified' && e.resolved_status === 'verified')) {
        byTarget.set(peerTarget, e);
      }
    }
    return Array.from(byTarget.entries()).map(([peerTarget, edge]) => ({ peerTarget, edge }));
  }, [edges]);

  async function copyValue(key: string, val: string) {
    setExportErr('');
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(val);
        copied = true;
      } catch {
        // Fall back to execCommand below for restricted/non-HTTPS browser contexts.
      }
    }
    if (!copied && typeof document !== 'undefined') {
      try {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.setAttribute('readonly', '');
        ta.className = 'sr-only';
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand('copy');
        ta.remove();
      } catch {
        copied = false;
      }
    }
    if (!copied) {
      setExportErr('Clipboard access is unavailable in this browser context.');
      return;
    }
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(''), 1500);
  }

  async function handleExport(format: 'json' | 'markdown' | 'html') {
    if (!scan) return;
    setExportErr('');
    setExportingFormat(format);
    try {
      await api.downloadExport(scan.id, format);
    } catch (err: any) {
      setExportErr(err?.message || `Failed to export ${format}`);
    } finally {
      setExportingFormat('');
    }
  }

  if (!scan && !staticSummary) {
    return (
      <ScanEmptyState
        title="No Scan Report Loaded Yet"
        description="Select or run a scan to inspect deterministic findings, Trust Score category breakdown, artifacts, and reports."
        onRunSelfScan={onRunSelfScan}
        onLoadDemoTopology={onLoadDemoTopology}
        busyAction={busyAction}
      />
    );
  }

  return (
    <div className="space-y-6">
      {sum?.critical_present && (
        <div role="alert" className="at-alert at-alert--critical flex items-center gap-3">
          <AlertOctagon className="w-6 h-6 shrink-0" />
          <div>
            <div className="font-bold">Critical finding present</div>
            <div className="text-sm">One or more confirmed CRITICAL issues were detected (e.g. exposed credential-like strings in public artifacts).</div>
          </div>
        </div>
      )}

      {scan?.error_message && (
        <div className="at-alert at-alert--warn">
          <strong>Scan Warning / Error ({scan.error_code}):</strong> {scan.error_message}
        </div>
      )}

      {exportErr && <div role="alert" className="at-alert at-alert--critical">{exportErr}</div>}

      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="at-meta-micro font-mono">{staticLabel || scan?.target_url}</div>
            <h2 className="at-subhead mt-0.5">{scan ? `Scan ${scan.id}` : staticLabel}</h2>
            <p className="at-meta-micro mt-1">
              Trust Score is an observable configuration assessment (formula {sum?.risk_formula_version || 'v2.0.0'}), never a guarantee of safety or runtime compromise probability.
            </p>
          </div>
          {scan && (
            <div className="flex flex-wrap gap-2">
              <button type="button" disabled={exportingFormat !== ''} onClick={() => handleExport('json')} className="at-btn-outline">
                <Download className="w-3.5 h-3.5" /> {exportingFormat === 'json' ? 'Exporting...' : 'Export JSON'}
              </button>
              <button type="button" disabled={exportingFormat !== ''} onClick={() => handleExport('markdown')} className="at-btn-outline">
                <Download className="w-3.5 h-3.5" /> {exportingFormat === 'markdown' ? 'Exporting...' : 'Export Markdown'}
              </button>
              <button type="button" disabled={exportingFormat !== ''} onClick={() => handleExport('html')} className="at-btn-primary">
                <Download className="w-3.5 h-3.5" /> {exportingFormat === 'html' ? 'Exporting...' : 'Export HTML'}
              </button>
            </div>
          )}
        </div>

        {sum && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="at-stat-card">
              <div className="at-meta-micro">Trust Score</div>
              <div className="at-stat-value">
                {sum.insufficient_evidence ? 'N/A' : sum.trust_score}
                <span className="at-meta-micro font-normal">/100</span>
              </div>
              <div className="mt-1">
                <TrustBadge score={sum.trust_score} classification={sum.trust_classification} insufficient={sum.insufficient_evidence} />
              </div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Coverage</div>
              <div className="at-stat-value">{sum.coverage_percent.toFixed(1)}%</div>
              <div className="at-meta-micro">{sum.artifacts_retrieved} retrieved / {sum.artifacts_not_assessed} unassessed</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Conformance</div>
              <div className="mt-1.5"><ConformanceBadge status={sum.conformance_status} /></div>
              <div className="at-meta-micro mt-1">Profile {scan?.profile_version || '0.3'}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Findings (C / H / M / L)</div>
              <div className="text-lg font-bold font-mono mt-1">
                {sum.critical_findings} / {sum.high_findings} / {sum.medium_findings} / {sum.low_findings}
              </div>
              <div className="at-meta-micro">Info: {sum.info_findings}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Agents &amp; Actions</div>
              <div className="text-lg font-bold font-mono mt-1">{sum.agent_count} agents</div>
              <div className="at-meta-micro">{sum.site_action_count} actions · {sum.mcp_descriptor_count} MCP</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">External &amp; Unresolved</div>
              <div className="text-lg font-bold font-mono mt-1">{sum.external_peer_origin_count} origins</div>
              <div className="at-meta-micro">{sum.unresolved_ref_count} unresolved refs</div>
            </div>
          </div>
        )}

        {sum?.category_scores && sum.category_scores.length > 0 && (
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2 pt-2">
            {sum.category_scores.map((cs) => (
              <div key={cs.key} className="at-panel--chrome">
                <div className="at-meta-micro">{cs.label}</div>
                <div className="font-mono font-bold text-sm mt-1">
                  {cs.score} / {cs.weight}
                </div>
                {cs.penalty > 0 && <div className="at-meta-micro at-text-critical">-{cs.penalty} penalty</div>}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="at-tab-rail">
        <div className="at-tab-list">
          <button type="button" onClick={() => setSubTab('findings')} className={`at-tab ${subTab === 'findings' ? 'at-tab--active' : ''}`}>
            Findings ({filtered.length})
          </button>
          <button type="button" onClick={() => setSubTab('artifacts')} className={`at-tab ${subTab === 'artifacts' ? 'at-tab--active' : ''}`}>
            Artifacts &amp; CORS ({artifacts.length})
          </button>
          <button type="button" onClick={() => setSubTab('raw')} className={`at-tab ${subTab === 'raw' ? 'at-tab--active' : ''}`}>
            Raw Normalized JSON
          </button>
        </div>
      </div>

      {subTab === 'findings' && (
        <div className="at-panel space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="at-subhead">Deterministic Findings ({filtered.length})</h3>
            <div className="flex flex-wrap gap-2">
              <SearchInput value={search} onChange={setSearch} placeholder="Search rule, agent, evidence..." />
              <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="at-select w-auto">
                <option value="">All severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFO">INFO</option>
              </select>
              <select value={catFilter} onChange={(e) => setCatFilter(e.target.value)} className="at-select w-auto">
                <option value="">All categories</option>
                {categories.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="at-meta py-4">No findings match the current filter.</p>
          ) : (
            <div className="space-y-3">
              {filtered.map((f) => (
                <div key={f.id} className="at-panel--chrome space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <button
                        type="button"
                        onClick={() => copyValue(`${f.id}:rule`, f.rule_id)}
                        className="at-btn-outline"
                        title="Copy Rule ID"
                      >
                        {f.rule_id} <Copy className="w-3 h-3" />
                      </button>
                      {copiedKey === `${f.id}:rule` && <span className="text-xs at-text-safe">Copied</span>}
                      <span className="font-semibold text-sm">{f.title}</span>
                    </div>
                    <div className="at-meta-micro font-mono">
                      Confidence: <strong>{f.confidence}</strong> ({f.assessment_kind}) · Penalty: {f.points}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs min-w-0">
                    <div className="min-w-0 break-all">
                      <span className="at-meta">Affected Resource:</span>{' '}
                      <code className="at-code-inline">{f.affected_resource}</code>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      <span className="at-meta">JSON Pointer:</span>
                      <button
                        type="button"
                        onClick={() => copyValue(`${f.id}:ptr`, f.json_pointer || '/')}
                        className="at-btn-outline break-all"
                      >
                        {f.json_pointer || '/'} <Copy className="w-3 h-3 shrink-0" />
                      </button>
                      {copiedKey === `${f.id}:ptr` && <span className="at-text-safe">Copied</span>}
                    </div>
                  </div>

                  <div className="at-code-block">
                    <strong>Evidence (redacted):</strong> {f.evidence_redacted}
                  </div>
                  <p className="text-sm">{f.explanation}</p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                    <div><strong>Potential Impact:</strong> {f.potential_impact}</div>
                    <div><strong>Remediation:</strong> {f.recommendation}</div>
                  </div>
                  <div className="flex flex-wrap gap-2 at-meta-micro">
                    <span>OWASP: {(f.owasp_mappings || []).join(', ')}</span>
                    {f.artifact_hash && <span className="font-mono">Artifact SHA-256: {f.artifact_hash.slice(0, 16)}...</span>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {scan && onExpandPeer && externalPeerEdges.length > 0 && (
        <div className="at-panel space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="at-subhead">External Peer Networks (Explicit Consent Required)</h3>
              <p className="at-meta">
                External peers are never traversed automatically. Approve an individual origin below to fetch and validate its published manifest and network definition.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer">
              <input type="checkbox" checked={peerAllowHttp} onChange={(e) => setPeerAllowHttp(e.target.checked)} />
              <span>Allow HTTP (local dev peers)</span>
            </label>
          </div>
          {peerErr && <div role="alert" className="at-alert at-alert--critical">{peerErr}</div>}
          <div className="space-y-2">
            {externalPeerEdges.map(({ peerTarget, edge: e }) => (
              <div key={e.id} className="at-panel--chrome flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <span className="font-mono font-semibold">{peerTarget}</span>
                  {e.capability && e.capability !== peerTarget && (
                    <span className="ml-1.5 at-meta font-mono">({e.capability})</span>
                  )}
                  <span className="ml-2 at-meta">Origin: <code className="at-code-inline">{e.target_origin || 'unknown'}</code> · Status: <code className="at-code-inline">{e.resolved_status}</code></span>
                </div>
                {e.resolved_status !== 'verified' && (
                  <button
                    type="button"
                    disabled={expandingPeer === peerTarget}
                    onClick={async () => {
                      setPeerErr('');
                      setExpandingPeer(peerTarget);
                      try {
                        await onExpandPeer(peerTarget, peerAllowHttp);
                      } catch (err: any) {
                        setPeerErr(err?.message || 'Peer expansion failed');
                      } finally {
                        setExpandingPeer('');
                      }
                    }}
                    className="at-btn-primary"
                  >
                    {expandingPeer === peerTarget ? 'Expanding...' : 'Approve & Inspect Peer'}
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {subTab === 'artifacts' && (
        <div className="at-panel space-y-3">
          <h3 className="at-subhead">Retrieved Artifacts &amp; Digests</h3>
          {artifacts.length === 0 ? (
            <p className="at-meta">No HTTP artifacts recorded (offline analysis mode).</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="at-table font-mono text-xs">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>URL</th>
                    <th>HTTP</th>
                    <th>CORS</th>
                    <th>SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {artifacts.map((a) => (
                    <tr key={a.id}>
                      <td>{a.artifact_type}</td>
                      <td className="break-all">{a.final_url || a.source_url}</td>
                      <td>{a.http_status}</td>
                      <td>{a.cors_status}</td>
                      <td>{a.content_sha256 ? `${a.content_sha256.slice(0, 20)}...` : '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subTab === 'raw' && (
        <div className="at-panel space-y-4">
          <h3 className="at-subhead">Raw Normalized Artifacts</h3>
          {artifacts.filter((a) => a.normalized_json).length === 0 ? (
            <p className="at-meta">No normalized JSON artifacts retained for this scan.</p>
          ) : (
            artifacts
              .filter((a) => a.normalized_json)
              .map((a) => {
                let pretty = a.normalized_json || '';
                try {
                  pretty = JSON.stringify(JSON.parse(pretty), null, 2);
                } catch {}
                return (
                  <div key={a.id} className="space-y-1">
                    <div className="at-meta-micro font-mono">{a.artifact_type} · {a.final_url || a.source_url}</div>
                    <pre className="at-code-block">{pretty}</pre>
                  </div>
                );
              })
          )}
        </div>
      )}
    </div>
  );
};
