import React, { useEffect, useState } from 'react';
import { GitCompare } from 'lucide-react';
import { api } from '../../api/client';
import { SeverityBadge } from '../../components/Badge';
import type { ComparisonResult, ScanRun } from '../../types/agenttrust';

export const ScanComparison: React.FC<{ scans: ScanRun[] }> = ({ scans }) => {
  const [baseId, setBaseId] = useState(scans[1]?.id || scans[0]?.id || '');
  const [currId, setCurrId] = useState(scans[0]?.id || '');
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [comparing, setComparing] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  useEffect(() => {
    const ids = new Set(scans.map((s) => s.id));
    if (!currId || !ids.has(currId)) {
      setCurrId(scans[0]?.id || '');
      setResult(null);
    }
    if (!baseId || !ids.has(baseId)) {
      setBaseId(scans[1]?.id || scans[0]?.id || '');
      setResult(null);
    }
  }, [scans, baseId, currId]);

  async function handleCompare() {
    setErrMsg('');
    if (!baseId || !currId) {
      setErrMsg('Select two scans to compare.');
      return;
    }
    setComparing(true);
    try {
      const res = await api.compareScans(baseId, currId);
      setResult(res);
    } catch (err: any) {
      setErrMsg(err?.message || 'Comparison failed');
    } finally {
      setComparing(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="at-panel space-y-4">
        <h2 className="at-subhead flex items-center gap-2">
          <GitCompare className="w-5 h-5" /> Scan Comparison &amp; Drift Detection
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
          <div>
            <label className="block text-xs font-medium mb-1">Baseline Scan</label>
            <select value={baseId} onChange={(e) => setBaseId(e.target.value)} className="at-select font-mono">
              <option value="">Select baseline...</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>{s.id} · {s.network_name || s.target_origin} (Trust {s.trust_score})</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Current Scan</label>
            <select value={currId} onChange={(e) => setCurrId(e.target.value)} className="at-select font-mono">
              <option value="">Select current...</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>{s.id} · {s.network_name || s.target_origin} (Trust {s.trust_score})</option>
              ))}
            </select>
          </div>
          <button type="button" disabled={comparing || scans.length === 0} onClick={handleCompare} className="at-btn-primary">
            {comparing ? 'Comparing...' : 'Compare Scans'}
          </button>
        </div>
        {errMsg && <p className="at-alert at-alert--critical">{errMsg}</p>}
      </div>

      {result && (
        <div className="at-panel space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="at-stat-card">
              <div className="at-meta-micro">Trust Score Delta</div>
              <div className={`at-stat-value ${result.trust_delta > 0 ? 'at-text-safe' : result.trust_delta < 0 ? 'at-text-critical' : ''}`}>
                {result.trust_delta > 0 ? `+${result.trust_delta}` : result.trust_delta}
              </div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Coverage Delta</div>
              <div className="at-stat-value">{result.coverage_delta >= 0 ? `+${result.coverage_delta.toFixed(1)}%` : `${result.coverage_delta.toFixed(1)}%`}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">New Findings</div>
              <div className="at-stat-value">{(result.new_findings || []).length}</div>
            </div>
            <div className="at-stat-card">
              <div className="at-meta-micro">Resolved Findings</div>
              <div className="at-stat-value">{(result.resolved_findings || []).length}</div>
            </div>
          </div>

          <div>
            <h3 className="text-sm font-semibold mb-2">Structural Changes ({(result.changes || []).length})</h3>
            {(result.changes || []).length === 0 ? (
              <p className="at-meta">No semantic structural differences detected (JSON key order variations ignored).</p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {result.changes.map((c, i) => (
                  <li key={i} className="at-panel--chrome flex flex-wrap justify-between gap-2">
                    <span><strong className="font-mono">{c.change_type}</strong> · <code className="at-code-inline">{c.resource}</code> — {c.detail}</span>
                    {(c.before || c.after) && (
                      <span className="font-mono at-meta-micro" title={`${c.before || ''} → ${c.after || ''}`}>
                        {c.before?.slice(0, 14)} → {c.after?.slice(0, 14)}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <h3 className="text-sm font-semibold mb-2">New Findings</h3>
              {(result.new_findings || []).length === 0 ? (
                <p className="at-meta">None.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {result.new_findings.map((f) => (
                    <li key={f.id} className="at-alert at-alert--critical flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono">{f.rule_id}</span>
                      <span>{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h3 className="text-sm font-semibold mb-2">Resolved Findings</h3>
              {(result.resolved_findings || []).length === 0 ? (
                <p className="at-meta">None.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {result.resolved_findings.map((f) => (
                    <li key={f.id} className="at-alert at-alert--safe flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono">{f.rule_id}</span>
                      <span>{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
