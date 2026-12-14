import React, { useEffect, useRef, useState } from 'react';
import { Shield, Sliders } from 'lucide-react';
import { api } from '../../api/client';
import type { PolicyDecision, PolicyEvalRequest, PolicyProfile } from '../../types/agenttrust';

export const PolicyLab: React.FC<{ activeScanId?: string }> = ({ activeScanId }) => {
  const [policy, setPolicy] = useState<PolicyProfile | null>(null);
  const [loadingPolicy, setLoadingPolicy] = useState(true);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [allowedOriginsText, setAllowedOriginsText] = useState('');
  const [deniedOriginsText, setDeniedOriginsText] = useState('');
  const [allowedFieldsText, setAllowedFieldsText] = useState('');
  const [dataClassesText, setDataClassesText] = useState('session_token, api_key');
  const [savedMsg, setSavedMsg] = useState('');
  const [policyErrMsg, setPolicyErrMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [decision, setDecision] = useState<PolicyDecision | null>(null);
  const savedTimerRef = useRef<number | null>(null);
  const [req, setReq] = useState<PolicyEvalRequest>({
    caller_origin: 'https://caller.example',
    destination_origin: 'https://peer.example',
    caller_network_identity: 'caller_net',
    destination_network_identity: 'peer_net',
    agent_name: 'shop_concierge',
    tool_name: 'submit_payment',
    operation_effect: 'IRREVERSIBLE',
    requested_capability: 'mcp',
    data_classes_requested: ['session_token', 'api_key'],
    is_remote: true,
    origin_known: false,
    user_approved_origin: false,
    delegation_depth: 2,
    current_remote_calls: 1,
    concurrent_ops: 1,
    elapsed_seconds: 5,
    transfer_byok_key: false,
    override_caller_router: false,
    broad_private_forwarding: false,
  });

  function parseCsvList(raw: string): string[] {
    return raw.split(',').map((s) => s.trim()).filter(Boolean);
  }

  function syncPolicyDrafts(p: PolicyProfile) {
    setAllowedOriginsText((p.allowed_origins || []).join(', '));
    setDeniedOriginsText((p.denied_origins || []).join(', '));
    setAllowedFieldsText((p.allowed_private_data_fields || []).join(', '));
  }

  useEffect(() => {
    setLoadingPolicy(true);
    api.listPolicies().then((r) => {
      if (r.policies.length > 0) {
        setPolicy(r.policies[0]);
        syncPolicyDrafts(r.policies[0]);
      }
      setPolicyErrMsg('');
    }).catch((err: any) => {
      setPolicyErrMsg(err?.message || 'Failed to load policy profiles');
    }).finally(() => {
      setLoadingPolicy(false);
    });
    return () => {
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
    };
  }, []);

  async function handleSavePolicy() {
    if (!policy) return;
    setPolicyErrMsg('');
    setSavingPolicy(true);
    const nextPolicy: PolicyProfile = {
      ...policy,
      allowed_origins: parseCsvList(allowedOriginsText),
      denied_origins: parseCsvList(deniedOriginsText),
      allowed_private_data_fields: parseCsvList(allowedFieldsText),
    };
    try {
      const saved = await api.savePolicy(nextPolicy);
      setPolicy(saved);
      syncPolicyDrafts(saved);
      setSavedMsg(`Saved profile v${saved.version}`);
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
      savedTimerRef.current = window.setTimeout(() => setSavedMsg(''), 2500);
    } catch (err: any) {
      setPolicyErrMsg(err?.message || 'Failed to save policy profile');
    } finally {
      setSavingPolicy(false);
    }
  }

  async function handleSimulate(e: React.FormEvent) {
    e.preventDefault();
    setErrMsg('');
    setSimulating(true);
    const activePolicy = policy
      ? {
          ...policy,
          allowed_origins: parseCsvList(allowedOriginsText),
          denied_origins: parseCsvList(deniedOriginsText),
          allowed_private_data_fields: parseCsvList(allowedFieldsText),
        }
      : undefined;
    const activeReq: PolicyEvalRequest = {
      ...req,
      data_classes_requested: parseCsvList(dataClassesText),
    };
    try {
      const res = await api.simulatePolicy({
        scan_id: activeScanId,
        policy: activePolicy,
        request: activeReq,
      });
      setDecision(res.decision);
    } catch (err: any) {
      setErrMsg(err?.message || 'Policy simulation failed');
    } finally {
      setSimulating(false);
    }
  }

  const decAlertClass: Record<string, string> = {
    ALLOW: 'at-alert--safe',
    ALLOW_WITH_RESTRICTIONS: 'at-alert--info',
    REQUIRE_APPROVAL: 'at-alert--warn',
    DENY: 'at-alert--critical',
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div className="at-panel space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="at-subhead flex items-center gap-2">
            <Sliders className="w-5 h-5" /> Policy Profile Editor
          </h2>
          {policy && (
            <button type="button" disabled={savingPolicy} onClick={handleSavePolicy} className="at-btn-primary">
              {savingPolicy ? 'Saving...' : 'Save Policy'}
            </button>
          )}
        </div>
        {savedMsg && <div className="at-alert at-alert--safe">{savedMsg}</div>}
        {policyErrMsg && <div role="alert" className="at-alert at-alert--critical">{policyErrMsg}</div>}
        {loadingPolicy && !policy ? (
          <div className="at-empty-state">Loading policy profiles...</div>
        ) : policy && (
          <div className="space-y-3 text-xs">
            <div>
              <label htmlFor="policy-allowed-origins" className="block font-medium mb-1">Allowed Origins (comma-separated)</label>
              <input
                id="policy-allowed-origins"
                type="text"
                value={allowedOriginsText}
                onChange={(e) => {
                  const val = e.target.value;
                  setAllowedOriginsText(val);
                  setPolicy({ ...policy, allowed_origins: parseCsvList(val) });
                }}
                className="at-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Denied Origins (comma-separated)</label>
              <input
                type="text"
                value={deniedOriginsText}
                onChange={(e) => {
                  const val = e.target.value;
                  setDeniedOriginsText(val);
                  setPolicy({ ...policy, denied_origins: parseCsvList(val) });
                }}
                className="at-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Allowed Cross-Boundary Private Data Fields</label>
              <input
                type="text"
                value={allowedFieldsText}
                onChange={(e) => {
                  const val = e.target.value;
                  setAllowedFieldsText(val);
                  setPolicy({ ...policy, allowed_private_data_fields: parseCsvList(val) });
                }}
                className="at-input font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium mb-1">Max Delegation Depth</label>
                <input
                  type="number"
                  min={0}
                  value={policy.max_delegation_depth}
                  onChange={(e) => setPolicy({ ...policy, max_delegation_depth: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
                  className="at-input font-mono"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">Max Remote Calls</label>
                <input
                  type="number"
                  min={0}
                  value={policy.max_remote_calls}
                  onChange={(e) => setPolicy({ ...policy, max_remote_calls: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
                  className="at-input font-mono"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={policy.require_approval_new_origin} onChange={(e) => setPolicy({ ...policy, require_approval_new_origin: e.target.checked })} />
                <span>Require approval for new origins</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={policy.require_approval_external_mcp} onChange={(e) => setPolicy({ ...policy, require_approval_external_mcp: e.target.checked })} />
                <span>Require approval for external MCP</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={policy.require_approval_irreversible} onChange={(e) => setPolicy({ ...policy, require_approval_irreversible: e.target.checked })} />
                <span>Require approval for irreversible ops</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <input type="checkbox" checked={policy.deny_private_context_cross_network} onChange={(e) => setPolicy({ ...policy, deny_private_context_cross_network: e.target.checked })} />
                <span>Deny private context cross-boundary</span>
              </label>
            </div>
          </div>
        )}
      </div>

      <div className="at-panel space-y-4">
        <h2 className="at-subhead flex items-center gap-2">
          <Shield className="w-5 h-5" /> Deterministic Interaction Simulator
        </h2>
        <form onSubmit={handleSimulate} className="space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-medium mb-1">Destination Origin</label>
              <input type="text" value={req.destination_origin} onChange={(e) => setReq({ ...req, destination_origin: e.target.value })} className="at-input font-mono" />
            </div>
            <div>
              <label className="block font-medium mb-1">Tool / Capability</label>
              <input type="text" value={req.tool_name} onChange={(e) => setReq({ ...req, tool_name: e.target.value })} className="at-input font-mono" />
            </div>
            <div>
              <label className="block font-medium mb-1">Operation Effect</label>
              <select value={req.operation_effect} onChange={(e) => setReq({ ...req, operation_effect: e.target.value as any })} className="at-select">
                <option value="READ">READ</option>
                <option value="WRITE">WRITE</option>
                <option value="IRREVERSIBLE">IRREVERSIBLE</option>
                <option value="UNKNOWN">UNKNOWN</option>
              </select>
            </div>
            <div>
              <label htmlFor="requested-capability-select" className="block font-medium mb-1">Requested Capability</label>
              <select id="requested-capability-select" value={req.requested_capability} onChange={(e) => setReq({ ...req, requested_capability: e.target.value })} className="at-select">
                <option value="mcp">mcp</option>
                <option value="peer_agent">peer_agent</option>
                <option value="site_action">site_action</option>
              </select>
            </div>
            <div>
              <label className="block font-medium mb-1">Delegation Depth</label>
              <input type="number" min={0} value={req.delegation_depth} onChange={(e) => setReq({ ...req, delegation_depth: Math.max(0, Math.floor(Number(e.target.value) || 0)) })} className="at-input font-mono" />
            </div>
          </div>
          <div>
            <label className="block font-medium mb-1">Private Data Classes Requested (comma-separated)</label>
            <input
              type="text"
              value={dataClassesText}
              onChange={(e) => {
                const val = e.target.value;
                setDataClassesText(val);
                setReq({ ...req, data_classes_requested: parseCsvList(val) });
              }}
              className="at-input font-mono"
            />
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={req.is_remote} onChange={(e) => setReq({ ...req, is_remote: e.target.checked })} />
              <span>Remote call</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={req.origin_known} onChange={(e) => setReq({ ...req, origin_known: e.target.checked })} />
              <span>Origin known</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={req.user_approved_origin} onChange={(e) => setReq({ ...req, user_approved_origin: e.target.checked })} />
              <span>User approved origin</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={!!req.transfer_byok_key} onChange={(e) => setReq({ ...req, transfer_byok_key: e.target.checked })} />
              <span>Attempt BYOK transfer</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={!!req.override_caller_router} onChange={(e) => setReq({ ...req, override_caller_router: e.target.checked })} />
              <span>Override caller router</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={!!req.broad_private_forwarding} onChange={(e) => setReq({ ...req, broad_private_forwarding: e.target.checked })} />
              <span>Broad private forwarding</span>
            </label>
          </div>
          {errMsg && <div role="alert" className="at-alert at-alert--critical">{errMsg}</div>}
          <button type="submit" disabled={simulating} className="at-btn-primary">
            {simulating ? 'Evaluating...' : 'Evaluate Policy Deterministically'}
          </button>
        </form>

        {decision && (
          <div className="pt-3 border-t space-y-2 text-xs">
            <div className={`at-alert font-bold text-sm ${decAlertClass[decision.final_decision] || 'at-alert--info'}`}>
              Decision: {decision.final_decision} — {decision.reason}
            </div>
            <div><strong>Matched Rules:</strong></div>
            <ul className="list-disc list-inside space-y-1 font-mono">
              {decision.matched_rules.map((m, i) => (
                <li key={i}>[{m.outcome}] {m.rule_id}: {m.reason}</li>
              ))}
            </ul>
            {decision.fields_removed && decision.fields_removed.length > 0 && (
              <div><strong>Fields Removed Across Boundary:</strong> <code className="at-code-inline">{decision.fields_removed.join(', ')}</code></div>
            )}
            {decision.required_approvals && decision.required_approvals.length > 0 && (
              <div><strong>Required Approvals:</strong> <code className="at-code-inline">{decision.required_approvals.join(', ')}</code></div>
            )}
            <p className="at-meta-micro italic pt-1">{decision.enforcement_scope_notice}</p>
          </div>
        )}
      </div>
    </div>
  );
};
