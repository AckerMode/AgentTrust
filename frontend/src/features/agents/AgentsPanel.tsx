import React, { useEffect, useMemo, useState } from 'react';
import { Bot, Cpu, Lock, ShieldAlert, Wrench } from 'lucide-react';
import { SeverityBadge } from '../../components/Badge';
import { ScanEmptyState } from '../../components/ScanEmptyState';
import { SearchInput } from '../../components/SearchInput';
import type { AgentRecord, CapabilityRecord, Finding, GraphEdge, ScanRun } from '../../types/agenttrust';

interface Props {
  scan: ScanRun | null;
  staticLabel?: string;
  agents: AgentRecord[];
  capabilities: CapabilityRecord[];
  edges: GraphEdge[];
  findings: Finding[];
  onRunSelfScan?: () => void;
  onLoadDemoTopology?: () => void;
  busyAction?: 'self' | 'demo' | '';
}

export function classifyCapability(cap: CapabilityRecord): string {
  const name = (cap.capability_name || '').toLowerCase();
  const ctype = (cap.capability_type || '').toLowerCase();
  const effect = (cap.effect || '').toLowerCase();

  if (effect === 'irreversible' || /(pay|transfer|charge|purchase|checkout|refund|billing|wire)/.test(name)) {
    return 'Financial / Transactional';
  }
  if (/(admin|delete|drop|grant|role|sudo|policy|config|destroy)/.test(name)) {
    return 'Administrative';
  }
  if (effect === 'write' || /(write|create|update|save|submit|post|send|publish|book)/.test(name)) {
    return 'Write Operation';
  }
  if (ctype === 'mcp') return 'MCP Server';
  if (ctype === 'external_network' || cap.endpoint_origin) return 'External Network / API';
  if (/(search|lookup|query|retrieve|find|list|fetch)/.test(name)) return 'Search & Retrieval';
  if (/(read|get|explain|inspect|status|view)/.test(name) || effect === 'read') return 'Read-only';
  if (/(file|upload|download|export|import)/.test(name)) return 'File Operations';
  if (ctype === 'site_action') return 'Site Action';
  if (ctype === 'local_tool' || ctype === 'coded_tool') return 'Data Processing';
  return 'Unknown';
}

export const AgentsPanel: React.FC<Props> = ({
  scan,
  staticLabel,
  agents,
  capabilities,
  edges,
  findings,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  const [search, setSearch] = useState('');
  const [frontOnly, setFrontOnly] = useState(false);
  const [capClassFilter, setCapClassFilter] = useState('');
  const [selectedId, setSelectedId] = useState<string>('');

  useEffect(() => {
    setSelectedId('');
  }, [scan?.id, staticLabel]);

  const capsByAgent = useMemo(() => {
    const m = new Map<string, (CapabilityRecord & { categoryLabel: string })[]>();
    for (const c of capabilities) {
      const list = m.get(c.agent_name) || [];
      list.push({ ...c, categoryLabel: classifyCapability(c) });
      m.set(c.agent_name, list);
    }
    return m;
  }, [capabilities]);

  const findingsByAgent = useMemo(() => {
    const m = new Map<string, Finding[]>();
    for (const f of findings) {
      const list = m.get(f.affected_resource) || [];
      list.push(f);
      m.set(f.affected_resource, list);
    }
    return m;
  }, [findings]);

  const allClasses = useMemo(() => {
    const s = new Set<string>();
    for (const c of capabilities) s.add(classifyCapability(c));
    return Array.from(s).sort();
  }, [capabilities]);

  const filteredAgents = useMemo(() => {
    return agents.filter((ag) => {
      if (frontOnly && !ag.is_front_agent) return false;
      if (search) {
        const q = search.toLowerCase();
        const hay = `${ag.agent_name} ${ag.network_name} ${ag.description || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (capClassFilter) {
        const list = capsByAgent.get(ag.agent_name) || [];
        if (!list.some((c) => c.categoryLabel === capClassFilter)) return false;
      }
      return true;
    });
  }, [agents, frontOnly, search, capClassFilter, capsByAgent]);

  const selectedAgent = useMemo(() => {
    return filteredAgents.find((a) => a.id === selectedId) || filteredAgents[0] || null;
  }, [filteredAgents, selectedId]);

  if (!scan && !staticLabel) {
    return (
      <ScanEmptyState
        title="No Agents Loaded Yet"
        description="Select or run a scan to inspect agent identities, declared capabilities, instructions, and input schemas."
        onRunSelfScan={onRunSelfScan}
        onLoadDemoTopology={onLoadDemoTopology}
        busyAction={busyAction}
      />
    );
  }

  const selectedCaps = selectedAgent ? capsByAgent.get(selectedAgent.agent_name) || [] : [];
  const selectedAgentNodeId = selectedAgent ? `agent:${selectedAgent.network_name}:${selectedAgent.agent_name}` : '';
  const selectedFindings = useMemo(() => {
    if (!selectedAgent) return [];
    const seen = new Set<string>();
    const out: Finding[] = [];
    for (const f of [...(findingsByAgent.get(selectedAgent.agent_name) || []), ...(findingsByAgent.get(selectedAgentNodeId) || [])]) {
      if (!seen.has(f.id)) {
        seen.add(f.id);
        out.push(f);
      }
    }
    return out;
  }, [selectedAgent, selectedAgentNodeId, findingsByAgent]);
  const selectedEdges = selectedAgent
    ? edges.filter((e) => e.source_node === selectedAgentNodeId || e.destination_node === selectedAgentNodeId)
    : [];

  let parsedMeta: Record<string, any> = {};
  if (selectedAgent?.metadata_json) {
    try {
      parsedMeta = JSON.parse(selectedAgent.metadata_json);
    } catch {}
  }
  let formattedSchema = selectedAgent?.function_schema_json || '';
  if (formattedSchema) {
    try {
      formattedSchema = JSON.stringify(JSON.parse(formattedSchema), null, 2);
    } catch {}
  }

  return (
    <div className="space-y-6">
      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="at-subhead flex items-center gap-2">
              <Bot className="w-5 h-5" /> Agent Identity &amp; Capability Inspector ({filteredAgents.length})
            </h2>
            <p className="at-meta">
              Inspects declared agent identities, redacted instructions, schemas, external connections, and deterministic capability classifications for {staticLabel || scan?.target_url}.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder="Search agent or network..." />
            <select
              value={capClassFilter}
              onChange={(e) => setCapClassFilter(e.target.value)}
              className="at-select w-auto"
              aria-label="Filter by capability class"
            >
              <option value="">All capability classes</option>
              {allClasses.map((cl) => (
                <option key={cl} value={cl}>{cl}</option>
              ))}
            </select>
            <label className="inline-flex items-center gap-2 at-meta cursor-pointer">
              <input type="checkbox" checked={frontOnly} onChange={(e) => setFrontOnly(e.target.checked)} />
              <span>Front agents only</span>
            </label>
          </div>
        </div>

        {filteredAgents.length === 0 ? (
          <div className="at-empty-state">No agents matched the current filter criteria.</div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="space-y-2 min-w-0">
              {filteredAgents.map((ag) => {
                const agCaps = capsByAgent.get(ag.agent_name) || [];
                const agFindings = findingsByAgent.get(ag.agent_name) || [];
                const active = selectedAgent?.id === ag.id;
                return (
                  <button
                    key={ag.id}
                    type="button"
                    onClick={() => setSelectedId(ag.id)}
                    className={`w-full text-left at-panel--chrome ${active ? 'at-btn-outline--active' : ''}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-sm">{ag.agent_name}</span>
                      {ag.is_front_agent && <span className="at-badge at-badge--info">Front Agent</span>}
                    </div>
                    <div className="text-xs opacity-80 mt-1">
                      Network: <code>{ag.network_name}</code> · {agCaps.length} capabilities · {agFindings.length} findings
                    </div>
                  </button>
                );
              })}
            </div>

            {selectedAgent && (
              <div className="lg:col-span-2 at-panel space-y-5 min-w-0">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="at-subhead font-mono">{selectedAgent.agent_name}</h3>
                      {selectedAgent.is_front_agent && <span className="at-badge at-badge--info">Front Agent</span>}
                      <span className="at-badge at-badge--neutral">{selectedAgent.node_type}</span>
                    </div>
                    <div className="at-meta mt-1">
                      Network: <code className="at-code-inline">{selectedAgent.network_name}</code>
                      {selectedAgent.instruction_hash && (
                        <> · Instruction SHA-256: <code className="at-code-inline">{selectedAgent.instruction_hash.slice(0, 16)}...</code></>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Array.from(new Set(selectedCaps.map((c) => c.categoryLabel))).map((lbl) => (
                      <span key={lbl} className="at-badge at-badge--low">{lbl}</span>
                    ))}
                  </div>
                </div>

                <div>
                  <h4 className="font-semibold text-sm mb-1">Description</h4>
                  <p className="at-list-item">{selectedAgent.description || 'No description published in network definition.'}</p>
                </div>

                <div>
                  <h4 className="font-semibold text-sm mb-1">Published Instructions (Redacted Untrusted Text)</h4>
                  <pre className="at-code-block">{selectedAgent.instruction_redacted || 'No instructions declared.'}</pre>
                </div>

                <div>
                  <h4 className="font-semibold text-sm mb-2 flex items-center gap-1.5">
                    <Wrench className="w-4 h-4" /> Declared Capabilities &amp; Tools ({selectedCaps.length})
                  </h4>
                  {selectedCaps.length === 0 ? (
                    <p className="at-meta">No capabilities or external tools declared for this agent.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="at-table">
                        <thead>
                          <tr>
                            <th>Capability</th>
                            <th>Classification</th>
                            <th>Type</th>
                            <th>Effect</th>
                            <th>Origin</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedCaps.map((c) => (
                            <tr key={c.id}>
                              <td className="break-all"><code className="at-code-inline">{c.capability_name}</code></td>
                              <td><span className="at-badge at-badge--neutral">{c.categoryLabel}</span></td>
                              <td>{c.capability_type}</td>
                              <td>{c.effect || 'unknown'}</td>
                              <td className="break-all">{c.endpoint_origin ? <code className="at-code-inline">{c.endpoint_origin}</code> : 'local'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <h4 className="font-semibold text-sm mb-1 flex items-center gap-1.5">
                      <Cpu className="w-4 h-4" /> Input / Function Schema
                    </h4>
                    <pre className="at-code-block">{formattedSchema || 'No function input schema declared.'}</pre>
                  </div>
                  <div className="space-y-3">
                    <div>
                      <h4 className="font-semibold text-sm mb-1 flex items-center gap-1.5">
                        <Lock className="w-4 h-4" /> Execution &amp; Private Context Metadata
                      </h4>
                      <pre className="at-code-block">{Object.keys(parsedMeta).length > 0 ? JSON.stringify(parsedMeta, null, 2) : 'No constraints or allow rules declared.'}</pre>
                    </div>
                    <div>
                      <h4 className="font-semibold text-sm mb-1">Graph Connections ({selectedEdges.length})</h4>
                      {selectedEdges.length === 0 ? (
                        <p className="at-meta">No edges connected.</p>
                      ) : (
                        <ul className="space-y-1">
                          {selectedEdges.map((e) => {
                            const incoming = e.destination_node === selectedAgentNodeId && e.source_node !== selectedAgentNodeId;
                            return (
                              <li key={e.id} className="at-meta-micro">
                                <code className="at-code-inline">{e.edge_type}</code>{' '}
                                {incoming ? (
                                  <>← <code className="at-code-inline">{e.source_node}</code></>
                                ) : (
                                  <>→ <code className="at-code-inline">{e.destination_node}</code></>
                                )}{' '}
                                ({e.resolved_status})
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  </div>
                </div>

                <div>
                  <h4 className="font-semibold text-sm mb-2 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" /> Associated Findings ({selectedFindings.length})
                  </h4>
                  {selectedFindings.length === 0 ? (
                    <p className="at-meta">No deterministic findings attributed directly to this agent.</p>
                  ) : (
                    <div className="space-y-2">
                      {selectedFindings.map((f) => (
                        <div key={f.id} className="at-panel--chrome flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={f.severity} />
                            <code className="at-code-inline">{f.rule_id}</code>
                            <span className="font-medium text-sm">{f.title}</span>
                          </div>
                          <span className="at-meta-micro">{f.confidence} · {f.json_pointer || '/'}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
