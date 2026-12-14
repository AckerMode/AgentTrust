import React, { useEffect, useMemo, useState } from 'react';
import { ArrowLeft } from 'lucide-react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { SeverityBadge } from '../../components/Badge';
import { ScanEmptyState } from '../../components/ScanEmptyState';
import { SearchInput } from '../../components/SearchInput';
import type { Finding, GraphEdge, GraphNode, NormalizedGraph } from '../../types/agenttrust';

interface Props {
  graph: NormalizedGraph | null;
  findings: Finding[];
  onRunSelfScan?: () => void;
  onLoadDemoTopology?: () => void;
  busyAction?: 'self' | 'demo' | '';
}

const NODE_TYPE_LABELS: Record<string, string> = {
  front_agent: 'Front Agent',
  agent: 'Agent',
  helper_agent: 'Helper Agent',
  external_peer: 'External Peer',
  mcp_server: 'MCP Server',
  site_action: 'Site Action',
  external_tool: 'Data / Tool',
  unresolved: 'Unresolved',
};

interface RfNodeData extends Record<string, unknown> {
  rawNode: GraphNode;
  selected: boolean;
  onSelect: (n: GraphNode) => void;
}

function AgentTrustFlowNode({ data }: NodeProps<Node<RfNodeData>>) {
  const { rawNode, selected, onSelect } = data;
  const sevClass =
    rawNode.max_severity === 'CRITICAL'
      ? 'at-rf-node--critical'
      : rawNode.max_severity === 'HIGH'
        ? 'at-rf-node--high'
        : '';
  return (
    <button
      type="button"
      aria-label={`Node ${rawNode.label}`}
      onClick={() => onSelect(rawNode)}
      className={`at-rf-node at-rf-node--${rawNode.node_type} ${sevClass} ${selected ? 'at-rf-node--selected' : ''}`}
    >
      <Handle type="target" position={Position.Left} />
      <div className="at-meta-micro">{NODE_TYPE_LABELS[rawNode.node_type] || rawNode.node_type}</div>
      <div className="font-mono font-semibold text-sm">{rawNode.label}</div>
      {rawNode.max_severity && (
        <div className="mt-1">
          <SeverityBadge severity={rawNode.max_severity} />
        </div>
      )}
      <Handle type="source" position={Position.Right} />
    </button>
  );
}

const nodeTypes = { agentTrustNode: AgentTrustFlowNode };

export const GraphExplorer: React.FC<Props> = ({
  graph,
  findings,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [edgePalette, setEdgePalette] = useState<Record<string, string>>({});

  useEffect(() => {
    if (typeof window === 'undefined' || !document?.documentElement) return;
    const cs = getComputedStyle(document.documentElement);
    setEdgePalette({
      internal_delegation: cs.getPropertyValue('--color-primary').trim() || 'currentColor',
      external_delegation: cs.getPropertyValue('--color-status-high').trim() || 'currentColor',
      mcp_capability: cs.getPropertyValue('--color-primary-deep').trim() || 'currentColor',
      site_action: cs.getPropertyValue('--color-status-safe').trim() || 'currentColor',
      data_forwarding: cs.getPropertyValue('--color-status-warn').trim() || 'currentColor',
      unresolved_reference: cs.getPropertyValue('--color-status-critical').trim() || 'currentColor',
      default: cs.getPropertyValue('--color-ink-meta').trim() || 'currentColor',
    });
  }, []);

  const filteredNodes = useMemo(() => {
    if (!graph) return [];
    const order: Record<string, number> = {
      front_agent: 0,
      agent: 1,
      helper_agent: 2,
      local_tool: 3,
      site_action: 4,
      mcp_server: 5,
      external_peer: 6,
      external_tool: 7,
      unresolved: 8,
    };
    return graph.nodes
      .filter((n) => {
        if (typeFilter && n.node_type !== typeFilter) return false;
        if (riskFilter && n.max_severity !== riskFilter) return false;
        if (search && !n.label.toLowerCase().includes(search.toLowerCase())) return false;
        return true;
      })
      .sort((a, b) => {
        const oa = order[a.node_type] ?? 99;
        const ob = order[b.node_type] ?? 99;
        if (oa !== ob) return oa - ob;
        return a.label.localeCompare(b.label);
      });
  }, [graph, typeFilter, riskFilter, search]);

  const visibleNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);

  const filteredEdges = useMemo(() => {
    if (!graph) return [];
    return graph.edges.filter((e) => visibleNodeIds.has(e.source_node) && visibleNodeIds.has(e.destination_node));
  }, [graph, visibleNodeIds]);

  const flowNodes: Node<RfNodeData>[] = useMemo(() => {
    const layers: Record<string, number> = {
      front_agent: 0,
      agent: 1,
      helper_agent: 1,
      local_tool: 2,
      site_action: 2,
      mcp_server: 3,
      external_peer: 3,
      external_tool: 3,
      unresolved: 3,
    };
    const buckets: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const n of filteredNodes) {
      const layer = layers[n.node_type] ?? 2;
      buckets[layer].push(n);
    }
    const out: Node<RfNodeData>[] = [];
    for (const layerIdx of [0, 1, 2, 3]) {
      buckets[layerIdx].forEach((n, idx) => {
        out.push({
          id: n.id,
          type: 'agentTrustNode',
          position: { x: 40 + layerIdx * 310, y: 40 + idx * 130 },
          data: {
            rawNode: n,
            selected: selectedNode?.id === n.id,
            onSelect: (node) => {
              setSelectedNode(node);
              setSelectedEdge(null);
            },
          },
        });
      });
    }
    return out;
  }, [filteredNodes, selectedNode]);

  const flowEdges: Edge[] = useMemo(() => {
    return filteredEdges.map((e) => {
      const isUnres = e.resolved_status === 'unresolved' || e.resolved_status === 'unavailable' || e.edge_type === 'unresolved_reference';
      const stroke = edgePalette[e.edge_type] || edgePalette.default || 'currentColor';
      const style: React.CSSProperties = {
        stroke,
        strokeWidth: 2,
        ...(isUnres || e.is_external || e.resolved_status === 'untested' ? { strokeDasharray: '6 4' } : {}),
      };
      return {
        id: e.id,
        source: e.source_node,
        target: e.destination_node,
        label: e.edge_type,
        animated: isUnres || e.is_external,
        style,
        data: { rawEdge: e },
      };
    });
  }, [filteredEdges, edgePalette]);

  const findingsByKey = useMemo(() => {
    const byId = new Map<string, Finding>();
    const byRes = new Map<string, Finding[]>();
    for (const f of findings) {
      byId.set(f.id, f);
      const list = byRes.get(f.affected_resource) || [];
      list.push(f);
      byRes.set(f.affected_resource, list);
    }
    return { byId, byRes };
  }, [findings]);

  const topologySummary = useMemo(() => {
    let agentCount = 0;
    let boundaryCount = 0;
    let unresolvedCount = 0;
    for (const n of filteredNodes) {
      if (n.node_type === 'front_agent' || n.node_type === 'agent' || n.node_type === 'helper_agent') {
        agentCount += 1;
      } else if (n.node_type === 'external_peer' || n.node_type === 'mcp_server' || n.node_type === 'external_tool') {
        boundaryCount += 1;
      } else if (n.node_type === 'unresolved') {
        unresolvedCount += 1;
      }
    }
    const edgeCountByNode = new Map<string, number>();
    for (const e of filteredEdges) {
      edgeCountByNode.set(e.source_node, (edgeCountByNode.get(e.source_node) || 0) + 1);
      edgeCountByNode.set(e.destination_node, (edgeCountByNode.get(e.destination_node) || 0) + 1);
    }
    return { agentCount, boundaryCount, unresolvedCount, edgeCountByNode };
  }, [filteredNodes, filteredEdges]);

  if (!graph || graph.nodes.length === 0) {
    return (
      <ScanEmptyState
        title="No Trust Graph Loaded Yet"
        description="No graph extracted for the current scan. Select a completed scan to explore agents, tools, and boundaries."
        onRunSelfScan={onRunSelfScan}
        onLoadDemoTopology={onLoadDemoTopology}
        busyAction={busyAction}
      />
    );
  }

  const nodeFindings = (() => {
    if (!selectedNode) return [];
    const seen = new Set<string>();
    const out: Finding[] = [];
    for (const id of selectedNode.finding_ids || []) {
      const f = findingsByKey.byId.get(id);
      if (f && !seen.has(f.id)) {
        seen.add(f.id);
        out.push(f);
      }
    }
    for (const f of findingsByKey.byRes.get(selectedNode.label) || []) {
      if (!seen.has(f.id)) {
        seen.add(f.id);
        out.push(f);
      }
    }
    return out;
  })();

  return (
    <div className="space-y-4">
      <div className="at-panel flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder="Search node..." />
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="at-select w-auto">
            <option value="">All node types</option>
            <option value="front_agent">Front Agent</option>
            <option value="helper_agent">Helper Agent</option>
            <option value="external_peer">External Peer</option>
            <option value="mcp_server">MCP Server</option>
            <option value="site_action">Site Action</option>
            <option value="unresolved">Unresolved</option>
          </select>
          <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} className="at-select w-auto">
            <option value="">All severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
          </select>
        </div>
        <div className="at-meta-micro">
          Solid = declared internal · Animated/dashed = external or unresolved declaration · Click any node or edge to inspect
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 at-graph-canvas">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.28 }}
            onEdgeClick={(_, edge) => {
              const raw = (edge.data as any)?.rawEdge as GraphEdge | undefined;
              if (raw) {
                setSelectedEdge(raw);
                setSelectedNode(null);
              }
            }}
          >
            <Background />
            <MiniMap className="at-rf-minimap" />
            <Controls />
          </ReactFlow>
        </div>

        <div className="at-panel space-y-4">
          {selectedNode ? (
            <>
              <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--color-border-subtle)]">
                <button
                  type="button"
                  onClick={() => setSelectedNode(null)}
                  className="at-btn-outline"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  All Discovered Nodes ({filteredNodes.length})
                </button>
              </div>
              <div>
                <div className="at-meta-micro">{NODE_TYPE_LABELS[selectedNode.node_type] || selectedNode.node_type}</div>
                <h3 className="at-subhead font-mono break-all">{selectedNode.label}</h3>
                {selectedNode.origin && <div className="at-meta-micro">Origin: <code className="at-code-inline">{selectedNode.origin}</code></div>}
              </div>
              {selectedNode.description && <p className="at-list-item">{selectedNode.description}</p>}
              {selectedNode.input_schema_json && (
                <div>
                  <div className="text-xs font-semibold mb-1">Input Schema</div>
                  <pre className="at-code-block">{selectedNode.input_schema_json}</pre>
                </div>
              )}
              {((selectedNode.agents_callable && selectedNode.agents_callable.length > 0) ||
                (selectedNode.tools_reachable && selectedNode.tools_reachable.length > 0) ||
                (selectedNode.external_origins && selectedNode.external_origins.length > 0)) && (
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold">Connections &amp; Reachability</div>
                  {selectedNode.agents_callable && selectedNode.agents_callable.length > 0 && (
                    <div className="at-meta-micro">
                      Callable Agents: <code className="at-code-inline">{selectedNode.agents_callable.join(', ')}</code>
                    </div>
                  )}
                  {selectedNode.tools_reachable && selectedNode.tools_reachable.length > 0 && (
                    <div className="at-meta-micro">
                      Reachable Tools: <code className="at-code-inline">{selectedNode.tools_reachable.join(', ')}</code>
                    </div>
                  )}
                  {selectedNode.external_origins && selectedNode.external_origins.length > 0 && (
                    <div className="at-meta-micro">
                      External Origins: <code className="at-code-inline">{selectedNode.external_origins.join(', ')}</code>
                    </div>
                  )}
                </div>
              )}
              <div>
                <div className="text-xs font-semibold mb-2">Associated Findings ({nodeFindings.length})</div>
                {nodeFindings.length === 0 ? (
                  <p className="at-meta">No findings attached to this node.</p>
                ) : (
                  <div className="space-y-2">
                    {nodeFindings.map((f) => (
                      <div key={f.id} className="at-panel--chrome space-y-1">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <code className="at-code-inline">{f.rule_id}</code>
                        </div>
                        <div className="text-xs font-medium">{f.title}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          ) : selectedEdge ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--color-border-subtle)]">
                <button
                  type="button"
                  onClick={() => setSelectedEdge(null)}
                  className="at-btn-outline"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  All Discovered Nodes ({filteredNodes.length})
                </button>
              </div>
              <div className="at-meta-micro">Edge Declaration</div>
              <h3 className="at-subhead font-mono">{selectedEdge.edge_type}</h3>
              <div className="at-meta">Source: <code className="at-code-inline">{selectedEdge.source_node}</code></div>
              <div className="at-meta">Target: <code className="at-code-inline">{selectedEdge.destination_node}</code></div>
              <div className="at-meta">Status: <code className="at-code-inline">{selectedEdge.resolved_status}</code></div>
              {selectedEdge.target_origin && (
                <div className="at-meta">Origin: <code className="at-code-inline">{selectedEdge.target_origin}</code></div>
              )}
              <div className="at-meta">Pointer: <code className="at-code-inline">{selectedEdge.source_pointer}</code></div>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <h3 className="at-subhead">Discovered Agents &amp; Boundaries ({filteredNodes.length})</h3>
                <p className="at-meta-micro mt-0.5">
                  {filteredEdges.length} edges · {findings.length} findings · Click any node or edge to inspect
                </p>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="at-stat-card">
                  <div className="at-meta-micro">Agents</div>
                  <div className="font-mono font-bold text-base">{topologySummary.agentCount}</div>
                </div>
                <div className="at-stat-card">
                  <div className="at-meta-micro">Ext / MCP</div>
                  <div className="font-mono font-bold text-base">{topologySummary.boundaryCount}</div>
                </div>
                <div className="at-stat-card">
                  <div className="at-meta-micro">Unresolved</div>
                  <div className="font-mono font-bold text-base">{topologySummary.unresolvedCount}</div>
                </div>
              </div>

              {filteredNodes.length === 0 ? (
                <div className="at-empty-state space-y-3">
                  <p className="at-meta">No nodes match the current filters.</p>
                  <button
                    type="button"
                    onClick={() => {
                      setSearch('');
                      setTypeFilter('');
                      setRiskFilter('');
                    }}
                    className="at-btn-outline"
                  >
                    Reset Filters
                  </button>
                </div>
              ) : (
                <div className="max-h-[380px] overflow-y-auto space-y-2 pr-1">
                  {filteredNodes.map((n) => {
                    const edgeCount = topologySummary.edgeCountByNode.get(n.id) || 0;
                    const findingCount = n.finding_ids?.length || 0;
                    return (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => {
                          setSelectedNode(n);
                          setSelectedEdge(null);
                        }}
                        className="w-full text-left at-panel--chrome space-y-1 cursor-pointer hover:border-[var(--color-primary)]"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-mono font-semibold text-xs break-all">{n.label}</span>
                          {n.max_severity ? (
                            <SeverityBadge severity={n.max_severity} />
                          ) : (
                            <span className="at-badge at-badge--safe shrink-0">No Findings</span>
                          )}
                        </div>
                        <div className="at-meta-micro">
                          {NODE_TYPE_LABELS[n.node_type] || n.node_type} · {edgeCount} {edgeCount === 1 ? 'link' : 'links'}
                          {findingCount > 0 ? ` · ${findingCount} ${findingCount === 1 ? 'finding' : 'findings'}` : ''}
                          {n.origin ? ` · ${n.origin}` : ''}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
