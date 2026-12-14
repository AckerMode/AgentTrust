import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  BrainCircuit,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { SeverityBadge } from '../../components/Badge';
import { ScanEmptyState } from '../../components/ScanEmptyState';
import { SearchInput } from '../../components/SearchInput';
import type {
  Finding,
  GraphEdge,
  GraphNode,
  NormalizedGraph,
  ScanRun,
  ScanSummary,
  Severity,
} from '../../types/agenttrust';

interface Props {
  graph: NormalizedGraph | null;
  findings: Finding[];
  scan?: ScanRun | null;
  staticSummary?: ScanSummary | null;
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
  local_tool: 'Local Tool',
  unresolved: 'Unresolved',
};

const SEV_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

type HealthState = 'safe' | 'warn' | 'critical';

function resolveNodeHealth(nodeType: string, maxSev?: string): HealthState {
  if (nodeType === 'unresolved' || maxSev === 'CRITICAL' || maxSev === 'HIGH') {
    return 'critical';
  }
  if (maxSev === 'MEDIUM') {
    return 'warn';
  }
  return 'safe';
}

function isCoreAgent(nodeType: string): boolean {
  return nodeType === 'front_agent' || nodeType === 'agent' || nodeType === 'helper_agent';
}

interface RfNodeData extends Record<string, unknown> {
  rawNode: GraphNode;
  effectiveSeverity?: string;
  selected: boolean;
  onSelect: (n: GraphNode) => void;
}

function AgentTrustFlowNode({ data }: NodeProps<Node<RfNodeData>>) {
  const { rawNode, effectiveSeverity, selected, onSelect } = data;
  const health = resolveNodeHealth(rawNode.node_type, effectiveSeverity);
  const core = isCoreAgent(rawNode.node_type);

  const Icon = core
    ? BrainCircuit
    : health === 'critical'
      ? XCircle
      : health === 'warn'
        ? AlertTriangle
        : CheckCircle2;

  return (
    <button
      type="button"
      aria-label={`Node ${rawNode.label}`}
      onClick={() => onSelect(rawNode)}
      className={`at-topo-node ${core ? 'at-topo-node--core' : ''} at-topo-node--${health} ${selected ? 'at-topo-node--selected' : ''}`}
    >
      <div className="at-topo-ring-wrap">
        <Handle type="target" position={Position.Left} className="opacity-0 pointer-events-none" />
        <span className="at-topo-ring-outer" aria-hidden="true" />
        <span className="at-topo-ring-inner">
          <Icon className={core ? 'w-8 h-8' : 'w-5 h-5'} aria-hidden="true" />
        </span>
        <Handle type="source" position={Position.Right} className="opacity-0 pointer-events-none" />
      </div>
      <div className="at-topo-node-label" title={rawNode.label}>
        {rawNode.label}
      </div>
      <div className="at-topo-node-sub">
        {NODE_TYPE_LABELS[rawNode.node_type] || rawNode.node_type}
      </div>
    </button>
  );
}

const nodeTypes = { agentTrustNode: AgentTrustFlowNode };

export const GraphExplorer: React.FC<Props> = ({
  graph,
  findings,
  scan,
  staticSummary,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [palette, setPalette] = useState({
    flow: 'currentColor',
    flowBright: 'currentColor',
    secondary: 'currentColor',
    warn: 'currentColor',
    critical: 'currentColor',
    grid: 'currentColor',
    safe: 'currentColor',
    bgDeep: 'currentColor',
    bgOverlay: 'currentColor',
  });

  useEffect(() => {
    if (typeof window === 'undefined' || !document?.documentElement) return;
    const cs = getComputedStyle(document.documentElement);
    setPalette({
      flow: cs.getPropertyValue('--topo-flow').trim() || 'currentColor',
      flowBright: cs.getPropertyValue('--topo-flow-bright').trim() || 'currentColor',
      secondary: cs.getPropertyValue('--topo-edge-secondary').trim() || 'currentColor',
      warn: cs.getPropertyValue('--topo-warn').trim() || 'currentColor',
      critical: cs.getPropertyValue('--topo-critical').trim() || 'currentColor',
      grid: cs.getPropertyValue('--topo-grid-line').trim() || 'currentColor',
      safe: cs.getPropertyValue('--topo-safe').trim() || 'currentColor',
      bgDeep: cs.getPropertyValue('--topo-bg-deep').trim() || 'currentColor',
      bgOverlay: cs.getPropertyValue('--topo-bg-overlay').trim() || 'currentColor',
    });
  }, []);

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

  // Compute unified findings + effective max severity for every node (supports both live scan DB & static /analyze).
  const nodeMeta = useMemo(() => {
    const out = new Map<string, { list: Finding[]; maxSeverity?: Severity | string }>();
    if (!graph) return out;
    for (const n of graph.nodes) {
      const seen = new Set<string>();
      const list: Finding[] = [];
      const addFinding = (f: Finding | undefined) => {
        if (f && !seen.has(f.id)) {
          seen.add(f.id);
          list.push(f);
        }
      };
      for (const id of n.finding_ids || []) addFinding(findingsByKey.byId.get(id));
      for (const f of findingsByKey.byRes.get(n.label) || []) addFinding(f);
      if (n.origin) {
        for (const f of findingsByKey.byRes.get(n.origin) || []) addFinding(f);
      }
      for (const f of findingsByKey.byRes.get(n.id) || []) addFinding(f);

      let maxSev: string | undefined = n.max_severity;
      for (const f of list) {
        if ((SEV_RANK[f.severity] ?? -1) > (SEV_RANK[maxSev || ''] ?? -1)) {
          maxSev = f.severity;
        }
      }
      out.set(n.id, { list, maxSeverity: maxSev });
    }
    return out;
  }, [graph, findingsByKey]);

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
        const effSev = nodeMeta.get(n.id)?.maxSeverity;
        if (typeFilter && n.node_type !== typeFilter) return false;
        if (riskFilter && effSev !== riskFilter) return false;
        if (search && !n.label.toLowerCase().includes(search.toLowerCase())) return false;
        return true;
      })
      .sort((a, b) => {
        const oa = order[a.node_type] ?? 99;
        const ob = order[b.node_type] ?? 99;
        if (oa !== ob) return oa - ob;
        return a.label.localeCompare(b.label);
      });
  }, [graph, nodeMeta, typeFilter, riskFilter, search]);

  const visibleNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);

  const filteredEdges = useMemo(() => {
    if (!graph) return [];
    return graph.edges.filter((e) => visibleNodeIds.has(e.source_node) && visibleNodeIds.has(e.destination_node));
  }, [graph, visibleNodeIds]);

  // Balanced constellation/tiered layout: front agents left-mid, helpers staggered upper-mid, local/site actions spread across 2 sub-columns, external/MCP/unresolved on right perimeter.
  const flowNodes: Node<RfNodeData>[] = useMemo(() => {
    const frontNodes = filteredNodes.filter((n) => n.node_type === 'front_agent' || n.node_type === 'agent');
    const helperNodes = filteredNodes.filter((n) => n.node_type === 'helper_agent');
    const toolNodes = filteredNodes.filter((n) => n.node_type === 'local_tool' || n.node_type === 'site_action');
    const boundaryNodes = filteredNodes.filter(
      (n) =>
        n.node_type === 'mcp_server' ||
        n.node_type === 'external_peer' ||
        n.node_type === 'external_tool' ||
        n.node_type === 'unresolved'
    );

    const out: Node<RfNodeData>[] = [];
    const pushNode = (n: GraphNode, x: number, y: number) => {
      out.push({
        id: n.id,
        type: 'agentTrustNode',
        position: { x, y },
        data: {
          rawNode: n,
          effectiveSeverity: nodeMeta.get(n.id)?.maxSeverity,
          selected: selectedNode?.id === n.id,
          onSelect: (node) => {
            setSelectedNode(node);
            setSelectedEdge(null);
          },
        },
      });
    };

    const rowHeight = 148;
    const maxStack = Math.max(
      1,
      frontNodes.length,
      helperNodes.length,
      Math.ceil(toolNodes.length / 2),
      boundaryNodes.length
    );
    const canvasSpan = maxStack * rowHeight;

    const centerStart = (count: number) => Math.max(30, (canvasSpan - count * rowHeight) / 2 + 20);

    // Column 0: Front Agents
    frontNodes.forEach((n, idx) => {
      pushNode(n, 40 + (idx % 2) * 30, centerStart(frontNodes.length) + idx * rowHeight);
    });

    // Column 1: Helper Agents (offset upward/vertically so straight edges from Front Agents to perimeter clear helpers)
    helperNodes.forEach((n, idx) => {
      const yOffset = frontNodes.length === 1 && helperNodes.length === 1 ? -95 : 0;
      pushNode(n, 310 + (idx % 2) * 35, Math.max(24, centerStart(helperNodes.length) + idx * rowHeight + yOffset));
    });

    // Column 2 (& 3 if >4 tools): Local Tools & Site Actions
    const toolCols = toolNodes.length > 4 ? 2 : 1;
    const perToolCol = Math.ceil(toolNodes.length / toolCols);
    toolNodes.forEach((n, idx) => {
      const subCol = Math.floor(idx / perToolCol);
      const subIdx = idx % perToolCol;
      const baseX = helperNodes.length > 0 ? 570 : 320;
      pushNode(
        n,
        baseX + subCol * 220 + (subIdx % 2) * 28,
        centerStart(perToolCol) + subIdx * rowHeight
      );
    });

    // Outer Right Perimeter: MCP Servers, External Peers, Data/Tool, Unresolved
    const boundaryX =
      (helperNodes.length > 0 ? 570 : 320) + (toolNodes.length > 0 ? toolCols * 235 : 0);
    boundaryNodes.forEach((n, idx) => {
      pushNode(
        n,
        boundaryX + (idx % 2) * 35,
        centerStart(boundaryNodes.length) + idx * rowHeight
      );
    });

    return out;
  }, [filteredNodes, nodeMeta, selectedNode]);

  const flowEdges: Edge[] = useMemo(() => {
    return filteredEdges.map((e) => {
      const isUnres =
        e.resolved_status === 'unresolved' ||
        e.resolved_status === 'unavailable' ||
        e.edge_type === 'unresolved_reference';
      const isCoreFlow = e.edge_type === 'internal_delegation' || e.edge_type === 'site_action';
      const stroke = isUnres
        ? palette.critical
        : e.is_external
          ? palette.warn
          : isCoreFlow
            ? palette.flow
            : palette.secondary;
      const isDashed = isUnres || e.is_external || e.resolved_status === 'untested';
      const style: React.CSSProperties = {
        stroke,
        strokeWidth: isCoreFlow ? 2.4 : 1.8,
        ...(isDashed ? { strokeDasharray: '6 4' } : {}),
      };

      return {
        id: e.id,
        source: e.source_node,
        target: e.destination_node,
        type: 'default',
        label: selectedEdge?.id === e.id ? e.edge_type : undefined,
        animated: isCoreFlow || isUnres || e.is_external,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 15,
          height: 15,
          color: stroke,
        },
        style,
        data: { rawEdge: e },
      };
    });
  }, [filteredEdges, palette, selectedEdge]);

  const topologySummary = useMemo(() => {
    let agentCount = 0;
    let boundaryCount = 0;
    let unresolvedCount = 0;
    for (const n of filteredNodes) {
      if (isCoreAgent(n.node_type)) {
        agentCount += 1;
      } else if (n.node_type === 'external_peer' || n.node_type === 'mcp_server' || n.node_type === 'external_tool') {
        boundaryCount += 1;
      } else if (n.node_type === 'unresolved') {
        unresolvedCount += 1;
      }
    }
    return { agentCount, boundaryCount, unresolvedCount };
  }, [filteredNodes]);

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

  const nodeFindings = selectedNode ? nodeMeta.get(selectedNode.id)?.list || [] : [];

  const sum = scan?.summary || staticSummary;
  const trustScore = sum && !sum.insufficient_evidence ? sum.trust_score : null;
  const coveragePct = sum ? sum.coverage_percent : 100;
  const trustProgressClass =
    trustScore === null
      ? ''
      : trustScore >= 75
        ? 'at-topo-progress-fill--safe'
        : trustScore >= 50
          ? 'at-topo-progress-fill--warn'
          : 'at-topo-progress-fill--critical';
  const trustWidthClass =
    trustScore === null
      ? 'w-0'
      : trustScore >= 90
        ? 'w-full'
        : trustScore >= 75
          ? 'w-4/5'
          : trustScore >= 50
            ? 'w-3/5'
            : trustScore >= 25
              ? 'w-2/5'
              : 'w-1/5';
  const coverageWidthClass =
    coveragePct >= 90
      ? 'w-full'
      : coveragePct >= 75
        ? 'w-4/5'
        : coveragePct >= 50
          ? 'w-3/5'
          : 'w-2/5';

  return (
    <div className="at-topo-shell">
      <div className="at-topo-toolbar">
        <div className="flex flex-wrap items-center gap-2">
          <SearchInput
            variant="topo"
            value={search}
            onChange={setSearch}
            placeholder="Search node..."
          />
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="at-topo-select w-auto"
            aria-label="Filter by node type"
          >
            <option value="">All node types</option>
            <option value="front_agent">Front Agent</option>
            <option value="helper_agent">Helper Agent</option>
            <option value="external_peer">External Peer</option>
            <option value="mcp_server">MCP Server</option>
            <option value="site_action">Site Action</option>
            <option value="unresolved">Unresolved</option>
          </select>
          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="at-topo-select w-auto"
            aria-label="Filter by severity"
          >
            <option value="">All severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
          </select>
        </div>
        <div className="at-topo-muted">
          Cyan flow = internal link · Dashed = external / untested / unresolved · Click any ring or edge to inspect
        </div>
      </div>

      <div className="at-topo-grid">
        <aside className="at-topo-sidebar" aria-label="Topology Sidebar">
          <section className="at-topo-card">
            <div className="at-topo-card-header">
              <h3 className="at-topo-kicker">
                Discovered Agents &amp; Boundaries ({filteredNodes.length})
              </h3>
              <span className="at-topo-count-pill">{filteredNodes.length}</span>
            </div>

            {filteredNodes.length === 0 ? (
              <div className="space-y-3 py-2">
                <p className="at-topo-muted">No nodes match the current filters.</p>
                <button
                  type="button"
                  onClick={() => {
                    setSearch('');
                    setTypeFilter('');
                    setRiskFilter('');
                  }}
                  className="at-topo-btn-outline"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              <div className="at-topo-agent-list">
                {filteredNodes.map((n) => {
                  const meta = nodeMeta.get(n.id);
                  const health = resolveNodeHealth(n.node_type, meta?.maxSeverity);
                  const count = meta?.list.length || 0;
                  const StatusIcon =
                    health === 'critical'
                      ? XCircle
                      : health === 'warn'
                        ? AlertTriangle
                        : CheckCircle2;
                  const statusLabel =
                    health === 'critical'
                      ? `Critical (${count || 1})`
                      : health === 'warn'
                        ? `Warning (${count || 1})`
                        : 'Healthy';

                  return (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => {
                        setSelectedNode(n);
                        setSelectedEdge(null);
                      }}
                      className={`at-topo-agent-row ${selectedNode?.id === n.id ? 'at-topo-agent-row--selected' : ''}`}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <StatusIcon
                          className={`w-4 h-4 shrink-0 at-topo-status--${health}`}
                          aria-hidden="true"
                        />
                        <span className="font-mono text-xs truncate">{n.label}</span>
                      </span>
                      <span className={`text-xs font-medium shrink-0 at-topo-status--${health}`}>
                        {statusLabel}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          <section className="at-topo-card space-y-4">
            {selectedNode ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--topo-border)]">
                  <button
                    type="button"
                    onClick={() => setSelectedNode(null)}
                    className="at-topo-btn-outline"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    All Discovered Nodes ({filteredNodes.length})
                  </button>
                </div>
                <div>
                  <div className="at-topo-muted">
                    {NODE_TYPE_LABELS[selectedNode.node_type] || selectedNode.node_type}
                  </div>
                  <h4 className="font-mono font-semibold text-sm break-all mt-0.5">
                    {selectedNode.label}
                  </h4>
                  {selectedNode.origin && (
                    <div className="at-topo-muted mt-1">
                      Origin: <code className="at-topo-code-inline">{selectedNode.origin}</code>
                    </div>
                  )}
                </div>
                {selectedNode.description && (
                  <p className="at-topo-muted">{selectedNode.description}</p>
                )}
                {selectedNode.input_schema_json && (
                  <div>
                    <div className="at-topo-kicker mb-1">Input Schema</div>
                    <pre className="at-topo-code-block">{selectedNode.input_schema_json}</pre>
                  </div>
                )}
                {((selectedNode.agents_callable && selectedNode.agents_callable.length > 0) ||
                  (selectedNode.tools_reachable && selectedNode.tools_reachable.length > 0) ||
                  (selectedNode.external_origins && selectedNode.external_origins.length > 0)) && (
                  <div className="space-y-1.5">
                    <div className="at-topo-kicker">Connections &amp; Reachability</div>
                    {selectedNode.agents_callable && selectedNode.agents_callable.length > 0 && (
                      <div className="at-topo-muted">
                        Callable Agents:{' '}
                        <code className="at-topo-code-inline">
                          {selectedNode.agents_callable.join(', ')}
                        </code>
                      </div>
                    )}
                    {selectedNode.tools_reachable && selectedNode.tools_reachable.length > 0 && (
                      <div className="at-topo-muted">
                        Reachable Tools:{' '}
                        <code className="at-topo-code-inline">
                          {selectedNode.tools_reachable.join(', ')}
                        </code>
                      </div>
                    )}
                    {selectedNode.external_origins && selectedNode.external_origins.length > 0 && (
                      <div className="at-topo-muted">
                        External Origins:{' '}
                        <code className="at-topo-code-inline">
                          {selectedNode.external_origins.join(', ')}
                        </code>
                      </div>
                    )}
                  </div>
                )}
                <div>
                  <div className="at-topo-kicker mb-2">
                    Associated Findings ({nodeFindings.length})
                  </div>
                  {nodeFindings.length === 0 ? (
                    <p className="at-topo-muted">No findings attached to this node.</p>
                  ) : (
                    <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                      {nodeFindings.map((f) => (
                        <div key={f.id} className="at-topo-agent-row flex-col items-start gap-1">
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={f.severity} />
                            <code className="at-topo-code-inline">{f.rule_id}</code>
                          </div>
                          <div className="text-xs font-medium">{f.title}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            ) : selectedEdge ? (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--topo-border)]">
                  <button
                    type="button"
                    onClick={() => setSelectedEdge(null)}
                    className="at-topo-btn-outline"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    All Discovered Nodes ({filteredNodes.length})
                  </button>
                </div>
                <div className="at-topo-kicker">Edge Declaration</div>
                <h4 className="font-mono font-semibold text-sm">{selectedEdge.edge_type}</h4>
                <div className="at-topo-muted">
                  Source: <code className="at-topo-code-inline">{selectedEdge.source_node}</code>
                </div>
                <div className="at-topo-muted">
                  Target: <code className="at-topo-code-inline">{selectedEdge.destination_node}</code>
                </div>
                <div className="at-topo-muted">
                  Status: <code className="at-topo-code-inline">{selectedEdge.resolved_status}</code>
                </div>
                {selectedEdge.target_origin && (
                  <div className="at-topo-muted">
                    Origin: <code className="at-topo-code-inline">{selectedEdge.target_origin}</code>
                  </div>
                )}
                <div className="at-topo-muted">
                  Pointer: <code className="at-topo-code-inline">{selectedEdge.source_pointer}</code>
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="space-y-2.5">
                  <div className="at-topo-kicker">Status</div>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="at-topo-muted">Trust Score</span>
                      <span className="font-mono font-semibold">
                        {trustScore !== null ? `${trustScore}/100` : 'Unassessed'}
                      </span>
                    </div>
                    <div className="at-topo-progress-track">
                      <div className={`at-topo-progress-fill ${trustProgressClass} ${trustWidthClass}`} />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="at-topo-muted">Coverage</span>
                      <span className="font-mono font-semibold">{coveragePct.toFixed(1)}%</span>
                    </div>
                    <div className="at-topo-progress-track">
                      <div className={`at-topo-progress-fill ${coverageWidthClass}`} />
                    </div>
                  </div>
                </div>

                <div className="space-y-2.5 pt-3 border-t border-[var(--topo-border)]">
                  <div className="at-topo-kicker">Topology Flow</div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="at-topo-muted">Agents / Edges</span>
                    <span className="font-mono font-semibold">
                      {topologySummary.agentCount} agents · {filteredEdges.length} links
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="at-topo-muted">External / Unresolved</span>
                    <span className="font-mono font-semibold">
                      {topologySummary.boundaryCount} ext · {topologySummary.unresolvedCount} unres
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="at-topo-muted">Scan Mode</span>
                    <span className="font-mono font-semibold">
                      {scan ? `${scan.duration_ms}ms` : 'Offline static'}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </section>
        </aside>

        <div className="at-topo-map-panel">
          <div className="at-topo-map-header">
            <h3 className="at-topo-kicker">Agent Topology Map</h3>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="inline-flex items-center gap-1.5 at-topo-status--safe">
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" /> Healthy
              </span>
              <span className="inline-flex items-center gap-1.5 at-topo-status--warn">
                <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" /> Warning
              </span>
              <span className="inline-flex items-center gap-1.5 at-topo-status--critical">
                <XCircle className="w-3.5 h-3.5" aria-hidden="true" /> Critical / Unresolved
              </span>
            </div>
          </div>

          <div className="at-graph-canvas">
            <ReactFlow
              nodes={flowNodes}
              edges={flowEdges}
              nodeTypes={nodeTypes}
              fitView
              fitViewOptions={{ padding: 0.22 }}
              onEdgeClick={(_, edge) => {
                const raw = (edge.data as any)?.rawEdge as GraphEdge | undefined;
                if (raw) {
                  setSelectedEdge(raw);
                  setSelectedNode(null);
                }
              }}
            >
              <Background
                variant={BackgroundVariant.Lines}
                color={palette.grid}
                gap={36}
                size={1}
              />
              <Controls />
            </ReactFlow>
          </div>
        </div>
      </div>
    </div>
  );
};
