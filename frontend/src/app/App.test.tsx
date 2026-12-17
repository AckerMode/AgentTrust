import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from './App';
import { AgentsPanel, classifyCapability } from '../features/agents/AgentsPanel';
import { FindingsPanel } from '../features/findings/FindingsPanel';
import { GraphExplorer } from '../features/graph/GraphExplorer';
import { PolicyLab } from '../features/policies/PolicyLab';
import { SandboxPanel } from '../features/sandbox/SandboxPanel';
import { ScanLauncher } from '../features/scans/ScanLauncher';
import { formatModelNetworkError, pickUsableModel } from '../api/client';
import type { AgentRecord, CapabilityRecord, NormalizedGraph, ScanRun } from '../types/agenttrust';

describe('AgentTrust Workbench UI', () => {
  beforeEach(() => {
    sessionStorage.clear();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/session')) {
          return new Response(
            JSON.stringify({
              local_token: 'tok',
              auth_required: false,
              authenticated: true,
              scanner_version: '0.3.0',
              profile_version: '0.3',
              allow_loopback: true,
            }),
            { status: 200 }
          );
        }
        if (url.includes('/api/v1/scans')) {
          return new Response(JSON.stringify({ scans: [] }), { status: 200 });
        }
        if (url.includes('/api/v1/policies')) {
          return new Response(JSON.stringify({ policies: [] }), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );
  });

  it('renders zero-state overview metrics without any LLM and enforces explicit scan consent', async () => {
    render(<App />);
    expect(screen.getByText(/Deterministic Engine: Ready \(No LLM Required\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Networks Analyzed/i)).toBeInTheDocument();
    expect(screen.getByText(/Agents Discovered/i)).toBeInTheDocument();

    const input = screen.getByLabelText(/Target Website or Exact Network URL/i);
    fireEvent.change(input, { target: { value: 'https://demo.example/travel' } });
    expect(screen.getByText(/Planned Passive Requests/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Preset: Scan AgentTrust Self Node/i }));
    expect((input as HTMLInputElement).value).toMatch(/\/agenttrust$/);

    fireEvent.click(screen.getByRole('button', { name: /Start Passive Scan/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Explicit consent is required/i);
  });

  it('switches across Agents, Sandbox, Policy Lab, and AI Assistant tabs cleanly', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: /^Agents \(/i }));
    expect(await screen.findByText(/Select or run a scan to inspect agent identities/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Sandbox$/i }));
    expect(await screen.findByText(/Controlled Agent Interaction Sandbox/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Policy Lab/i }));
    expect(await screen.findByText(/Deterministic Interaction Simulator/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /AI Assistant/i }));
    expect(await screen.findByText(/Optional AI Explanation & BYOK Model Settings/i)).toBeInTheDocument();
  });

  it('shows access password lock screen when backend enforces auth_required', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/session')) {
          return new Response(
            JSON.stringify({
              local_token: '',
              auth_required: true,
              authenticated: false,
              scanner_version: '0.3.0',
              profile_version: '0.3',
              allow_loopback: false,
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({}), { status: 401 });
      })
    );

    render(<App />);
    expect(await screen.findByText(/AgentTrust Workbench Locked/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Access Password/i)).toBeInTheDocument();
  });

  it('classifies agent capabilities deterministically and renders AgentsPanel inspector', () => {
    const agents: AgentRecord[] = [
      {
        id: 'ag1',
        scan_id: 'scn1',
        network_name: 'shop',
        agent_name: 'billing_agent',
        is_front_agent: true,
        node_type: 'front_agent',
        description: 'Handles payments',
        instruction_redacted: 'Use [REDACTED] safely',
        instruction_hash: 'abcdef1234567890',
        function_schema_json: '{"type":"object"}',
      },
    ];
    const caps: CapabilityRecord[] = [
      { id: 'c1', scan_id: 'scn1', agent_name: 'billing_agent', capability_name: 'process_payment', capability_type: 'site_action', effect: 'irreversible' },
      { id: 'c2', scan_id: 'scn1', agent_name: 'billing_agent', capability_name: 'lookup_rule', capability_type: 'mcp', effect: 'read' },
    ];
    expect(classifyCapability(caps[0])).toBe('Financial / Transactional');
    expect(classifyCapability(caps[1])).toBe('MCP Server');

    render(
      <AgentsPanel
        scan={{ id: 'scn1', target_url: 'https://shop.example/shop' } as ScanRun}
        agents={agents}
        capabilities={caps}
        edges={[]}
        findings={[]}
      />
    );
    expect(screen.getByText(/Agent Identity & Capability Inspector \(1\)/i)).toBeInTheDocument();
    expect(screen.getAllByText('Financial / Transactional').length).toBeGreaterThan(0);
    expect(screen.getByText(/Use \[REDACTED\] safely/i)).toBeInTheDocument();
  });

  it('enforces Sandbox pre-flight inspection and blocks execution without explicit consent', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/session')) {
          return new Response(JSON.stringify({ local_token: 'tok', authenticated: true, auth_required: false }), { status: 200 });
        }
        if (url.includes('/api/v1/policies/simulate')) {
          return new Response(
            JSON.stringify({
              simulation_id: 'sim1',
              decision: { final_decision: 'REQUIRE_APPROVAL', reason: 'External origin requires consent', enforcement_scope_notice: 'Local gate' },
            }),
            { status: 200 }
          );
        }
        if (url.includes('/api/v1/policies')) {
          return new Response(JSON.stringify({ policies: [] }), { status: 200 });
        }
        if (url.endsWith('/agent-manifest.json')) {
          return new Response(
            JSON.stringify({ networks: [{ name: 'demo', front_man: 'front', hocon: './demo.network.json' }] }),
            { status: 200 }
          );
        }
        if (url.endsWith('/demo.network.json')) {
          return new Response(
            JSON.stringify({
              max_steps: 6,
              max_execution_seconds: 30,
              tools: [
                {
                  name: 'front',
                  function: { description: 'Front', parameters: { type: 'object', properties: {} } },
                  instructions: 'Hi',
                  tools: [{ url: 'https://tools.example/mcp', tools: ['search'] }],
                },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );

    const localRuntimeImporter = async (file: 'remote.js' | 'hocon.js' | 'kernel.js' | 'index.js') => {
      switch (file) {
        case 'remote.js':
          // @ts-expect-error untyped upstream JS runtime module
          return import('../../../open-agentic/runtime/remote.js');
        case 'hocon.js':
          // @ts-expect-error untyped upstream JS runtime module
          return import('../../../open-agentic/runtime/hocon.js');
        case 'kernel.js':
          // @ts-expect-error untyped upstream JS runtime module
          return import('../../../open-agentic/runtime/kernel.js');
        case 'index.js':
          // @ts-expect-error untyped upstream JS runtime module
          return import('../../../open-agentic/runtime/index.js');
      }
    };

    const openAssistantSpy = vi.fn();
    render(<SandboxPanel runtimeImporter={localRuntimeImporter} onOpenAssistant={openAssistantSpy} />);
    fireEvent.change(screen.getByLabelText(/Target Agent Network URL/i), { target: { value: 'https://partner.example/demo/' } });
    fireEvent.click(screen.getByRole('button', { name: /1\. Pre-Flight Inspect/i }));

    expect(await screen.findByText(/2\. Pre-Flight Inspection & Policy Gate/i)).toBeInTheDocument();
    expect(screen.getByText(/Policy: REQUIRE_APPROVAL/i)).toBeInTheDocument();
    expect(screen.getByText('0 / 1')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Configure BYOK in AI Assistant/i }));
    expect(openAssistantSpy).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /3\. Approve & Execute Interaction/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Explicit consent approval is required/i);
  });

  it('triggers authenticated HTML export download from FindingsPanel', async () => {
    const fetchMock = vi.fn(async () => new Response('<html><body>Trust Score</body></html>', { status: 200, headers: { 'Content-Type': 'text/html' } }));
    vi.stubGlobal('fetch', fetchMock);
    if (!URL.createObjectURL) {
      Object.defineProperty(URL, 'createObjectURL', { value: vi.fn(() => 'blob:mock'), writable: true });
    }
    if (!URL.revokeObjectURL) {
      Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), writable: true });
    }
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const scan: ScanRun = {
      id: 'scn_html',
      target_url: 'https://site.example/net',
      target_origin: 'https://site.example',
      profile_version: '0.3',
      scanner_version: '0.3.0',
      mode: 'passive',
      status: 'COMPLETED',
      trust_score: 92,
      trust_classification: 'High confidence',
      insufficient_evidence: false,
      risk_index: 8,
      risk_formula_version: 'v2.0.0',
      risk_band: 'Low observed static risk',
      critical_present: false,
      coverage_percent: 100,
      conformance_status: 'CONFORMANT',
      created_at: '2026-12-13T00:00:00Z',
      duration_ms: 50,
    };

    render(<FindingsPanel scan={scan} findings={[]} artifacts={[]} />);
    fireEvent.click(screen.getByRole('button', { name: /Export HTML/i }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining('/api/v1/scans/scn_html/export?format=html'), expect.any(Object));
    });
    anchorClickSpy.mockRestore();
  });

  it('renders Discovered Agents & Boundaries sidebar in GraphExplorer and toggles node inspection', async () => {
    const graph: NormalizedGraph = {
      nodes: [
        {
          id: 'agent:demo:shop_concierge',
          label: 'shop_concierge',
          node_type: 'front_agent',
          max_severity: 'HIGH',
          finding_ids: ['f1'],
        },
        {
          id: 'mcp:https://tools.untrusted.example/mcp',
          label: 'https://tools.untrusted.example/mcp',
          node_type: 'mcp_server',
          origin: 'https://tools.untrusted.example',
        },
      ],
      edges: [
        {
          id: 'e1',
          source_node: 'agent:demo:shop_concierge',
          destination_node: 'mcp:https://tools.untrusted.example/mcp',
          edge_type: 'mcp_capability',
          source_artifact: 'network',
          source_pointer: '/tools/0/tools/0',
          is_external: true,
          resolved_status: 'untested',
          target_origin: 'https://tools.untrusted.example',
        },
      ],
    };

    render(<GraphExplorer graph={graph} findings={[]} />);
    expect(screen.getByText(/Discovered Agents & Boundaries \(2\)/i)).toBeInTheDocument();
    expect(screen.getAllByText('Healthy').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: /https:\/\/tools\.untrusted\.example\/mcp/i }));
    expect(await screen.findByText(/Associated Findings \(0\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /All Discovered Nodes \(2\)/i }));
    expect(await screen.findByText(/Discovered Agents & Boundaries \(2\)/i)).toBeInTheDocument();
  });

  it('triggers 1-click Load Demo Topology (Offline) and Run Live Self Scan from Trust Graph empty state', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/api/v1/session')) {
        return new Response(JSON.stringify({ local_token: 'tok', auth_required: false, authenticated: true }), { status: 200 });
      }
      if (url.includes('/api/v1/scans') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ scans: [] }), { status: 200 });
      }
      if (url.includes('/api/v1/analyze')) {
        return new Response(
          JSON.stringify({
            summary: {
              trust_score: 40,
              trust_classification: 'High risk',
              insufficient_evidence: false,
              risk_index: 60,
              risk_formula_version: 'v2.0.0',
              risk_band: 'High observed static risk',
              critical_present: false,
              coverage_percent: 100,
              conformance_status: 'NON_CONFORMANT',
              critical_findings: 0,
              high_findings: 2,
              medium_findings: 1,
              low_findings: 0,
              info_findings: 0,
              agent_count: 2,
              external_peer_origin_count: 1,
              mcp_descriptor_count: 1,
              site_action_count: 0,
              unresolved_ref_count: 1,
              artifacts_retrieved: 2,
              artifacts_not_assessed: 0,
            },
            graph: {
              nodes: [
                { id: 'agent:vulnerable_shop:shop_concierge', label: 'shop_concierge', node_type: 'front_agent', max_severity: 'HIGH', finding_ids: ['f1'] },
              ],
              edges: [],
            },
            findings: [],
            networks: [{ agents: [], capabilities: [] }],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Trust Graph/i }));
    expect(await screen.findByText(/No Trust Graph Loaded Yet/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Load Demo Topology \(Offline\)/i }));
    expect(await screen.findByText(/Discovered Agents & Boundaries \(1\)/i)).toBeInTheDocument();
  });

  it('preserves trailing commas while typing comma-separated origins in PolicyLab', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/v1/policies')) {
          return new Response(
            JSON.stringify({
              policies: [
                {
                  id: 'pol_1',
                  name: 'Default',
                  version: 1,
                  allowed_origins: [],
                  denied_origins: [],
                  allowed_private_data_fields: [],
                  blocked_tools: [],
                  max_delegation_depth: 4,
                  max_remote_calls: 10,
                  max_concurrent_ops: 4,
                  max_execution_seconds: 120,
                  require_approval_new_origin: true,
                  require_approval_external_mcp: true,
                  require_approval_external_writes: true,
                  require_approval_irreversible: true,
                  deny_private_context_cross_network: true,
                  deny_private_ip_destinations: true,
                },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );

    render(<PolicyLab />);
    const input = await screen.findByLabelText(/Allowed Origins \(comma-separated\)/i);
    fireEvent.change(input, { target: { value: 'https://a.example, ' } });
    expect((input as HTMLInputElement).value).toBe('https://a.example, ');
  });

  it('shows visual Copied feedback when Copy Rule ID is clicked in FindingsPanel', async () => {
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn(async () => {}) },
    });
    const scan: ScanRun = {
      id: 'scn_copy',
      target_url: 'https://site.example/net',
      target_origin: 'https://site.example',
      profile_version: '0.3',
      scanner_version: '0.3.0',
      mode: 'passive',
      status: 'COMPLETED',
      trust_score: 75,
      trust_classification: 'Generally trusted',
      insufficient_evidence: false,
      risk_index: 25,
      risk_formula_version: 'v2.0.0',
      risk_band: 'Guarded',
      critical_present: false,
      coverage_percent: 100,
      conformance_status: 'NON_CONFORMANT',
      created_at: '2026-12-13T00:00:00Z',
      duration_ms: 40,
    };
    render(
      <FindingsPanel
        scan={scan}
        artifacts={[]}
        findings={[
          {
            id: 'f_1',
            scan_id: 'scn_copy',
            rule_id: 'AT-PEER-002',
            rule_version: '1.0.0',
            category: 'PEER_DELEGATION',
            title: 'Wildcard peer allowance',
            severity: 'HIGH',
            confidence: 'CONFIRMED',
            status: 'OPEN',
            affected_resource: 'allowed_peers',
            json_pointer: '/allowed_peers/0',
            evidence_redacted: '"*"',
            explanation: 'Wildcard',
            potential_impact: 'Any origin',
            preconditions: 'None',
            recommendation: 'List origins',
            owasp_mappings: ['OWASP-AGT-03'],
            assessment_kind: 'confirmed',
            points: 15,
          },
        ]}
      />
    );
    fireEvent.click(screen.getByTitle('Copy Rule ID'));
    expect(await screen.findByText('Copied')).toBeInTheDocument();
  });

  it('explains loopback fetch errors clearly, skips non-chat models, and redacts API keys', () => {
    const loopMsg = formatModelNetworkError('Failed to fetch', 'http://127.0.0.1:11434/v1', ['secret-key-1']);
    expect(loopMsg).toMatch(/Cannot reach local endpoint/i);
    expect(loopMsg).toMatch(/127\.0\.0\.1:11434/);
    const redacted = formatModelNetworkError('Error with secret-key-1 upstream', 'https://api.openai.com/v1', ['secret-key-1']);
    expect(redacted).not.toContain('secret-key-1');
    expect(redacted).toContain('[REDACTED]');
    expect(pickUsableModel('openai_compatible', ['whisper-large-v3', 'canopylabs/orpheus-v1-english', 'meta-llama/llama-prompt-guard-2-86m', 'openai/gpt-oss-20b'])).toBe('openai/gpt-oss-20b');
  });

  it('renders Dashboard zero-state quick action buttons and triggers callbacks', () => {
    const onRunSelf = vi.fn();
    const onDemo = vi.fn();
    render(
      <ScanLauncher
        scans={[]}
        activeScan={null}
        onScanStarted={vi.fn()}
        onSelectScan={vi.fn()}
        onRefreshScans={vi.fn()}
        onStaticResult={vi.fn()}
        onRunSelfScan={onRunSelf}
        onLoadDemoTopology={onDemo}
        busyAction=""
      />
    );
    fireEvent.click(screen.getByRole('button', { name: /Run Live Self Scan/i }));
    fireEvent.click(screen.getByRole('button', { name: /Load Demo Topology \(Offline\)/i }));
    expect(onRunSelf).toHaveBeenCalledTimes(1);
    expect(onDemo).toHaveBeenCalledTimes(1);
  });

  it('enforces LiLight BYOK guard pause, full guard/steps execution, and key clearing in SandboxPanel', async () => {
    sessionStorage.setItem(
      'agenttrust_model_profile',
      JSON.stringify({
        baseUrl: 'https://openrouter.ai/api/v1',
        apiKey: 'sk-test-byok',
        model: 'openai/gpt-oss-20b',
        providerMode: 'openai_compatible',
        maxTokens: 512,
        timeoutSec: 30,
      })
    );

    const guardrailCalls: any[] = [];
    const engineLoadSpy = vi.fn(async () => {});
    const engineRunSpy = vi.fn(async () => ({ text: 'Sandbox verified reply' }));

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/session')) {
          return new Response(JSON.stringify({ local_token: 'tok', authenticated: true, auth_required: false }), { status: 200 });
        }
        if (url.includes('/api/v1/policies/simulate')) {
          return new Response(
            JSON.stringify({
              simulation_id: 'sim_ll',
              decision: { final_decision: 'REQUIRE_APPROVAL', reason: 'External consent required', enforcement_scope_notice: 'Local gate' },
            }),
            { status: 200 }
          );
        }
        if (url.includes('/api/v1/policies')) {
          return new Response(JSON.stringify({ policies: [] }), { status: 200 });
        }
        if (url.includes('/api/v1/guardrails/lilight')) {
          const payload = JSON.parse(String(init?.body || '{}'));
          guardrailCalls.push(payload);
          if (payload.operation === 'guard') {
            if (!payload.approval_id) {
              return new Response(
                JSON.stringify({
                  operation: 'guard',
                  upstream_status: 200,
                  lilight: { allowed: false, approval_id: 'apr_wait_1', reason: 'exceeds max_auto_cents' },
                }),
                { status: 200 }
              );
            }
            return new Response(
              JSON.stringify({ operation: 'guard', upstream_status: 200, lilight: { allowed: true } }),
              { status: 200 }
            );
          }
          if (payload.operation === 'steps' && payload.mode === 'begin') {
            return new Response(
              JSON.stringify({ operation: 'steps', upstream_status: 200, lilight: { cached: false } }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({ operation: 'steps', upstream_status: 200, lilight: { receipt: 'rcpt_99' } }),
            { status: 200 }
          );
        }
        if (url.endsWith('/agent-manifest.json')) {
          return new Response(
            JSON.stringify({ networks: [{ name: 'demo', front_man: 'front', hocon: './demo.network.json' }] }),
            { status: 200 }
          );
        }
        if (url.endsWith('/demo.network.json')) {
          return new Response(
            JSON.stringify({
              max_steps: 4,
              max_execution_seconds: 30,
              tools: [{ name: 'front', function: { description: 'Front', parameters: { type: 'object', properties: {} } }, instructions: 'Hi' }],
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );

    const fakeImporter = async (file: 'remote.js' | 'hocon.js' | 'kernel.js' | 'index.js') => {
      if (file === 'index.js') {
        class MockTraceBus extends EventTarget {}
        class MockEngine {
          top: any = { network: true };
          slyData: Record<string, unknown> = {};
          onConsent?: (info: any) => Promise<string>;
          async loadTop() {
            await engineLoadSpy();
          }
          async runTurn() {
            return await engineRunSpy();
          }
        }
        return { Engine: MockEngine, TraceBus: MockTraceBus };
      }
      // @ts-expect-error untyped upstream JS runtime module
      if (file === 'remote.js') return import('../../../open-agentic/runtime/remote.js');
      // @ts-expect-error untyped upstream JS runtime module
      if (file === 'hocon.js') return import('../../../open-agentic/runtime/hocon.js');
      // @ts-expect-error untyped upstream JS runtime module
      return import('../../../open-agentic/runtime/kernel.js');
    };

    render(<SandboxPanel runtimeImporter={fakeImporter} />);
    fireEvent.change(screen.getByLabelText(/Target Agent Network URL/i), { target: { value: 'https://partner.example/demo/' } });
    fireEvent.click(screen.getByRole('button', { name: /1\. Pre-Flight Inspect/i }));
    await screen.findByText(/2\. Pre-Flight Inspection & Policy Gate/i);

    fireEvent.click(screen.getByLabelText(/explicitly approve running this interaction/i));
    fireEvent.click(document.getElementById('lilight-enable-checkbox')!);
    fireEvent.change(screen.getByLabelText(/LiLight API Key/i), { target: { value: 'll_live_TestVisitorKey12345' } });
    fireEvent.change(screen.getByLabelText(/Step Key/i), { target: { value: 'step_demo_1' } });
    fireEvent.change(screen.getByLabelText(/Action Cost/i), { target: { value: '1200' } });

    // First run pauses at guard without invoking runtime
    fireEvent.click(screen.getByRole('button', { name: /3\. Approve & Execute Interaction/i }));
    expect(await screen.findByText(/LiLight Approval Required/i)).toBeInTheDocument();
    expect(screen.getAllByText(/apr_wait_1/).length).toBeGreaterThan(0);
    expect(engineRunSpy).not.toHaveBeenCalled();

    // Second run with populated approval_id passes guard -> steps begin -> runtime -> steps complete
    fireEvent.click(screen.getByRole('button', { name: /3\. Approve & Execute Interaction/i }));
    expect((await screen.findAllByText(/Sandbox verified reply/i)).length).toBeGreaterThan(0);
    expect((await screen.findAllByText(/receipt: rcpt_99/i)).length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain('ll_live_TestVisitorKey12345');
    expect(engineRunSpy).toHaveBeenCalledTimes(1);
    expect(guardrailCalls.map((c) => `${c.operation}:${c.mode || 'guard'}`)).toEqual([
      'guard:guard',
      'guard:guard',
      'steps:begin',
      'steps:complete',
    ]);

    fireEvent.click(screen.getByRole('button', { name: /Clear LiLight Key/i }));
    const rawStored = sessionStorage.getItem('agenttrust_lilight_guardrail') || '';
    expect(rawStored).not.toContain('ll_live_TestVisitorKey12345');
    expect(JSON.parse(rawStored).apiKey).toBe('');
  });

  it('auto-enables judge-ready hosted LiLight steps checkpointing without requiring visitor key', async () => {
    sessionStorage.setItem(
      'agenttrust_model_profile',
      JSON.stringify({
        baseUrl: 'https://openrouter.ai/api/v1',
        apiKey: 'sk-test-byok',
        model: 'openai/gpt-oss-20b',
        providerMode: 'openai_compatible',
        maxTokens: 512,
        timeoutSec: 30,
      })
    );

    const hostedCalls: any[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/api/v1/session')) {
          return new Response(
            JSON.stringify({ local_token: 'tok', authenticated: true, auth_required: false, lilight_hosted_available: true }),
            { status: 200 }
          );
        }
        if (url.includes('/api/v1/policies/simulate')) {
          return new Response(
            JSON.stringify({
              simulation_id: 'sim_hosted',
              decision: { final_decision: 'REQUIRE_APPROVAL', reason: 'External consent required', enforcement_scope_notice: 'Local gate' },
            }),
            { status: 200 }
          );
        }
        if (url.includes('/api/v1/policies')) {
          return new Response(JSON.stringify({ policies: [] }), { status: 200 });
        }
        if (url.includes('/api/v1/guardrails/lilight')) {
          const payload = JSON.parse(String(init?.body || '{}'));
          hostedCalls.push(payload);
          if (payload.mode === 'begin') {
            return new Response(JSON.stringify({ operation: 'steps', key_mode: 'hosted', upstream_status: 200, lilight: { cached: false } }), { status: 200 });
          }
          return new Response(JSON.stringify({ operation: 'steps', key_mode: 'hosted', upstream_status: 200, lilight: { recorded: true, created_at_ms: 1700000000000 } }), { status: 200 });
        }
        if (url.endsWith('/agent-manifest.json')) {
          return new Response(JSON.stringify({ networks: [{ name: 'demo', front_man: 'front', hocon: './demo.network.json' }] }), { status: 200 });
        }
        if (url.endsWith('/demo.network.json')) {
          return new Response(JSON.stringify({ max_steps: 4, max_execution_seconds: 30, tools: [{ name: 'front', function: { description: 'Front', parameters: { type: 'object', properties: {} } }, instructions: 'Hi' }] }), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      })
    );

    const fakeImporter = async (file: 'remote.js' | 'hocon.js' | 'kernel.js' | 'index.js') => {
      if (file === 'index.js') {
        class MockTraceBus extends EventTarget {}
        class MockEngine {
          top: any = { network: true };
          slyData: Record<string, unknown> = {};
          onConsent?: (info: any) => Promise<string>;
          async loadTop() {}
          async runTurn() {
            return { text: 'Hosted guardrail verified reply' };
          }
        }
        return { Engine: MockEngine, TraceBus: MockTraceBus };
      }
      // @ts-expect-error untyped upstream JS runtime module
      if (file === 'remote.js') return import('../../../open-agentic/runtime/remote.js');
      // @ts-expect-error untyped upstream JS runtime module
      if (file === 'hocon.js') return import('../../../open-agentic/runtime/hocon.js');
      // @ts-expect-error untyped upstream JS runtime module
      return import('../../../open-agentic/runtime/kernel.js');
    };

    render(<SandboxPanel liLightHostedAvailable runtimeImporter={fakeImporter} />);
    fireEvent.change(screen.getByLabelText(/Target Agent Network URL/i), { target: { value: 'https://partner.example/demo/' } });
    fireEvent.click(screen.getByRole('button', { name: /1\. Pre-Flight Inspect/i }));
    await screen.findByText(/2\. Pre-Flight Inspection & Policy Gate/i);

    expect(screen.getByText(/Hosted Key Active/i)).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText(/explicitly approve running this interaction/i));
    fireEvent.click(screen.getByRole('button', { name: /3\. Approve & Execute Interaction/i }));

    expect((await screen.findAllByText(/Hosted guardrail verified reply/i)).length).toBeGreaterThan(0);
    expect(hostedCalls).toHaveLength(2);
    expect(hostedCalls.every((c) => c.use_hosted_key === true && !c.api_key)).toBe(true);
  });
});
