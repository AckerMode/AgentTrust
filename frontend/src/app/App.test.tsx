import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from './App';
import { AgentsPanel, classifyCapability } from '../features/agents/AgentsPanel';
import { FindingsPanel } from '../features/findings/FindingsPanel';
import { SandboxPanel } from '../features/sandbox/SandboxPanel';
import type { AgentRecord, CapabilityRecord, ScanRun } from '../types/agenttrust';

describe('AgentTrust Workbench UI', () => {
  beforeEach(() => {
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
              tools: [{ name: 'front', function: { description: 'Front', parameters: { type: 'object', properties: {} } }, instructions: 'Hi' }],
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

    render(<SandboxPanel runtimeImporter={localRuntimeImporter} />);
    fireEvent.change(screen.getByLabelText(/Target Agent Network URL/i), { target: { value: 'https://partner.example/demo' } });
    fireEvent.click(screen.getByRole('button', { name: /1\. Pre-Flight Inspect/i }));

    expect(await screen.findByText(/2\. Pre-Flight Inspection & Policy Gate/i)).toBeInTheDocument();
    expect(screen.getByText(/Policy: REQUIRE_APPROVAL/i)).toBeInTheDocument();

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
});
