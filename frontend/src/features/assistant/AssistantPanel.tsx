import React, { useEffect, useState } from 'react';
import { AlertTriangle, Bot, CheckCircle2, KeyRound, Trash2, Zap } from 'lucide-react';
import { api, askModelExplanation, parseApiKeys, pickUsableModel, testModelConnection } from '../../api/client';
import type { EnvLLMStatus, Finding, ModelProfile, ScanRun } from '../../types/agenttrust';

const DEFAULT_PROFILE: ModelProfile = {
  id: 'local-default',
  label: 'Local Endpoint (Any Model)',
  providerMode: 'auto',
  baseUrl: 'http://127.0.0.1:11434/v1',
  model: '',
  apiKey: '',
  timeoutSec: 120,
  maxTokens: 1000,
  supportsToolCalling: false,
  supportsStructuredOutput: false,
};

export const AssistantPanel: React.FC<{ scan: ScanRun | null; findings: Finding[] }> = ({ scan, findings }) => {
  const [profile, setProfile] = useState<ModelProfile>(() => {
    try {
      const raw = sessionStorage.getItem('agenttrust_model_profile');
      if (raw) return JSON.parse(raw);
    } catch {}
    return DEFAULT_PROFILE;
  });
  const [connStatus, setConnStatus] = useState<{ ok: boolean; message: string; models: string[] } | null>(null);
  const [question, setQuestion] = useState('Summarize the highest-severity deterministic findings and recommended remediations.');
  const [answer, setAnswer] = useState('');
  const [loading, setLoading] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testingEnv, setTestingEnv] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const [showEmbeddedRuntime, setShowEmbeddedRuntime] = useState(false);
  const [envStatus, setEnvStatus] = useState<EnvLLMStatus | null>(null);
  const [envTestMsg, setEnvTestMsg] = useState('');

  useEffect(() => {
    api.getEnvLLM().then(setEnvStatus).catch(() => {});
  }, []);

  const browserKeyCount = parseApiKeys(profile.apiKey).length;

  function buildPromptText(): string {
    const sanitizedFindings = findings.slice(0, 15).map((f) => ({
      rule_id: f.rule_id,
      severity: f.severity,
      confidence: f.confidence,
      affected_resource: f.affected_resource,
      json_pointer: f.json_pointer,
      evidence_redacted: f.evidence_redacted,
      explanation: f.explanation,
    }));
    return [
      `Target: ${scan?.target_url || 'No active scan selected'}`,
      `Trust Score: ${scan ? `${scan.trust_score}/100 (${scan.trust_classification})` : 'N/A'} | Conformance: ${scan?.conformance_status ?? 'N/A'}`,
      `Sanitized Findings: ${JSON.stringify(sanitizedFindings)}`,
      `User Question: ${question}`,
    ].join('\n\n');
  }

  function saveProfile(next: ModelProfile) {
    setProfile(next);
    try {
      sessionStorage.setItem('agenttrust_model_profile', JSON.stringify(next));
    } catch {}
  }

  function clearProfile() {
    setProfile(DEFAULT_PROFILE);
    setConnStatus(null);
    setAnswer('');
    try {
      sessionStorage.removeItem('agenttrust_model_profile');
    } catch {}
  }

  async function handleTestConnection() {
    setErrMsg('');
    if (!profile.baseUrl.trim()) {
      setConnStatus({ ok: false, models: [], message: 'Base URL is required before testing connection.' });
      return;
    }
    setTesting(true);
    try {
      const res = await testModelConnection(profile);
      setConnStatus(res);
      if (res.ok && !profile.model && res.models.length > 0) {
        const kind = profile.providerMode === 'gemini' || profile.baseUrl.toLowerCase().includes('generativelanguage.googleapis.com')
          ? 'gemini'
          : 'openai_compatible';
        saveProfile({ ...profile, model: pickUsableModel(kind, res.models) });
      }
    } finally {
      setTesting(false);
    }
  }

  async function handleExplain(e: React.FormEvent) {
    e.preventDefault();
    setErrMsg('');
    setAnswer('');
    if (!profile.baseUrl.trim()) {
      setErrMsg('Configure Base URL / API key(s) below (or use the deterministic report without any LLM).');
      return;
    }
    setLoading(true);
    try {
      const reply = await askModelExplanation(profile, buildPromptText());
      setAnswer(reply);
    } catch (err: any) {
      setErrMsg(err?.message || 'Model invocation failed; deterministic report remains intact.');
    } finally {
      setLoading(false);
    }
  }

  async function handleTestEnv() {
    setErrMsg('');
    setEnvTestMsg('');
    setTestingEnv(true);
    try {
      const res = await api.testEnvLLM();
      setEnvTestMsg(res.message);
      if (res.ok && res.models.length > 0) {
        setConnStatus({ ok: true, message: res.message, models: res.models });
      }
    } catch (err: any) {
      setEnvTestMsg(err?.message || 'Failed to test .env provider');
    } finally {
      setTestingEnv(false);
    }
  }

  async function handleExplainWithEnv() {
    setErrMsg('');
    setAnswer('');
    setLoading(true);
    try {
      const res = await api.explainEnvLLM({ model: profile.model || undefined, prompt: buildPromptText(), max_tokens: profile.maxTokens });
      setAnswer(`[${res.provider} · ${res.model}${res.key_index_used >= 0 ? ` · rotated key #${res.key_index_used + 1}` : ''}]\n\n${res.answer}`);
    } catch (err: any) {
      setErrMsg(err?.message || '.env model invocation failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="at-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="at-subhead flex items-center gap-2">
              <Bot className="w-5 h-5" /> Optional AI Explanation &amp; BYOK Model Settings
            </h2>
            <p className="at-meta">
              Mode A (No Model): Deterministic scanning, rules, Trust Score, policy, and reports always work without an LLM. BYOK keys stay strictly in your browser session and are never persisted to AgentTrust SQLite or sent to peer sites.
            </p>
          </div>
          <button type="button" onClick={clearProfile} className="at-btn-danger">
            <Trash2 className="w-3.5 h-3.5" /> Delete Saved Profile
          </button>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'Ollama Local', providerMode: 'openai_compatible', baseUrl: 'http://127.0.0.1:11434/v1', model: '' })}
            className="at-btn-outline"
          >
            Preset: Ollama (127.0.0.1:11434)
          </button>
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'LM Studio Local', providerMode: 'openai_compatible', baseUrl: 'http://127.0.0.1:1234/v1', model: '' })}
            className="at-btn-outline"
          >
            Preset: LM Studio (127.0.0.1:1234)
          </button>
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'vLLM / Local Server', providerMode: 'openai_compatible', baseUrl: 'http://127.0.0.1:8000/v1', model: '' })}
            className="at-btn-outline"
          >
            Preset: vLLM / Local Server
          </button>
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'Google Gemini', providerMode: 'gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', model: '' })}
            className="at-btn-outline"
          >
            Preset: Google Gemini
          </button>
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'Groq Cloud', providerMode: 'openai_compatible', baseUrl: 'https://api.groq.com/openai/v1', model: '' })}
            className="at-btn-outline"
          >
            Preset: Groq Cloud
          </button>
          <button
            type="button"
            onClick={() => saveProfile({ ...profile, label: 'OpenRouter / Cloud', providerMode: 'openai_compatible', baseUrl: 'https://openrouter.ai/api/v1', model: '' })}
            className="at-btn-outline"
          >
            Preset: Cloud OpenAI-Compatible
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block font-medium mb-1">Provider Mode &amp; Label</label>
            <div className="flex gap-1.5">
              <select
                value={profile.providerMode || 'auto'}
                onChange={(e) => saveProfile({ ...profile, providerMode: e.target.value as any })}
                className="at-select w-auto"
              >
                <option value="auto">Auto</option>
                <option value="openai_compatible">OpenAI-Compatible</option>
                <option value="gemini">Gemini Native</option>
              </select>
              <input type="text" value={profile.label} onChange={(e) => saveProfile({ ...profile, label: e.target.value })} className="at-input" />
            </div>
          </div>
          <div>
            <label className="block font-medium mb-1">Base URL (Local or Cloud)</label>
            <input type="url" value={profile.baseUrl} onChange={(e) => saveProfile({ ...profile, baseUrl: e.target.value })} className="at-input font-mono" />
          </div>
          <div>
            <label className="block font-medium mb-1">Model Name (blank = auto-pick from /models)</label>
            <input
              type="text"
              list="discovered-models-list"
              value={profile.model}
              placeholder="Enter or pick any discovered model ID"
              onChange={(e) => saveProfile({ ...profile, model: e.target.value })}
              className="at-input font-mono"
            />
            <datalist id="discovered-models-list">
              {(connStatus?.models || []).map((m) => <option key={m} value={m} />)}
            </datalist>
          </div>
          <div>
            <label className="block font-medium mb-1">
              API Key(s) {browserKeyCount > 1 ? `(${browserKeyCount} keys: rotation active)` : '(optional; comma-separated to rotate)'}
            </label>
            <input
              type="password"
              value={profile.apiKey}
              placeholder="Optional single key or key1,key2"
              onChange={(e) => {
                const rawKey = e.target.value;
                const firstKey = rawKey.trim().split(/[\n,;]+/)[0]?.trim() || '';
                if (/^gsk_/i.test(firstKey) && (!profile.baseUrl || profile.baseUrl === DEFAULT_PROFILE.baseUrl)) {
                  saveProfile({ ...profile, label: 'Groq Cloud', providerMode: 'openai_compatible', baseUrl: 'https://api.groq.com/openai/v1', apiKey: rawKey });
                } else if (/^sk-or-/i.test(firstKey) && (!profile.baseUrl || profile.baseUrl === DEFAULT_PROFILE.baseUrl)) {
                  saveProfile({ ...profile, label: 'OpenRouter / Cloud', providerMode: 'openai_compatible', baseUrl: 'https://openrouter.ai/api/v1', apiKey: rawKey });
                } else {
                  saveProfile({ ...profile, apiKey: rawKey });
                }
              }}
              className="at-input font-mono"
            />
          </div>
          <div>
            <label className="block font-medium mb-1">Timeout (seconds)</label>
            <input type="number" min={5} value={profile.timeoutSec} onChange={(e) => saveProfile({ ...profile, timeoutSec: Math.max(5, Math.floor(Number(e.target.value) || 60)) })} className="at-input font-mono" />
          </div>
          <div className="flex items-end gap-2">
            <button type="button" disabled={testing} onClick={handleTestConnection} className="at-btn-primary">
              <Zap className="w-3.5 h-3.5" /> {testing ? 'Testing...' : 'Test Connection'}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-4 text-xs">
          <label className="inline-flex items-center gap-1.5">
            <input type="checkbox" checked={profile.supportsToolCalling} onChange={(e) => saveProfile({ ...profile, supportsToolCalling: e.target.checked })} />
            <span>Model supports tool calling (Mode C)</span>
          </label>
          <label className="inline-flex items-center gap-1.5">
            <input type="checkbox" checked={profile.supportsStructuredOutput} onChange={(e) => saveProfile({ ...profile, supportsStructuredOutput: e.target.checked })} />
            <span>Structured JSON output supported</span>
          </label>
        </div>

        {connStatus && (
          <div className={`at-alert space-y-2 ${connStatus.ok ? 'at-alert--safe' : 'at-alert--warn'}`}>
            <div className="flex items-center gap-2">
              {connStatus.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0" />
              )}
              <span>{connStatus.message}</span>
            </div>
            {connStatus.ok && connStatus.models.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {connStatus.models.slice(0, 12).map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => saveProfile({ ...profile, model: m })}
                    className={`at-btn-outline font-mono ${profile.model === m ? 'at-btn-outline--active' : ''}`}
                  >
                    {m}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {envStatus?.configured && (
          <div className="at-panel--blue flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 shrink-0" />
              <span>
                <strong>.env Provider Ready:</strong> <code className="at-code-inline">{envStatus.provider}</code> · <code className="at-code-inline">{envStatus.base_url}</code> · {envStatus.key_count} rotating key(s)
                {envStatus.model ? <> · Model: <code className="at-code-inline">{envStatus.model}</code></> : ' · Model: auto-discover'}
              </span>
            </div>
            <div className="flex gap-2">
              <button type="button" onClick={handleTestEnv} disabled={testingEnv} className="at-btn-outline">
                {testingEnv ? 'Testing...' : 'Test .env Connection'}
              </button>
              <button type="button" onClick={handleExplainWithEnv} disabled={loading} className="at-btn-primary">
                Explain via .env Keys
              </button>
            </div>
            {envTestMsg && <div className="w-full font-mono">{envTestMsg}</div>}
          </div>
        )}
      </div>

      <div className="at-panel space-y-3">
        <h3 className="at-subhead">Ask Assistant to Explain Deterministic Report (Mode B)</h3>
        <form onSubmit={handleExplain} className="space-y-3">
          <textarea
            rows={2}
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            className="at-textarea"
          />
          <button type="submit" disabled={loading} className="at-btn-primary">
            {loading ? 'Generating Explanation...' : 'Explain Deterministic Findings'}
          </button>
        </form>
        {errMsg && <div className="at-alert at-alert--critical">{errMsg}</div>}
        {answer && (
          <div className="at-panel--blue space-y-2">
            <div className="text-xs font-bold uppercase">
              AI-Generated Explanation (Deterministic findings &amp; Trust Score unchanged)
            </div>
            <div className="text-sm whitespace-pre-wrap">{answer}</div>
          </div>
        )}
      </div>

      <div className="at-panel space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="at-subhead">AgentTrust Published Open Agentic Web Browser Runtime (Mode C)</h3>
            <p className="at-meta">
              Executes AgentTrust's own published <code className="at-code-inline">/agent-manifest.json</code> and <code className="at-code-inline">/agenttrust.network.json</code> via the official <code className="at-code-inline">agentify-website</code> browser runtime.
            </p>
          </div>
          <div className="flex gap-2">
            <a href="/open-agentic/index.html" target="_blank" rel="noreferrer" className="at-btn-outline">
              Open Standalone Runtime
            </a>
            <button
              type="button"
              onClick={() => setShowEmbeddedRuntime((v) => !v)}
              className="at-btn-primary"
            >
              {showEmbeddedRuntime ? 'Hide Embedded Runtime' : 'Launch Embedded Runtime'}
            </button>
          </div>
        </div>
        {showEmbeddedRuntime && (
          <iframe
            title="AgentTrust Open Agentic Web Browser Runtime"
            src="/open-agentic/index.html"
            className="at-iframe-runtime"
          />
        )}
      </div>
    </div>
  );
};
