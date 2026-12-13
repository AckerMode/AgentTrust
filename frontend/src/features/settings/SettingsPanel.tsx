import React, { useEffect, useState } from 'react';
import { Settings } from 'lucide-react';
import { api } from '../../api/client';

export const SettingsPanel: React.FC = () => {
  const [settings, setSettings] = useState<Record<string, any> | null>(null);
  const [errMsg, setErrMsg] = useState('');

  useEffect(() => {
    api.getSettings()
      .then(setSettings)
      .catch((err: any) => setErrMsg(err?.message || 'Failed to load backend settings'));
  }, []);

  return (
    <div className="at-panel space-y-4">
      <h2 className="at-subhead flex items-center gap-2">
        <Settings className="w-5 h-5" /> Workbench Runtime &amp; Security Settings
      </h2>
      <p className="at-meta">
        Effective backend configuration, retention policy, and SSRF resource budgets (read-only view; configured via <code className="at-code-inline">.env</code> or host environment variables).
      </p>
      {errMsg ? (
        <div role="alert" className="at-alert at-alert--critical">{errMsg}</div>
      ) : settings ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs font-mono">
          {Object.entries(settings).map(([k, v]) => (
            <div key={k} className="at-stat-card">
              <div className="at-meta-micro">{k}</div>
              <div className="font-semibold mt-0.5 break-all">{String(v)}</div>
            </div>
          ))}
        </div>
      ) : (
        <div className="at-empty-state">Loading settings...</div>
      )}
    </div>
  );
};
