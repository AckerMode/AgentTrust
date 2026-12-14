import React from 'react';
import { FileCode2, Play } from 'lucide-react';

interface Props {
  title: string;
  description: string;
  onRunSelfScan?: () => void;
  onLoadDemoTopology?: () => void;
  busyAction?: 'self' | 'demo' | '';
}

export const ScanEmptyState: React.FC<Props> = ({
  title,
  description,
  onRunSelfScan,
  onLoadDemoTopology,
  busyAction = '',
}) => {
  return (
    <div className="at-empty-state space-y-4">
      <div className="space-y-1.5 max-w-2xl mx-auto">
        <h2 className="at-subhead">{title}</h2>
        <p className="at-meta">{description}</p>
      </div>
      {(onRunSelfScan || onLoadDemoTopology) && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-center gap-3">
            {onRunSelfScan && (
              <button
                type="button"
                disabled={busyAction !== ''}
                onClick={onRunSelfScan}
                className="at-btn-primary"
              >
                <Play className="w-4 h-4" />
                {busyAction === 'self' ? 'Running Live Self Scan...' : 'Run Live Self Scan'}
              </button>
            )}
            {onLoadDemoTopology && (
              <button
                type="button"
                disabled={busyAction !== ''}
                onClick={onLoadDemoTopology}
                className="at-btn-outline"
              >
                <FileCode2 className="w-4 h-4" />
                {busyAction === 'demo' ? 'Loading Demo Topology...' : 'Load Demo Topology (Offline)'}
              </button>
            )}
          </div>
          <p className="at-meta-micro">
            Live Self Scan authorizes read-only passive GET requests to this site&apos;s published <code className="at-code-inline">/agenttrust</code> artifacts. Demo Topology runs deterministically offline with zero network calls or DB persistence.
          </p>
        </div>
      )}
    </div>
  );
};
