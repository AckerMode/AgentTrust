import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { ConformanceStatus, Severity } from '../types/agenttrust';

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const map: Record<string, { cls: string; icon: React.ReactNode }> = {
    CRITICAL: { cls: 'at-badge at-badge--critical', icon: <AlertOctagon className="w-3.5 h-3.5" /> },
    HIGH: { cls: 'at-badge at-badge--high', icon: <ShieldAlert className="w-3.5 h-3.5" /> },
    MEDIUM: { cls: 'at-badge at-badge--medium', icon: <AlertTriangle className="w-3.5 h-3.5" /> },
    LOW: { cls: 'at-badge at-badge--low', icon: <Info className="w-3.5 h-3.5" /> },
    INFO: { cls: 'at-badge at-badge--neutral', icon: <Info className="w-3.5 h-3.5" /> },
  };
  const cfg = map[severity] || map.INFO;
  return (
    <span className={cfg.cls}>
      {cfg.icon}
      <span>{severity}</span>
    </span>
  );
}

export function ConformanceBadge({ status }: { status: ConformanceStatus | string }) {
  const map: Record<string, { cls: string; icon: React.ReactNode }> = {
    CONFORMANT: { cls: 'at-badge at-badge--safe', icon: <CheckCircle2 className="w-3.5 h-3.5" /> },
    NON_CONFORMANT: { cls: 'at-badge at-badge--critical', icon: <AlertOctagon className="w-3.5 h-3.5" /> },
    PARTIAL: { cls: 'at-badge at-badge--medium', icon: <AlertTriangle className="w-3.5 h-3.5" /> },
    NOT_PROFILED: { cls: 'at-badge at-badge--neutral', icon: <Info className="w-3.5 h-3.5" /> },
  };
  const cfg = map[status] || map.NOT_PROFILED;
  return (
    <span className={cfg.cls}>
      {cfg.icon}
      <span>{status}</span>
    </span>
  );
}

export function TrustBadge({ score, classification, insufficient }: { score: number; classification: string; insufficient?: boolean }) {
  let cls = 'at-badge at-badge--neutral';
  if (!insufficient) {
    if (score >= 90) cls = 'at-badge at-badge--safe';
    else if (score >= 75) cls = 'at-badge at-badge--info';
    else if (score >= 50) cls = 'at-badge at-badge--medium';
    else if (score >= 25) cls = 'at-badge at-badge--high';
    else cls = 'at-badge at-badge--critical';
  }
  return <span className={cls}>{classification || (insufficient ? 'Insufficient evidence' : `${score}/100`)}</span>;
}
