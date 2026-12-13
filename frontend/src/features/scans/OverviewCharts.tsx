import React from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

interface OverviewChartsProps {
  distribution: { band: string; count: number }[];
  categoryBreakdown: { category: string; fullLabel: string; avgPct: number }[];
  chartColors: { bar: string; barDeep: string; grid: string; text: string };
}

export const OverviewCharts: React.FC<OverviewChartsProps> = ({
  distribution,
  categoryBreakdown,
  chartColors,
}) => (
  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
    <div className="at-panel">
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-sm font-medium">Trust Score Distribution</h3>
        <span className="at-meta-micro">Observed scans</span>
      </div>
      <div className="at-chart-box">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={distribution}>
            <CartesianGrid strokeDasharray="3 3" stroke={chartColors.grid} />
            <XAxis dataKey="band" tick={{ fill: chartColors.text, fontSize: 12 }} />
            <YAxis allowDecimals={false} tick={{ fill: chartColors.text, fontSize: 12 }} />
            <Tooltip />
            <Bar dataKey="count" fill={chartColors.bar} radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>

    <div className="at-panel">
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-sm font-medium">6-Category Trust Breakdown (% of Weight)</h3>
        <span className="at-meta-micro">Across assessed scans</span>
      </div>
      {categoryBreakdown.length === 0 ? (
        <div className="at-empty-state">Run a scan to view 6-category posture scores.</div>
      ) : (
        <div className="at-chart-box">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={categoryBreakdown}>
              <CartesianGrid strokeDasharray="3 3" stroke={chartColors.grid} />
              <XAxis dataKey="category" tick={{ fill: chartColors.text, fontSize: 11 }} />
              <YAxis domain={[0, 100]} allowDecimals={false} tick={{ fill: chartColors.text, fontSize: 12 }} />
              <Tooltip />
              <Bar dataKey="avgPct" name="Avg Score %" fill={chartColors.barDeep} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  </div>
);
