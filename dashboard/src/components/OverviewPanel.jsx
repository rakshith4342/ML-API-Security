import React from 'react';
import {
  Activity,
  CheckCircle2,
  AlertTriangle,
  ShieldBan,
  Users,
  Cpu,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts';

const RISK_COLORS = {
  low: '#10b981',
  medium: '#f59e0b',
  high: '#f43f5e',
};

const ML_STATUS_STYLES = {
  'Evaluated — Normal': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  'Evaluated — Anomaly': 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  'Not Evaluated': 'border-slate-700 bg-slate-800/70 text-slate-300',
  'Service Unavailable': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  'ML Disabled': 'border-slate-700 bg-slate-900 text-slate-400',
};

function StatCard({ title, value, subtitle, icon: Icon, accent }) {
  const accentClasses = {
    sky: 'text-sky-400 bg-sky-500/10 border-sky-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/20',
    indigo: 'text-indigo-400 bg-indigo-500/10 border-indigo-500/20',
    purple: 'text-purple-400 bg-purple-500/10 border-purple-500/20',
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-[#111827] p-5">
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
          {title}
        </span>
        <div className={`p-2 rounded-lg border ${accentClasses[accent]}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      <div className="text-2xl font-bold text-white">{value ?? 0}</div>
      {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
    </div>
  );
}

export default function OverviewPanel({ data }) {
  if (!data) return null;

  const { summary, riskDistribution, mlStatusBreakdown, trafficSeries, mlHealth } = data;

  const pieData = [
    { name: 'Low Risk', value: riskDistribution?.low || 0, color: RISK_COLORS.low },
    { name: 'Medium Risk', value: riskDistribution?.medium || 0, color: RISK_COLORS.medium },
    { name: 'High Risk', value: riskDistribution?.high || 0, color: RISK_COLORS.high },
  ];

  const mlHealthy = mlHealth?.status === 'healthy' && mlHealth?.model_loaded;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#111827] px-5 py-3.5">
        <div className="flex items-center gap-3">
          <span
            className={`h-2.5 w-2.5 rounded-full ${
              mlHealthy ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'
            }`}
          />
          <span className="text-sm font-medium text-slate-200">
            Isolation Forest ML Service:{' '}
            <span className={mlHealthy ? 'text-emerald-400' : 'text-rose-400'}>
              {mlHealthy ? `Online (v${mlHealth.model_version})` : 'Unavailable (Rule-Based Enforcement Active)'}
            </span>
          </span>
        </div>
        <span className="text-xs text-slate-400">
          {summary.groupedAlertsCount ?? 0} grouped alert(s) · Live telemetry backed by MongoDB & FastAPI
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          title="Total Requests"
          value={summary.totalRequests}
          subtitle="Monitored API calls"
          icon={Activity}
          accent="sky"
        />
        <StatCard
          title="Allowed"
          value={summary.allowedRequests}
          subtitle={`${summary.allowedNormalRequests ?? 0} normal · ${summary.allowedAnomalousRequests ?? 0} anomalous`}
          icon={CheckCircle2}
          accent="emerald"
        />
        <StatCard
          title="Flagged"
          value={summary.flaggedRequests}
          subtitle="Medium-risk alerts"
          icon={AlertTriangle}
          accent="amber"
        />
        <StatCard
          title="Blocked / Restricted"
          value={summary.blockedRequests}
          subtitle={`${summary.strictBlockedRequests} blocked, ${summary.restrictedRequests} restricted`}
          icon={ShieldBan}
          accent="rose"
        />
        <StatCard
          title="Active Users"
          value={summary.activeUsers}
          subtitle="Tracked authenticated IDs"
          icon={Users}
          accent="indigo"
        />
        <StatCard
          title="ML Anomalies"
          value={summary.detectedAnomalies}
          subtitle={`${summary.allowedAnomalousRequests ?? 0} allowed w/ alert`}
          icon={Cpu}
          accent="purple"
        />
      </div>

      {mlStatusBreakdown && (
        <div className="rounded-xl border border-slate-800 bg-[#111827] px-5 py-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
            ML Evaluation Status Breakdown
          </div>
          <div className="flex flex-wrap gap-2.5">
            {Object.entries(mlStatusBreakdown).map(([statusLabel, count]) => (
              <div
                key={statusLabel}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                  ML_STATUS_STYLES[statusLabel] || 'border-slate-700 bg-slate-900 text-slate-300'
                }`}
              >
                <span>{statusLabel}</span>
                <span className="font-bold font-mono">{count}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-[#111827] p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-white">API Traffic & Security Actions</h2>
              <p className="text-xs text-slate-400">
                Allowed (normal vs. anomalous), flagged, and blocked requests over time
              </p>
            </div>
          </div>

          {trafficSeries && trafficSeries.length > 0 ? (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Legend />
                  <Area
                    type="monotone"
                    dataKey="allowedNormal"
                    stackId="1"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.25}
                    name="Allowed (Normal)"
                  />
                  <Area
                    type="monotone"
                    dataKey="allowedAnomaly"
                    stackId="1"
                    stroke="#a855f7"
                    fill="#a855f7"
                    fillOpacity={0.35}
                    name="Allowed (Anomalous)"
                  />
                  <Area
                    type="monotone"
                    dataKey="flagged"
                    stackId="1"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.3}
                    name="Flagged"
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    stackId="1"
                    stroke="#f43f5e"
                    fill="#f43f5e"
                    fillOpacity={0.35}
                    name="Blocked / Restricted"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-72 flex items-center justify-center text-sm text-slate-500">
              No API traffic recorded yet. Run simulation tests or interact with Demo APIs.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#111827] p-5">
          <h2 className="text-base font-semibold text-white mb-1">Risk Distribution</h2>
          <p className="text-xs text-slate-400 mb-4">Composite 0–100 risk classification</p>

          {summary.totalRequests > 0 ? (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="45%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-72 flex items-center justify-center text-sm text-slate-500">
              Awaiting request telemetry
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
