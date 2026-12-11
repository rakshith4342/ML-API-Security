import React, { useState } from 'react';
import { ShieldAlert, Filter } from 'lucide-react';
import { api } from '../api/client';

const ALERT_TYPE_STYLES = {
  ML_ANOMALY_ALERT: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
  POLICY_FLAG: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  POLICY_RESTRICT: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  RULE_BLOCK: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
};

export default function IncidentsPanel({ incidents, onRefresh }) {
  const [categoryFilter, setCategoryFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [alertTypeFilter, setAlertTypeFilter] = useState('');

  const filtered = incidents.filter((inc) => {
    if (categoryFilter && inc.riskCategory !== categoryFilter) return false;
    if (actionFilter && inc.actionTaken !== actionFilter) return false;
    if (alertTypeFilter && inc.alertType !== alertTypeFilter) return false;
    return true;
  });

  async function handleStatusChange(id, status) {
    try {
      await api.updateIncidentStatus(id, status);
      await onRefresh();
    } catch (err) {
      console.error(err);
    }
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-[#111827] overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-amber-400" />
          <div>
            <h2 className="text-base font-semibold text-white">Grouped Security Alerts & Incidents</h2>
            <p className="text-xs text-slate-400">
              Related ML anomaly alerts, flags, and enforcement blocks grouped per user and endpoint
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Filter className="h-3.5 w-3.5 text-slate-400" />
          <select
            value={alertTypeFilter}
            onChange={(e) => setAlertTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">All Alert Types</option>
            <option value="ML_ANOMALY_ALERT">ML Anomaly Alert</option>
            <option value="POLICY_FLAG">Policy Flag</option>
            <option value="POLICY_RESTRICT">Policy Restrict</option>
            <option value="RULE_BLOCK">Rule Block</option>
          </select>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">All Risk Levels</option>
            <option value="high">High Risk</option>
            <option value="medium">Medium Risk</option>
            <option value="low">Low Risk</option>
          </select>
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">All Actions</option>
            <option value="BLOCK">BLOCK</option>
            <option value="RESTRICT">RESTRICT</option>
            <option value="FLAG">FLAG</option>
            <option value="ALLOW">ALLOW (Alert Only)</option>
          </select>
        </div>
      </div>

      <div className="divide-y divide-slate-800/80">
        {filtered.length === 0 ? (
          <div className="px-5 py-10 text-center text-sm text-slate-500">
            No matching security alerts or incidents recorded.
          </div>
        ) : (
          filtered.map((inc) => {
            const hasMlScore =
              inc.mlAnomalyScore !== null && inc.mlAnomalyScore !== undefined;
            const occ = inc.occurrenceCount || 1;
            return (
              <div key={inc._id} className="p-5 hover:bg-slate-900/35 transition space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {inc.alertType && (
                      <span
                        className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                          ALERT_TYPE_STYLES[inc.alertType] || 'bg-slate-800 text-slate-200 border-slate-700'
                        }`}
                      >
                        {inc.alertType}
                      </span>
                    )}
                    <span
                      className={`rounded-md px-2 py-0.5 text-xs font-bold ${
                        inc.actionTaken === 'BLOCK'
                          ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                          : inc.actionTaken === 'RESTRICT'
                          ? 'bg-orange-500/20 text-orange-300 border border-orange-500/40'
                          : inc.actionTaken === 'FLAG'
                          ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                          : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      }`}
                    >
                      Action: {inc.actionTaken}
                    </span>
                    {occ > 1 && (
                      <span className="rounded-full bg-slate-800 border border-slate-700 px-2 py-0.5 text-[11px] font-mono text-sky-300">
                        ×{occ} grouped events
                      </span>
                    )}
                    <span className="text-xs font-semibold text-slate-200">
                      Risk: {inc.riskScore}/100 ({inc.riskCategory})
                    </span>
                    <span className="font-mono text-xs text-sky-400">
                      {inc.method} {inc.endpoint}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-500">
                      {new Date(inc.lastSeenAt || inc.timestamp).toLocaleString()}
                    </span>
                    <select
                      value={inc.status}
                      onChange={(e) => handleStatusChange(inc._id, e.target.value)}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </select>
                  </div>
                </div>

                <div className="flex flex-wrap gap-4 text-xs text-slate-400">
                  <span>
                    User: <strong className="text-slate-200">{inc.userEmail || inc.userId}</strong>
                  </span>
                  <span>
                    IP: <code className="text-slate-300">{inc.ipAddress}</code>
                  </span>
                  <span>
                    ML Status:{' '}
                    <strong className={inc.mlAnomalyDetected ? 'text-rose-400' : 'text-slate-300'}>
                      {inc.mlEvaluationStatus || (inc.mlAnomalyDetected ? 'Evaluated — Anomaly' : 'Not Evaluated')}
                      {hasMlScore ? ` (${Number(inc.mlAnomalyScore).toFixed(3)})` : ''}
                    </strong>
                  </span>
                  {inc.ruleTriggers?.length > 0 && (
                    <span>
                      Rules: <code className="text-rose-300">{inc.ruleTriggers.join(', ')}</code>
                    </span>
                  )}
                </div>

                <div className="rounded-lg bg-slate-950/60 border border-slate-800/80 px-3 py-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                    Decision Reasons
                  </div>
                  <ul className="list-disc list-inside space-y-0.5 text-xs text-slate-300">
                    {(inc.reasons || []).map((r, idx) => (
                      <li key={idx}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
