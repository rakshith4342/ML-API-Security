import React, { useState } from 'react';
import { UserCheck, ShieldOff, Eye, X, Cpu } from 'lucide-react';
import { api } from '../api/client';

const FEATURE_UNITS = {
  total_requests: 'requests',
  request_frequency: 'req/min',
  avg_time_between_requests: 'sec',
  unique_endpoints: 'endpoints',
  unique_resource_ids: 'IDs',
  failed_request_count: 'requests',
  failed_request_ratio: 'ratio (0–1)',
  sensitive_endpoint_frequency: 'req/min',
  get_to_post_ratio: 'ratio',
  avg_response_time: 'ms',
  repeated_resource_access: 'max hits',
};

function RiskBadge({ category, score }) {
  const styles = {
    low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    high: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${styles[category] || styles.low}`}>
      <span className="capitalize">{category}</span>
      <span className="opacity-80">({score})</span>
    </span>
  );
}

function MlStatusBadge({ status }) {
  const label = status || 'Not Evaluated';
  const styles = {
    'Evaluated — Normal': 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25',
    'Evaluated — Anomaly': 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    'Not Evaluated': 'bg-slate-800 text-slate-300 border-slate-700',
    'Service Unavailable': 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    'ML Disabled': 'bg-slate-900 text-slate-400 border-slate-700',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${styles[label] || styles['Not Evaluated']}`}>
      {label}
    </span>
  );
}

function FeatureGrid({ features }) {
  if (!features) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/40 px-4 py-3 text-xs text-slate-500">
        No feature snapshot recorded yet.
      </div>
    );
  }
  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3">
      {Object.entries(features).map(([key, val]) => (
        <div
          key={key}
          className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2.5"
        >
          <div className="text-[11px] font-mono text-slate-400 truncate">{key}</div>
          <div className="flex items-baseline gap-1.5 mt-0.5">
            <span className="text-base font-semibold text-sky-300">
              {typeof val === 'number' ? Number(val.toFixed(3)) : String(val)}
            </span>
            <span className="text-[11px] text-slate-500">{FEATURE_UNITS[key] || ''}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

export default function UsersPanel({ users, onRefresh }) {
  const [selectedUser, setSelectedUser] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  async function inspectUser(userId) {
    setDetailLoading(true);
    try {
      const data = await api.getUserDetail(userId);
      setSelectedUser(data);
    } catch (err) {
      console.error(err);
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleClearRestriction(userId) {
    try {
      await api.clearUserRestriction(userId);
      await onRefresh();
      if (selectedUser?.user?.userId === userId) {
        await inspectUser(userId);
      }
    } catch (err) {
      console.error(err);
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#111827] overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">Individual User Activity & Behaviour</h2>
            <p className="text-xs text-slate-400">
              Each authenticated user is evaluated independently using their own rolling-window feature vector
            </p>
          </div>
          <span className="text-xs text-slate-400">{users.length} tracked user(s)</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/70 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Requests (Allow N/A)</th>
                <th className="px-4 py-3">Flagged / Blocked</th>
                <th className="px-4 py-3">ML Status & Score</th>
                <th className="px-4 py-3">Latest Risk</th>
                <th className="px-4 py-3">Policy Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No authenticated user activity recorded yet.
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const isRestricted =
                    u.restrictedUntil && new Date(u.restrictedUntil) > new Date();
                  const hasScore =
                    u.latestAnomalyScore !== null && u.latestAnomalyScore !== undefined;
                  return (
                    <tr key={u.userId} className="hover:bg-slate-900/40 transition">
                      <td className="px-4 py-3">
                        <div className="font-medium text-white">{u.userEmail || u.userId}</div>
                        <div className="text-xs text-slate-500 font-mono">{u.userId}</div>
                      </td>
                      <td className="px-4 py-3 text-slate-200">
                        <span>{u.totalRequests}</span>
                        <span className="text-xs text-slate-400 ml-1.5">
                          ({u.allowedNormalCount ?? 0} / <span className="text-purple-300">{u.allowedAnomalyCount ?? 0}</span>)
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span className="text-amber-300">{u.flaggedCount || 0}</span>
                        <span className="text-slate-600 mx-1">/</span>
                        <span className="text-rose-400">{u.blockedCount || 0}</span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-col gap-1 items-start">
                          <MlStatusBadge status={u.latestMlStatus} />
                          <span className="font-mono text-xs text-slate-300">
                            Score: {hasScore ? Number(u.latestAnomalyScore).toFixed(3) : '—'}
                          </span>
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <RiskBadge
                          category={u.latestRiskCategory || 'low'}
                          score={u.latestRiskScore || 0}
                        />
                      </td>
                      <td className="px-4 py-3">
                        {isRestricted ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 border border-rose-500/30 px-2.5 py-0.5 text-xs text-rose-300">
                            <ShieldOff className="h-3 w-3" /> Restricted
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 px-2.5 py-0.5 text-xs text-emerald-300">
                            <UserCheck className="h-3 w-3" /> Active
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right space-x-2">
                        <button
                          onClick={() => inspectUser(u.userId)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 hover:bg-slate-700 px-2.5 py-1 text-xs text-slate-200 transition"
                        >
                          <Eye className="h-3.5 w-3.5" /> Inspect
                        </button>
                        {isRestricted && (
                          <button
                            onClick={() => handleClearRestriction(u.userId)}
                            className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 hover:bg-emerald-500/20 px-2.5 py-1 text-xs text-emerald-300 transition"
                          >
                            Unrestrict
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedUser && (
        <div className="rounded-xl border border-sky-500/30 bg-[#111827] p-5 space-y-5">
          <div className="flex items-start justify-between">
            <div>
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-sky-400" />
                <h3 className="text-base font-semibold text-white">
                  Behavioural Feature Inspection: {selectedUser.user?.userEmail || selectedUser.user?.userId}
                </h3>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Rolling window: {selectedUser.windowSeconds}s · Current live features and historical prediction features shown separately
              </p>
            </div>
            <button
              onClick={() => setSelectedUser(null)}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {detailLoading ? (
            <div className="text-sm text-slate-400">Loading feature vector...</div>
          ) : (
            <>
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-sky-300 mb-2">
                  Current Rolling-Window Features ({selectedUser.windowSeconds}s live window)
                </h4>
                <FeatureGrid features={selectedUser.liveFeatures} />
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-purple-300 mb-2">
                  Historical ML Prediction Features{' '}
                  {selectedUser.predictionAt
                    ? `(evaluated ${new Date(selectedUser.predictionAt).toLocaleString()})`
                    : '(Not Evaluated yet)'}
                </h4>
                <FeatureGrid features={selectedUser.predictionFeatures} />
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Recent User Requests ({selectedUser.recentLogs?.length || 0})
                </h4>
                <div className="max-h-60 overflow-y-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900 text-slate-400 sticky top-0">
                      <tr>
                        <th className="px-3 py-2">Time</th>
                        <th className="px-3 py-2">Method</th>
                        <th className="px-3 py-2">Endpoint</th>
                        <th className="px-3 py-2">Status</th>
                        <th className="px-3 py-2">ML Evaluation</th>
                        <th className="px-3 py-2">ML Score</th>
                        <th className="px-3 py-2">Risk / Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {(selectedUser.recentLogs || []).map((log) => {
                        const scoreVal = log.mlPrediction?.anomalyScore;
                        return (
                          <tr key={log._id} className="hover:bg-slate-900/40">
                            <td className="px-3 py-2 text-slate-400 whitespace-nowrap">
                              {new Date(log.timestamp).toLocaleTimeString()}
                            </td>
                            <td className="px-3 py-2 font-mono text-sky-300">{log.method}</td>
                            <td className="px-3 py-2 font-mono text-slate-200">{log.rawPath}</td>
                            <td className="px-3 py-2">
                              <span
                                className={
                                  log.statusCode >= 400 ? 'text-rose-400' : 'text-emerald-400'
                                }
                              >
                                {log.statusCode}
                              </span>
                            </td>
                            <td className="px-3 py-2">
                              <MlStatusBadge status={log.mlPrediction?.status} />
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-300">
                              {scoreVal !== null && scoreVal !== undefined
                                ? Number(scoreVal).toFixed(3)
                                : '—'}
                            </td>
                            <td className="px-3 py-2">
                              <span className="font-medium text-slate-200">
                                {log.riskAssessment?.action} ({log.riskAssessment?.score})
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
