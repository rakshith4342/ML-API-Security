import React from 'react';
import { Cpu, CheckCircle2, AlertCircle, Database } from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';

export default function ModelPanel({ modelData }) {
  if (!modelData) return null;

  const { health, modelInfo } = modelData;
  const mlMetrics = modelInfo?.evaluation?.isolation_forest;
  const ruleMetrics = modelInfo?.evaluation?.rule_based_baseline;
  const unseenSummary = modelInfo?.evaluation?.unseen_scenarios_summary;
  const scenarioBreakdown = modelInfo?.evaluation?.scenario_breakdown || {};

  const comparisonData =
    mlMetrics && ruleMetrics
      ? [
          {
            metric: 'Precision',
            IsolationForest: Number((mlMetrics.precision * 100).toFixed(2)),
            RuleBaseline: Number((ruleMetrics.precision * 100).toFixed(2)),
          },
          {
            metric: 'Recall',
            IsolationForest: Number((mlMetrics.recall * 100).toFixed(2)),
            RuleBaseline: Number((ruleMetrics.recall * 100).toFixed(2)),
          },
          {
            metric: 'F1-Score',
            IsolationForest: Number((mlMetrics.f1_score * 100).toFixed(2)),
            RuleBaseline: Number((ruleMetrics.f1_score * 100).toFixed(2)),
          },
          {
            metric: 'False Positive %',
            IsolationForest: Number((mlMetrics.false_positive_rate * 100).toFixed(2)),
            RuleBaseline: Number((ruleMetrics.false_positive_rate * 100).toFixed(2)),
          },
        ]
      : [];

  const cm = mlMetrics?.confusion_matrix;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#111827] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-sky-500/10 border border-sky-500/20 text-sky-400">
            <Cpu className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Isolation Forest Model ({modelInfo?.model_version ? `v${modelInfo.model_version}` : 'Not Loaded'})
            </h2>
            <p className="text-xs text-slate-400">
              Scikit-learn StandardScaler + IsolationForest served over FastAPI
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 text-xs">
          {health?.model_loaded ? (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 px-3 py-1 text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" /> Model Loaded & Healthy
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 border border-rose-500/30 px-3 py-1 text-rose-300">
              <AlertCircle className="h-3.5 w-3.5" /> ML Service Offline
            </span>
          )}
        </div>
      </div>

      {modelInfo && (
        <>
          <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 px-5 py-3 text-xs text-amber-200 flex items-start gap-2.5">
            <Database className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <p>{modelInfo.dataset_notice}</p>
              {modelInfo.synthetic_evaluation_disclaimer && (
                <p className="text-amber-300/80">{modelInfo.synthetic_evaluation_disclaimer}</p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-[#111827] p-5">
              <h3 className="text-sm font-semibold text-white mb-1">
                Isolation Forest vs. Rule-Based Baseline (Independent Test Set)
              </h3>
              <p className="text-xs text-slate-400 mb-4">
                Evaluated on {modelInfo.datasets?.test_rows} independent test windows ({modelInfo.datasets?.test_normal_rows} normal, {modelInfo.datasets?.test_anomaly_rows} anomalous, {modelInfo.datasets?.test_unseen_anomaly_rows || 0} unseen in training)
              </p>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="metric" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} unit="%" />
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
                    <Bar dataKey="IsolationForest" fill="#38bdf8" radius={[4, 4, 0, 0]} name="Isolation Forest (%)" />
                    <Bar dataKey="RuleBaseline" fill="#94a3b8" radius={[4, 4, 0, 0]} name="Rule Baseline (%)" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              {modelInfo.evaluation?.rule_baseline_notes && (
                <p className="text-[11px] text-slate-400 mt-3">{modelInfo.evaluation.rule_baseline_notes}</p>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111827] p-5 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">Confusion Matrix (Test Set)</h3>
                <p className="text-xs text-slate-400">Isolation Forest predictions vs ground truth</p>
              </div>

              {cm && (
                <div className="grid grid-cols-2 gap-2.5 text-center">
                  <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3">
                    <div className="text-[11px] text-emerald-300">True Negative (TN)</div>
                    <div className="text-xl font-bold text-white mt-1">{cm.tn}</div>
                  </div>
                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
                    <div className="text-[11px] text-amber-300">False Positive (FP)</div>
                    <div className="text-xl font-bold text-white mt-1">{cm.fp}</div>
                  </div>
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3">
                    <div className="text-[11px] text-rose-300">False Negative (FN)</div>
                    <div className="text-xl font-bold text-white mt-1">{cm.fn}</div>
                  </div>
                  <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3">
                    <div className="text-[11px] text-sky-300">True Positive (TP)</div>
                    <div className="text-xl font-bold text-white mt-1">{cm.tp}</div>
                  </div>
                </div>
              )}

              <div className="border-t border-slate-800 pt-3 space-y-1.5 text-xs text-slate-300">
                <div className="flex justify-between">
                  <span className="text-slate-400">n_estimators</span>
                  <span className="font-mono">{modelInfo.hyperparameters?.n_estimators}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">contamination</span>
                  <span className="font-mono">{modelInfo.hyperparameters?.contamination}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">decision_threshold</span>
                  <span className="font-mono">{modelInfo.hyperparameters?.decision_threshold ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">ROC-AUC</span>
                  <span className="font-mono text-sky-400">{mlMetrics?.roc_auc ?? 'N/A'}</span>
                </div>
                {unseenSummary && (
                  <div className="flex justify-between">
                    <span className="text-slate-400">Unseen Scenario Recall</span>
                    <span className="font-mono text-purple-300">
                      {(unseenSummary.ml_recall * 100).toFixed(1)}% ({unseenSummary.ml_detected_count}/{unseenSummary.count})
                    </span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span className="text-slate-400">Train / Val / Test</span>
                  <span className="font-mono">
                    {modelInfo.datasets?.train_rows} / {modelInfo.datasets?.validation_rows} /{' '}
                    {modelInfo.datasets?.test_rows}
                  </span>
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#111827] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-white">Scenario Detection Breakdown</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/70 text-slate-400 uppercase">
                  <tr>
                    <th className="px-4 py-2.5">Scenario</th>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Samples</th>
                    <th className="px-4 py-2.5">Isolation Forest Rate</th>
                    <th className="px-4 py-2.5">Rule Baseline Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {Object.entries(scenarioBreakdown).map(([name, row]) => (
                    <tr key={name} className="hover:bg-slate-900/40">
                      <td className="px-4 py-2.5 font-mono text-slate-200">
                        <span>{name}</span>
                        {row.unseen_in_training && (
                          <span className="ml-2 rounded bg-purple-500/15 border border-purple-500/30 px-1.5 py-0.5 text-[10px] text-purple-300">
                            Unseen in Training
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`rounded px-2 py-0.5 text-[11px] ${
                            row.is_anomaly_scenario
                              ? 'bg-rose-500/15 text-rose-300'
                              : 'bg-emerald-500/15 text-emerald-300'
                          }`}
                        >
                          {row.is_anomaly_scenario ? 'Anomaly' : 'Normal'}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">{row.count}</td>
                      <td className="px-4 py-2.5 font-semibold text-sky-300">
                        {(row.ml_detection_rate * 100).toFixed(1)}% ({row.ml_detected_count}/{row.count})
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">
                        {(row.rule_baseline_detection_rate * 100).toFixed(1)}% ({row.rule_baseline_detected_count}/{row.count})
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
