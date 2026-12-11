import React, { useState, useEffect } from 'react';
import { Sliders, Save, CheckCircle2, AlertCircle } from 'lucide-react';
import { api } from '../api/client';

export default function RulesConfigPanel({ config, onRefresh }) {
  const [form, setForm] = useState(null);
  const [sensitiveText, setSensitiveText] = useState('');
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState(null);

  useEffect(() => {
    if (config) {
      setForm({
        rateLimitWindowSeconds: config.rateLimitWindowSeconds,
        rateLimitMaxRequests: config.rateLimitMaxRequests,
        failedRequestWindowSeconds: config.failedRequestWindowSeconds,
        failedRequestThreshold: config.failedRequestThreshold,
        featureWindowSeconds: config.featureWindowSeconds,
        minRequestsForMl: config.minRequestsForMl,
        highRiskPolicy: config.highRiskPolicy,
        temporaryRestrictionMinutes: config.temporaryRestrictionMinutes,
        mlEnabled: Boolean(config.mlEnabled),
        riskWeights: { ...config.riskWeights },
        riskThresholds: { ...config.riskThresholds },
      });
      setSensitiveText((config.sensitiveEndpoints || []).join('\n'));
    }
  }, [config]);

  if (!form) return null;

  async function handleSave(e) {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    try {
      const payload = {
        ...form,
        rateLimitWindowSeconds: Number(form.rateLimitWindowSeconds),
        rateLimitMaxRequests: Number(form.rateLimitMaxRequests),
        failedRequestWindowSeconds: Number(form.failedRequestWindowSeconds),
        failedRequestThreshold: Number(form.failedRequestThreshold),
        featureWindowSeconds: Number(form.featureWindowSeconds),
        minRequestsForMl: Number(form.minRequestsForMl),
        temporaryRestrictionMinutes: Number(form.temporaryRestrictionMinutes),
        riskWeights: {
          ruleViolationMax: Number(form.riskWeights.ruleViolationMax),
          mlAnomalyMax: Number(form.riskWeights.mlAnomalyMax),
          sensitiveActivityMax: Number(form.riskWeights.sensitiveActivityMax),
          historyMax: Number(form.riskWeights.historyMax),
        },
        riskThresholds: {
          mediumMin: Number(form.riskThresholds.mediumMin),
          highMin: Number(form.riskThresholds.highMin),
        },
        sensitiveEndpoints: sensitiveText
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
      };

      await api.updateConfig(payload);
      await onRefresh();
      setStatusMsg({ type: 'success', text: 'Security policies saved to MongoDB.' });
    } catch (err) {
      setStatusMsg({ type: 'error', text: err.message || 'Failed to update configuration' });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={handleSave} className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#111827] p-5 space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Sliders className="h-5 w-5 text-sky-400" />
            <div>
              <h2 className="text-base font-semibold text-white">Security Rule & Risk Engine Configuration</h2>
              <p className="text-xs text-slate-400">
                Changes persist in MongoDB and take effect immediately across monitored APIs
              </p>
            </div>
          </div>

          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-slate-950 transition"
          >
            <Save className="h-4 w-4" />
            {saving ? 'Saving...' : 'Save Configuration'}
          </button>
        </div>

        {statusMsg && (
          <div
            className={`flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs ${
              statusMsg.type === 'success'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            {statusMsg.type === 'success' ? (
              <CheckCircle2 className="h-4 w-4" />
            ) : (
              <AlertCircle className="h-4 w-4" />
            )}
            <span>{statusMsg.text}</span>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Conventional Rules
            </h3>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Rate Limit Window (sec)</label>
              <input
                type="number"
                value={form.rateLimitWindowSeconds}
                onChange={(e) => setForm({ ...form, rateLimitWindowSeconds: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Max Requests per Window</label>
              <input
                type="number"
                value={form.rateLimitMaxRequests}
                onChange={(e) => setForm({ ...form, rateLimitMaxRequests: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Failed Request Threshold</label>
              <input
                type="number"
                value={form.failedRequestThreshold}
                onChange={(e) => setForm({ ...form, failedRequestThreshold: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Risk Weights (Max 100)
            </h3>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Rule Violation Weight</label>
              <input
                type="number"
                value={form.riskWeights.ruleViolationMax}
                onChange={(e) =>
                  setForm({
                    ...form,
                    riskWeights: { ...form.riskWeights, ruleViolationMax: e.target.value },
                  })
                }
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">ML Anomaly Weight</label>
              <input
                type="number"
                value={form.riskWeights.mlAnomalyMax}
                onChange={(e) =>
                  setForm({
                    ...form,
                    riskWeights: { ...form.riskWeights, mlAnomalyMax: e.target.value },
                  })
                }
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Sensitive Max</label>
                <input
                  type="number"
                  value={form.riskWeights.sensitiveActivityMax}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      riskWeights: { ...form.riskWeights, sensitiveActivityMax: e.target.value },
                    })
                  }
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">History Max</label>
                <input
                  type="number"
                  value={form.riskWeights.historyMax}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      riskWeights: { ...form.riskWeights, historyMax: e.target.value },
                    })
                  }
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                />
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Thresholds & Enforcement
            </h3>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Medium Risk Min</label>
                <input
                  type="number"
                  value={form.riskThresholds.mediumMin}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      riskThresholds: { ...form.riskThresholds, mediumMin: e.target.value },
                    })
                  }
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">High Risk Min</label>
                <input
                  type="number"
                  value={form.riskThresholds.highMin}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      riskThresholds: { ...form.riskThresholds, highMin: e.target.value },
                    })
                  }
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1">High Risk Policy</label>
              <select
                value={form.highRiskPolicy}
                onChange={(e) => setForm({ ...form, highRiskPolicy: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
              >
                <option value="restrict_sensitive">Restrict Sensitive Operations</option>
                <option value="require_verification">Require Additional Verification</option>
                <option value="block_all">Block All Requests</option>
              </select>
            </div>

            <label className="flex items-center gap-2 pt-1 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={form.mlEnabled}
                onChange={(e) => setForm({ ...form, mlEnabled: e.target.checked })}
                className="rounded border-slate-600 bg-slate-950 text-sky-500"
              />
              Enable Isolation Forest ML Scoring
            </label>
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            Sensitive Endpoint Patterns (one per line)
          </label>
          <textarea
            rows={4}
            value={sensitiveText}
            onChange={(e) => setSensitiveText(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200"
          />
        </div>
      </div>
    </form>
  );
}
