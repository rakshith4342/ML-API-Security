import React, { useState } from 'react';
import { ShieldAlert, Lock, Mail, AlertCircle } from 'lucide-react';
import { api } from '../api/client';

export default function LoginView({ onLoginSuccess }) {
  const [email, setEmail] = useState('admin@mlsecurity.local');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.login(email.trim(), password);
      if (res.user?.role !== 'admin') {
        setError('Access denied: administrator role is required for the security dashboard.');
        setLoading(false);
        return;
      }
      onLoginSuccess(res.token, res.user);
    } catch (err) {
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#090d16] px-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#111827] p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-11 w-11 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white">ML-API-Security</h1>
            <p className="text-xs text-slate-400">Anomaly Detection & Risk Assessment Console</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Administrator Email
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 pl-10 pr-3 py-2.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                placeholder="admin@mlsecurity.local"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-700 bg-slate-900/80 pl-10 pr-3 py-2.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                placeholder="Enter admin password"
              />
            </div>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 font-semibold py-2.5 text-sm transition"
          >
            {loading ? 'Signing in...' : 'Sign In to Security Console'}
          </button>
        </form>

        <div className="mt-6 rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-400">
          <p className="font-medium text-slate-300 mb-1">Protected Administrative Access</p>
          <p>All monitoring, incident, model, and rule configuration endpoints require an authenticated JWT with the <code className="text-sky-400">admin</code> role.</p>
        </div>
      </div>
    </div>
  );
}
