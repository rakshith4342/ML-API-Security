import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  LayoutDashboard,
  Users,
  ShieldAlert,
  Cpu,
  Sliders,
  RefreshCw,
  LogOut,
} from 'lucide-react';
import { api, getStoredAuth, setStoredAuth, clearStoredAuth } from './api/client';
import LoginView from './components/LoginView';
import OverviewPanel from './components/OverviewPanel';
import UsersPanel from './components/UsersPanel';
import IncidentsPanel from './components/IncidentsPanel';
import ModelPanel from './components/ModelPanel';
import RulesConfigPanel from './components/RulesConfigPanel';

const TABS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'users', label: 'User Activity', icon: Users },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'model', label: 'ML Model & Metrics', icon: Cpu },
  { id: 'rules', label: 'Security Rules', icon: Sliders },
];

export default function App() {
  const [auth, setAuth] = useState(() => getStoredAuth());
  const [activeTab, setActiveTab] = useState('overview');
  const [overview, setOverview] = useState(null);
  const [users, setUsers] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [modelData, setModelData] = useState(null);
  const [config, setConfig] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    if (!auth?.token) return;
    setLoading(true);
    setError('');
    try {
      const [ovRes, usrRes, incRes, modRes, cfgRes] = await Promise.all([
        api.getOverview(),
        api.getUsers(),
        api.getIncidents({ limit: 100 }),
        api.getModelInfo(),
        api.getConfig(),
      ]);
      setOverview(ovRes);
      setUsers(usrRes.users || []);
      setIncidents(incRes.incidents || []);
      setModelData(modRes);
      setConfig(cfgRes.config || null);
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        clearStoredAuth();
        setAuth({ token: null, user: null });
      } else {
        setError(err.message || 'Failed to refresh dashboard data');
      }
    } finally {
      setLoading(false);
    }
  }, [auth?.token]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function handleLoginSuccess(token, user) {
    setStoredAuth(token, user);
    setAuth({ token, user });
  }

  function handleLogout() {
    clearStoredAuth();
    setAuth({ token: null, user: null });
  }

  if (!auth?.token) {
    return <LoginView onLoginSuccess={handleLoginSuccess} />;
  }

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col">
      <header className="border-b border-slate-800 bg-[#0d1320]/95 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-sm sm:text-base font-semibold text-white leading-tight">
                ML-Based API Security
              </h1>
              <p className="text-[11px] text-slate-400">
                Anomaly Detection & Risk Assessment Monitor
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden sm:inline text-xs text-slate-400">
              Signed in as <strong className="text-slate-200">{auth.user?.email}</strong>
            </span>
            <button
              onClick={loadAll}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 hover:bg-slate-700 px-3 py-1.5 text-xs text-slate-200 transition"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-300 transition"
            >
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </button>
          </div>
        </div>

        <nav className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1 overflow-x-auto">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 transition whitespace-nowrap ${
                  active
                    ? 'border-sky-400 text-sky-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
            {error}
          </div>
        )}

        {activeTab === 'overview' && <OverviewPanel data={overview} />}
        {activeTab === 'users' && <UsersPanel users={users} onRefresh={loadAll} />}
        {activeTab === 'incidents' && <IncidentsPanel incidents={incidents} onRefresh={loadAll} />}
        {activeTab === 'model' && <ModelPanel modelData={modelData} />}
        {activeTab === 'rules' && <RulesConfigPanel config={config} onRefresh={loadAll} />}
      </main>
    </div>
  );
}
