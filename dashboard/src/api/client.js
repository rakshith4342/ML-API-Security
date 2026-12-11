const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

const TOKEN_KEY = 'ml_sec_admin_token';
const USER_KEY = 'ml_sec_admin_user';

export function getStoredAuth() {
  const token = localStorage.getItem(TOKEN_KEY);
  const rawUser = localStorage.getItem(USER_KEY);
  try {
    return { token, user: rawUser ? JSON.parse(rawUser) : null };
  } catch {
    return { token: null, user: null };
  }
}

export function setStoredAuth(token, user) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearStoredAuth() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

async function request(path, options = {}) {
  const { token } = getStoredAuth();
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || data.detail || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export const api = {
  login: (email, password) =>
    request('/api/demo/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  getOverview: () => request('/api/security/overview'),
  getUsers: () => request('/api/security/users'),
  getUserDetail: (userId) => request(`/api/security/users/${encodeURIComponent(userId)}`),
  clearUserRestriction: (userId) =>
    request(`/api/security/users/${encodeURIComponent(userId)}/clear-restriction`, {
      method: 'POST',
    }),
  getIncidents: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== '' && v !== undefined && v !== null)
    ).toString();
    return request(`/api/security/incidents${qs ? `?${qs}` : ''}`);
  },
  updateIncidentStatus: (id, status) =>
    request(`/api/security/incidents/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  getModelInfo: () => request('/api/security/model'),
  getConfig: () => request('/api/security/config'),
  updateConfig: (payload) =>
    request('/api/security/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
};
