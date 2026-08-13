import axios from 'axios';

const API_BASE_URL = 'https://trustgrid-ai.onrender.com/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

const setAuthToken = (token) => {
  if (token) {
    api.defaults.headers.common.Authorization = `Bearer ${token}`;
  } else {
    delete api.defaults.headers.common.Authorization;
  }
};

const savedToken = localStorage.getItem('security_assistance_token');

if (savedToken) {
  setAuthToken(savedToken);
}

export const login = (email, password) =>
  api
    .post(
      '/auth/login',
      new URLSearchParams({
        username: email,
        password,
      }),
      {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
      }
    )
    .then((r) => {
      const token = r.data.access_token;

      localStorage.setItem('security_assistance_token', token);

      setAuthToken(token);

      return r.data;
    });

export const logout = () => {
  localStorage.removeItem('security_assistance_token');
  setAuthToken(null);
};

export const getDashboardStats = () =>
  api.get('/dashboard/stats').then((r) => r.data);

export const getAssets = () =>
  api.get('/assets').then((r) => r.data);

export const getVulnerabilities = () =>
  api.get('/vulnerability').then((r) => r.data);

export const getRiskAnalysis = (target, options = {}) =>
  api
    .get('/risk', {
      params: {
        target,
        mode: options.mode ?? 'auto',
        authorized: Boolean(options.authorized),
      },
    })
    .then((r) => r.data);

export const getRecommendations = () =>
  api.get('/recommendation').then((r) => r.data);

export const getScanHistory = () =>
  api.get('/history').then((r) => r.data);

export const getLatestScan = () =>
  api.get('/history/latest').then((r) => r.data);

export const deleteScanHistoryEntry = (scanId) =>
  api
    .delete(`/history/${encodeURIComponent(scanId)}`)
    .then((r) => r.data);

export const startScan = (target, options = {}) =>
  api
    .post('/scan', null, {
      params: {
        target,
        mode: options.mode ?? 'auto',
        authorized: Boolean(options.authorized),
      },
    })
    .then((r) => r.data);

export const sendChatMessage = (prompt, targetHost = null) =>
  api
    .post('/chat', {
      prompt,
      target_host: targetHost,
    })
    .then((r) => r.data);

export const chatWithAssistant = (message, targetHost = null) =>
  api
    .post(
      '/assistant/chat',
      {
        message,
        target_host: targetHost,
      },
      {
        timeout: 15000,
      }
    )
    .then((r) => r.data)
    .catch((err) => {
      if (err.code === 'ECONNABORTED') {
        throw new Error(
          'Request timed out. Backend may be busy.'
        );
      }

      const detail = err?.response?.data?.detail;

      throw new Error(
        detail || 'AI Assistant unavailable. Check backend.'
      );
    });

export const getPDFReportURL = (target) =>
  `${API_BASE_URL}/reports/export/pdf${
    target
      ? `?target=${encodeURIComponent(target)}`
      : ''
  }`;

export const getCSVExportURL = (target) =>
  `${API_BASE_URL}/reports/export/csv${
    target
      ? `?target=${encodeURIComponent(target)}`
      : ''
  }`;

export default api;
