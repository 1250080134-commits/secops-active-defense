import axios from 'axios';

// Dùng cùng Origin (relative /api) để chạy mượt trên mọi môi trường:
// - Vite Dev/Preview (:3000 -> proxy /api sang FastAPI :8000)
// - Docker Compose + Nginx (:3000 / :80 -> proxy /api sang container backend:8000)
// - Online HTTPS (Cloudflare Tunnel / VPS Domain -> KHÔNG lỗi Mixed Content, KHÔNG lộ cổng 8000)
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 20000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Client riêng cho Cổng Web Khách hàng (dùng JWT riêng để hỗ trợ song song nhiều phiên trên cùng 1 máy)
const clientApi = axios.create({
  baseURL: API_BASE_URL,
  timeout: 20000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem('secops_jwt_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

clientApi.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem('secops_client_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

// ==================== 1. AUTHENTICATION, RBAC & AUDIT LOGS (SOC) ====================
export const loginUser = async (username, password) => {
  const response = await api.post('/api/v1/auth/login', { username, password });
  return response.data;
};

export const registerUser = async (payload) => {
  const response = await api.post('/api/v1/auth/register', payload);
  return response.data;
};

export const fetchCurrentUser = async () => {
  const response = await api.get('/api/v1/auth/me');
  return response.data;
};

export const fetchUsers = async () => {
  const response = await api.get('/api/v1/auth/users');
  return response.data;
};

export const adminCreateUser = async (payload) => {
  const response = await api.post('/api/v1/auth/users', payload);
  return response.data;
};

export const adminUpdateUser = async (userId, payload) => {
  const response = await api.patch(`/api/v1/auth/users/${userId}`, payload);
  return response.data;
};

export const fetchAuditLogs = async (limit = 50) => {
  const response = await api.get('/api/v1/auth/audit-logs', { params: { limit } });
  return response.data;
};

// ==================== 2. ASSETS / CMDB (HOSTS, PORTS, ENDPOINTS, IPAM, CONFIGS) ====================
export const fetchHosts = async (limit = 100, offset = 0) => {
  const response = await api.get('/api/v1/assets/hosts', { params: { limit, offset } });
  return response.data;
};

export const createHost = async (hostPayload) => {
  const response = await api.post('/api/v1/assets/hosts', hostPayload);
  return response.data;
};

export const deleteHost = async (hostId) => {
  const response = await api.delete(`/api/v1/assets/hosts/${hostId}`);
  return response.data;
};

export const createServicePort = async (portPayload) => {
  const response = await api.post('/api/v1/assets/ports', portPayload);
  return response.data;
};

export const createApiEndpoint = async (endpointPayload) => {
  const response = await api.post('/api/v1/assets/endpoints', endpointPayload);
  return response.data;
};

export const fetchIpAllocations = async () => {
  const response = await api.get('/api/v1/assets/ip-allocations');
  return response.data;
};

export const createIpAllocation = async (payload) => {
  const response = await api.post('/api/v1/assets/ip-allocations', payload);
  return response.data;
};

export const deleteIpAllocation = async (allocId) => {
  const response = await api.delete(`/api/v1/assets/ip-allocations/${allocId}`);
  return response.data;
};

export const fetchConfigFiles = async () => {
  const response = await api.get('/api/v1/assets/config-files');
  return response.data;
};

export const createConfigFile = async (payload) => {
  const response = await api.post('/api/v1/assets/config-files', payload);
  return response.data;
};

// ==================== 3. SECURITY ALERTS, BLACKLIST, ISOLATION & EXPORT ====================
export const fetchSecurityAlerts = async (limit = 50, offset = 0) => {
  const response = await api.get('/api/v1/security/alerts', { params: { limit, offset } });
  return response.data;
};

export const fetchFirewallBlacklist = async (limit = 100, offset = 0) => {
  const response = await api.get('/api/v1/security/blacklist', { params: { limit, offset } });
  return response.data;
};

export const fetchIsolationLogs = async (lines = 15) => {
  const response = await api.get('/api/v1/security/logs', { params: { lines } });
  return response.data?.logs || [];
};

export const createSecurityAlert = async (alertPayload) => {
  const response = await api.post('/api/v1/security/alerts', alertPayload);
  return response.data;
};

export const triggerIncidentIsolation = async (target, reason = 'Automated Incident Isolation') => {
  const response = await api.post('/api/v1/security/isolate', { target, reason });
  return response.data;
};

export const triggerIncidentUnisolation = async (target, reason = 'Admin Remediation via React Dashboard') => {
  const response = await api.post('/api/v1/security/unisolate', { target, reason });
  return response.data;
};

export const sendSocCopilotMessage = async (message) => {
  const response = await api.post('/api/v1/security/copilot', { message });
  return response.data;
};

// ==================== 4. SCANNER, TICKETS, VIRTUAL PATCH & DR SNAPSHOTS ====================
export const runVulnerabilityScan = async (payload) => {
  const response = await api.post('/api/v1/scanner/run', payload);
  return response.data;
};

export const fetchScanHistory = async () => {
  const response = await api.get('/api/v1/scanner/history');
  return response.data;
};

export const fetchTicketsAndPatches = async () => {
  const response = await api.get('/api/v1/security/tickets');
  return response.data;
};

export const toggleVirtualPatch = async (target, rule_description) => {
  const response = await api.post('/api/v1/security/virtual-patch', { target, rule_description });
  return response.data;
};

export const toggleTicketStatus = async (ticketDbId) => {
  const response = await api.post(`/api/v1/security/tickets/${ticketDbId}/resolve`);
  return response.data;
};

export const fetchBackupSnapshots = async () => {
  const response = await api.get('/api/v1/dr/snapshots');
  return response.data;
};

export const createBackupSnapshot = async (hostId, snapshotType = 'full') => {
  const response = await api.post('/api/v1/dr/snapshots', {
    host_id: Number(hostId),
    snapshot_type: snapshotType,
  });
  return response.data;
};

export const fetchRestoreOperations = async () => {
  const response = await api.get('/api/v1/dr/restores');
  return response.data;
};

export const triggerDrRollback = async (snapshotId) => {
  const response = await api.post('/api/v1/dr/rollback', null, {
    params: { snapshot_id: snapshotId },
  });
  return response.data;
};

export const exportSecurityReport = async (format = 'csv') => {
  const response = await api.get('/api/v1/security/export-report', {
    params: { format },
    responseType: 'blob',
  });
  const now = new Date();
  const stamp = now.toISOString().slice(0, 19).replace(/[:T-]/g, '');
  const filename = `secops_report_${stamp}.${format}`;

  const blob = new Blob([response.data], {
    type: response.headers['content-type'] || 'application/octet-stream',
  });
  const downloadUrl = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = downloadUrl;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(downloadUrl);
  return filename;
};

// ==================== 5. CLIENT WEB PORTAL API (MULTI-USER CUSTOMER SESSION) ====================
export const clientLogin = async (username, password, clientIp) => {
  const headers = clientIp ? { 'X-Simulated-Client-IP': clientIp } : {};
  const response = await clientApi.post('/api/v1/auth/login', { username, password }, { headers });
  return response.data;
};

export const clientRegister = async (payload) => {
  const response = await clientApi.post('/api/v1/auth/register', { ...payload, role: 'customer' });
  return response.data;
};

export const fetchClientMe = async () => {
  const response = await clientApi.get('/api/v1/auth/me');
  return response.data;
};

export const fetchClientAccessStatus = async (clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.get('/api/v1/client/status', { params });
  return response.data;
};

export const searchClientProducts = async (query, clientIp) => {
  const params = { q: query };
  if (clientIp) params.client_ip = clientIp;
  const response = await clientApi.get('/api/v1/client/products', { params });
  return response.data;
};

export const fetchClientOrders = async (clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.get('/api/v1/client/orders', { params });
  return response.data;
};

export const createClientOrder = async (payload, clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.post('/api/v1/client/orders', payload, { params });
  return response.data;
};

export const payClientOrder = async (orderId, payload, clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.post(`/api/v1/client/orders/${orderId}/pay`, payload, { params });
  return response.data;
};

export const fetchClientOrder = async (orderId, clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.get(`/api/v1/client/orders/${orderId}`, { params });
  return response.data;
};

export const probeClientExposedFile = async (endpointPath, clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.get(endpointPath, { params });
  return response.data;
};

export const sendClientChatbotMessage = async (message, history = [], clientIp) => {
  const params = clientIp ? { client_ip: clientIp } : {};
  const response = await clientApi.post('/api/v1/client/chatbot', { message, history }, { params });
  return response.data;
};

// ==================== 6. ADMIN PRODUCTS CRUD & CSV IMPORT/EXPORT ====================
export const fetchAdminProducts = async () => {
  const response = await api.get('/api/v1/client/admin/products');
  return response.data;
};

export const createAdminProduct = async (payload) => {
  const response = await api.post('/api/v1/client/admin/products', payload);
  return response.data;
};

export const updateAdminProduct = async (productId, payload) => {
  const response = await api.patch(`/api/v1/client/admin/products/${productId}`, payload);
  return response.data;
};

export const deleteAdminProduct = async (productId) => {
  const response = await api.delete(`/api/v1/client/admin/products/${productId}`);
  return response.data;
};

export const importAdminProductsCsv = async (filename, csvContent) => {
  const response = await api.post('/api/v1/client/admin/products/import-csv', {
    filename,
    csv_content: csvContent,
  });
  return response.data;
};

export const exportAdminProductsCsv = async () => {
  const response = await api.get('/api/v1/client/admin/products/export-csv', {
    responseType: 'blob',
  });
  const blob = new Blob([response.data], { type: 'text/csv;charset=utf-8;' });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', 'danh_muc_san_pham_cloudviet.csv');
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
  return 'danh_muc_san_pham_cloudviet.csv';
};

export default api;
