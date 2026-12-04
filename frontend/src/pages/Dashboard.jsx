import React, { useEffect, useState, useCallback } from 'react';
import {
  loginUser,
  registerUser,
  fetchCurrentUser,
  fetchUsers,
  fetchAuditLogs,
  fetchHosts,
  fetchIpAllocations,
  fetchConfigFiles,
  fetchSecurityAlerts,
  fetchFirewallBlacklist,
  fetchIsolationLogs,
  createSecurityAlert,
  triggerIncidentIsolation,
  triggerIncidentUnisolation,
  exportSecurityReport,
  runVulnerabilityScan,
  fetchScanHistory,
  fetchTicketsAndPatches,
  toggleVirtualPatch,
  toggleTicketStatus,
  fetchBackupSnapshots,
  fetchRestoreOperations,
  fetchAdminProducts,
} from '../services/api';
import AssetsCmdbPanel from '../components/AssetsCmdbPanel';
import DisasterRecoveryPanel from '../components/DisasterRecoveryPanel';
import UsersAuditPanel from '../components/UsersAuditPanel';
import ProductsAdminPanel from '../components/ProductsAdminPanel';
import SocCopilotWidget from '../components/SocCopilotWidget';

const getSeverityBadgeClass = (severity) => {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return 'bg-red-900/60 text-red-300 border border-red-700';
    case 'high':
      return 'bg-orange-900/60 text-orange-300 border border-orange-700';
    case 'medium':
      return 'bg-yellow-900/60 text-yellow-300 border border-yellow-700';
    default:
      return 'bg-emerald-900/60 text-emerald-300 border border-emerald-700';
  }
};

const ROLE_LABELS = {
  admin: 'Admin',
  analyst: 'DevSecOps',
  viewer: 'Viewer',
  customer: 'Customer',
};

const formatUserBadge = (user) => {
  if (!user) return 'Chưa đăng nhập';
  const cleanName =
    (user.full_name || user.username || '')
      .replace(/\s*\(SOC Admin\)\s*$/i, '')
      .trim() || user.username;
  const roleLabel = ROLE_LABELS[user.role] || (user.role || '').toUpperCase();
  return `${cleanName} • ${roleLabel}`;
};

const Dashboard = ({ onSwitchToClient }) => {
  const [authChecking, setAuthChecking] = useState(true);
  const [currentUser, setCurrentUser] = useState(null);
  const [authMode, setAuthMode] = useState('login');
  const [authForm, setAuthForm] = useState({
    username: '',
    password: '',
    email: '',
    full_name: '',
  });
  const [authError, setAuthError] = useState('');
  const [authSubmitting, setAuthSubmitting] = useState(false);

  const [activeTab, setActiveTab] = useState('soc');

  // Dữ liệu thực từ MySQL 8.0
  const [hosts, setHosts] = useState([]);
  const [ipAllocations, setIpAllocations] = useState([]);
  const [configFiles, setConfigFiles] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blacklist, setBlacklist] = useState([]);
  const [isolationLogs, setIsolationLogs] = useState([]);
  const [tickets, setTickets] = useState([]);
  const [virtualPatches, setVirtualPatches] = useState([]);
  const [scanHistory, setScanHistory] = useState([]);
  const [snapshots, setSnapshots] = useState([]);
  const [restores, setRestores] = useState([]);
  const [users, setUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [adminProducts, setAdminProducts] = useState([]);

  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanForm, setScanForm] = useState({
    target_url: 'http://127.0.0.1:8000',
    scan_type: 'all',
  });

  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState(null);
  const [actionResult, setActionResult] = useState(null);
  const [processingTarget, setProcessingTarget] = useState(null);
  const [exportingFormat, setExportingFormat] = useState(null);

  const [alertForm, setAlertForm] = useState({
    alert_type: 'Port Security Violation - Rogue Asset',
    severity: 'critical',
    source_ip: '192.168.14.128',
    destination_ip: '192.168.10.10',
    description: 'Phát hiện thiết bị lạ (Rogue Asset) quét cổng và vi phạm chính sách Port Security',
    auto_isolate: true,
  });
  const [submittingAlert, setSubmittingAlert] = useState(false);

  const isSocStaff = ['admin', 'analyst', 'viewer'].includes(currentUser?.role);
  const canModifySecurity = currentUser?.role === 'admin' || currentUser?.role === 'analyst';
  const isAdmin = currentUser?.role === 'admin';

  // Kiểm tra phiên JWT thật khi tải trang (không tự đăng nhập mặc định!)
  useEffect(() => {
    const token = localStorage.getItem('secops_jwt_token');
    if (!token) {
      setCurrentUser(null);
      setAuthChecking(false);
      return;
    }
    fetchCurrentUser()
      .then((user) => {
        setCurrentUser(user);
        localStorage.setItem('secops_user', JSON.stringify(user));
      })
      .catch(() => {
        localStorage.removeItem('secops_jwt_token');
        localStorage.removeItem('secops_user');
        setCurrentUser(null);
      })
      .finally(() => setAuthChecking(false));
  }, []);

  const notifyBanner = useCallback((status, title, output = '') => {
    setActionResult({ status, title, output });
  }, []);

  const loadDashboardData = useCallback(
    async (silent = false) => {
      if (!currentUser || !['admin', 'analyst', 'viewer'].includes(currentUser.role)) return;
      if (!silent) setLoading(true);
      setError(null);
      try {
        const requests = [
          fetchHosts(100, 0),
          fetchSecurityAlerts(50, 0),
          fetchFirewallBlacklist(100, 0),
          fetchIsolationLogs(20),
          fetchTicketsAndPatches(),
          fetchScanHistory(),
          fetchIpAllocations(),
          fetchConfigFiles(),
          fetchBackupSnapshots(),
          fetchRestoreOperations(),
          fetchAuditLogs(50),
          fetchAdminProducts(),
        ];
        if (currentUser.role === 'admin') {
          requests.push(fetchUsers());
        }

        const results = await Promise.all(requests);
        setHosts(Array.isArray(results[0]) ? results[0] : []);
        setAlerts(Array.isArray(results[1]) ? results[1] : []);
        setBlacklist(Array.isArray(results[2]) ? results[2] : []);
        setIsolationLogs(Array.isArray(results[3]) ? results[3] : []);
        setTickets(Array.isArray(results[4]?.tickets) ? results[4].tickets : []);
        setVirtualPatches(Array.isArray(results[4]?.virtual_patches) ? results[4].virtual_patches : []);
        setScanHistory(Array.isArray(results[5]) ? results[5] : []);
        setIpAllocations(Array.isArray(results[6]) ? results[6] : []);
        setConfigFiles(Array.isArray(results[7]) ? results[7] : []);
        setSnapshots(Array.isArray(results[8]) ? results[8] : []);
        setRestores(Array.isArray(results[9]) ? results[9] : []);
        setAuditLogs(Array.isArray(results[10]) ? results[10] : []);
        setAdminProducts(Array.isArray(results[11]) ? results[11] : []);
        if (currentUser.role === 'admin' && Array.isArray(results[12])) {
          setUsers(results[12]);
        } else {
          setUsers([]);
        }
      } catch (err) {
        if (err?.response?.status === 401) {
          localStorage.removeItem('secops_jwt_token');
          localStorage.removeItem('secops_user');
          setCurrentUser(null);
          return;
        }
        setError(
          err?.response?.data?.detail ||
            err.message ||
            'Không thể kết nối tới máy chủ FastAPI Backend.'
        );
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [currentUser]
  );

  useEffect(() => {
    if (isSocStaff) {
      loadDashboardData(false);
    }
  }, [isSocStaff, loadDashboardData]);

  useEffect(() => {
    if (!autoRefresh || !isSocStaff) return undefined;
    const timer = setInterval(() => {
      loadDashboardData(true);
    }, 6000);
    return () => clearInterval(timer);
  }, [autoRefresh, isSocStaff, loadDashboardData]);

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    if (authSubmitting) return;
    setAuthError('');
    setAuthSubmitting(true);
    try {
      const res =
        authMode === 'login'
          ? await loginUser(authForm.username, authForm.password)
          : await registerUser({
              username: authForm.username,
              email: authForm.email,
              password: authForm.password,
              full_name: authForm.full_name || authForm.username,
              role: 'viewer',
            });

      if (res.user?.role === 'customer') {
        setAuthError(
          'Tài khoản vai trò Customer chỉ dành cho Cổng Khách hàng (CloudViet Portal). Vui lòng bấm "Mở Trang Web Client" bên dưới.'
        );
        return;
      }

      localStorage.setItem('secops_jwt_token', res.access_token);
      localStorage.setItem('secops_user', JSON.stringify(res.user));
      setCurrentUser(res.user);
      setAuthForm({ username: '', password: '', email: '', full_name: '' });
      notifyBanner('success', `✅ Xác thực JWT thành công: ${formatUserBadge(res.user)}`);
    } catch (err) {
      setAuthError(err?.response?.data?.detail || err.message);
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('secops_jwt_token');
    localStorage.removeItem('secops_user');
    setCurrentUser(null);
    setActionResult(null);
  };

  const blacklistedIpSet = new Set(blacklist.map((item) => item.ip_address));
  const activePatchSet = new Set(virtualPatches.map((p) => p.target));

  const handleRunScanner = async (e) => {
    if (e) e.preventDefault();
    if (!canModifySecurity) return;
    setScanning(true);
    notifyBanner('running', `🔍 Đang chạy Engine Quét Thực Tế (${scanForm.scan_type.toUpperCase()}) trên ${scanForm.target_url}...`);
    try {
      const res = await runVulnerabilityScan({ ...scanForm, auto_create_ticket: true });
      setScanResult(res);
      notifyBanner(
        'success',
        `✅ ${res.summary}`,
        res.created_tickets?.length > 0
          ? `Đã mở ${res.created_tickets.length} phiếu khắc phục (${res.created_tickets.join(', ')}) | Vector: ${res.cvss_vector}`
          : 'Đã hoàn tất phiên quét và lưu kết quả vào hệ thống.'
      );
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', 'Lỗi khi chạy Engine quét bề mặt tấn công', err?.response?.data?.detail || err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleTogglePatch = async (targetPath, desc) => {
    if (!canModifySecurity) return;
    try {
      const res = await toggleVirtualPatch(targetPath, desc);
      notifyBanner('success', `🛡️ ${res.message}`, 'Quy tắc Vá ảo đã được cập nhật trong MySQL & áp dụng ngay lên Web Client.');
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', 'Không thể cập nhật quy tắc Vá ảo', err?.response?.data?.detail || err.message);
    }
  };

  const handleToggleTicket = async (ticketDbId) => {
    if (!canModifySecurity) return;
    try {
      await toggleTicketStatus(ticketDbId);
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', 'Không thể cập nhật trạng thái Ticket', err?.response?.data?.detail || err.message);
    }
  };

  const handleIsolateTarget = async (target) => {
    if (!target || !canModifySecurity) return;
    notifyBanner('running', `Đang thực thi cô lập mục tiêu: ${target}...`);
    try {
      const res = await triggerIncidentIsolation(target, 'Isolated manually from SecOps Dashboard');
      notifyBanner('success', `Đã cô lập thành công mục tiêu: ${res.target}`, res.stdout || 'returncode = 0');
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', `Không thể cô lập mục tiêu ${target}`, err?.response?.data?.detail || err.message);
    }
  };

  const handleUnisolateTarget = async (target) => {
    if (!target || !canModifySecurity) return;
    setProcessingTarget(target);
    notifyBanner('running', `⏳ Đang gỡ cô lập (UNBLOCK) cho mục tiêu: ${target}...`);
    try {
      const res = await triggerIncidentUnisolation(target, 'Admin Remediation via React Dashboard');
      notifyBanner('success', `✅ Đã gỡ cô lập & chuyển RESOLVED cho IP ${res.target}`, res.stdout || '');
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', `Lỗi khi gỡ cô lập mục tiêu ${target}`, err?.response?.data?.detail || err.message);
    } finally {
      setProcessingTarget(null);
    }
  };

  const handleSimulateAlert = async (e) => {
    e.preventDefault();
    if (!canModifySecurity) return;
    setSubmittingAlert(true);
    try {
      const res = await createSecurityAlert(alertForm);
      const iso = res.isolation;
      notifyBanner(
        'success',
        iso
          ? `Đã tạo cảnh báo & Tự động cô lập IP ${alertForm.source_ip} (Threat Risk: ${res.risk_score}/100)`
          : `Đã ghi nhận cảnh báo thành công (Threat Risk: ${res.risk_score}/100)`,
        iso?.stdout || 'Cảnh báo đã được lưu vào MySQL 8.0 & ghi Audit Log.'
      );
      await loadDashboardData(true);
    } catch (err) {
      notifyBanner('error', 'Không thể tạo cảnh báo bảo mật', err?.response?.data?.detail || err.message);
    } finally {
      setSubmittingAlert(false);
    }
  };

  const handleExportReport = async (format) => {
    setExportingFormat(format);
    try {
      const filename = await exportSecurityReport(format);
      notifyBanner('success', `Đã xuất báo cáo an ninh chuẩn CVSS v3.1: ${filename}`);
    } catch (err) {
      notifyBanner('error', `Không thể xuất báo cáo ${format.toUpperCase()}`, err?.response?.data?.detail || err.message);
    } finally {
      setExportingFormat(null);
    }
  };

  // Màn hình chờ kiểm tra phiên
  if (authChecking) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center text-sm">
        Đang kiểm tra phiên xác thực JWT từ máy chủ...
      </div>
    );
  }

  // Cổng đăng nhập bắt buộc (Server-side RBAC Enforcement — không auto-login Admin)
  if (!currentUser || !isSocStaff) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4">
        <div className="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl space-y-5">
          <div className="text-center space-y-1.5">
            <div className="w-12 h-12 rounded-xl bg-indigo-600 text-white font-bold text-xl flex items-center justify-center mx-auto shadow-lg">
              🛡️
            </div>
            <h1 className="text-xl font-bold text-white">Trung tâm Điều hành An ninh (SOC)</h1>
            <p className="text-xs text-slate-400">
              Đăng nhập bằng tài khoản quản trị hoặc giám sát an ninh hệ thống
            </p>
          </div>

          {authError && (
            <div className="p-3 rounded-lg bg-red-950/70 border border-red-700 text-red-200 text-xs">
              {authError}
            </div>
          )}

          <form onSubmit={handleAuthSubmit} className="space-y-3.5 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Tên đăng nhập</label>
              <input
                type="text"
                required
                value={authForm.username}
                onChange={(e) => setAuthForm({ ...authForm, username: e.target.value })}
                placeholder="Nhập username (VD: admin, dev_sec, viewer)"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-indigo-500"
              />
            </div>

            {authMode === 'register' && (
              <>
                <div>
                  <label className="block text-slate-400 mb-1">Email</label>
                  <input
                    type="email"
                    required
                    value={authForm.email}
                    onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
                    className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Họ và tên</label>
                  <input
                    type="text"
                    value={authForm.full_name}
                    onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                    className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white"
                  />
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-400">
                  Bảo mật chống leo thang đặc quyền: Đăng ký công khai tự động gán vai trò <b className="text-cyan-300">viewer</b> (chỉ xem &amp; xuất báo cáo). Admin có thể nâng quyền thành <b>analyst</b> sau khi duyệt.
                </div>
              </>
            )}

            <div>
              <label className="block text-slate-400 mb-1">Mật khẩu</label>
              <input
                type="password"
                required
                minLength={3}
                value={authForm.password}
                onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-indigo-500"
              />
            </div>

            <button
              type="submit"
              disabled={authSubmitting}
              className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold transition"
            >
              {authSubmitting
                ? 'Đang xác thực...'
                : authMode === 'login'
                ? 'Đăng nhập vào SOC Dashboard'
                : 'Đăng ký tài khoản Viewer'}
            </button>
          </form>

          <div className="flex items-center justify-between text-xs pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => {
                setAuthMode(authMode === 'login' ? 'register' : 'login');
                setAuthError('');
              }}
              className="text-indigo-400 hover:underline"
            >
              {authMode === 'login' ? 'Đăng ký tài khoản Viewer mới' : 'Quay lại Đăng nhập'}
            </button>

            <a
              href="/client"
              onClick={(e) => {
                if (onSwitchToClient) {
                  e.preventDefault();
                  onSwitchToClient();
                }
              }}
              className="text-cyan-400 hover:underline font-medium"
            >
              🌐 Mở Cổng Web Khách hàng →
            </a>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-3 sm:p-6 md:p-8">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Thanh trạng thái phiên JWT + Chuyển trang Web Client */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-2.5 py-1 rounded-md border bg-indigo-950 border-indigo-700 text-indigo-300 font-semibold">
              👤 {formatUserBadge(currentUser)}
            </span>
            <span className="px-2 py-1 rounded bg-slate-800 text-slate-300">
              {isAdmin
                ? 'Toàn quyền Admin (SOC + Users + Rollback)'
                : canModifySecurity
                ? 'Quyền Kỹ sư DevSecOps (Scan, Patch, Isolate, CMDB, Backup)'
                : 'Chế độ Chỉ xem & Xuất báo cáo (Viewer — 403 khi ghi)'}
            </span>
            <button
              type="button"
              onClick={handleLogout}
              className="px-2.5 py-1 rounded bg-rose-950/60 hover:bg-rose-600 text-rose-300 hover:text-white border border-rose-800/70 transition"
            >
              Đăng xuất
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <a
              href="/client"
              onClick={(e) => {
                if (onSwitchToClient) {
                  e.preventDefault();
                  onSwitchToClient();
                }
              }}
              className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold transition shadow-sm"
            >
              🌐 Mở Trang Web Client (Khách hàng) →
            </a>
            <a
              href="/?mode=client"
              target="_blank"
              rel="noreferrer"
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 font-medium transition"
            >
              ↗ Mở Web Client ở Tab mới
            </a>
          </div>
        </div>

        {/* Header */}
        <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-xl sm:text-2xl md:text-3xl font-bold tracking-tight text-white">
              Hệ thống Quản lý Tài sản &amp; Cô lập Sự cố Tự động
            </h1>
            <p className="text-xs sm:text-sm text-slate-400 mt-1">
              Nền tảng Giám sát An ninh, Quản lý Tài sản &amp; Phản ứng Sự cố Tự động
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleExportReport('csv')}
              disabled={exportingFormat !== null}
              className="px-3 py-2 rounded-lg bg-emerald-600/20 hover:bg-emerald-600 disabled:opacity-50 text-emerald-300 hover:text-white border border-emerald-700/70 text-xs font-medium transition"
            >
              {exportingFormat === 'csv' ? 'Đang xuất...' : 'Xuất CSV (Excel)'}
            </button>
            <button
              type="button"
              onClick={() => handleExportReport('html')}
              disabled={exportingFormat !== null}
              className="px-3 py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600 disabled:opacity-50 text-cyan-300 hover:text-white border border-cyan-700/70 text-xs font-medium transition"
            >
              {exportingFormat === 'html' ? 'Đang xuất...' : 'Xuất Báo cáo (HTML/PDF)'}
            </button>
            <button
              type="button"
              onClick={() => setAutoRefresh((prev) => !prev)}
              className={`px-3 py-2 rounded-lg border text-xs font-medium transition ${
                autoRefresh
                  ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                  : 'bg-slate-900 border-slate-700 text-slate-400'
              }`}
            >
              {autoRefresh ? '● Auto-Refresh (6s): BẬT' : '○ Auto-Refresh: TẮT'}
            </button>
            <button
              onClick={() => loadDashboardData(false)}
              disabled={loading}
              className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-xs font-medium text-white transition"
            >
              {loading ? 'Đang tải...' : 'Làm mới'}
            </button>
          </div>
        </header>

        {/* KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 sm:gap-4">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
            <p className="text-[11px] uppercase text-slate-400">Tài sản Máy chủ</p>
            <p className="text-2xl font-bold text-cyan-400 mt-1">{hosts.length}</p>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
            <p className="text-[11px] uppercase text-slate-400">Cảnh báo An ninh</p>
            <p className="text-2xl font-bold text-amber-400 mt-1">{alerts.length}</p>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
            <p className="text-[11px] uppercase text-slate-400">IP Đang Cô Lập</p>
            <p className="text-2xl font-bold text-rose-400 mt-1">{blacklist.length}</p>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
            <p className="text-[11px] uppercase text-slate-400">Ticket Mở / Snapshots</p>
            <p className="text-2xl font-bold text-purple-400 mt-1">
              {tickets.filter((t) => t.status !== 'resolved').length} / {snapshots.length}
            </p>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 col-span-2 lg:col-span-1">
            <p className="text-[11px] uppercase text-slate-400">Nhật ký Kiểm toán</p>
            <p className="text-2xl font-bold text-emerald-400 mt-1">{auditLogs.length}</p>
          </div>
        </div>

        {/* Thanh chuyển Tab chức năng */}
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3 text-xs font-semibold">
          {[
            { id: 'soc', label: '🛡️ Giám sát & Phản ứng SOC' },
            { id: 'products', label: `📦 Sản phẩm & Nhập CSV (${adminProducts.length})` },
            { id: 'assets', label: `🖥️ Tài sản & Hạ tầng (${hosts.length})` },
            { id: 'dr', label: `💾 Sao lưu & Khôi phục (${snapshots.length})` },
            { id: 'users', label: `👥 Tài khoản & Kiểm toán (${users.length || auditLogs.length})` },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-4 py-2 rounded-lg border transition ${
                activeTab === tab.id
                  ? 'bg-indigo-600 text-white border-indigo-500 shadow'
                  : 'bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="p-4 rounded-lg bg-red-950/70 border border-red-800 text-red-200 text-sm">
            <strong>Lỗi API:</strong> {error}
          </div>
        )}

        {actionResult && (
          <div
            className={`p-4 rounded-xl border text-sm space-y-2 shadow-lg ${
              actionResult.status === 'error'
                ? 'bg-red-950/70 border-red-700 text-red-200'
                : actionResult.status === 'success'
                ? 'bg-emerald-950/60 border-emerald-600 text-emerald-200'
                : 'bg-slate-900 border-indigo-700 text-indigo-200'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold">{actionResult.title}</span>
              <button onClick={() => setActionResult(null)} className="text-xs text-slate-400 hover:text-white">
                Đóng
              </button>
            </div>
            {actionResult.output && (
              <pre className="p-3 rounded-lg bg-slate-950 text-emerald-400 font-mono text-xs overflow-x-auto whitespace-pre-wrap border border-slate-800">
                {actionResult.output}
              </pre>
            )}
          </div>
        )}

        {/* TAB 1: SOC MONITORING, SCANNER, VIRTUAL PATCH, BLACKLIST & ALERTS */}
        {activeTab === 'soc' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Scanner Thực tế */}
              <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Engine Quét Bề Mặt Tấn Công Thực Tế (HTTP Probe + DNS Subdomain)
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Kiểm tra HTTP thật trên mục tiêu (không giả lập khi lỗi mạng), chấm điểm CVSS v3.1 và mở Ticket tự động
                  </p>
                </div>

                <form onSubmit={handleRunScanner} className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <div className="sm:col-span-2">
                    <label className="block text-xs text-slate-400 mb-1">URL mục tiêu</label>
                    <input
                      type="text"
                      value={scanForm.target_url}
                      onChange={(e) => setScanForm({ ...scanForm, target_url: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-300"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Chế độ quét</label>
                    <select
                      value={scanForm.scan_type}
                      onChange={(e) => setScanForm({ ...scanForm, scan_type: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                    >
                      <option value="all">Toàn diện (.env + .git + IDOR + Subdomain)</option>
                      <option value="sensitive_files">Chỉ quét lộ tệp (.env, .git)</option>
                      <option value="idor">Kiểm thử phân quyền BOLA / IDOR</option>
                      <option value="subdomain">Do thám tên miền phụ (DNS)</option>
                    </select>
                  </div>
                  <div className="flex items-end">
                    <button
                      type="submit"
                      disabled={scanning || !canModifySecurity}
                      className="w-full px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-xs font-semibold text-white transition whitespace-nowrap"
                    >
                      {scanning ? 'Đang quét...' : '🔍 Quét Ngay'}
                    </button>
                  </div>
                </form>

                {scanResult && (
                  <div className="space-y-2 pt-2 border-t border-slate-800">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-300 font-semibold">
                        Phiên #{scanResult.scan_id} • CVSS tối đa: {scanResult.cvss_score}
                      </span>
                      <span className="font-mono text-[11px] text-amber-300">{scanResult.cvss_vector}</span>
                    </div>
                    <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                      {scanResult.findings?.map((f, idx) => (
                        <div
                          key={idx}
                          className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2"
                        >
                          <div>
                            <span className="font-semibold text-white">{f.category}</span>
                            <p className="text-slate-400 text-[11px] mt-0.5">{f.detail}</p>
                          </div>
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] font-semibold whitespace-nowrap ${
                              f.status.includes('PATCHED') || f.status.includes('SAFE')
                                ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                                : f.status.includes('UNREACHABLE')
                                ? 'bg-slate-800 text-slate-300 border border-slate-600'
                                : 'bg-rose-950 text-rose-300 border border-rose-700'
                            }`}
                          >
                            {f.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {scanHistory.length > 0 && (
                  <div className="pt-2 border-t border-slate-800 text-xs space-y-1">
                    <div className="text-slate-400 font-medium">Lịch sử quét gần đây:</div>
                    {scanHistory.slice(0, 3).map((item) => (
                      <div key={item.id} className="flex items-center justify-between text-[11px] text-slate-300 bg-slate-950 px-2.5 py-1.5 rounded border border-slate-800">
                        <span className="truncate mr-2 font-mono">{item.target_url} ({item.scan_type})</span>
                        <span className="whitespace-nowrap text-amber-300">CVSS {item.cvss_score} • {item.scanned_by || 'SOC'}</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* Virtual Patch & Tickets */}
              <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
                <div>
                  <h2 className="text-base font-semibold text-white">
                    Điều phối Vá Ảo (Virtual Patch) &amp; Phiếu Khắc Phục (Tickets)
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Bật Vá ảo tại đây sẽ lập tức chặn 403 các lỗ hổng cấu hình &amp; BOLA/IDOR bên Trang Web Client
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {[
                    { target: '/.env', label: 'Vá ảo khóa /.env' },
                    { target: '/.git/config', label: 'Vá ảo khóa /.git/config' },
                    { target: '/api/v1/client/orders/999', label: 'Vá ảo chặn IDOR (#999)' },
                  ].map((vp) => {
                    const isActive = activePatchSet.has(vp.target);
                    return (
                      <button
                        key={vp.target}
                        type="button"
                        disabled={!canModifySecurity}
                        onClick={() => handleTogglePatch(vp.target, vp.label)}
                        className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition disabled:opacity-50 ${
                          isActive
                            ? 'bg-emerald-950/80 border-emerald-600 text-emerald-300'
                            : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-slate-500'
                        }`}
                      >
                        {isActive ? `🛡️ Đang bật: ${vp.label}` : `○ Bật ${vp.label}`}
                      </button>
                    );
                  })}
                </div>

                <div className="space-y-2 max-h-56 overflow-y-auto pt-1">
                  {tickets.length === 0 ? (
                    <p className="text-xs text-slate-500 italic">Chưa có phiếu yêu cầu khắc phục nào.</p>
                  ) : (
                    tickets.slice(0, 8).map((t) => (
                      <div
                        key={t.id}
                        className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs flex items-center justify-between gap-3"
                      >
                        <div>
                          <span className="font-mono font-bold text-purple-400 mr-2">{t.ticket_id}</span>
                          <span className="text-slate-200">{t.description}</span>
                        </div>
                        <button
                          type="button"
                          disabled={!canModifySecurity}
                          onClick={() => handleToggleTicket(t.id)}
                          className={`px-2.5 py-1 rounded text-[11px] font-semibold whitespace-nowrap border transition disabled:opacity-40 ${
                            t.status === 'resolved'
                              ? 'bg-emerald-950 text-emerald-300 border-emerald-700'
                              : 'bg-amber-950 text-amber-300 border-amber-700 hover:bg-emerald-900'
                          }`}
                        >
                          {t.status === 'resolved' ? '✓ Đã xử lý' : 'Đánh dấu Xong'}
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </div>

            {/* Form Mô phỏng Cảnh báo */}
            <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 shadow-lg">
              <h2 className="text-base font-semibold text-white mb-4">
                Ghi nhận Cảnh báo An ninh &amp; Kiểm thử Cô lập Tự động
              </h2>
              <form
                onSubmit={handleSimulateAlert}
                className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end"
              >
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Loại cảnh báo</label>
                  <input
                    type="text"
                    value={alertForm.alert_type}
                    onChange={(e) => setAlertForm({ ...alertForm, alert_type: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Mức độ</label>
                  <select
                    value={alertForm.severity}
                    onChange={(e) => setAlertForm({ ...alertForm, severity: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                  >
                    <option value="critical">Critical (CVSS 9.8)</option>
                    <option value="high">High (CVSS 8.1)</option>
                    <option value="medium">Medium (CVSS 5.3)</option>
                    <option value="low">Low (CVSS 3.1)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">IP Nguồn</label>
                  <input
                    type="text"
                    value={alertForm.source_ip}
                    onChange={(e) => setAlertForm({ ...alertForm, source_ip: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-amber-400"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">IP Đích</label>
                  <input
                    type="text"
                    value={alertForm.destination_ip}
                    onChange={(e) => setAlertForm({ ...alertForm, destination_ip: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-400"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Mô tả sự cố</label>
                  <input
                    type="text"
                    value={alertForm.description}
                    onChange={(e) => setAlertForm({ ...alertForm, description: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                    required
                  />
                </div>
                <button
                  type="submit"
                  disabled={submittingAlert || !canModifySecurity}
                  className="w-full px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-xs font-semibold text-white transition"
                >
                  {submittingAlert ? 'Đang xử lý...' : 'Kích hoạt & Cô lập'}
                </button>
              </form>
            </section>

            {/* Bảng Blacklist */}
            <section className="bg-slate-900/90 border border-rose-900/60 rounded-xl overflow-hidden shadow-lg">
              <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Danh sách IP Đang Bị Cô Lập Trên Tường Lửa</h2>
                <span className="text-xs px-2.5 py-1 rounded-full bg-rose-950 text-rose-300 border border-rose-800">
                  Đang chặn: {blacklist.length} IP
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                      <th className="py-3 px-4">ID</th>
                      <th className="py-3 px-4">Địa chỉ IP</th>
                      <th className="py-3 px-4">Lý do Cô lập</th>
                      <th className="py-3 px-4">Thời điểm</th>
                      <th className="py-3 px-4 text-right">Khắc phục</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {blacklist.length === 0 ? (
                      <tr>
                        <td colSpan="5" className="py-6 text-center text-slate-500 text-xs">
                          Hiện không có IP nào trong danh sách cô lập tường lửa.
                        </td>
                      </tr>
                    ) : (
                      blacklist.map((item) => (
                        <tr key={item.id} className="hover:bg-slate-800/50">
                          <td className="py-3 px-4 font-mono text-slate-400">#{item.id}</td>
                          <td className="py-3 px-4 font-mono font-semibold text-rose-400">{item.ip_address}</td>
                          <td className="py-3 px-4 text-slate-300 text-xs">{item.reason}</td>
                          <td className="py-3 px-4 text-slate-400 text-xs whitespace-nowrap">
                            {item.added_at ? new Date(item.added_at).toLocaleString('vi-VN') : 'N/A'}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <button
                              onClick={() => handleUnisolateTarget(item.ip_address)}
                              disabled={processingTarget === item.ip_address || !canModifySecurity}
                              className="px-3 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600 disabled:opacity-50 text-emerald-300 hover:text-white border border-emerald-700/70 text-xs font-medium"
                            >
                              {processingTarget === item.ip_address ? 'Đang gỡ...' : 'Gỡ cô lập (Un-isolate)'}
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Bảng Cảnh báo Bảo mật */}
            <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
              <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Cảnh báo An ninh Gần đây</h2>
                <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
                  Tổng: {alerts.length}
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                      <th className="py-3 px-4">ID</th>
                      <th className="py-3 px-4">Loại cảnh báo</th>
                      <th className="py-3 px-4">Mức độ</th>
                      <th className="py-3 px-4">CVSS v3.1</th>
                      <th className="py-3 px-4">IP Nguồn</th>
                      <th className="py-3 px-4">Mô tả chi tiết</th>
                      <th className="py-3 px-4">Trạng thái</th>
                      <th className="py-3 px-4 text-right">Phản ứng</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 text-xs">
                    {alerts.map((alert) => {
                      const isIpBlocked = alert.source_ip && blacklistedIpSet.has(alert.source_ip);
                      return (
                        <tr key={alert.id} className="hover:bg-slate-800/50">
                          <td className="py-3 px-4 font-mono text-slate-400">#{alert.id}</td>
                          <td className="py-3 px-4 font-medium text-white">{alert.alert_type}</td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            <span className={`px-2 py-0.5 rounded-full font-medium uppercase ${getSeverityBadgeClass(alert.severity)}`}>
                              {alert.severity}
                            </span>
                          </td>
                          <td className="py-3 px-4 font-mono text-amber-300" title={alert.cvss_vector || 'CVSS:3.1'}>
                            {alert.cvss_score || '7.5'}
                          </td>
                          <td className="py-3 px-4 font-mono text-amber-400">{alert.source_ip || 'N/A'}</td>
                          <td className="py-3 px-4 text-slate-300 max-w-md">{alert.description}</td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            {isIpBlocked ? (
                              <span className="px-2 py-0.5 rounded-full bg-rose-950 text-rose-300 border border-rose-700 font-semibold">
                                ISOLATED
                              </span>
                            ) : alert.is_resolved ? (
                              <span className="px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-700 font-semibold">
                                RESOLVED
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded-full bg-amber-950 text-amber-300 border border-amber-700 font-medium">
                                OPEN
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            {alert.source_ip &&
                              (isIpBlocked ? (
                                <button
                                  onClick={() => handleUnisolateTarget(alert.source_ip)}
                                  disabled={processingTarget === alert.source_ip || !canModifySecurity}
                                  className="px-2.5 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600 disabled:opacity-40 text-emerald-300 hover:text-white border border-emerald-700/60"
                                >
                                  Gỡ cô lập
                                </button>
                              ) : (
                                <button
                                  onClick={() => handleIsolateTarget(alert.source_ip)}
                                  disabled={!canModifySecurity}
                                  className="px-2.5 py-1 rounded bg-rose-600/20 hover:bg-rose-600 disabled:opacity-40 text-rose-300 hover:text-white border border-rose-700/60"
                                >
                                  Chặn IP
                                </button>
                              ))}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Nhật ký Thực thi Tường lửa */}
            <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 shadow-lg">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-base font-semibold text-white">Nhật ký Thực thi Tường lửa</h2>
                <span className="text-xs text-slate-400">{isolationLogs.length} dòng mới nhất</span>
              </div>
              <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-emerald-400 font-mono text-xs overflow-x-auto max-h-56 whitespace-pre-wrap">
                {isolationLogs.length > 0 ? isolationLogs.join('\n') : 'Chưa có nhật ký thực thi tường lửa nào.'}
              </pre>
            </section>
          </div>
        )}

        {/* TAB 2: QUẢN TRỊ SẢN PHẨM & NHẬP/XUẤT CSV (ADMIN) */}
        {activeTab === 'products' && (
          <ProductsAdminPanel
            products={adminProducts}
            isAdmin={isAdmin}
            onNotify={notifyBanner}
            onReload={() => loadDashboardData(true)}
          />
        )}

        {/* TAB 3: TÀI SẢN & HẠ TẦNG (CMDB) */}
        {activeTab === 'assets' && (
          <AssetsCmdbPanel
            hosts={hosts}
            ipAllocations={ipAllocations}
            configFiles={configFiles}
            blacklistedIpSet={blacklistedIpSet}
            canModify={canModifySecurity}
            onIsolate={handleIsolateTarget}
            onUnisolate={handleUnisolateTarget}
            onNotify={notifyBanner}
            onReload={() => loadDashboardData(true)}
          />
        )}

        {/* TAB 3: SAO LƯU & KHÔI PHỤC THẢM HỌA (DR) */}
        {activeTab === 'dr' && (
          <DisasterRecoveryPanel
            hosts={hosts}
            snapshots={snapshots}
            restores={restores}
            canCreateBackup={canModifySecurity}
            isAdmin={isAdmin}
            onNotify={notifyBanner}
            onReload={() => loadDashboardData(true)}
          />
        )}

        {/* TAB 4: QUẢN TRỊ ĐA NGƯỜI DÙNG & NHẬT KÝ KIỂM TOÁN */}
        {activeTab === 'users' && (
          <UsersAuditPanel
            currentUser={currentUser}
            users={users}
            auditLogs={auditLogs}
            onNotify={notifyBanner}
            onReload={() => loadDashboardData(true)}
          />
        )}
      </div>

      {/* Trợ lý Phân tích & Tóm tắt Log SOC (chỉ hiển thị cho nhân sự SOC đã xác thực) */}
      {isSocStaff && (
        <SocCopilotWidget
          currentUser={currentUser}
          canModifySecurity={canModifySecurity}
          onIsolateTarget={handleIsolateTarget}
          onUnisolateTarget={handleUnisolateTarget}
          onToggleVirtualPatch={handleTogglePatch}
        />
      )}
    </div>
  );
};

export default Dashboard;
