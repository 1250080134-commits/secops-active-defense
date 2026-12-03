import React, { useMemo, useState } from 'react';
import { adminCreateUser, adminUpdateUser } from '../services/api';

const ROLE_META = {
  admin: {
    label: 'Quản trị SOC',
    short: 'Admin',
    badge: 'bg-rose-950/80 text-rose-300 border-rose-700/80',
    avatar: 'bg-rose-600/25 text-rose-300 border-rose-600/50',
  },
  analyst: {
    label: 'Kỹ sư DevSecOps',
    short: 'DevSecOps',
    badge: 'bg-indigo-950/80 text-indigo-300 border-indigo-700/80',
    avatar: 'bg-indigo-600/25 text-indigo-300 border-indigo-600/50',
  },
  viewer: {
    label: 'Kiểm toán viên',
    short: 'Viewer',
    badge: 'bg-cyan-950/80 text-cyan-300 border-cyan-700/80',
    avatar: 'bg-cyan-600/25 text-cyan-300 border-cyan-600/50',
  },
  customer: {
    label: 'Khách hàng',
    short: 'Khách hàng',
    badge: 'bg-emerald-950/80 text-emerald-300 border-emerald-700/80',
    avatar: 'bg-emerald-600/25 text-emerald-300 border-emerald-600/50',
  },
};

const TARGET_LABELS = {
  users: 'Tài khoản người dùng',
  hosts: 'Tài sản máy chủ',
  service_ports: 'Cổng dịch vụ',
  api_endpoints: 'API Endpoint',
  ip_allocations: 'Cấp phát IP',
  config_files: 'Tệp cấu hình',
  security_alerts: 'Cảnh báo an ninh',
  firewall_blacklist: 'Tường lửa chặn IP',
  virtual_patch_rules: 'Quy tắc Vá ảo',
  remediation_tickets: 'Phiếu khắc phục',
  scan_results: 'Quét bề mặt tấn công',
  backup_snapshots: 'Bản sao lưu dữ liệu',
  restore_operations: 'Khôi phục dữ liệu',
  orders: 'Đơn hàng khách hàng',
  system_init: 'Khởi tạo hệ thống',
};

const ACTION_META = {
  create: { label: 'Tạo mới', cls: 'bg-emerald-950 text-emerald-300 border-emerald-700/70' },
  update: { label: 'Cập nhật', cls: 'bg-amber-950 text-amber-300 border-amber-700/70' },
  delete: { label: 'Xóa / Gỡ', cls: 'bg-rose-950 text-rose-300 border-rose-700/70' },
};

const getInitials = (name, username) => {
  const raw = (name || username || '?').trim();
  const parts = raw.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return raw.slice(0, 2).toUpperCase();
};

const formatChangesPreview = (changesText) => {
  if (!changesText) return '—';
  try {
    const obj = JSON.parse(changesText);
    if (obj && typeof obj === 'object') {
      return Object.entries(obj)
        .map(([k, v]) => `${k}: ${v}`)
        .join(' • ');
    }
  } catch {
    // Giữ nguyên chuỗi nếu không phải JSON
  }
  return changesText;
};

const UsersAuditPanel = ({
  currentUser,
  users,
  auditLogs,
  onNotify,
  onReload,
}) => {
  const isAdmin = currentUser?.role === 'admin';
  const [searchTerm, setSearchTerm] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newUserForm, setNewUserForm] = useState({
    username: '',
    email: '',
    full_name: '',
    role: 'customer',
    password: '',
  });

  const stats = useMemo(() => {
    const total = users.length;
    const socTeam = users.filter((u) => u.role === 'admin' || u.role === 'analyst').length;
    const viewers = users.filter((u) => u.role === 'viewer').length;
    const customers = users.filter((u) => u.role === 'customer').length;
    const active = users.filter((u) => u.is_active).length;
    const locked = total - active;
    return { total, socTeam, viewers, customers, active, locked };
  }, [users]);

  const filteredUsers = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return users.filter((u) => {
      if (roleFilter !== 'all' && u.role !== roleFilter) return false;
      if (!q) return true;
      return (
        (u.username || '').toLowerCase().includes(q) ||
        (u.full_name || '').toLowerCase().includes(q) ||
        (u.email || '').toLowerCase().includes(q)
      );
    });
  }, [users, searchTerm, roleFilter]);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    try {
      const created = await adminCreateUser(newUserForm);
      setNewUserForm({ username: '', email: '', full_name: '', role: 'customer', password: '' });
      setShowCreateForm(false);
      onNotify('success', `Đã tạo tài khoản ${created.username} (${ROLE_META[created.role]?.label || created.role}).`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể tạo người dùng', err?.response?.data?.detail || err.message);
    }
  };

  const handleRoleChange = async (user, nextRole) => {
    try {
      await adminUpdateUser(user.id, { role: nextRole });
      onNotify('success', `Đã đổi vai trò của ${user.username} thành ${ROLE_META[nextRole]?.label || nextRole}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể đổi vai trò', err?.response?.data?.detail || err.message);
    }
  };

  const handleToggleActive = async (user) => {
    try {
      await adminUpdateUser(user.id, { is_active: !user.is_active });
      onNotify('success', `Đã ${!user.is_active ? 'mở khóa' : 'khóa'} tài khoản ${user.username}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thay đổi trạng thái tài khoản', err?.response?.data?.detail || err.message);
    }
  };

  return (
    <div className="space-y-6">
      {isAdmin ? (
        <>
          {/* Thẻ thống kê tổng quan tài khoản */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-400">Tổng tài khoản</p>
                <p className="text-2xl font-bold text-white mt-1">{stats.total}</p>
                <p className="text-[11px] text-emerald-400 mt-0.5">
                  {stats.active} hoạt động • {stats.locked} đã khóa
                </p>
              </div>
              <div className="w-10 h-10 rounded-xl bg-slate-800 text-slate-200 flex items-center justify-center text-lg">
                👥
              </div>
            </div>

            <div className="bg-slate-900/90 border border-indigo-900/60 rounded-xl p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-400">Đội vận hành SOC</p>
                <p className="text-2xl font-bold text-indigo-400 mt-1">{stats.socTeam}</p>
                <p className="text-[11px] text-slate-400 mt-0.5">Admin &amp; DevSecOps</p>
              </div>
              <div className="w-10 h-10 rounded-xl bg-indigo-950 text-indigo-300 flex items-center justify-center text-lg">
                🛡️
              </div>
            </div>

            <div className="bg-slate-900/90 border border-emerald-900/60 rounded-xl p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-400">Khách hàng Portal</p>
                <p className="text-2xl font-bold text-emerald-400 mt-1">{stats.customers}</p>
                <p className="text-[11px] text-slate-400 mt-0.5">Doanh nghiệp &amp; Cá nhân</p>
              </div>
              <div className="w-10 h-10 rounded-xl bg-emerald-950 text-emerald-300 flex items-center justify-center text-lg">
                🏢
              </div>
            </div>

            <div className="bg-slate-900/90 border border-cyan-900/60 rounded-xl p-4 flex items-center justify-between">
              <div>
                <p className="text-[11px] uppercase tracking-wide text-slate-400">Kiểm toán viên</p>
                <p className="text-2xl font-bold text-cyan-400 mt-1">{stats.viewers}</p>
                <p className="text-[11px] text-slate-400 mt-0.5">Chỉ xem &amp; Xuất báo cáo</p>
              </div>
              <div className="w-10 h-10 rounded-xl bg-cyan-950 text-cyan-300 flex items-center justify-center text-lg">
                📋
              </div>
            </div>
          </div>

          {/* Bảng Quản lý Tài khoản trực quan + Tìm kiếm & Bộ lọc theo vai trò */}
          <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
            <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white">Danh sách Tài khoản &amp; Phân quyền Hệ thống</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Quản lý tập trung tài khoản quản trị SOC, kiểm toán viên và khách hàng doanh nghiệp
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowCreateForm((prev) => !prev)}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition self-start lg:self-auto"
              >
                {showCreateForm ? '✕ Đóng biểu mẫu' : '+ Thêm tài khoản mới'}
              </button>
            </div>

            {/* Biểu mẫu thêm tài khoản gọn gàng khi cần */}
            {showCreateForm && (
              <div className="p-5 bg-slate-950/70 border-b border-slate-800">
                <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end text-xs">
                  <div>
                    <label className="block text-slate-400 mb-1">Tên đăng nhập *</label>
                    <input
                      type="text"
                      required
                      placeholder="VD: khachhang_moi"
                      value={newUserForm.username}
                      onChange={(e) => setNewUserForm({ ...newUserForm, username: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Email *</label>
                    <input
                      type="email"
                      required
                      placeholder="email@company.vn"
                      value={newUserForm.email}
                      onChange={(e) => setNewUserForm({ ...newUserForm, email: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Họ và tên</label>
                    <input
                      type="text"
                      placeholder="Họ tên đầy đủ"
                      value={newUserForm.full_name}
                      onChange={(e) => setNewUserForm({ ...newUserForm, full_name: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Vai trò</label>
                    <select
                      value={newUserForm.role}
                      onChange={(e) => setNewUserForm({ ...newUserForm, role: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                    >
                      <option value="customer">Khách hàng (Customer)</option>
                      <option value="analyst">Kỹ sư DevSecOps (Analyst)</option>
                      <option value="viewer">Kiểm toán viên (Viewer)</option>
                      <option value="admin">Quản trị SOC (Admin)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Mật khẩu *</label>
                    <input
                      type="password"
                      required
                      minLength={6}
                      placeholder="Tối thiểu 6 ký tự"
                      value={newUserForm.password}
                      onChange={(e) => setNewUserForm({ ...newUserForm, password: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                    />
                  </div>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold transition"
                  >
                    Lưu tài khoản
                  </button>
                </form>
              </div>
            )}

            {/* Thanh lọc nhanh theo vai trò + ô tìm kiếm */}
            <div className="px-5 py-3 bg-slate-950/40 border-b border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-3 text-xs">
              <div className="flex flex-wrap gap-1.5">
                {[
                  { id: 'all', label: `Tất cả (${stats.total})` },
                  { id: 'admin', label: 'Quản trị SOC' },
                  { id: 'analyst', label: 'DevSecOps' },
                  { id: 'viewer', label: 'Kiểm toán viên' },
                  { id: 'customer', label: `Khách hàng (${stats.customers})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setRoleFilter(tab.id)}
                    className={`px-3 py-1.5 rounded-lg border font-medium transition ${
                      roleFilter === tab.id
                        ? 'bg-indigo-600 text-white border-indigo-500'
                        : 'bg-slate-900 text-slate-300 border-slate-800 hover:bg-slate-800'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="🔍 Tìm theo tên, username hoặc email..."
                className="w-full md:w-72 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="bg-slate-950/70 text-slate-400 uppercase text-[11px] tracking-wider border-b border-slate-800">
                    <th className="py-3 px-5">Người dùng</th>
                    <th className="py-3 px-4">Tên đăng nhập</th>
                    <th className="py-3 px-4">Vai trò hiện tại</th>
                    <th className="py-3 px-4">Trạng thái</th>
                    <th className="py-3 px-4">Ngày tạo</th>
                    <th className="py-3 px-5 text-right">Điều chỉnh quyền</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {filteredUsers.length === 0 ? (
                    <tr>
                      <td colSpan="6" className="py-8 text-center text-slate-500">
                        Không tìm thấy tài khoản nào khớp với bộ lọc hiện tại.
                      </td>
                    </tr>
                  ) : (
                    filteredUsers.map((u) => {
                      const meta = ROLE_META[u.role] || ROLE_META.viewer;
                      const isSelf = u.id === currentUser.id;
                      return (
                        <tr key={u.id} className="hover:bg-slate-800/40 transition-colors">
                          <td className="py-3.5 px-5">
                            <div className="flex items-center gap-3">
                              <div
                                className={`w-9 h-9 rounded-full border flex items-center justify-center font-bold text-xs shrink-0 ${meta.avatar}`}
                              >
                                {getInitials(u.full_name, u.username)}
                              </div>
                              <div className="min-w-0">
                                <div className="font-semibold text-white truncate flex items-center gap-1.5">
                                  <span>{u.full_name || u.username}</span>
                                  {isSelf && (
                                    <span className="px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-700/70 text-[10px]">
                                      Bạn
                                    </span>
                                  )}
                                </div>
                                <div className="text-slate-400 text-[11px] truncate">{u.email}</div>
                              </div>
                            </div>
                          </td>
                          <td className="py-3.5 px-4 font-mono text-slate-200">
                            <span className="text-slate-500 mr-1">#{u.id}</span>
                            {u.username}
                          </td>
                          <td className="py-3.5 px-4 whitespace-nowrap">
                            <span className={`px-2.5 py-1 rounded-full border text-[11px] font-semibold ${meta.badge}`}>
                              {meta.label}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full font-semibold text-[11px] ${
                                u.is_active
                                  ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-700/70'
                                  : 'bg-rose-950/80 text-rose-300 border border-rose-700/70'
                              }`}
                            >
                              <span className={`w-1.5 h-1.5 rounded-full ${u.is_active ? 'bg-emerald-400' : 'bg-rose-400'}`} />
                              {u.is_active ? 'Đang hoạt động' : 'Đã khóa'}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 text-slate-400 whitespace-nowrap">
                            {u.created_at ? new Date(u.created_at).toLocaleDateString('vi-VN') : '—'}
                          </td>
                          <td className="py-3.5 px-5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-2">
                              <select
                                value={u.role}
                                disabled={isSelf}
                                onChange={(e) => handleRoleChange(u, e.target.value)}
                                className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-cyan-300 disabled:opacity-40"
                              >
                                <option value="admin">Quản trị SOC</option>
                                <option value="analyst">DevSecOps</option>
                                <option value="viewer">Kiểm toán viên</option>
                                <option value="customer">Khách hàng</option>
                              </select>
                              {!isSelf && (
                                <button
                                  type="button"
                                  onClick={() => handleToggleActive(u)}
                                  className={`px-2.5 py-1.5 rounded-lg border font-medium transition ${
                                    u.is_active
                                      ? 'bg-slate-800 hover:bg-rose-700 text-slate-200 hover:text-white border-slate-700'
                                      : 'bg-emerald-950 hover:bg-emerald-600 text-emerald-300 hover:text-white border-emerald-700'
                                  }`}
                                >
                                  {u.is_active ? 'Khóa tài khoản' : 'Mở khóa'}
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : (
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-400">
          Bạn đang đăng nhập với vai trò <strong className="text-white">{ROLE_META[currentUser?.role]?.label || currentUser?.role}</strong>. Khu vực quản lý danh sách tài khoản và phân quyền chỉ dành cho Quản trị viên SOC.
        </div>
      )}

      {/* Bảng Nhật ký Kiểm toán Hành vi Người dùng */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-white">Nhật ký Kiểm toán Hành vi Người dùng</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Truy vết tự động toàn bộ thao tác thay đổi tài sản, phản ứng sự cố, sao lưu và đơn hàng
            </p>
          </div>
          <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
            {auditLogs.length} hoạt động gần nhất
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase text-[11px] tracking-wider border-b border-slate-800">
                <th className="py-3 px-4">Thời gian</th>
                <th className="py-3 px-4">Người thực hiện</th>
                <th className="py-3 px-4">Hành động</th>
                <th className="py-3 px-4">Phân hệ tác động</th>
                <th className="py-3 px-4">Chi tiết thay đổi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {auditLogs.map((log) => {
                const act = ACTION_META[log.action] || { label: log.action, cls: 'bg-slate-800 text-slate-300 border-slate-700' };
                const targetName = TARGET_LABELS[log.table_name] || log.table_name;
                return (
                  <tr key={log.id} className="hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                      {log.timestamp ? new Date(log.timestamp).toLocaleString('vi-VN') : '—'}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className="font-mono font-semibold text-cyan-300">{log.username}</span>
                      <span className="text-slate-500 ml-1">({ROLE_META[log.user_role]?.short || log.user_role})</span>
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded-full border text-[11px] font-semibold ${act.cls}`}>
                        {act.label}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                      {targetName} <span className="text-slate-500 font-mono">#{log.record_id}</span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-300 max-w-md truncate" title={log.changes}>
                      {formatChangesPreview(log.changes)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

export default UsersAuditPanel;
