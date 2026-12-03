import React, { useState } from 'react';
import { adminCreateUser, adminUpdateUser } from '../services/api';

const UsersAuditPanel = ({
  currentUser,
  users,
  auditLogs,
  onNotify,
  onReload,
}) => {
  const isAdmin = currentUser?.role === 'admin';
  const [newUserForm, setNewUserForm] = useState({
    username: '',
    email: '',
    full_name: '',
    role: 'analyst',
    password: '',
  });

  const handleCreateUser = async (e) => {
    e.preventDefault();
    try {
      const created = await adminCreateUser(newUserForm);
      setNewUserForm({ username: '', email: '', full_name: '', role: 'analyst', password: '' });
      onNotify('success', `Đã tạo tài khoản đa người dùng: ${created.username} (vai trò: ${created.role}).`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể tạo người dùng', err?.response?.data?.detail || err.message);
    }
  };

  const handleRoleChange = async (user, nextRole) => {
    try {
      await adminUpdateUser(user.id, { role: nextRole });
      onNotify('success', `Đã cập nhật vai trò của ${user.username} -> ${nextRole}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể đổi vai trò', err?.response?.data?.detail || err.message);
    }
  };

  const handleToggleActive = async (user) => {
    try {
      await adminUpdateUser(user.id, { is_active: !user.is_active });
      onNotify('success', `Đã ${!user.is_active ? 'kích hoạt' : 'vô hiệu hóa'} tài khoản ${user.username}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thay đổi trạng thái tài khoản', err?.response?.data?.detail || err.message);
    }
  };

  return (
    <div className="space-y-6">
      {isAdmin ? (
        <>
          <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-white">
                Quản trị Đa Người Dùng &amp; Phân Quyền RBAC (Chỉ dành cho Admin)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Cấp tài khoản cho Kỹ sư DevSecOps (`analyst`), Kiểm toán viên (`viewer`), Khách hàng (`customer`) hoặc Quản trị viên (`admin`).
              </p>
            </div>
            <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-6 gap-2.5 items-end text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Username *</label>
                <input
                  type="text"
                  required
                  value={newUserForm.username}
                  onChange={(e) => setNewUserForm({ ...newUserForm, username: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Email *</label>
                <input
                  type="email"
                  required
                  value={newUserForm.email}
                  onChange={(e) => setNewUserForm({ ...newUserForm, email: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Họ tên</label>
                <input
                  type="text"
                  value={newUserForm.full_name}
                  onChange={(e) => setNewUserForm({ ...newUserForm, full_name: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Vai trò</label>
                <select
                  value={newUserForm.role}
                  onChange={(e) => setNewUserForm({ ...newUserForm, role: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  <option value="analyst">Analyst (DevSecOps)</option>
                  <option value="viewer">Viewer (Chỉ xem)</option>
                  <option value="customer">Customer (Khách hàng)</option>
                  <option value="admin">Admin (Toàn quyền)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Mật khẩu *</label>
                <input
                  type="password"
                  required
                  minLength={6}
                  value={newUserForm.password}
                  onChange={(e) => setNewUserForm({ ...newUserForm, password: e.target.value })}
                  className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                />
              </div>
              <button
                type="submit"
                className="px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
              >
                + Tạo tài khoản
              </button>
            </form>
          </section>

          <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
            <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">Danh sách Tài khoản Hệ thống (`users`)</h3>
              <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
                Tổng: {users.length} người dùng
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                    <th className="py-3 px-4">ID</th>
                    <th className="py-3 px-4">Username</th>
                    <th className="py-3 px-4">Họ tên</th>
                    <th className="py-3 px-4">Email</th>
                    <th className="py-3 px-4">Vai trò RBAC</th>
                    <th className="py-3 px-4">Trạng thái</th>
                    <th className="py-3 px-4 text-right">Thao tác</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-800/50">
                      <td className="py-3 px-4 font-mono text-slate-400">#{u.id}</td>
                      <td className="py-3 px-4 font-mono font-semibold text-white">{u.username}</td>
                      <td className="py-3 px-4 text-slate-300">{u.full_name || 'N/A'}</td>
                      <td className="py-3 px-4 text-slate-400">{u.email}</td>
                      <td className="py-3 px-4">
                        <select
                          value={u.role}
                          disabled={u.id === currentUser.id}
                          onChange={(e) => handleRoleChange(u, e.target.value)}
                          className="px-2 py-1 rounded bg-slate-950 border border-slate-700 text-cyan-300 disabled:opacity-50"
                        >
                          <option value="admin">admin</option>
                          <option value="analyst">analyst</option>
                          <option value="viewer">viewer</option>
                          <option value="customer">customer</option>
                        </select>
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded-full font-semibold ${
                            u.is_active
                              ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                              : 'bg-rose-950 text-rose-300 border border-rose-700'
                          }`}
                        >
                          {u.is_active ? 'Đang hoạt động' : 'Đã khóa'}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right">
                        {u.id !== currentUser.id && (
                          <button
                            type="button"
                            onClick={() => handleToggleActive(u)}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                          >
                            {u.is_active ? 'Khóa tài khoản' : 'Mở khóa'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : (
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-400">
          Bạn đang đăng nhập với vai trò <strong className="text-white uppercase">{currentUser?.role}</strong>. Khu vực quản lý danh sách người dùng và phân quyền chỉ hiển thị cho vai trò <strong>Admin</strong>.
        </div>
      )}

      {/* Bảng Audit Logs từ MySQL */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-white">Nhật ký Kiểm toán Hành vi Người dùng (`audit_logs`)</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Truy vết mọi thao tác thêm/sửa/xóa tài sản, cô lập IP, bật vá ảo, sao lưu &amp; khôi phục theo từng tài khoản
            </p>
          </div>
          <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
            {auditLogs.length} bản ghi gần nhất
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase border-b border-slate-800">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Người thực hiện</th>
                <th className="py-3 px-4">Hành động</th>
                <th className="py-3 px-4">Bảng dữ liệu</th>
                <th className="py-3 px-4">Record ID</th>
                <th className="py-3 px-4">Chi tiết thay đổi</th>
                <th className="py-3 px-4">Thời gian</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {auditLogs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-800/50">
                  <td className="py-2.5 px-4 font-mono text-slate-400">#{log.id}</td>
                  <td className="py-2.5 px-4 font-mono text-cyan-300">
                    {log.username} <span className="text-slate-500">({log.user_role})</span>
                  </td>
                  <td className="py-2.5 px-4 uppercase font-semibold text-amber-300">{log.action}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-200">{log.table_name}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-400">#{log.record_id}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-300 max-w-md truncate" title={log.changes}>
                    {log.changes}
                  </td>
                  <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                    {log.timestamp ? new Date(log.timestamp).toLocaleString('vi-VN') : 'N/A'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

export default UsersAuditPanel;
