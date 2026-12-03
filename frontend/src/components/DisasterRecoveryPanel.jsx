import React, { useState } from 'react';
import { createBackupSnapshot, triggerDrRollback } from '../services/api';

const formatBytes = (bytes) => {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};

const DisasterRecoveryPanel = ({
  hosts,
  snapshots,
  restores,
  canCreateBackup,
  isAdmin,
  onNotify,
  onReload,
}) => {
  const [selectedHostId, setSelectedHostId] = useState('');
  const [snapshotType, setSnapshotType] = useState('full');
  const [creating, setCreating] = useState(false);
  const [rollingBackId, setRollingBackId] = useState(null);

  const handleCreateSnapshot = async (e) => {
    e.preventDefault();
    const hid = Number(selectedHostId || hosts[0]?.id);
    if (!hid) return;
    setCreating(true);
    try {
      const res = await createBackupSnapshot(hid, snapshotType);
      onNotify(
        'success',
        `Đã tạo bản sao lưu MySQL thật: ${res.snapshot_name} (${formatBytes(res.size_bytes)})`,
        `Engine: ${res.engine}\nĐường dẫn: ${res.location}\nSHA-256: ${res.checksum}`
      );
      await onReload();
    } catch (err) {
      onNotify('error', 'Tạo bản sao lưu thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setCreating(false);
    }
  };

  const handleRollback = async (snap) => {
    if (!window.confirm(`Xác nhận khôi phục CSDL MySQL từ bản sao lưu "${snap.snapshot_name}"?`)) return;
    setRollingBackId(snap.id);
    try {
      const res = await triggerDrRollback(snap.id);
      onNotify('success', `✅ ${res.message}`, res.output || '');
      await onReload();
    } catch (err) {
      onNotify('error', 'Khôi phục dữ liệu (Rollback) thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setRollingBackId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Tạo bản sao lưu thật */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-white">
            Sao lưu Nóng Cơ sở Dữ liệu MySQL 8.0 (`backup_snapshots`)
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Thực thi `mysqldump` tạo tệp `.sql` thực tế trong `automation/backups/`, tính mã băm SHA-256 toàn vẹn và ghi nhận `audit_logs`.
          </p>
        </div>

        <form onSubmit={handleCreateSnapshot} className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Máy chủ mục tiêu</label>
            <select
              value={selectedHostId || hosts[0]?.id || ''}
              onChange={(e) => setSelectedHostId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
            >
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>#{h.id} {h.hostname} ({h.ip_address || 'N/A'})</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Loại sao lưu</label>
            <select
              value={snapshotType}
              onChange={(e) => setSnapshotType(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
            >
              <option value="full">Full Backup (Toàn phần)</option>
              <option value="incremental">Incremental Backup (Gia tăng)</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={!canCreateBackup || creating || hosts.length === 0}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold transition"
          >
            {creating ? 'Đang sao lưu MySQL...' : '💾 Tạo Bản Sao Lưu (Snapshot) Ngay'}
          </button>
        </form>
      </section>

      {/* Danh sách bản sao lưu */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Danh sách Bản Sao Lưu Hiện Có</h3>
          <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
            Tổng: {snapshots.length} snapshot
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Tên Snapshot</th>
                <th className="py-3 px-4">Loại</th>
                <th className="py-3 px-4">Dung lượng</th>
                <th className="py-3 px-4">Vị trí lưu trữ</th>
                <th className="py-3 px-4">Thời điểm tạo</th>
                <th className="py-3 px-4 text-right">Khôi phục (Admin)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {snapshots.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-6 text-center text-slate-500">Chưa có bản sao lưu nào.</td>
                </tr>
              ) : (
                snapshots.map((snap) => (
                  <tr key={snap.id} className="hover:bg-slate-800/50">
                    <td className="py-3 px-4 font-mono text-slate-400">#{snap.id}</td>
                    <td className="py-3 px-4 font-mono text-cyan-300 text-xs">{snap.snapshot_name}</td>
                    <td className="py-3 px-4 uppercase text-xs text-slate-300">{snap.snapshot_type}</td>
                    <td className="py-3 px-4 font-mono text-xs text-emerald-300">{formatBytes(snap.size_bytes)}</td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-400 max-w-xs truncate" title={snap.location}>
                      {snap.location}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-400 whitespace-nowrap">
                      {snap.created_at ? new Date(snap.created_at).toLocaleString('vi-VN') : 'N/A'}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        disabled={!isAdmin || rollingBackId === snap.id}
                        onClick={() => handleRollback(snap)}
                        title={isAdmin ? 'Khôi phục dữ liệu từ bản sao lưu này' : 'Chỉ Admin được phép thực thi Rollback'}
                        className="px-3 py-1 rounded bg-amber-600/20 hover:bg-amber-600 disabled:opacity-40 text-amber-300 hover:text-white border border-amber-700/70 text-xs font-semibold transition"
                      >
                        {rollingBackId === snap.id ? 'Đang Rollback...' : '⏪ 1-Click Rollback'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Lịch sử các phiên khôi phục */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-base font-semibold text-white">Lịch sử Phiên Khôi phục Thảm họa (`restore_operations`)</h3>
          <span className="text-xs text-slate-400">{restores.length} phiên</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Snapshot ID</th>
                <th className="py-3 px-4">Host ID</th>
                <th className="py-3 px-4">Trạng thái</th>
                <th className="py-3 px-4">Bắt đầu</th>
                <th className="py-3 px-4">Kết thúc</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {restores.length === 0 ? (
                <tr>
                  <td colSpan="6" className="py-6 text-center text-slate-500">
                    Chưa có phiên khôi phục nào. Nhấn &quot;1-Click Rollback&quot; trên một bản sao lưu để kiểm chứng.
                  </td>
                </tr>
              ) : (
                restores.map((op) => (
                  <tr key={op.id} className="hover:bg-slate-800/50 text-xs">
                    <td className="py-3 px-4 font-mono text-slate-400">#{op.id}</td>
                    <td className="py-3 px-4 font-mono text-cyan-300">#{op.backup_snapshot_id}</td>
                    <td className="py-3 px-4 font-mono text-slate-300">Host #{op.host_id}</td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded-full font-semibold uppercase ${
                          op.status === 'success'
                            ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                            : op.status === 'failed'
                            ? 'bg-rose-950 text-rose-300 border border-rose-700'
                            : 'bg-amber-950 text-amber-300 border border-amber-700'
                        }`}
                      >
                        {op.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {op.start_time ? new Date(op.start_time).toLocaleString('vi-VN') : 'N/A'}
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {op.end_time ? new Date(op.end_time).toLocaleString('vi-VN') : 'Đang chạy'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

export default DisasterRecoveryPanel;
