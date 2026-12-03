import React, { useState } from 'react';
import {
  createHost,
  deleteHost,
  createServicePort,
  createApiEndpoint,
  createIpAllocation,
  deleteIpAllocation,
  createConfigFile,
} from '../services/api';

const AssetsCmdbPanel = ({
  hosts,
  ipAllocations,
  configFiles,
  blacklistedIpSet,
  canModify,
  onIsolate,
  onUnisolate,
  onNotify,
  onReload,
}) => {
  const [hostForm, setHostForm] = useState({ hostname: '', ip_address: '', mac_address: '' });
  const [portForm, setPortForm] = useState({ host_id: '', port_number: '443', protocol: 'tcp', service_name: '' });
  const [epForm, setEpForm] = useState({ host_id: '', method: 'GET', path: '/api/v1/' });
  const [ipamForm, setIpamForm] = useState({ ip_address: '', mac_address: '', hostname: '', is_assigned: true });
  const [cfgForm, setCfgForm] = useState({ host_id: '', path: '/etc/app/security.conf', content: '' });

  const handleAddHost = async (e) => {
    e.preventDefault();
    try {
      const created = await createHost({
        hostname: hostForm.hostname,
        ip_address: hostForm.ip_address || null,
        mac_address: hostForm.mac_address || null,
      });
      setHostForm({ hostname: '', ip_address: '', mac_address: '' });
      onNotify('success', `Đã thêm máy chủ #${created.id} (${created.hostname}) vào MySQL & ghi Audit Log.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thêm máy chủ', err?.response?.data?.detail || err.message);
    }
  };

  const handleDeleteHost = async (host) => {
    if (!window.confirm(`Xác nhận xóa máy chủ ${host.hostname}?`)) return;
    try {
      await deleteHost(host.id);
      onNotify('success', `Đã xóa máy chủ ${host.hostname} khỏi MySQL.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể xóa máy chủ', err?.response?.data?.detail || err.message);
    }
  };

  const handleAddPort = async (e) => {
    e.preventDefault();
    try {
      const hid = Number(portForm.host_id || hosts[0]?.id);
      await createServicePort({
        host_id: hid,
        port_number: Number(portForm.port_number),
        protocol: portForm.protocol,
        service_name: portForm.service_name,
      });
      setPortForm({ ...portForm, service_name: '' });
      onNotify('success', `Đã khai báo cổng ${portForm.port_number}/${portForm.protocol} cho Host #${hid}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thêm cổng dịch vụ', err?.response?.data?.detail || err.message);
    }
  };

  const handleAddEndpoint = async (e) => {
    e.preventDefault();
    try {
      const hid = Number(epForm.host_id || hosts[0]?.id);
      await createApiEndpoint({
        host_id: hid,
        method: epForm.method,
        path: epForm.path,
      });
      setEpForm({ ...epForm, path: '/api/v1/' });
      onNotify('success', `Đã đăng ký API Endpoint ${epForm.method} ${epForm.path} vào MySQL.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thêm API Endpoint', err?.response?.data?.detail || err.message);
    }
  };

  const handleAddIpam = async (e) => {
    e.preventDefault();
    try {
      await createIpAllocation({
        ip_address: ipamForm.ip_address,
        mac_address: ipamForm.mac_address || null,
        hostname: ipamForm.hostname || null,
        is_assigned: ipamForm.is_assigned,
      });
      setIpamForm({ ip_address: '', mac_address: '', hostname: '', is_assigned: true });
      onNotify('success', 'Đã lưu bản ghi cấp phát IP vào bảng `ip_allocations`.');
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể thêm IPAM', err?.response?.data?.detail || err.message);
    }
  };

  const handleDeleteIpam = async (id) => {
    try {
      await deleteIpAllocation(id);
      onNotify('success', `Đã xóa bản ghi IPAM #${id}.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể xóa IPAM', err?.response?.data?.detail || err.message);
    }
  };

  const handleAddConfig = async (e) => {
    e.preventDefault();
    try {
      const hid = Number(cfgForm.host_id || hosts[0]?.id);
      await createConfigFile({
        host_id: hid,
        path: cfgForm.path,
        content: cfgForm.content,
      });
      setCfgForm({ ...cfgForm, path: '/etc/app/security.conf', content: '' });
      onNotify('success', 'Đã lưu tệp cấu hình vào bảng `config_files`.');
      await onReload();
    } catch (err) {
      onNotify('error', 'Không thể lưu tệp cấu hình', err?.response?.data?.detail || err.message);
    }
  };

  return (
    <div className="space-y-6">
      {/* 1. Thêm máy chủ mới */}
      {canModify && (
        <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-white">Thêm mới Tài sản Máy chủ (CMDB `hosts`)</h2>
          <form onSubmit={handleAddHost} className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Hostname *</label>
              <input
                type="text"
                required
                placeholder="VD: prod-waf-node-02"
                value={hostForm.hostname}
                onChange={(e) => setHostForm({ ...hostForm, hostname: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Địa chỉ IP</label>
              <input
                type="text"
                placeholder="VD: 192.168.10.35"
                value={hostForm.ip_address}
                onChange={(e) => setHostForm({ ...hostForm, ip_address: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-cyan-300"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Địa chỉ MAC</label>
              <input
                type="text"
                placeholder="VD: 00:1a:2b:3c:4d:77"
                value={hostForm.mac_address}
                onChange={(e) => setHostForm({ ...hostForm, mac_address: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-200"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              + Lưu Máy chủ vào MySQL
            </button>
          </form>

          {/* Form gắn Port & API Endpoint nhanh */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3 border-t border-slate-800">
            <form onSubmit={handleAddPort} className="grid grid-cols-2 sm:grid-cols-5 gap-2 items-end text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Host</label>
                <select
                  value={portForm.host_id || hosts[0]?.id || ''}
                  onChange={(e) => setPortForm({ ...portForm, host_id: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>#{h.id} {h.hostname}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Cổng</label>
                <input
                  type="number"
                  min="1"
                  max="65535"
                  required
                  value={portForm.port_number}
                  onChange={(e) => setPortForm({ ...portForm, port_number: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Giao thức</label>
                <select
                  value={portForm.protocol}
                  onChange={(e) => setPortForm({ ...portForm, protocol: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Dịch vụ</label>
                <input
                  type="text"
                  placeholder="https / ssh"
                  value={portForm.service_name}
                  onChange={(e) => setPortForm({ ...portForm, service_name: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                />
              </div>
              <button type="submit" className="px-3 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-white font-semibold">
                + Cổng
              </button>
            </form>

            <form onSubmit={handleAddEndpoint} className="grid grid-cols-2 sm:grid-cols-4 gap-2 items-end text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Host</label>
                <select
                  value={epForm.host_id || hosts[0]?.id || ''}
                  onChange={(e) => setEpForm({ ...epForm, host_id: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>#{h.id} {h.hostname}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Method</label>
                <select
                  value={epForm.method}
                  onChange={(e) => setEpForm({ ...epForm, method: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Đường dẫn API</label>
                <input
                  type="text"
                  required
                  value={epForm.path}
                  onChange={(e) => setEpForm({ ...epForm, path: e.target.value })}
                  className="w-full px-2 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-white"
                />
              </div>
              <button type="submit" className="px-3 py-2 rounded-lg bg-purple-700 hover:bg-purple-600 text-white font-semibold">
                + Endpoint
              </button>
            </form>
          </div>
        </section>
      )}

      {/* 2. Bảng Danh sách Máy chủ */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">Danh sách Máy chủ &amp; Tài sản Mạng (`hosts`)</h2>
          <span className="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">Tổng: {hosts.length}</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase text-xs border-b border-slate-800">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Hostname</th>
                <th className="py-3 px-4">IP</th>
                <th className="py-3 px-4">MAC</th>
                <th className="py-3 px-4">Ports</th>
                <th className="py-3 px-4">API Endpoints</th>
                <th className="py-3 px-4 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {hosts.map((host) => {
                const isIsolated = host.ip_address && blacklistedIpSet.has(host.ip_address);
                return (
                  <tr key={host.id} className="hover:bg-slate-800/50">
                    <td className="py-3 px-4 font-mono text-slate-400">#{host.id}</td>
                    <td className="py-3 px-4 font-medium text-white">{host.hostname}</td>
                    <td className="py-3 px-4 font-mono text-cyan-400">{host.ip_address || 'N/A'}</td>
                    <td className="py-3 px-4 font-mono text-slate-300">{host.mac_address || 'N/A'}</td>
                    <td className="py-3 px-4 text-xs text-slate-300">
                      {host.ports?.length ? host.ports.map((p) => `${p.port_number}/${p.protocol}`).join(', ') : 'Không có'}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-300">
                      {host.endpoints?.length ? host.endpoints.map((ep) => `${ep.method} ${ep.path}`).join(' | ') : '0 endpoint'}
                    </td>
                    <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                      {isIsolated ? (
                        <button
                          onClick={() => onUnisolate(host.ip_address)}
                          disabled={!canModify}
                          className="px-2.5 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600 disabled:opacity-40 text-emerald-300 hover:text-white border border-emerald-700/60 text-xs"
                        >
                          Gỡ cô lập
                        </button>
                      ) : (
                        (host.ip_address || host.mac_address) && (
                          <button
                            onClick={() => onIsolate(host.ip_address || host.mac_address)}
                            disabled={!canModify}
                            className="px-2.5 py-1 rounded bg-rose-600/20 hover:bg-rose-600 disabled:opacity-40 text-rose-300 hover:text-white border border-rose-700/60 text-xs"
                          >
                            Cô lập
                          </button>
                        )
                      )}
                      {canModify && (
                        <button
                          onClick={() => handleDeleteHost(host)}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-rose-700 text-slate-300 hover:text-white border border-slate-700 text-xs"
                        >
                          Xóa
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Bảng IPAM & Config Files */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">Quản lý Cấp phát IP (`ip_allocations`)</h3>
            <span className="text-xs text-slate-400">{ipAllocations.length} bản ghi</span>
          </div>
          {canModify && (
            <form onSubmit={handleAddIpam} className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs">
              <input
                type="text"
                required
                placeholder="IP (VD: 192.168.10.60)"
                value={ipamForm.ip_address}
                onChange={(e) => setIpamForm({ ...ipamForm, ip_address: e.target.value })}
                className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-cyan-300"
              />
              <input
                type="text"
                placeholder="Hostname"
                value={ipamForm.hostname}
                onChange={(e) => setIpamForm({ ...ipamForm, hostname: e.target.value })}
                className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
              />
              <input
                type="text"
                placeholder="MAC"
                value={ipamForm.mac_address}
                onChange={(e) => setIpamForm({ ...ipamForm, mac_address: e.target.value })}
                className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-200"
              />
              <button type="submit" className="px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold">
                + Cấp phát IP
              </button>
            </form>
          )}
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {ipAllocations.map((ip) => (
              <div key={ip.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                <div>
                  <span className="font-mono font-semibold text-cyan-400 mr-2">{ip.ip_address}</span>
                  <span className="text-slate-300">{ip.hostname || '(Chưa gán Host)'}</span>
                  {ip.mac_address && <span className="ml-2 font-mono text-slate-500">{ip.mac_address}</span>}
                </div>
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded text-[11px] ${ip.is_assigned ? 'bg-emerald-950 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}>
                    {ip.is_assigned ? 'Đã cấp' : 'Trống'}
                  </span>
                  {canModify && (
                    <button onClick={() => handleDeleteIpam(ip.id)} className="text-rose-400 hover:text-rose-300">
                      Xóa
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">Tệp Cấu hình Máy chủ (`config_files`)</h3>
            <span className="text-xs text-slate-400">{configFiles.length} tệp</span>
          </div>
          {canModify && (
            <form onSubmit={handleAddConfig} className="space-y-2 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <select
                  value={cfgForm.host_id || hosts[0]?.id || ''}
                  onChange={(e) => setCfgForm({ ...cfgForm, host_id: e.target.value })}
                  className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white"
                >
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>#{h.id} {h.hostname}</option>
                  ))}
                </select>
                <input
                  type="text"
                  required
                  value={cfgForm.path}
                  onChange={(e) => setCfgForm({ ...cfgForm, path: e.target.value })}
                  className="sm:col-span-2 px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-white"
                />
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  required
                  placeholder="Nội dung cấu hình cần giám sát toàn vẹn..."
                  value={cfgForm.content}
                  onChange={(e) => setCfgForm({ ...cfgForm, content: e.target.value })}
                  className="flex-1 px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-800 font-mono text-slate-200"
                />
                <button type="submit" className="px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold">
                  + Lưu cấu hình
                </button>
              </div>
            </form>
          )}
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {configFiles.map((cfg) => (
              <div key={cfg.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-amber-300">{cfg.path}</span>
                  <span className="text-slate-500">Host #{cfg.host_id}</span>
                </div>
                <pre className="text-[11px] text-slate-400 font-mono whitespace-pre-wrap">{cfg.content}</pre>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};

export default AssetsCmdbPanel;
