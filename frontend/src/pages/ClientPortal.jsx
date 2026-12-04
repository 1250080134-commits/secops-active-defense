import React, { useState, useEffect, useCallback } from 'react';
import {
  clientLogin,
  clientRegister,
  fetchClientMe,
  fetchClientAccessStatus,
  searchClientProducts,
  fetchClientOrders,
  createClientOrder,
  fetchClientOrder,
  probeClientExposedFile,
} from '../services/api';

const ClientPortal = ({ onSwitchToSoc }) => {
  // Phiên khách hàng độc lập (JWT riêng, hỗ trợ nhiều khách hàng đăng ký & đăng nhập đồng thời)
  const [clientUser, setClientUser] = useState(() => {
    try {
      const saved = localStorage.getItem('secops_client_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState('login');
  const [authForm, setAuthForm] = useState({
    username: '',
    password: '',
    email: '',
    full_name: '',
  });
  const [authError, setAuthError] = useState('');
  const [authSubmitting, setAuthSubmitting] = useState(false);

  // IP thực từ Server / Proxy làm mặc định; cho phép bật Lab Override nếu cần test từ localhost
  const [useLabIp, setUseLabIp] = useState(false);
  const [labIp, setLabIp] = useState('192.168.14.128');
  const activeIpParam = useLabIp ? labIp : undefined;

  const [accessStatus, setAccessStatus] = useState({
    client_ip: '',
    is_blocked: false,
    block_reason: null,
    active_virtual_patches: [],
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [products, setProducts] = useState([]);
  const [myOrders, setMyOrders] = useState([]);
  const [orderResult, setOrderResult] = useState(null);
  const [probeResult, setProbeResult] = useState(null);
  const [portalAlert, setPortalAlert] = useState(null);
  const [loading, setLoading] = useState(false);
  const [orderingProductId, setOrderingProductId] = useState(null);

  // Kiểm tra phiên JWT khách hàng khi mở trang
  useEffect(() => {
    const token = localStorage.getItem('secops_client_token');
    if (!token) {
      setClientUser(null);
      return;
    }
    fetchClientMe()
      .then((user) => {
        setClientUser(user);
        localStorage.setItem('secops_client_user', JSON.stringify(user));
      })
      .catch(() => {
        localStorage.removeItem('secops_client_token');
        localStorage.removeItem('secops_client_user');
        setClientUser(null);
      });
  }, []);

  const loadOrdersIfLoggedIn = useCallback(async () => {
    if (!localStorage.getItem('secops_client_token')) {
      setMyOrders([]);
      return;
    }
    try {
      const data = await fetchClientOrders(activeIpParam);
      setMyOrders(Array.isArray(data?.orders) ? data.orders : []);
    } catch {
      setMyOrders([]);
    }
  }, [activeIpParam]);

  const checkStatusAndProducts = useCallback(async () => {
    try {
      const st = await fetchClientAccessStatus(activeIpParam);
      setAccessStatus(st);
      if (!st.is_blocked) {
        const prodData = await searchClientProducts('', activeIpParam);
        setProducts(prodData.products || []);
        await loadOrdersIfLoggedIn();
      }
    } catch (err) {
      setPortalAlert({
        type: 'error',
        text: err?.response?.data?.detail || err.message,
      });
    }
  }, [activeIpParam, loadOrdersIfLoggedIn]);

  useEffect(() => {
    checkStatusAndProducts();
    const timer = setInterval(() => {
      fetchClientAccessStatus(activeIpParam)
        .then((st) => setAccessStatus(st))
        .catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [activeIpParam, checkStatusAndProducts]);

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    if (authSubmitting) return;
    setAuthError('');
    setAuthSubmitting(true);
    try {
      const res =
        authMode === 'login'
          ? await clientLogin(authForm.username, authForm.password, activeIpParam)
          : await clientRegister({
              username: authForm.username,
              email: authForm.email,
              password: authForm.password,
              full_name: authForm.full_name || authForm.username,
            });
      localStorage.setItem('secops_client_token', res.access_token);
      localStorage.setItem('secops_client_user', JSON.stringify(res.user));
      setClientUser(res.user);
      setShowAuthModal(false);
      setAuthForm({ username: '', password: '', email: '', full_name: '' });
      setPortalAlert({
        type: 'success',
        text: `Xin chào ${res.user.full_name || res.user.username}! Đã xác thực tài khoản (${res.user.role}).`,
      });
      await loadOrdersIfLoggedIn();
    } catch (err) {
      setAuthError(err?.response?.data?.detail || err.message);
      if (err?.response?.status === 429 || err?.response?.status === 403) {
        await checkStatusAndProducts();
      }
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('secops_client_token');
    localStorage.removeItem('secops_client_user');
    setClientUser(null);
    setMyOrders([]);
    setOrderResult(null);
    setPortalAlert({
      type: 'success',
      text: 'Đã đăng xuất khỏi tài khoản khách hàng.',
    });
  };

  const handleSearch = async (e, customQuery) => {
    if (e) e.preventDefault();
    const q = customQuery !== undefined ? customQuery : searchQuery;
    if (customQuery !== undefined) setSearchQuery(customQuery);
    setLoading(true);
    setPortalAlert(null);
    try {
      const res = await searchClientProducts(q, activeIpParam);
      setProducts(res.products || []);
      if (q) {
        setPortalAlert({
          type: 'success',
          text: `Tìm thấy ${res.products?.length || 0} dịch vụ phù hợp với "${q}".`,
        });
      }
    } catch (err) {
      setPortalAlert({ type: 'error', text: err?.response?.data?.detail || err.message });
      await checkStatusAndProducts();
    } finally {
      setLoading(false);
    }
  };

  const handlePlaceOrder = async (product) => {
    if (!clientUser) {
      setAuthMode('login');
      setShowAuthModal(true);
      setPortalAlert({
        type: 'warning',
        text: 'Vui lòng đăng nhập hoặc đăng ký tài khoản khách hàng để đặt mua dịch vụ và lưu đơn hàng vào MySQL.',
      });
      return;
    }
    setOrderingProductId(product.id);
    setPortalAlert(null);
    try {
      const created = await createClientOrder({ product_id: product.id, quantity: 1 }, activeIpParam);
      setOrderResult(created);
      setPortalAlert({
        type: 'success',
        text: `Đặt hàng thành công! Mã đơn hàng #${created.order_id} (${created.product}) đã được ghi nhận.`,
      });
      await loadOrdersIfLoggedIn();
    } catch (err) {
      setPortalAlert({
        type: 'error',
        text: err?.response?.data?.detail || err.message,
      });
    } finally {
      setOrderingProductId(null);
    }
  };

  const handleViewOrder = async (orderId) => {
    setOrderResult(null);
    setPortalAlert(null);
    try {
      const res = await fetchClientOrder(orderId, activeIpParam);
      setOrderResult(res);
      const isMine = clientUser && res.user_id === clientUser.id;
      if (!isMine && res.is_sensitive) {
        setPortalAlert({
          type: 'warning',
          text: `⚠️ [CẢNH BÁO BOLA/IDOR] Truy cập trái phép Đơn hàng VIP #${orderId} của chủ sở hữu khác (${res.owner_username})! SOC đã ghi nhận cảnh báo mức HIGH (CVSS 8.1).`,
        });
      }
    } catch (err) {
      setPortalAlert({
        type: 'error',
        text: err?.response?.data?.detail || err.message,
      });
      await checkStatusAndProducts();
    }
  };

  const handleProbeFile = async (uri, displayPath) => {
    setProbeResult(null);
    setPortalAlert(null);
    try {
      const res = await probeClientExposedFile(uri, activeIpParam);
      setProbeResult(res);
      setPortalAlert({
        type: 'warning',
        text: `⚠️ Phát hiện đường dẫn cấu hình ${displayPath} đang mở! Cảnh báo đã được đẩy về SOC Dashboard.`,
      });
    } catch (err) {
      setPortalAlert({
        type: 'error',
        text: err?.response?.data?.detail || err.message,
      });
    }
  };

  const displayedIp = accessStatus.client_ip || (useLabIp ? labIp : 'Đang nhận diện...');

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900">
      {/* Thanh điều hướng Cổng Web Khách hàng */}
      <nav className="bg-white border-b border-slate-200 shadow-sm sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-blue-600 text-white font-bold flex items-center justify-center text-lg shadow">
              CV
            </div>
            <div>
              <span className="text-lg font-bold text-slate-900 tracking-tight">
                CloudViet Portal — Cổng Dịch Vụ Khách Hàng
              </span>
              <p className="text-xs text-slate-500">
                Hệ thống dịch vụ Cloud &amp; Hạ tầng bảo vệ 24/7 bởi SecOps WAF &amp; Virtual Patching
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Hiển thị IP thật nhận diện từ máy khách / Reverse Proxy */}
            <div className="flex items-center gap-2 bg-slate-100 border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs">
              <span className="text-slate-600 font-medium">IP kết nối:</span>
              <span className="font-mono font-semibold text-blue-700">{displayedIp}</span>
              <label className="flex items-center gap-1 ml-1 text-[11px] text-slate-500 cursor-pointer border-l border-slate-300 pl-2">
                <input
                  type="checkbox"
                  checked={useLabIp}
                  onChange={(e) => {
                    setUseLabIp(e.target.checked);
                    setPortalAlert(null);
                  }}
                />
                Lab IP
              </label>
              {useLabIp && (
                <select
                  value={labIp}
                  onChange={(e) => setLabIp(e.target.value)}
                  className="bg-white border border-slate-300 rounded px-1.5 py-0.5 font-mono text-[11px] text-slate-800"
                >
                  <option value="192.168.14.128">192.168.14.128</option>
                  <option value="192.168.56.105">192.168.56.105</option>
                  <option value="104.244.76.13">104.244.76.13</option>
                </select>
              )}
            </div>

            {clientUser ? (
              <div className="flex items-center gap-2">
                <span className="px-2.5 py-1.5 rounded-lg bg-emerald-50 border border-emerald-300 text-emerald-800 text-xs font-semibold">
                  👤 {clientUser.full_name || clientUser.username} ({clientUser.role})
                </span>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-200 hover:bg-rose-600 hover:text-white text-slate-700 text-xs font-semibold transition"
                >
                  Đăng xuất
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setAuthMode('login');
                  setAuthError('');
                  setShowAuthModal(true);
                }}
                className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition shadow-sm"
              >
                🔐 Đăng nhập / Đăng ký Khách hàng
              </button>
            )}

            <a
              href="/"
              onClick={(e) => {
                if (onSwitchToSoc) {
                  e.preventDefault();
                  onSwitchToSoc();
                }
              }}
              className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold transition shadow-sm"
            >
              🛡️ Trang Quản Trị SOC →
            </a>
          </div>
        </div>
      </nav>

      <div className="max-w-7xl mx-auto p-4 sm:p-6 md:p-8 space-y-6">
        {accessStatus.is_blocked ? (
          <div className="bg-red-950 text-white rounded-2xl p-8 md:p-12 border-2 border-red-600 shadow-2xl text-center space-y-5">
            <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-red-600/30 border border-red-400 text-3xl">
              🚫
            </div>
            <h2 className="text-2xl md:text-3xl font-extrabold tracking-tight text-red-200">
              403 FORBIDDEN — TRUY CẬP BỊ PHONG TỎA TỰ ĐỘNG
            </h2>
            <p className="text-sm md:text-base text-red-100 max-w-2xl mx-auto">
              Địa chỉ IP của bạn (<span className="font-mono font-bold text-amber-300">{displayedIp}</span>) đã bị
              <strong> Hệ thống Quản lý Tài sản &amp; Phản ứng An toàn Thông tin (SOC)</strong> cô lập trên tường lửa
              do phát hiện vi phạm WAF.
            </p>
            <div className="bg-red-900/60 border border-red-700 rounded-xl p-4 max-w-xl mx-auto text-left text-xs md:text-sm font-mono space-y-1">
              <div>• Địa chỉ IP bị khóa: {displayedIp}</div>
              <div>• Lý do phong tỏa: {accessStatus.block_reason}</div>
              <div>• Trạng thái kết nối: DROPPED / ISOLATED</div>
            </div>
            <div className="pt-2">
              <button
                type="button"
                onClick={onSwitchToSoc}
                className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold shadow-lg transition"
              >
                Chuyển sang Trang SOC để bấm &quot;Gỡ cô lập (Un-isolate)&quot;
              </button>
            </div>
          </div>
        ) : (
          <>
            {portalAlert && (
              <div
                className={`p-4 rounded-xl border text-sm font-medium flex items-center justify-between gap-4 ${
                  portalAlert.type === 'error'
                    ? 'bg-red-50 border-red-300 text-red-800'
                    : portalAlert.type === 'warning'
                    ? 'bg-amber-50 border-amber-300 text-amber-900'
                    : 'bg-emerald-50 border-emerald-300 text-emerald-800'
                }`}
              >
                <span>{portalAlert.text}</span>
                <button
                  onClick={() => setPortalAlert(null)}
                  className="text-xs underline whitespace-nowrap"
                >
                  Đóng
                </button>
              </div>
            )}

            {/* Khu vực 1: Danh mục Dịch vụ từ MySQL & Đặt hàng thật */}
            <section className="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm space-y-4">
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                <div>
                  <h2 className="text-lg font-bold text-slate-900">
                    1. Danh mục Dịch vụ Cloud &amp; Bảo mật
                  </h2>
                  <p className="text-xs text-slate-500">
                    Đăng nhập để đặt mua dịch vụ và theo dõi đơn hàng trực tuyến. Mọi truy vấn bất thường (SQLi/XSS) đều được WAF phát hiện và ngăn chặn tự động.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => handleSearch(null, "' OR 1=1 --")}
                    className="px-3 py-1.5 rounded-lg bg-rose-100 hover:bg-rose-600 text-rose-700 hover:text-white border border-rose-300 text-xs font-semibold transition"
                  >
                    ⚡ Kiểm thử WAF (SQLi)
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSearch(null, '<script>alert(1)</script>')}
                    className="px-3 py-1.5 rounded-lg bg-orange-100 hover:bg-orange-600 text-orange-700 hover:text-white border border-orange-300 text-xs font-semibold transition"
                  >
                    ⚡ Kiểm thử WAF (XSS)
                  </button>
                </div>
              </div>

              <form onSubmit={(e) => handleSearch(e)} className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Tìm kiếm dịch vụ (VD: Cloud, SSL, Firewall, Backup)..."
                  className="flex-1 px-4 py-2.5 rounded-xl border border-slate-300 text-sm focus:outline-none focus:border-blue-600"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="px-6 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold transition whitespace-nowrap"
                >
                  {loading ? 'Đang tìm...' : 'Tìm kiếm Dịch vụ'}
                </button>
              </form>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-2">
                {products.map((item) => (
                  <div
                    key={item.id}
                    className="border border-slate-200 rounded-xl p-4 bg-slate-50/60 hover:bg-white hover:shadow-md transition flex flex-col justify-between"
                  >
                    <div>
                      <span className="text-[11px] font-semibold uppercase px-2 py-0.5 rounded bg-blue-100 text-blue-700">
                        {item.category}
                      </span>
                      <h3 className="font-bold text-slate-900 mt-2 text-sm">{item.name}</h3>
                      <p className="text-xs text-slate-600 mt-1">{item.desc}</p>
                    </div>
                    <div className="mt-4 pt-3 border-t border-slate-200 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-blue-700 text-xs">{item.price}</span>
                        <span className="text-[11px] text-emerald-700 font-medium">{item.stock}</span>
                      </div>
                      <button
                        type="button"
                        disabled={orderingProductId === item.id}
                        onClick={() => handlePlaceOrder(item)}
                        className="w-full py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold transition"
                      >
                        {orderingProductId === item.id ? 'Đang tạo đơn...' : '🛒 Đặt mua dịch vụ'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </section>

            {/* Khu vực 2: Đơn hàng của tôi (Lưu trong MySQL) & Kiểm thử BOLA/IDOR */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <section className="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm space-y-4">
                <div className="flex items-center justify-between">
                  <h2 className="text-base font-bold text-slate-900">
                    2. Đơn hàng của tôi &amp; Kiểm thử BOLA / IDOR
                  </h2>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-600 font-medium">
                    {myOrders.length} đơn của bạn
                  </span>
                </div>
                <p className="text-xs text-slate-500">
                  Mỗi khách hàng đăng nhập chỉ thấy đơn hàng thuộc tài khoản của mình trong MySQL. Thử truy cập trái phép sang <b>Đơn hàng VIP #999</b> để kiểm chứng cảnh báo IDOR &amp; <b>Virtual Patching</b>.
                </p>

                {clientUser && myOrders.length > 0 && (
                  <div className="space-y-1.5 max-h-40 overflow-y-auto">
                    {myOrders.map((ord) => (
                      <div
                        key={ord.order_id}
                        className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 flex items-center justify-between gap-2 text-xs"
                      >
                        <div>
                          <span className="font-mono font-bold text-blue-700 mr-2">#{ord.order_id}</span>
                          <span className="font-semibold text-slate-800">{ord.product}</span>
                          <span className="text-slate-500 ml-2">({ord.total})</span>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleViewOrder(ord.order_id)}
                          className="px-2.5 py-1 rounded bg-emerald-600 text-white font-medium hover:bg-emerald-500 whitespace-nowrap"
                        >
                          Chi tiết
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={() => handleViewOrder(101)}
                    className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition"
                  >
                    ✓ Tra cứu Đơn hàng #101
                  </button>
                  <button
                    type="button"
                    onClick={() => handleViewOrder(999)}
                    className="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold transition"
                  >
                    🔓 Kiểm thử IDOR: Đơn hàng VIP (#999)
                  </button>
                </div>

                {orderResult && (
                  <div
                    className={`p-4 rounded-xl border text-xs space-y-1.5 font-mono ${
                      orderResult.is_sensitive
                        ? 'bg-red-50 border-red-300 text-red-900'
                        : 'bg-slate-50 border-slate-200 text-slate-800'
                    }`}
                  >
                    <div className="font-bold text-sm">
                      Mã đơn hàng: #{orderResult.order_id} ({orderResult.status})
                    </div>
                    <div>Chủ sở hữu: {orderResult.owner_username || 'N/A'} — {orderResult.customer_name}</div>
                    <div>Dịch vụ: {orderResult.product} (SL: {orderResult.quantity || 1})</div>
                    <div>Giá trị: {orderResult.total}</div>
                    <div>Tham chiếu: {orderResult.card_masked || 'N/A'}</div>
                  </div>
                )}
              </section>

              {/* Khu vực 3: Kiểm thử Lộ cấu hình (.env / .git) */}
              <section className="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm space-y-4">
                <h2 className="text-base font-bold text-slate-900">
                  3. Kiểm chứng Virtual Patching (.env / .git/config)
                </h2>
                <p className="text-xs text-slate-500">
                  Khi kỹ sư SOC bật <b>Virtual Patch</b> trên trang quản trị, các endpoint kiểm thử nhạy cảm này sẽ lập tức trả về <code>403 Forbidden</code>.
                </p>
                <div className="flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={() => handleProbeFile('/api/v1/client/exposed-env', '/.env')}
                    className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold transition"
                  >
                    📂 Kiểm tra endpoint /.env
                  </button>
                  <button
                    type="button"
                    onClick={() => handleProbeFile('/api/v1/client/exposed-git', '/.git/config')}
                    className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition"
                  >
                    📂 Kiểm tra endpoint /.git/config
                  </button>
                </div>

                {probeResult && (
                  <div className="p-4 rounded-xl bg-slate-900 text-emerald-400 font-mono text-xs space-y-1.5 overflow-x-auto">
                    <div className="text-amber-300 font-bold">{probeResult.warning}</div>
                    <pre className="whitespace-pre-wrap">{probeResult.content}</pre>
                  </div>
                )}
              </section>
            </div>
          </>
        )}
      </div>

      {/* Modal Đăng nhập / Đăng ký Khách hàng */}
      {showAuthModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-slate-900">
                {authMode === 'login' ? 'Đăng nhập Khách hàng' : 'Đăng ký Tài khoản Khách hàng'}
              </h3>
              <button
                onClick={() => setShowAuthModal(false)}
                className="text-xs text-slate-500 hover:text-slate-900"
              >
                ✕ Đóng
              </button>
            </div>
            {authError && (
              <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-700 text-xs">
                {authError}
              </div>
            )}
            <form onSubmit={handleAuthSubmit} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-600 mb-1 font-medium">Tên đăng nhập</label>
                <input
                  type="text"
                  value={authForm.username}
                  onChange={(e) => setAuthForm({ ...authForm, username: e.target.value })}
                  placeholder="VD: khachhang_an hoặc tên mới"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-slate-900"
                  required
                />
              </div>
              {authMode === 'register' && (
                <>
                  <div>
                    <label className="block text-slate-600 mb-1 font-medium">Email</label>
                    <input
                      type="email"
                      value={authForm.email}
                      onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-slate-900"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-slate-600 mb-1 font-medium">Họ và tên</label>
                    <input
                      type="text"
                      value={authForm.full_name}
                      onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-slate-900"
                    />
                  </div>
                </>
              )}
              <div>
                <label className="block text-slate-600 mb-1 font-medium">Mật khẩu</label>
                <input
                  type="password"
                  value={authForm.password}
                  onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-slate-900"
                  required
                />
              </div>
              <button
                type="submit"
                disabled={authSubmitting}
                className="w-full py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-semibold"
              >
                {authSubmitting
                  ? 'Đang xác thực...'
                  : authMode === 'login'
                  ? 'Đăng nhập'
                  : 'Đăng ký tài khoản khách hàng'}
              </button>
            </form>
            <div className="text-center text-xs text-slate-500">
              {authMode === 'login' ? (
                <button
                  onClick={() => {
                    setAuthMode('register');
                    setAuthError('');
                  }}
                  className="underline text-blue-600"
                >
                  Chưa có tài khoản? Đăng ký ngay (Vai trò Customer)
                </button>
              ) : (
                <button
                  onClick={() => {
                    setAuthMode('login');
                    setAuthError('');
                  }}
                  className="underline text-blue-600"
                >
                  Đã có tài khoản? Quay lại Đăng nhập
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default ClientPortal;
