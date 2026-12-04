import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  clientLogin,
  clientRegister,
  fetchClientMe,
  fetchClientAccessStatus,
  searchClientProducts,
  fetchClientOrders,
  createClientOrder,
  fetchClientOrder,
} from '../services/api';
import ChatAdvisorWidget from '../components/ChatAdvisorWidget';
import BankPaymentModal from '../components/BankPaymentModal';

const parseVndAmount = (display) => {
  if (!display) return 0;
  const digits = String(display).replace(/[^0-9]/g, '');
  return digits ? Number(digits) : 0;
};

const formatVnd = (amount) => {
  if (!amount) return '0 VNĐ';
  return `${amount.toLocaleString('vi-VN')} VNĐ`;
};

const getOrderStatusBadge = (statusText) => {
  const s = (statusText || '').toLowerCase();
  if (s.includes('thanh toán') || s.includes('vận hành')) {
    return 'bg-emerald-50 text-emerald-700 border-emerald-200';
  }
  if (s.includes('kích hoạt') || s.includes('xác nhận')) {
    return 'bg-blue-50 text-blue-700 border-blue-200';
  }
  return 'bg-amber-50 text-amber-700 border-amber-200';
};

const getInitials = (name, username) => {
  const raw = (name || username || 'KH').trim();
  const parts = raw.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return raw.slice(0, 2).toUpperCase();
};

const ClientPortal = ({ onSwitchToSoc }) => {
  const [clientUser, setClientUser] = useState(() => {
    try {
      const saved = localStorage.getItem('secops_client_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [portalTab, setPortalTab] = useState('store'); // 'store' | 'dashboard'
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

  const [accessStatus, setAccessStatus] = useState({
    client_ip: '',
    is_blocked: false,
    block_reason: null,
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [products, setProducts] = useState([]);
  const [myOrders, setMyOrders] = useState([]);
  const [orderSearch, setOrderSearch] = useState('');
  const [orderStatusFilter, setOrderStatusFilter] = useState('all');
  const [lookupOrderId, setLookupOrderId] = useState('');
  const [orderResult, setOrderResult] = useState(null);
  const [portalAlert, setPortalAlert] = useState(null);
  const [loading, setLoading] = useState(false);
  const [orderingProductId, setOrderingProductId] = useState(null);
  const [payingOrder, setPayingOrder] = useState(null);

  const isOrderPaid = (statusText) => {
    const s = (statusText || '').toLowerCase();
    return s.includes('thanh toán') || s.includes('vận hành');
  };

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
      const data = await fetchClientOrders();
      setMyOrders(Array.isArray(data?.orders) ? data.orders : []);
    } catch {
      setMyOrders([]);
    }
  }, []);

  const checkStatusAndProducts = useCallback(async () => {
    try {
      const st = await fetchClientAccessStatus();
      setAccessStatus(st);
      if (!st.is_blocked) {
        const prodData = await searchClientProducts('');
        setProducts(prodData.products || []);
        await loadOrdersIfLoggedIn();
      }
    } catch (err) {
      if (err?.response?.status === 403) {
        setAccessStatus((prev) => ({
          ...prev,
          is_blocked: true,
          block_reason: err?.response?.data?.detail || 'Truy cập bị từ chối bởi tường lửa bảo vệ.',
        }));
      } else {
        setPortalAlert({
          type: 'error',
          text: err?.response?.data?.detail || err.message,
        });
      }
    }
  }, [loadOrdersIfLoggedIn]);

  useEffect(() => {
    checkStatusAndProducts();
    const timer = setInterval(() => {
      fetchClientAccessStatus()
        .then((st) => setAccessStatus(st))
        .catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [checkStatusAndProducts]);

  const categories = useMemo(() => {
    const set = new Set(products.map((p) => p.category).filter(Boolean));
    return ['all', ...Array.from(set)];
  }, [products]);

  const displayedProducts = useMemo(() => {
    if (selectedCategory === 'all') return products;
    return products.filter((p) => p.category === selectedCategory);
  }, [products, selectedCategory]);

  const orderStats = useMemo(() => {
    const totalCount = myOrders.length;
    const paidCount = myOrders.filter((o) =>
      (o.status || '').toLowerCase().includes('thanh toán') ||
      (o.status || '').toLowerCase().includes('vận hành')
    ).length;
    const processingCount = totalCount - paidCount;
    const totalValue = myOrders.reduce((acc, o) => acc + parseVndAmount(o.total), 0);
    return { totalCount, paidCount, processingCount, totalValue };
  }, [myOrders]);

  const filteredOrders = useMemo(() => {
    const q = orderSearch.trim().toLowerCase();
    return myOrders.filter((o) => {
      if (orderStatusFilter !== 'all') {
        const st = (o.status || '').toLowerCase();
        if (orderStatusFilter === 'paid' && !(st.includes('thanh toán') || st.includes('vận hành'))) {
          return false;
        }
        if (orderStatusFilter === 'processing' && (st.includes('thanh toán') || st.includes('vận hành'))) {
          return false;
        }
      }
      if (!q) return true;
      return (
        String(o.order_id).includes(q) ||
        (o.product || '').toLowerCase().includes(q) ||
        (o.status || '').toLowerCase().includes(q)
      );
    });
  }, [myOrders, orderSearch, orderStatusFilter]);

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    if (authSubmitting) return;
    setAuthError('');
    setAuthSubmitting(true);
    try {
      const res =
        authMode === 'login'
          ? await clientLogin(authForm.username, authForm.password)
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
        text: `Xin chào ${res.user.full_name || res.user.username}! Đăng nhập thành công.`,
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
    setPortalTab('store');
    setPortalAlert({ type: 'success', text: 'Bạn đã đăng xuất khỏi tài khoản.' });
  };

  const handleSearch = async (e) => {
    if (e) e.preventDefault();
    setLoading(true);
    setPortalAlert(null);
    setSelectedCategory('all');
    try {
      const res = await searchClientProducts(searchQuery);
      setProducts(res.products || []);
      if (searchQuery.trim()) {
        setPortalAlert({
          type: 'success',
          text: `Tìm thấy ${res.products?.length || 0} dịch vụ phù hợp với "${searchQuery}".`,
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
      setAuthError('');
      setShowAuthModal(true);
      return;
    }
    setOrderingProductId(product.id);
    setPortalAlert(null);
    try {
      const created = await createClientOrder({ product_id: product.id, quantity: 1 });
      setOrderResult(created);
      setPortalAlert({
        type: 'success',
        text: `Đặt hàng thành công! Mã đơn #${created.order_id} (${created.product}) đã được thêm vào mục Đơn hàng.`,
        showGoDashboard: true,
        payableOrder: created,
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

  const handleViewOrder = async (orderIdRaw) => {
    const parsedId = parseInt(String(orderIdRaw).replace(/[^0-9]/g, ''), 10);
    if (!parsedId || parsedId <= 0) {
      setPortalAlert({ type: 'error', text: 'Vui lòng nhập mã đơn hàng hợp lệ (số nguyên dương).' });
      return;
    }
    setOrderResult(null);
    setPortalAlert(null);
    try {
      const res = await fetchClientOrder(parsedId);
      setOrderResult(res);
    } catch (err) {
      setPortalAlert({
        type: 'error',
        text: err?.response?.data?.detail || err.message,
      });
      if (err?.response?.status === 403) {
        await checkStatusAndProducts();
      }
    }
  };

  const handleLookupSubmit = (e) => {
    e.preventDefault();
    handleViewOrder(lookupOrderId);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Thanh điều hướng CloudViet Enterprise có nút chuyển Cửa hàng / Bảng điều khiển Đơn hàng */}
      <nav className="bg-white border-b border-slate-200 sticky top-0 z-30 shadow-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-6">
            <button
              type="button"
              onClick={() => setPortalTab('store')}
              className="flex items-center gap-3 text-left"
            >
              <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-600 to-indigo-700 text-white font-bold flex items-center justify-center text-lg shadow-sm">
                CV
              </div>
              <div>
                <span className="text-lg font-bold text-slate-900 tracking-tight block leading-tight">
                  CloudViet Enterprise
                </span>
                <span className="text-[11px] text-slate-500">
                  Hạ tầng Cloud &amp; Bảo mật Doanh nghiệp
                </span>
              </div>
            </button>

            {/* Menu điều hướng chính của Khách hàng */}
            {!accessStatus.is_blocked && (
              <div className="hidden md:flex items-center gap-1 bg-slate-100 p-1 rounded-xl border border-slate-200">
                <button
                  type="button"
                  onClick={() => setPortalTab('store')}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition ${
                    portalTab === 'store'
                      ? 'bg-white text-blue-700 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Cửa hàng Dịch vụ
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPortalTab('dashboard');
                    loadOrdersIfLoggedIn();
                  }}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition flex items-center gap-1.5 ${
                    portalTab === 'dashboard'
                      ? 'bg-white text-blue-700 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <span>Đơn hàng</span>
                  {clientUser && (
                    <span className="px-1.5 py-0.5 rounded-full bg-blue-100 text-blue-700 text-[10px] font-bold">
                      {myOrders.length}
                    </span>
                  )}
                </button>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Nút mở nhanh Dashboard trên màn hình nhỏ (mobile) */}
            {!accessStatus.is_blocked && (
              <button
                type="button"
                onClick={() => {
                  const next = portalTab === 'store' ? 'dashboard' : 'store';
                  setPortalTab(next);
                  if (next === 'dashboard') loadOrdersIfLoggedIn();
                }}
                className="md:hidden px-3 py-1.5 rounded-lg bg-indigo-50 border border-indigo-200 text-indigo-700 text-xs font-semibold"
              >
                {portalTab === 'store'
                  ? `Đơn hàng (${clientUser ? myOrders.length : 0})`
                  : '← Cửa hàng'}
              </button>
            )}

            {clientUser ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setPortalTab('dashboard');
                    loadOrdersIfLoggedIn();
                  }}
                  className="px-3 py-1.5 rounded-lg bg-blue-50 hover:bg-blue-100 border border-blue-200 text-blue-800 text-xs font-semibold transition"
                >
                  👤 {clientUser.full_name || clientUser.username}
                </button>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-medium transition"
                >
                  Đăng xuất
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('login');
                    setAuthError('');
                    setShowAuthModal(true);
                  }}
                  className="px-3.5 py-2 rounded-lg border border-slate-300 hover:bg-slate-100 text-slate-800 text-xs font-semibold transition"
                >
                  Đăng nhập
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode('register');
                    setAuthError('');
                    setShowAuthModal(true);
                  }}
                  className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition shadow-sm"
                >
                  Đăng ký
                </button>
              </>
            )}
          </div>
        </div>
      </nav>

      {/* Nội dung chính */}
      <main className="flex-1 max-w-7xl w-full mx-auto p-4 sm:p-6 md:p-8 space-y-6">
        {accessStatus.is_blocked ? (
          <div className="bg-red-950 text-white rounded-2xl p-8 md:p-12 border-2 border-red-600 shadow-2xl text-center space-y-5 max-w-3xl mx-auto my-8">
            <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-red-600/30 border border-red-400 text-3xl">
              🚫
            </div>
            <h1 className="text-2xl md:text-3xl font-extrabold tracking-tight text-red-200">
              403 FORBIDDEN — ACCESS DENIED
            </h1>
            <p className="text-sm md:text-base text-red-100 max-w-xl mx-auto">
              Kết nối từ địa chỉ IP <span className="font-mono font-bold text-amber-300">{accessStatus.client_ip}</span> đã bị hệ thống tường lửa bảo vệ từ chối do phát hiện lưu lượng bất thường.
            </p>
            <div className="bg-red-900/60 border border-red-700 rounded-xl p-4 max-w-xl mx-auto text-left text-xs md:text-sm font-mono space-y-1">
              <div>• Client IP : {accessStatus.client_ip || 'Unknown'}</div>
              <div>• Status    : BLOCKED / ISOLATED</div>
              <div>• Detail    : {accessStatus.block_reason || 'Security Policy Violation'}</div>
            </div>
            <p className="text-xs text-red-200/80">
              Nếu bạn cho rằng đây là nhầm lẫn, vui lòng liên hệ quản trị hệ thống để được hỗ trợ mở khóa.
            </p>
          </div>
        ) : (
          <>
            {/* Thông báo phản hồi chung */}
            {portalAlert && (
              <div
                className={`p-4 rounded-xl border text-sm font-medium flex flex-wrap items-center justify-between gap-3 ${
                  portalAlert.type === 'error'
                    ? 'bg-red-50 border-red-300 text-red-800'
                    : portalAlert.type === 'warning'
                    ? 'bg-amber-50 border-amber-300 text-amber-900'
                    : 'bg-emerald-50 border-emerald-300 text-emerald-800'
                }`}
              >
                <span>{portalAlert.text}</span>
                <div className="flex items-center gap-3">
                  {portalAlert.payableOrder && !isOrderPaid(portalAlert.payableOrder.status) && (
                    <button
                      type="button"
                      onClick={() => {
                        setPayingOrder(portalAlert.payableOrder);
                        setPortalAlert(null);
                      }}
                      className="px-3 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold"
                    >
                      💳 Thanh toán chuyển khoản ngay
                    </button>
                  )}
                  {portalAlert.showGoDashboard && (
                    <button
                      type="button"
                      onClick={() => {
                        setPortalTab('dashboard');
                        setPortalAlert(null);
                      }}
                      className="px-3 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
                    >
                      Xem Đơn hàng →
                    </button>
                  )}
                  <button onClick={() => setPortalAlert(null)} className="text-xs underline whitespace-nowrap">
                    Đóng
                  </button>
                </div>
              </div>
            )}

            {/* ============================================================== */}
            {/* TAB 1: CỬA HÀNG DỊCH VỤ (STOREFRONT)                           */}
            {/* ============================================================== */}
            {portalTab === 'store' && (
              <div className="space-y-8">
                <section className="bg-gradient-to-r from-slate-900 via-blue-950 to-indigo-950 text-white rounded-2xl p-6 sm:p-8 shadow-lg space-y-5">
                  <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                    <div className="max-w-2xl space-y-2">
                      <span className="inline-block px-2.5 py-1 rounded-full bg-blue-500/20 border border-blue-400/30 text-blue-200 text-[11px] font-semibold uppercase tracking-wide">
                        Hạ tầng Đám mây &amp; Bảo mật Chuẩn Doanh nghiệp
                      </span>
                      <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">
                        Triển khai máy chủ Cloud &amp; giải pháp an ninh mạng trong vài phút
                      </h1>
                      <p className="text-sm text-slate-300">
                        Cam kết Uptime 99.99%, sao lưu dữ liệu tự động và hỗ trợ kỹ thuật 24/7 cho mọi quy mô doanh nghiệp.
                      </p>
                    </div>
                    {clientUser && (
                      <button
                        type="button"
                        onClick={() => {
                          setPortalTab('dashboard');
                          loadOrdersIfLoggedIn();
                        }}
                        className="px-5 py-3 rounded-xl bg-white/10 hover:bg-white/20 border border-white/20 text-white text-xs font-semibold transition whitespace-nowrap self-start lg:self-center"
                      >
                        📦 Xem Đơn hàng ({myOrders.length}) →
                      </button>
                    )}
                  </div>

                  <form onSubmit={handleSearch} className="flex flex-col sm:flex-row gap-3 max-w-3xl">
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Tìm kiếm gói dịch vụ (VD: Cloud Server, SSL, Firewall, WAF, Backup)..."
                      className="flex-1 px-4 py-3 rounded-xl bg-white text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-blue-400"
                    />
                    <button
                      type="submit"
                      disabled={loading}
                      className="px-6 py-3 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-semibold transition whitespace-nowrap shadow"
                    >
                      {loading ? 'Đang tìm...' : 'Tìm kiếm'}
                    </button>
                  </form>
                </section>

                <section className="space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <h2 className="text-xl font-bold text-slate-900">Danh mục Dịch vụ</h2>
                    <div className="flex flex-wrap gap-1.5">
                      {categories.map((cat) => (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => setSelectedCategory(cat)}
                          className={`px-3 py-1 rounded-full text-xs font-medium border transition ${
                            selectedCategory === cat
                              ? 'bg-blue-600 text-white border-blue-600'
                              : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-100'
                          }`}
                        >
                          {cat === 'all' ? 'Tất cả' : cat}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                    {displayedProducts.map((item) => (
                      <div
                        key={item.id}
                        className="bg-white border border-slate-200 rounded-2xl p-5 hover:shadow-md hover:border-blue-200 transition flex flex-col justify-between"
                      >
                        <div>
                          <span className="text-[11px] font-semibold uppercase px-2.5 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-100">
                            {item.category}
                          </span>
                          <h3 className="font-bold text-slate-900 mt-3 text-sm leading-snug">{item.name}</h3>
                          <p className="text-xs text-slate-600 mt-1.5 leading-relaxed">{item.desc}</p>
                        </div>
                        <div className="mt-5 pt-4 border-t border-slate-100 space-y-3">
                          <div className="flex items-center justify-between">
                            <span className="font-bold text-blue-700 text-sm">{item.price}</span>
                            <span className="text-[11px] text-emerald-700 font-medium">{item.stock}</span>
                          </div>
                          <button
                            type="button"
                            disabled={orderingProductId === item.id}
                            onClick={() => handlePlaceOrder(item)}
                            className="w-full py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold transition"
                          >
                            {orderingProductId === item.id ? 'Đang xử lý...' : 'Đăng ký dịch vụ'}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            )}

            {/* ============================================================== */}
            {/* TAB 2: DASHBOARD QUẢN LÝ ĐƠN HÀNG CỦA KHÁCH HÀNG               */}
            {/* ============================================================== */}
            {portalTab === 'dashboard' && (
              <div className="space-y-6">
                {!clientUser ? (
                  <section className="bg-white rounded-2xl border border-slate-200 p-8 sm:p-12 text-center max-w-xl mx-auto shadow-sm space-y-4">
                    <div className="w-14 h-14 rounded-2xl bg-blue-50 text-blue-600 flex items-center justify-center text-2xl mx-auto border border-blue-100">
                      📊
                    </div>
                    <h2 className="text-xl font-bold text-slate-900">Quản lý Đơn hàng Khách hàng</h2>
                    <p className="text-sm text-slate-500">
                      Vui lòng đăng nhập tài khoản khách hàng để xem thống kê chi tiêu, theo dõi trạng thái kích hoạt dịch vụ và quản lý tất cả đơn hàng của bạn.
                    </p>
                    <div className="flex justify-center gap-3 pt-2">
                      <button
                        type="button"
                        onClick={() => {
                          setAuthMode('login');
                          setAuthError('');
                          setShowAuthModal(true);
                        }}
                        className="px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-sm"
                      >
                        Đăng nhập ngay
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setAuthMode('register');
                          setAuthError('');
                          setShowAuthModal(true);
                        }}
                        className="px-5 py-2.5 rounded-xl border border-slate-300 hover:bg-slate-100 text-slate-800 text-xs font-semibold"
                      >
                        Đăng ký tài khoản mới
                      </button>
                    </div>
                  </section>
                ) : (
                  <>
                    {/* Header chào mừng khách hàng */}
                    <section className="bg-white rounded-2xl border border-slate-200 p-5 sm:p-6 shadow-sm flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                      <div className="flex items-center gap-4">
                        <div className="w-12 h-12 rounded-full bg-blue-600 text-white font-bold flex items-center justify-center text-base shadow-sm shrink-0">
                          {getInitials(clientUser.full_name, clientUser.username)}
                        </div>
                        <div>
                          <h1 className="text-lg sm:text-xl font-bold text-slate-900">
                            Đơn hàng của {clientUser.full_name || clientUser.username}
                          </h1>
                          <p className="text-xs text-slate-500">
                            Tài khoản: <span className="font-mono text-slate-700">{clientUser.username}</span> • {clientUser.email}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setPortalTab('store')}
                        className="px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition shadow-sm self-start sm:self-auto"
                      >
                        + Đăng ký thêm dịch vụ
                      </button>
                    </section>

                    {/* 4 thẻ KPI tổng quan đơn hàng khách hàng */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm">
                        <p className="text-[11px] uppercase font-semibold text-slate-400">Tổng đơn hàng</p>
                        <p className="text-2xl font-bold text-slate-900 mt-1">{orderStats.totalCount}</p>
                        <p className="text-[11px] text-slate-500 mt-0.5">Tất cả dịch vụ đã đặt</p>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm">
                        <p className="text-[11px] uppercase font-semibold text-slate-400">Đã thanh toán</p>
                        <p className="text-2xl font-bold text-emerald-600 mt-1">{orderStats.paidCount}</p>
                        <p className="text-[11px] text-slate-500 mt-0.5">Đang vận hành ổn định</p>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm">
                        <p className="text-[11px] uppercase font-semibold text-slate-400">Đang xử lý</p>
                        <p className="text-2xl font-bold text-blue-600 mt-1">{orderStats.processingCount}</p>
                        <p className="text-[11px] text-slate-500 mt-0.5">Chờ kích hoạt / xác nhận</p>
                      </div>
                      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm">
                        <p className="text-[11px] uppercase font-semibold text-slate-400">Tổng giá trị</p>
                        <p className="text-xl sm:text-2xl font-bold text-indigo-700 mt-1 truncate">
                          {formatVnd(orderStats.totalValue)}
                        </p>
                        <p className="text-[11px] text-slate-500 mt-0.5">Hóa đơn đã ghi nhận</p>
                      </div>
                    </div>

                    {/* Bảng danh sách đơn hàng chi tiết */}
                    <section className="bg-white border border-slate-200 rounded-2xl shadow-sm overflow-hidden">
                      <div className="px-5 py-4 border-b border-slate-200 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="text-base font-bold text-slate-900 mr-2">Danh sách Đơn hàng của tôi</h2>
                          {[
                            { id: 'all', label: `Tất cả (${orderStats.totalCount})` },
                            { id: 'paid', label: `Đã thanh toán (${orderStats.paidCount})` },
                            { id: 'processing', label: `Đang xử lý (${orderStats.processingCount})` },
                          ].map((f) => (
                            <button
                              key={f.id}
                              type="button"
                              onClick={() => setOrderStatusFilter(f.id)}
                              className={`px-3 py-1 rounded-full text-xs font-medium border transition ${
                                orderStatusFilter === f.id
                                  ? 'bg-blue-600 text-white border-blue-600'
                                  : 'bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100'
                              }`}
                            >
                              {f.label}
                            </button>
                          ))}
                        </div>
                        <input
                          type="text"
                          value={orderSearch}
                          onChange={(e) => setOrderSearch(e.target.value)}
                          placeholder="Tìm mã đơn hoặc tên dịch vụ..."
                          className="w-full md:w-64 px-3.5 py-1.5 rounded-xl border border-slate-300 text-xs focus:outline-none focus:border-blue-600"
                        />
                      </div>

                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-sm">
                          <thead>
                            <tr className="bg-slate-50 text-slate-500 uppercase text-[11px] tracking-wider border-b border-slate-200">
                              <th className="py-3 px-5">Mã đơn</th>
                              <th className="py-3 px-4">Tên dịch vụ</th>
                              <th className="py-3 px-4">Số lượng</th>
                              <th className="py-3 px-4">Tổng thanh toán</th>
                              <th className="py-3 px-4">Trạng thái</th>
                              <th className="py-3 px-4">Ngày đặt</th>
                              <th className="py-3 px-5 text-right">Hóa đơn</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 text-xs">
                            {filteredOrders.length === 0 ? (
                              <tr>
                                <td colSpan="7" className="py-8 text-center text-slate-500">
                                  Không có đơn hàng nào phù hợp.
                                </td>
                              </tr>
                            ) : (
                              filteredOrders.map((ord) => (
                                <tr key={ord.order_id} className="hover:bg-blue-50/30 transition-colors">
                                  <td className="py-3.5 px-5 font-mono font-bold text-blue-700">#{ord.order_id}</td>
                                  <td className="py-3.5 px-4 font-semibold text-slate-900">{ord.product}</td>
                                  <td className="py-3.5 px-4 text-slate-600">{ord.quantity || 1}</td>
                                  <td className="py-3.5 px-4 font-bold text-slate-900 whitespace-nowrap">{ord.total}</td>
                                  <td className="py-3.5 px-4 whitespace-nowrap">
                                    <span
                                      className={`px-2.5 py-1 rounded-full border text-[11px] font-semibold ${getOrderStatusBadge(
                                        ord.status
                                      )}`}
                                    >
                                      {ord.status}
                                    </span>
                                  </td>
                                  <td className="py-3.5 px-4 text-slate-500 whitespace-nowrap">
                                    {ord.created_at ? new Date(ord.created_at).toLocaleString('vi-VN') : '—'}
                                  </td>
                                  <td className="py-3.5 px-5 text-right whitespace-nowrap space-x-1.5">
                                    {!isOrderPaid(ord.status) && (
                                      <button
                                        type="button"
                                        onClick={() => setPayingOrder(ord)}
                                        className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold transition shadow-xs"
                                      >
                                        Thanh toán
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      onClick={() => handleViewOrder(ord.order_id)}
                                      className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 hover:border-blue-600 hover:text-blue-700 font-semibold transition"
                                    >
                                      Xem chi tiết
                                    </button>
                                  </td>
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    </section>

                    {/* Khung Tra cứu Hóa đơn nhanh & Chi tiết Hóa đơn đã chọn */}
                    <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                      <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-3">
                        <div>
                          <h3 className="text-sm font-bold text-slate-900">Tra cứu nhanh theo mã hóa đơn</h3>
                          <p className="text-xs text-slate-500 mt-0.5">
                            Nhập mã đơn hàng cần đối chiếu thông tin thanh toán và mã tham chiếu.
                          </p>
                        </div>
                        <form onSubmit={handleLookupSubmit} className="flex gap-2.5">
                          <input
                            type="text"
                            value={lookupOrderId}
                            onChange={(e) => setLookupOrderId(e.target.value)}
                            placeholder="Nhập mã đơn hàng (VD: 101)"
                            className="flex-1 px-3.5 py-2.5 rounded-xl border border-slate-300 text-sm focus:outline-none focus:border-blue-600"
                            required
                          />
                          <button
                            type="submit"
                            className="px-5 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold transition whitespace-nowrap"
                          >
                            Tra cứu
                          </button>
                        </form>
                      </div>

                      <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm">
                        <h3 className="text-sm font-bold text-slate-900 mb-3">Chi tiết Hóa đơn</h3>
                        {orderResult ? (
                          <div className="p-4 rounded-xl border border-slate-200 bg-slate-50 text-xs space-y-1.5">
                            <div className="flex items-center justify-between border-b border-slate-200 pb-2 mb-2">
                              <span className="font-bold text-sm text-slate-900">Đơn hàng #{orderResult.order_id}</span>
                              <span
                                className={`px-2.5 py-0.5 rounded-full border font-semibold text-[11px] ${getOrderStatusBadge(
                                  orderResult.status
                                )}`}
                              >
                                {orderResult.status}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Khách hàng:</span>{' '}
                              <span className="font-semibold text-slate-900">{orderResult.customer_name}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Dịch vụ:</span>{' '}
                              <span className="font-medium text-slate-800">
                                {orderResult.product} (SL: {orderResult.quantity || 1})
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Tổng thanh toán:</span>{' '}
                              <span className="font-bold text-blue-700">{orderResult.total}</span>
                            </div>
                            <div className="font-mono text-[11px] text-slate-600 pt-1">
                              Mã tham chiếu: {orderResult.card_masked || '—'}
                            </div>
                            {!isOrderPaid(orderResult.status) && (
                              <div className="pt-2">
                                <button
                                  type="button"
                                  onClick={() => setPayingOrder(orderResult)}
                                  className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold transition shadow-xs"
                                >
                                  💳 Thanh toán chuyển khoản ngân hàng
                                </button>
                              </div>
                            )}
                          </div>
                        ) : (
                          <p className="text-xs text-slate-400 italic py-4">
                            Chọn nút &quot;Xem chi tiết&quot; ở bảng đơn hàng hoặc nhập mã hóa đơn bên trái để hiển thị.
                          </p>
                        )}
                      </div>
                    </section>
                  </>
                )}
              </div>
            )}
          </>
        )}
      </main>

      {/* Footer */}
      <footer className="bg-white border-t border-slate-200 mt-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
          <span>© 2026 CloudViet Enterprise Infrastructure. All rights reserved.</span>
          <a
            href="/"
            onClick={(e) => {
              if (onSwitchToSoc) {
                e.preventDefault();
                onSwitchToSoc();
              }
            }}
            className="text-slate-500 hover:text-blue-600 transition"
          >
            Cổng quản trị nội bộ →
          </a>
        </div>
      </footer>

      {/* Chatbot Tư vấn Gói Dịch vụ nổi (chỉ hiện khi IP chưa bị chặn) */}
      {!accessStatus.is_blocked && (
        <ChatAdvisorWidget
          clientUser={clientUser}
          onOrderProduct={handlePlaceOrder}
          orderingProductId={orderingProductId}
          onWafBlocked={checkStatusAndProducts}
        />
      )}

      {/* Modal Thanh toán Chuyển khoản Ngân hàng Việt Nam (VietQR) */}
      {payingOrder && (
        <BankPaymentModal
          order={payingOrder}
          onClose={() => setPayingOrder(null)}
          onSuccess={async (updatedOrder, bank) => {
            setPayingOrder(null);
            setOrderResult(updatedOrder);
            setPortalAlert({
              type: 'success',
              text: `Thanh toán thành công đơn #${updatedOrder.order_id} qua ${bank.shortName}! Trạng thái đã chuyển sang "Đã thanh toán".`,
            });
            await loadOrdersIfLoggedIn();
          }}
        />
      )}

      {/* Modal Đăng nhập / Đăng ký Khách hàng */}
      {showAuthModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-slate-900">
                {authMode === 'login' ? 'Đăng nhập Khách hàng' : 'Đăng ký Tài khoản mới'}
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
                  placeholder="Nhập tên đăng nhập"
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
                  : 'Tạo tài khoản'}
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
                  Chưa có tài khoản? Đăng ký ngay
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
