import React, { useMemo, useRef, useState } from 'react';
import {
  createAdminProduct,
  updateAdminProduct,
  deleteAdminProduct,
  importAdminProductsCsv,
  exportAdminProductsCsv,
} from '../services/api';

const SAMPLE_CSV_CONTENT = `\ufeffname,category,price_vnd,price_display,stock_label,description
Gói Cloud Storage S3 Enterprise 5TB,Lưu trữ Đám mây,2400000,2.400.000 VNĐ/tháng,Sẵn sàng,"Cung cấp 5TB lưu trữ đối tượng tương thích Amazon S3, sao chép đa vùng 3 bản, mã hóa AES-256 và miễn phí băng thông nội bộ."
Dịch vụ Bảo vệ Email Doanh nghiệp Anti-Phishing,Bảo mật Email,1600000,1.600.000 VNĐ/tháng,Sẵn sàng,"Bảo vệ tối đa 100 hộp thư doanh nghiệp khỏi email lừa đảo (Phishing), file đính kèm mã độc, tự động xác thực SPF/DKIM/DMARC."
`;

const PRESET_CATEGORIES = [
  'Hạ tầng Cloud',
  'Bảo mật Web',
  'Chứng chỉ Bảo mật',
  'Sao lưu & Phục hồi',
  'Cơ sở Dữ liệu',
  'Vận hành SOC',
  'Thiết bị Mạng',
  'Kiểm định Bảo mật',
  'Lưu trữ Đám mây',
  'Bảo mật Email',
];

const ProductsAdminPanel = ({ products, isAdmin, onNotify, onReload }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [showImportBox, setShowImportBox] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [busyId, setBusyId] = useState(null);

  const [form, setForm] = useState({
    name: '',
    category: 'Hạ tầng Cloud',
    price_vnd: '',
    price_display: '',
    stock_label: 'Sẵn sàng',
    description: '',
  });

  const fileInputRef = useRef(null);
  const [csvFileMeta, setCsvFileMeta] = useState(null); // { filename, size, content, previewLines }
  const [importing, setImporting] = useState(false);

  const stats = useMemo(() => {
    const activeCount = products.filter((p) => p.is_active).length;
    const catCount = new Set(products.map((p) => p.category).filter(Boolean)).size;
    return { total: products.length, activeCount, catCount };
  }, [products]);

  const filteredProducts = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return products;
    return products.filter(
      (p) =>
        (p.name || '').toLowerCase().includes(q) ||
        (p.category || '').toLowerCase().includes(q) ||
        (p.description || '').toLowerCase().includes(q)
    );
  }, [products, searchTerm]);

  const handleCreateProduct = async (e) => {
    e.preventDefault();
    if (!isAdmin || submitting) return;
    const priceNum = parseInt(String(form.price_vnd).replace(/[^0-9]/g, ''), 10) || 0;
    setSubmitting(true);
    try {
      const created = await createAdminProduct({
        name: form.name.trim(),
        category: form.category.trim() || 'Hạ tầng Cloud',
        price_vnd: priceNum,
        price_display: form.price_display.trim() || undefined,
        stock_label: form.stock_label.trim() || 'Sẵn sàng',
        description: form.description.trim(),
        is_active: true,
      });
      onNotify(
        'success',
        `Đã thêm sản phẩm mới #${created.id}: ${created.name} (${created.price_display}) vào MySQL!`
      );
      setForm({
        name: '',
        category: 'Hạ tầng Cloud',
        price_vnd: '',
        price_display: '',
        stock_label: 'Sẵn sàng',
        description: '',
      });
      setShowAddForm(false);
      await onReload();
    } catch (err) {
      onNotify('error', 'Thêm sản phẩm thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleFileChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) {
      setCsvFileMeta(null);
      return;
    }
    try {
      const text = await file.text();
      const lines = text.replace(/^\ufeff/, '').split(/\r?\n/).filter((l) => l.trim());
      setCsvFileMeta({
        filename: file.name,
        size: file.size,
        content: text,
        rowCount: Math.max(0, lines.length - 1),
        previewLines: lines.slice(0, 5),
      });
    } catch (err) {
      onNotify('error', 'Không đọc được tệp CSV', err.message);
    }
  };

  const handleImportCsv = async () => {
    if (!isAdmin || !csvFileMeta || importing) return;
    setImporting(true);
    try {
      const res = await importAdminProductsCsv(csvFileMeta.filename, csvFileMeta.content);
      onNotify(
        'success',
        `📥 ${res.message}`,
        `Tệp: ${res.filename} | Thêm mới: ${res.inserted} | Cập nhật: ${res.updated} | Bỏ qua: ${res.skipped}`
      );
      setCsvFileMeta(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setShowImportBox(false);
      await onReload();
    } catch (err) {
      onNotify('error', 'Nhập tệp CSV thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setImporting(false);
    }
  };

  const handleDownloadSampleCsv = () => {
    const blob = new Blob([SAMPLE_CSV_CONTENT], { type: 'text/csv;charset=utf-8;' });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', 'mau_nhap_san_pham.csv');
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  };

  const handleExportCsv = async () => {
    setExporting(true);
    try {
      const fname = await exportAdminProductsCsv();
      onNotify('success', `📤 Đã xuất toàn bộ danh mục sản phẩm MySQL ra tệp ${fname}!`);
    } catch (err) {
      onNotify('error', 'Xuất danh mục CSV thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setExporting(false);
    }
  };

  const handleToggleActive = async (prod) => {
    if (!isAdmin) return;
    setBusyId(prod.id);
    try {
      await updateAdminProduct(prod.id, { is_active: !prod.is_active });
      onNotify(
        'success',
        `Đã ${prod.is_active ? 'ẩn' : 'mở bán lại'} gói "${prod.name}" trên Cổng khách hàng.`
      );
      await onReload();
    } catch (err) {
      onNotify('error', 'Cập nhật trạng thái thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (prod) => {
    if (!isAdmin) return;
    if (!window.confirm(`Xác nhận xóa gói "${prod.name}" khỏi CSDL MySQL?`)) return;
    setBusyId(prod.id);
    try {
      await deleteAdminProduct(prod.id);
      onNotify('success', `Đã xóa sản phẩm #${prod.id} (${prod.name}) khỏi bảng products.`);
      await onReload();
    } catch (err) {
      onNotify('error', 'Xóa sản phẩm thất bại', err?.response?.data?.detail || err.message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* 3 thẻ KPI tổng quan sản phẩm */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <p className="text-[11px] uppercase text-slate-400">Tổng gói dịch vụ</p>
          <p className="text-2xl font-bold text-cyan-400 mt-1">{stats.total}</p>
          <p className="text-[11px] text-slate-500 mt-0.5">Đồng bộ trực tiếp lên Cổng khách hàng</p>
        </div>
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <p className="text-[11px] uppercase text-slate-400">Đang mở bán</p>
          <p className="text-2xl font-bold text-emerald-400 mt-1">{stats.activeCount}</p>
          <p className="text-[11px] text-slate-500 mt-0.5">Hiển thị tại Cửa hàng &amp; Chatbot AI</p>
        </div>
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <p className="text-[11px] uppercase text-slate-400">Nhóm danh mục</p>
          <p className="text-2xl font-bold text-indigo-400 mt-1">{stats.catCount}</p>
          <p className="text-[11px] text-slate-500 mt-0.5">Hỗ trợ nhập/xuất hàng loạt qua CSV</p>
        </div>
      </div>

      {/* Thanh thao tác Admin: Thêm sản phẩm, Nhập CSV, Xuất CSV */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">
              Quản trị Danh mục Sản phẩm &amp; Nhập/Xuất File CSV
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {isAdmin
                ? 'Thêm sản phẩm trực tiếp hoặc nhập hàng loạt từ tệp CSV (Excel) lưu thẳng vào MySQL và hiển thị tức thì trên Cổng khách hàng.'
                : 'Tài khoản hiện tại chỉ có quyền xem danh mục. Chỉ Admin mới được thêm, xóa hoặc nhập tệp CSV.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setShowAddForm((prev) => !prev);
                    setShowImportBox(false);
                  }}
                  className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition"
                >
                  {showAddForm ? '✕ Đóng form thêm' : '+ Thêm sản phẩm mới'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowImportBox((prev) => !prev);
                    setShowAddForm(false);
                  }}
                  className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition"
                >
                  {showImportBox ? '✕ Đóng nhập CSV' : '📥 Nhập từ file CSV'}
                </button>
              </>
            )}
            <button
              type="button"
              onClick={handleDownloadSampleCsv}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition"
            >
              📄 Tải CSV mẫu
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={exporting}
              className="px-3 py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600 disabled:opacity-50 text-cyan-300 hover:text-white border border-cyan-700/70 text-xs font-medium transition"
            >
              {exporting ? 'Đang xuất...' : '📤 Xuất danh mục CSV'}
            </button>
          </div>
        </div>

        {/* Khung Nhập file CSV từ máy tính */}
        {isAdmin && showImportBox && (
          <div className="p-4 rounded-xl bg-slate-950 border border-emerald-800/70 space-y-3 text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div>
                <h3 className="font-semibold text-emerald-300">Nhập hàng loạt Sản phẩm từ tệp CSV (.csv)</h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Định dạng cột: <span className="font-mono text-slate-300">name, category, price_vnd, price_display, stock_label, description</span> (hỗ trợ cả UTF-8 Excel dấu phẩy hoặc chấm phẩy).
                </p>
              </div>
              <button
                type="button"
                onClick={handleDownloadSampleCsv}
                className="text-[11px] text-cyan-400 hover:underline whitespace-nowrap self-start"
              >
                Tải nhanh tệp mẫu (mau_nhap_san_pham.csv) ↓
              </button>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,.txt"
                onChange={handleFileChange}
                className="flex-1 text-xs text-slate-300 file:mr-3 file:py-2 file:px-3.5 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-slate-800 file:text-white hover:file:bg-slate-700 bg-slate-900 border border-slate-700 rounded-lg p-1.5"
              />
              <button
                type="button"
                disabled={!csvFileMeta || importing}
                onClick={handleImportCsv}
                className="px-4 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white font-semibold transition whitespace-nowrap"
              >
                {importing ? 'Đang nhập vào MySQL...' : '✓ Nhập dữ liệu vào MySQL'}
              </button>
            </div>

            {csvFileMeta && (
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-emerald-300 font-semibold">
                    Đã chọn: {csvFileMeta.filename} ({(csvFileMeta.size / 1024).toFixed(1)} KB • ~{csvFileMeta.rowCount} dòng sản phẩm)
                  </span>
                </div>
                <pre className="text-[11px] font-mono text-slate-400 overflow-x-auto whitespace-pre-wrap max-h-28">
                  {csvFileMeta.previewLines.join('\n')}
                </pre>
              </div>
            )}
          </div>
        )}

        {/* Form Thêm mới 1 sản phẩm */}
        {isAdmin && showAddForm && (
          <form
            onSubmit={handleCreateProduct}
            className="p-4 rounded-xl bg-slate-950 border border-indigo-800/70 space-y-3 text-xs"
          >
            <h3 className="font-semibold text-indigo-300">Thêm Gói Dịch vụ / Sản phẩm mới</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-400 mb-1">Tên gói dịch vụ *</label>
                <input
                  type="text"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="VD: Gói Cloud Storage S3 5TB"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Danh mục *</label>
                <input
                  type="text"
                  list="product-category-presets"
                  value={form.category}
                  onChange={(e) => setForm({ ...form, category: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                  required
                />
                <datalist id="product-category-presets">
                  {PRESET_CATEGORIES.map((c) => (
                    <option key={c} value={c} />
                  ))}
                </datalist>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Giá gốc (VNĐ) *</label>
                <input
                  type="number"
                  min="0"
                  step="10000"
                  value={form.price_vnd}
                  onChange={(e) => setForm({ ...form, price_vnd: e.target.value })}
                  placeholder="VD: 2400000"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Nhãn giá hiển thị (để trống tự sinh)</label>
                <input
                  type="text"
                  value={form.price_display}
                  onChange={(e) => setForm({ ...form, price_display: e.target.value })}
                  placeholder="VD: 2.400.000 VNĐ/tháng"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Tình trạng cung cấp</label>
                <input
                  type="text"
                  value={form.stock_label}
                  onChange={(e) => setForm({ ...form, stock_label: e.target.value })}
                  placeholder="Sẵn sàng"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                />
              </div>
              <div className="sm:col-span-2 lg:col-span-3">
                <label className="block text-slate-400 mb-1">Mô tả chi tiết quyền lợi cung cấp cho khách hàng *</label>
                <textarea
                  rows={2}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder="Nêu rõ thông số, dung lượng, số lượng website/máy chủ, cam kết SLA khách nhận được..."
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-white"
                  required
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="px-4 py-2 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800"
              >
                Hủy
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold"
              >
                {submitting ? 'Đang lưu...' : 'Lưu sản phẩm vào MySQL'}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Bảng danh sách sản phẩm */}
      <section className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <h3 className="text-base font-semibold text-white">Danh sách Sản phẩm trong MySQL ({filteredProducts.length})</h3>
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Tìm tên gói, danh mục hoặc mô tả..."
            className="w-full sm:w-64 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
          />
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950/70 text-slate-400 uppercase text-[11px] border-b border-slate-800">
                <th className="py-3 px-4">ID</th>
                <th className="py-3 px-4">Danh mục</th>
                <th className="py-3 px-4">Tên gói &amp; Quyền lợi</th>
                <th className="py-3 px-4">Giá bán</th>
                <th className="py-3 px-4">Trạng thái</th>
                <th className="py-3 px-4 text-right">Thao tác</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredProducts.length === 0 ? (
                <tr>
                  <td colSpan="6" className="py-8 text-center text-slate-500">
                    Không có sản phẩm nào phù hợp.
                  </td>
                </tr>
              ) : (
                filteredProducts.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-800/40">
                    <td className="py-3 px-4 font-mono text-slate-400">#{p.id}</td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded-full bg-indigo-950/80 text-indigo-300 border border-indigo-800 text-[11px] font-medium">
                        {p.category}
                      </span>
                    </td>
                    <td className="py-3 px-4 max-w-md">
                      <div className="font-semibold text-white">{p.name}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">{p.description}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="font-bold text-cyan-300">{p.price_display}</div>
                      <div className="text-[10px] text-slate-500">{p.stock_label}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${
                          p.is_active
                            ? 'bg-emerald-950 text-emerald-300 border-emerald-700'
                            : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}
                      >
                        {p.is_active ? 'Đang mở bán' : 'Đang ẩn'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        disabled={!isAdmin || busyId === p.id}
                        onClick={() => handleToggleActive(p)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 text-[11px]"
                      >
                        {p.is_active ? 'Ẩn gói' : 'Mở bán'}
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin || busyId === p.id}
                        onClick={() => handleDelete(p)}
                        className="px-2.5 py-1 rounded bg-rose-950/80 hover:bg-rose-600 disabled:opacity-40 text-rose-300 hover:text-white border border-rose-800 text-[11px]"
                      >
                        Xóa
                      </button>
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

export default ProductsAdminPanel;
