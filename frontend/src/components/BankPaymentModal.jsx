import React, { useMemo, useState } from 'react';
import { payClientOrder } from '../services/api';

const VN_BANKS = [
  {
    code: 'VCB',
    shortName: 'Vietcombank',
    fullName: 'TMCP Ngoại thương Việt Nam (Vietcombank)',
    accountNo: '1028 6688 9999',
    rawAccount: '102866889999',
    branch: 'CN Sở Giao Dịch TP.HCM',
    badgeClass: 'bg-emerald-700 text-white',
    ringClass: 'border-emerald-600 bg-emerald-50 text-emerald-900',
  },
  {
    code: 'MB',
    shortName: 'MB Bank',
    fullName: 'TMCP Quân đội (MB Bank)',
    accountNo: '0988 6688 9999',
    rawAccount: '098866889999',
    branch: 'CN Điện Biên Phủ',
    badgeClass: 'bg-indigo-700 text-white',
    ringClass: 'border-indigo-600 bg-indigo-50 text-indigo-900',
  },
  {
    code: 'TCB',
    shortName: 'Techcombank',
    fullName: 'TMCP Kỹ thương Việt Nam (Techcombank)',
    accountNo: '1903 8866 9999 01',
    rawAccount: '19038866999901',
    branch: 'CN Sài Gòn',
    badgeClass: 'bg-rose-700 text-white',
    ringClass: 'border-rose-600 bg-rose-50 text-rose-900',
  },
  {
    code: 'BIDV',
    shortName: 'BIDV',
    fullName: 'TMCP Đầu tư & Phát triển Việt Nam (BIDV)',
    accountNo: '1221 0000 8899 66',
    rawAccount: '12210000889966',
    branch: 'CN TP.HCM',
    badgeClass: 'bg-sky-700 text-white',
    ringClass: 'border-sky-600 bg-sky-50 text-sky-900',
  },
  {
    code: 'ACB',
    shortName: 'ACB',
    fullName: 'TMCP Á Châu (ACB)',
    accountNo: '8866 9988',
    rawAccount: '88669988',
    branch: 'CN Hội Sở Chính',
    badgeClass: 'bg-blue-700 text-white',
    ringClass: 'border-blue-600 bg-blue-50 text-blue-900',
  },
  {
    code: 'ICB',
    shortName: 'VietinBank',
    fullName: 'TMCP Công thương Việt Nam (VietinBank)',
    accountNo: '1180 0299 8866',
    rawAccount: '118002998866',
    branch: 'CN 1 TP.HCM',
    badgeClass: 'bg-cyan-700 text-white',
    ringClass: 'border-cyan-600 bg-cyan-50 text-cyan-900',
  },
];

const ACCOUNT_HOLDER = 'CONG TY CO PHAN CLOUDVIET ENTERPRISE';

// Tạo ma trận QR trực quan ổn định (21x21 có 3 ô định vị chuẩn) dựa theo mã ngân hàng & mã đơn
const buildQrCells = (seedStr) => {
  const size = 21;
  let h = 2166136261;
  for (let i = 0; i < seedStr.length; i += 1) {
    h ^= seedStr.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const cells = [];
  const isFinderZone = (r, c) =>
    (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);

  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (isFinderZone(r, c)) continue;
      if ((r === 7 && c < 8) || (c === 7 && r < 8) || (r === 7 && c >= size - 8) || (c === size - 8 && r < 8) || (r === size - 8 && c < 8) || (c === 7 && r >= size - 8)) {
        continue;
      }
      if (r === 6 || c === 6) {
        if ((r + c) % 2 === 0) cells.push([r, c]);
        continue;
      }
      const v = Math.imul(h ^ (r * 73856093) ^ (c * 19349663), 2654435761) >>> 0;
      if ((v & 1) === 1 || (v % 5 === 0)) {
        cells.push([r, c]);
      }
    }
  }
  return cells;
};

const BankPaymentModal = ({ order, onClose, onSuccess }) => {
  const [selectedCode, setSelectedCode] = useState('VCB');
  const [transferRef, setTransferRef] = useState('');
  const [copiedField, setCopiedField] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const selectedBank = useMemo(
    () => VN_BANKS.find((b) => b.code === selectedCode) || VN_BANKS[0],
    [selectedCode]
  );

  const transferContent = `CLOUDVIET DH${order.order_id}`;
  const qrCells = useMemo(
    () => buildQrCells(`${selectedBank.code}|${selectedBank.rawAccount}|${order.order_id}|${order.total}`),
    [selectedBank, order]
  );

  const handleCopy = (fieldKey, value) => {
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopiedField(fieldKey);
    setTimeout(() => setCopiedField(''), 1800);
  };

  const handleConfirmPayment = async () => {
    if (submitting) return;
    setSubmitting(true);
    setErrorMsg('');
    try {
      const updated = await payClientOrder(order.order_id, {
        bank_code: selectedBank.code,
        transfer_ref: transferRef.trim() || undefined,
      });
      if (onSuccess) onSuccess(updated, selectedBank);
    } catch (err) {
      setErrorMsg(err?.response?.data?.detail || err.message || 'Không thể xác nhận thanh toán lúc này.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-slate-950/70 backdrop-blur-xs flex items-center justify-center p-4 z-50 overflow-y-auto">
      <div className="bg-white border border-slate-200 rounded-2xl max-w-2xl w-full shadow-2xl overflow-hidden my-auto">
        {/* Header */}
        <div className="bg-gradient-to-r from-slate-900 via-blue-950 to-indigo-950 text-white px-5 py-4 flex items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/40 text-emerald-300 text-[10px] font-bold tracking-wide uppercase">
                VietQR • NAPAS 247
              </span>
              <span className="text-xs font-mono text-blue-200">Đơn hàng #{order.order_id}</span>
            </div>
            <h3 className="text-base sm:text-lg font-bold mt-1">
              Thanh toán Chuyển khoản Ngân hàng Việt Nam
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="px-2.5 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-xs font-semibold transition"
          >
            ✕ Đóng
          </button>
        </div>

        <div className="p-5 space-y-5">
          {/* Chọn ngân hàng Việt Nam */}
          <div>
            <p className="text-xs font-semibold text-slate-700 mb-2">1. Chọn ngân hàng thụ hưởng:</p>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {VN_BANKS.map((bank) => {
                const active = bank.code === selectedBank.code;
                return (
                  <button
                    key={bank.code}
                    type="button"
                    onClick={() => setSelectedCode(bank.code)}
                    className={`px-3 py-2 rounded-xl border text-left transition flex items-center gap-2 ${
                      active
                        ? `${bank.ringClass} font-bold shadow-xs`
                        : 'border-slate-200 bg-white hover:bg-slate-50 text-slate-700'
                    }`}
                  >
                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-extrabold shrink-0 ${bank.badgeClass}`}>
                      {bank.code}
                    </span>
                    <span className="text-xs truncate">{bank.shortName}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {errorMsg && (
            <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs font-medium">
              {errorMsg}
            </div>
          )}

          {/* Khung QR + Thông tin chuyển khoản chi tiết */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-5 items-start">
            {/* Cột trái: Mã VietQR */}
            <div className="md:col-span-5 bg-slate-50 border border-slate-200 rounded-2xl p-4 flex flex-col items-center text-center space-y-2.5">
              <div className="flex items-center justify-between w-full text-[11px] font-bold">
                <span className={`px-2 py-0.5 rounded ${selectedBank.badgeClass}`}>{selectedBank.shortName}</span>
                <span className="text-blue-700">VietQR 24/7</span>
              </div>

              <div className="bg-white p-3 rounded-xl border border-slate-200 shadow-xs">
                <svg viewBox="0 0 21 21" className="w-40 h-40" shapeRendering="crispEdges" aria-label="Mã VietQR thanh toán">
                  <rect width="21" height="21" fill="#ffffff" />
                  {/* 3 ô định vị góc chuẩn QR */}
                  {[
                    [0, 0],
                    [14, 0],
                    [0, 14],
                  ].map(([x, y]) => (
                    <g key={`${x}-${y}`} transform={`translate(${x},${y})`}>
                      <rect x="0" y="0" width="7" height="7" fill="#0f172a" />
                      <rect x="1" y="1" width="5" height="5" fill="#ffffff" />
                      <rect x="2" y="2" width="3" height="3" fill="#0f172a" />
                    </g>
                  ))}
                  {qrCells.map(([r, c]) => (
                    <rect key={`${r}-${c}`} x={c} y={r} width="1" height="1" fill="#0f172a" />
                  ))}
                </svg>
              </div>

              <div className="text-[11px] text-slate-600 leading-relaxed">
                Quét mã bằng App ngân hàng hỗ trợ <strong>VietQR / NAPAS 247</strong> hoặc chuyển khoản theo thông tin bên cạnh.
              </div>
            </div>

            {/* Cột phải: Chi tiết tài khoản & nút xác nhận */}
            <div className="md:col-span-7 space-y-3 text-xs">
              <div className="bg-slate-50 border border-slate-200 rounded-2xl p-4 space-y-2.5">
                <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                  <span className="text-slate-500">Dịch vụ</span>
                  <span className="font-bold text-slate-900 text-right max-w-[65%] truncate" title={order.product}>
                    {order.product}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-slate-500">Ngân hàng</span>
                  <span className="font-semibold text-slate-900 text-right">{selectedBank.fullName}</span>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">Số tài khoản</span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono font-bold text-slate-900 text-sm">{selectedBank.accountNo}</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('acc', selectedBank.rawAccount)}
                      className="px-2 py-0.5 rounded bg-white border border-slate-300 hover:border-blue-600 text-[10px] font-semibold text-slate-700"
                    >
                      {copiedField === 'acc' ? '✓ Đã chép' : 'Sao chép'}
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-slate-500">Chủ tài khoản</span>
                  <span className="font-bold text-slate-900 text-right">{ACCOUNT_HOLDER}</span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-slate-500">Chi nhánh</span>
                  <span className="text-slate-700">{selectedBank.branch}</span>
                </div>

                <div className="flex items-center justify-between pt-1 border-t border-slate-200">
                  <span className="text-slate-500 font-medium">Số tiền chuyển</span>
                  <span className="text-base font-extrabold text-blue-700">{order.total}</span>
                </div>

                <div className="flex items-center justify-between gap-2 bg-amber-50 border border-amber-200 rounded-xl px-3 py-2">
                  <div>
                    <span className="text-[10px] uppercase font-semibold text-amber-800 block">Nội dung chuyển khoản</span>
                    <span className="font-mono font-bold text-amber-950 text-xs">{transferContent}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy('memo', transferContent)}
                    className="px-2.5 py-1 rounded-lg bg-white border border-amber-300 hover:bg-amber-100 text-[10px] font-bold text-amber-900 shrink-0"
                  >
                    {copiedField === 'memo' ? '✓ Đã chép' : 'Sao chép'}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">
                  Mã giao dịch ngân hàng (tùy chọn — để trống hệ thống tự cấp mã đối soát)
                </label>
                <input
                  type="text"
                  value={transferRef}
                  onChange={(e) => setTransferRef(e.target.value)}
                  maxLength={60}
                  placeholder={`VD: FT261204${order.order_id}`}
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 text-xs font-mono text-slate-900 focus:outline-none focus:border-blue-600"
                />
              </div>

              <div className="flex flex-col sm:flex-row gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleConfirmPayment}
                  disabled={submitting}
                  className="flex-1 py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-bold shadow-sm transition"
                >
                  {submitting ? 'Đang xác thực giao dịch...' : '✓ Tôi đã chuyển khoản — Xác nhận thanh toán'}
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  disabled={submitting}
                  className="py-2.5 px-4 rounded-xl border border-slate-300 hover:bg-slate-100 text-slate-700 text-xs font-semibold transition"
                >
                  Để sau
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default BankPaymentModal;
