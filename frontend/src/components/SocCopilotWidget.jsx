import React, { useState, useRef, useEffect } from 'react';
import { sendSocCopilotMessage } from '../services/api';

const DEFAULT_SOC_PROMPTS = [
  'Tóm tắt tình hình an ninh',
  'Phân tích cảnh báo mới nhất',
  'Top IP tấn công & trạng thái chặn',
  'Kiểm tra Vá ảo & sao lưu DR',
];

const buildWelcomeMessage = (currentUser) => ({
  id: 'soc-welcome',
  role: 'bot',
  text: `Xin chào ${currentUser?.full_name || currentUser?.username || 'Kỹ sư SOC'}! Mình là SOC Copilot — trợ lý tóm tắt và phân tích nhật ký tấn công thời gian thực.\nBạn có thể bấm gợi ý bên dưới hoặc nhập lệnh như "Phân tích IP 203.0.113.5" hay "Cảnh báo mới nhất xử lý thế nào?".`,
  metrics: null,
  recommended_actions: [],
});

const SocCopilotWidget = ({
  currentUser,
  canModifySecurity,
  onIsolateTarget,
  onUnisolateTarget,
  onToggleVirtualPatch,
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState(() => [buildWelcomeMessage(currentUser)]);
  const [quickReplies, setQuickReplies] = useState(DEFAULT_SOC_PROMPTS);
  const [latestMetrics, setLatestMetrics] = useState(null);
  const [activeEngine, setActiveEngine] = useState('soc_mysql_analyzer');
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [runningActionKey, setRunningActionKey] = useState(null);
  const endRef = useRef(null);

  useEffect(() => {
    if (isOpen && endRef.current) {
      endRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isOpen, sending]);

  const handleReset = () => {
    setMessages([buildWelcomeMessage(currentUser)]);
    setQuickReplies(DEFAULT_SOC_PROMPTS);
    setLatestMetrics(null);
    setInput('');
  };

  const handleSend = async (rawText) => {
    const text = (rawText !== undefined ? rawText : input).trim();
    if (!text || sending) return;

    setMessages((prev) => [
      ...prev,
      { id: `u-${Date.now()}`, role: 'user', text },
    ]);
    setInput('');
    setSending(true);

    try {
      const res = await sendSocCopilotMessage(text);
      if (res?.engine) setActiveEngine(res.engine);
      if (res?.metrics) setLatestMetrics(res.metrics);
      setMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now()}`,
          role: 'bot',
          text: res?.reply || 'Đã hoàn tất phân tích dữ liệu SOC.',
          metrics: res?.metrics || null,
          recommended_actions: Array.isArray(res?.recommended_actions) ? res.recommended_actions : [],
        },
      ]);
      if (Array.isArray(res?.quick_replies) && res.quick_replies.length > 0) {
        setQuickReplies(res.quick_replies);
      }
    } catch (err) {
      const detail = err?.response?.data?.detail || 'Không thể kết nối SOC Copilot lúc này.';
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'bot',
          text: `⚠️ ${detail}`,
          recommended_actions: [],
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleExecuteAction = async (act) => {
    if (!canModifySecurity || runningActionKey) return;
    const key = `${act.type}:${act.target}`;
    setRunningActionKey(key);
    try {
      if (act.type === 'isolate_ip' && onIsolateTarget) {
        await onIsolateTarget(act.target);
      } else if (act.type === 'unisolate_ip' && onUnisolateTarget) {
        await onUnisolateTarget(act.target);
      } else if (act.type === 'enable_patch' && onToggleVirtualPatch) {
        await onToggleVirtualPatch(act.target, act.label || `Vá ảo ${act.target}`);
      }
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'bot',
          text: `✅ Đã thực thi lệnh: ${act.label}. Bạn có thể bấm "Tóm tắt tình hình an ninh" để kiểm tra lại trạng thái mới nhất.`,
          recommended_actions: [],
        },
      ]);
    } finally {
      setRunningActionKey(null);
    }
  };

  return (
    <div className="fixed bottom-5 right-5 z-40 flex flex-col items-end">
      {isOpen && (
        <div
          role="dialog"
          aria-label="SOC Copilot Phân tích Log"
          className="mb-3 w-[calc(100vw-2.5rem)] sm:w-[430px] h-[560px] max-h-[78vh] bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl shadow-black/60 flex flex-col overflow-hidden"
        >
          {/* Header SOC Copilot */}
          <div className="bg-gradient-to-r from-slate-950 via-indigo-950 to-slate-900 border-b border-slate-800 px-4 py-3 flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="relative w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center shrink-0">
                <svg className="w-5 h-5 text-cyan-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                </svg>
                <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-950" />
              </div>
              <div className="min-w-0">
                <h3 className="text-sm font-bold text-white leading-tight truncate">SOC Copilot • Phân tích Log</h3>
                <p className="text-[11px] text-cyan-300/90 truncate">
                  {activeEngine === 'gemini_ai'
                    ? 'Gemini AI • Telemetry thời gian thực'
                    : 'Phân tích sự cố thời gian thực'}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={handleReset}
                title="Làm mới phiên phân tích"
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
              </button>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                title="Thu gọn"
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
          </div>

          {/* Thanh chỉ số Telemetry nhanh */}
          {latestMetrics && (
            <div className="px-3.5 py-2 bg-slate-950/90 border-b border-slate-800 grid grid-cols-4 gap-2 text-center shrink-0">
              <div>
                <div className="text-[10px] text-slate-400 uppercase">Chưa xử lý</div>
                <div className="text-xs font-bold text-amber-400">{latestMetrics.open_alerts}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400 uppercase">Crit/High</div>
                <div className="text-xs font-bold text-rose-400">{latestMetrics.critical_high}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400 uppercase">IP Cô lập</div>
                <div className="text-xs font-bold text-cyan-400">{latestMetrics.blocked_ips}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400 uppercase">Vá ảo</div>
                <div className="text-xs font-bold text-emerald-400">{latestMetrics.active_patches}/3</div>
              </div>
            </div>
          )}

          {/* Nội dung phân tích */}
          <div className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-slate-950/70">
            {messages.map((msg) => (
              <div key={msg.id} className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}>
                <div
                  className={`max-w-[92%] px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-line ${
                    msg.role === 'user'
                      ? 'bg-indigo-600 text-white rounded-2xl rounded-br-sm shadow'
                      : 'bg-slate-900 border border-slate-700/90 text-slate-200 rounded-2xl rounded-bl-sm shadow'
                  }`}
                >
                  {msg.text}
                </div>

                {/* Nút thực thi Playbook đề xuất 1 chạm */}
                {msg.recommended_actions && msg.recommended_actions.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1.5 max-w-[95%]">
                    {msg.recommended_actions.map((act) => {
                      const key = `${act.type}:${act.target}`;
                      const isDanger = act.type === 'isolate_ip';
                      return (
                        <button
                          key={key}
                          type="button"
                          disabled={!canModifySecurity || runningActionKey !== null}
                          onClick={() => handleExecuteAction(act)}
                          title={canModifySecurity ? act.label : 'Tài khoản Viewer chỉ có quyền xem'}
                          className={`px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition disabled:opacity-45 ${
                            isDanger
                              ? 'bg-rose-950/80 hover:bg-rose-600 text-rose-200 hover:text-white border-rose-700'
                              : 'bg-emerald-950/80 hover:bg-emerald-600 text-emerald-200 hover:text-white border-emerald-700'
                          }`}
                        >
                          {runningActionKey === key ? 'Đang thực thi...' : `⚡ ${act.label}`}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}

            {sending && (
              <div className="flex items-start">
                <div className="bg-slate-900 border border-slate-700 text-cyan-300 rounded-2xl rounded-bl-sm px-3.5 py-2 text-xs">
                  Đang tổng hợp và phân tích log sự cố...
                </div>
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Gợi ý truy vấn SOC nhanh */}
          <div className="px-3 py-2 bg-slate-900 border-t border-slate-800 flex flex-wrap gap-1.5 shrink-0">
            {quickReplies.map((q) => (
              <button
                key={q}
                type="button"
                disabled={sending}
                onClick={() => handleSend(q)}
                className="px-2.5 py-1 rounded-full bg-slate-800 hover:bg-indigo-600/30 hover:text-cyan-200 border border-slate-700 hover:border-cyan-600/60 text-[11px] font-medium text-slate-300 transition disabled:opacity-50"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Ô nhập lệnh cho kỹ sư SOC */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }}
            className="p-3 bg-slate-900 border-t border-slate-800 flex items-center gap-2 shrink-0"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              maxLength={600}
              disabled={sending}
              placeholder="Hỏi tóm tắt log, phân tích IP hoặc cảnh báo #ID..."
              className="flex-1 px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-semibold transition shrink-0"
            >
              Phân tích
            </button>
          </form>
        </div>
      )}

      {/* Nút bong bóng SOC Copilot góc phải dưới */}
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        className="flex items-center gap-2.5 px-4 py-3 rounded-full bg-gradient-to-r from-indigo-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold shadow-lg shadow-indigo-950/70 border border-cyan-400/30 transition-all"
      >
        <span className="relative flex items-center justify-center">
          {isOpen ? (
            <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          ) : (
            <>
              <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
              </svg>
              <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-indigo-600" />
            </>
          )}
        </span>
        <span>{isOpen ? 'Đóng SOC Copilot' : 'SOC Copilot'}</span>
      </button>
    </div>
  );
};

export default SocCopilotWidget;
