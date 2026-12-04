import React, { useState, useRef, useEffect } from 'react';
import { sendClientChatbotMessage } from '../services/api';

const DEFAULT_QUICK_REPLIES = [
  'Thanh toán & xuất VAT?',
  'So sánh WAF và NGFW',
  'Gói dưới 3 triệu',
  'Đơn hàng của tôi',
];

const buildWelcomeMessage = (clientUser) => ({
  id: 'welcome',
  role: 'bot',
  text: clientUser
    ? `Xin chào ${clientUser.full_name || clientUser.username}! Mình là Trợ lý Tư vấn CloudViet Enterprise. Bạn cần giải đáp về thanh toán, triển khai, so sánh gói hay tìm dịch vụ phù hợp?`
    : 'Xin chào! Mình là Trợ lý Tư vấn CloudViet Enterprise. Bạn có thể hỏi mọi thắc mắc về cấu hình, thanh toán, hóa đơn VAT, thời gian triển khai hoặc nhờ mình tư vấn chọn gói phù hợp nhé!',
  recommended_products: [],
  blocked_prompt_injection: false,
});

const ChatAdvisorWidget = ({ clientUser, onOrderProduct, orderingProductId, onWafBlocked }) => {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState(() => [buildWelcomeMessage(clientUser)]);
  const [quickReplies, setQuickReplies] = useState(DEFAULT_QUICK_REPLIES);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [activeEngine, setActiveEngine] = useState('smart_mysql_advisor');
  const endRef = useRef(null);

  useEffect(() => {
    if (isOpen && endRef.current) {
      endRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isOpen, sending]);

  const handleReset = () => {
    setMessages([buildWelcomeMessage(clientUser)]);
    setQuickReplies(DEFAULT_QUICK_REPLIES);
    setInput('');
  };

  const handleSend = async (rawText) => {
    const text = (rawText !== undefined ? rawText : input).trim();
    if (!text || sending) return;

    const userMsg = {
      id: `u-${Date.now()}`,
      role: 'user',
      text,
    };
    const historyPayload = messages
      .filter((m) => m.id !== 'welcome' && m.text)
      .slice(-8)
      .map((m) => ({
        role: m.role === 'user' ? 'user' : 'bot',
        text: String(m.text).slice(0, 500),
      }));

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setSending(true);

    try {
      const res = await sendClientChatbotMessage(text, historyPayload);
      if (res?.engine) {
        setActiveEngine(res.engine);
      }
      setMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now()}`,
          role: 'bot',
          text: res?.reply || 'Mình đã ghi nhận yêu cầu của bạn.',
          recommended_products: Array.isArray(res?.recommended_products) ? res.recommended_products : [],
          blocked_prompt_injection: Boolean(res?.blocked_prompt_injection),
        },
      ]);
      if (Array.isArray(res?.quick_replies) && res.quick_replies.length > 0) {
        setQuickReplies(res.quick_replies);
      }
    } catch (err) {
      const status = err?.response?.status;
      const detail = err?.response?.data?.detail || 'Không thể kết nối trợ lý tư vấn lúc này. Vui lòng thử lại.';
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'bot',
          text: status === 403 ? `🚫 ${detail}` : `⚠️ ${detail}`,
          recommended_products: [],
          blocked_prompt_injection: status === 403,
        },
      ]);
      if (status === 403 && onWafBlocked) {
        onWafBlocked();
      }
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    handleSend();
  };

  return (
    <div className="fixed bottom-5 right-5 z-40 flex flex-col items-end">
      {/* Khung hội thoại Chatbot nổi */}
      {isOpen && (
        <div
          role="dialog"
          aria-label="Trợ lý Tư vấn CloudViet"
          className="mb-3 w-[calc(100vw-2.5rem)] sm:w-[395px] h-[520px] max-h-[75vh] bg-white border border-slate-200 rounded-2xl shadow-2xl flex flex-col overflow-hidden"
        >
          {/* Header */}
          <div className="bg-gradient-to-r from-slate-900 via-blue-950 to-indigo-950 text-white px-4 py-3 flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="relative w-9 h-9 rounded-xl bg-blue-500/25 border border-blue-400/40 flex items-center justify-center shrink-0">
                <svg className="w-5 h-5 text-blue-200" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 4v-4z" />
                </svg>
                <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-900" />
              </div>
              <div className="min-w-0">
                <h3 className="text-sm font-bold leading-tight truncate">Trợ lý Tư vấn CloudViet</h3>
                <p className="text-[11px] text-blue-200/90 truncate">
                  {activeEngine === 'gemini_ai' ? 'Gemini AI • Trực tuyến' : 'Trực tuyến'}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={handleReset}
                title="Làm mới cuộc trò chuyện"
                className="p-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-white/10 transition"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                </svg>
              </button>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                title="Thu gọn"
                className="p-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-white/10 transition"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
          </div>

          {/* Nội dung tin nhắn */}
          <div className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-slate-50">
            {messages.map((msg) => (
              <div key={msg.id} className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}>
                <div
                  className={`max-w-[88%] px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-line ${
                    msg.role === 'user'
                      ? 'bg-blue-600 text-white rounded-2xl rounded-br-sm shadow-sm'
                      : msg.blocked_prompt_injection
                      ? 'bg-amber-50 border border-amber-300 text-amber-950 rounded-2xl rounded-bl-sm shadow-sm'
                      : 'bg-white border border-slate-200 text-slate-800 rounded-2xl rounded-bl-sm shadow-sm'
                  }`}
                >
                  {msg.text}
                </div>

                {/* Thẻ gói dịch vụ gợi ý có nút đặt hàng 1 chạm */}
                {msg.recommended_products && msg.recommended_products.length > 0 && (
                  <div className="mt-2 w-full max-w-[95%] space-y-2">
                    {msg.recommended_products.map((prod) => (
                      <div
                        key={prod.id}
                        className="bg-white border border-slate-200 hover:border-blue-300 rounded-xl p-3 shadow-sm transition space-y-1.5"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <span className="inline-block text-[10px] font-semibold uppercase px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 border border-blue-100">
                              {prod.category}
                            </span>
                            <h4 className="font-bold text-slate-900 text-xs mt-1 leading-snug">{prod.name}</h4>
                          </div>
                          <span className="font-bold text-blue-700 text-[11px] whitespace-nowrap shrink-0">
                            {prod.price}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500 leading-relaxed line-clamp-2">{prod.desc}</p>
                        <div className="pt-1 flex items-center justify-between gap-2">
                          <span className="text-[10px] text-emerald-700 font-medium">{prod.stock}</span>
                          <button
                            type="button"
                            disabled={orderingProductId === prod.id}
                            onClick={() => onOrderProduct && onOrderProduct(prod)}
                            className="px-3 py-1 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-[11px] font-semibold transition"
                          >
                            {orderingProductId === prod.id ? 'Đang xử lý...' : 'Đăng ký ngay'}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}

            {sending && (
              <div className="flex items-start">
                <div className="bg-white border border-slate-200 text-slate-500 rounded-2xl rounded-bl-sm px-3.5 py-2 text-xs shadow-sm">
                  Đang tìm gói dịch vụ phù hợp...
                </div>
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Gợi ý câu hỏi nhanh */}
          <div className="px-3 py-2 bg-white border-t border-slate-100 flex flex-wrap gap-1.5 shrink-0">
            {quickReplies.map((q) => (
              <button
                key={q}
                type="button"
                disabled={sending}
                onClick={() => handleSend(q)}
                className="px-2.5 py-1 rounded-full bg-slate-100 hover:bg-blue-50 hover:text-blue-700 border border-slate-200 hover:border-blue-200 text-[11px] font-medium text-slate-700 transition disabled:opacity-50"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Ô nhập tin nhắn */}
          <form onSubmit={handleSubmit} className="p-3 bg-white border-t border-slate-200 flex items-center gap-2 shrink-0">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              maxLength={500}
              disabled={sending}
              placeholder="Đặt câu hỏi về gói dịch vụ, thanh toán, triển khai..."
              className="flex-1 px-3 py-2 rounded-xl border border-slate-300 text-xs text-slate-900 focus:outline-none focus:border-blue-600 disabled:bg-slate-50"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold transition shrink-0"
            >
              Gửi
            </button>
          </form>
        </div>
      )}

      {/* Nút bong bóng mở Chatbot nổi */}
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        className="group flex items-center gap-2.5 px-4 py-3 rounded-full bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white text-xs font-semibold shadow-lg shadow-blue-600/30 transition-all"
      >
        <span className="relative flex items-center justify-center">
          {isOpen ? (
            <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          ) : (
            <>
              <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path strokeLinecap="round" strokeLinejoin="round" d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 4v-4z" />
              </svg>
              <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-blue-600" />
            </>
          )}
        </span>
        <span>{isOpen ? 'Đóng trợ lý' : 'Tư vấn chọn gói'}</span>
      </button>
    </div>
  );
};

export default ChatAdvisorWidget;
