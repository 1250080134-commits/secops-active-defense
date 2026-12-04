import React, { useEffect, useState } from 'react';
import Dashboard from './pages/Dashboard';
import ClientPortal from './pages/ClientPortal';

const detectModeFromUrl = () => {
  if (typeof window === 'undefined') return 'soc';
  const path = window.location.pathname.toLowerCase();
  const search = window.location.search.toLowerCase();
  return path.includes('/client') || search.includes('mode=client') ? 'client' : 'soc';
};

const App = () => {
  const [viewMode, setViewMode] = useState(detectModeFromUrl);

  useEffect(() => {
    const onPopState = () => setViewMode(detectModeFromUrl());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Tự động đổi logo (favicon) và tiêu đề tab trình duyệt theo đúng phân hệ đang mở
  useEffect(() => {
    const isClient = viewMode === 'client';
    document.title = isClient
      ? 'CloudViet Enterprise — Dịch vụ Cloud & Bảo mật'
      : 'SecOps Active Defense — SOC Dashboard';

    let link = document.getElementById('app-favicon');
    if (!link) {
      link = document.createElement('link');
      link.id = 'app-favicon';
      link.rel = 'icon';
      link.type = 'image/svg+xml';
      document.head.appendChild(link);
    }
    link.href = isClient ? '/favicon-client.svg' : '/favicon-soc.svg';
  }, [viewMode]);

  const switchMode = (nextMode) => {
    const nextPath = nextMode === 'client' ? '/client' : '/';
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, '', nextPath);
    }
    setViewMode(nextMode);
  };

  if (viewMode === 'client') {
    return <ClientPortal onSwitchToSoc={() => switchMode('soc')} />;
  }

  return <Dashboard onSwitchToClient={() => switchMode('client')} />;
};

export default App;
