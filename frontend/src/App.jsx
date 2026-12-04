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
