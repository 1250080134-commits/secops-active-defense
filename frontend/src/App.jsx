import React, { useState } from 'react';
import Dashboard from './pages/Dashboard';
import ClientPortal from './pages/ClientPortal';

const App = () => {
  const [viewMode, setViewMode] = useState(() => {
    if (typeof window !== 'undefined') {
      const path = window.location.pathname.toLowerCase();
      const search = window.location.search.toLowerCase();
      if (path.includes('/client') || search.includes('mode=client')) {
        return 'client';
      }
    }
    return 'soc';
  });

  if (viewMode === 'client') {
    return <ClientPortal onSwitchToSoc={() => setViewMode('soc')} />;
  }

  return <Dashboard onSwitchToClient={() => setViewMode('client')} />;
};

export default App;
