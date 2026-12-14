import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import { ConsoleErrorBoundary } from './components/ConsoleErrorBoundary.tsx';
import './styles/tokens.css';
import './styles/console.css';

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root #root element missing from index.html');
}

createRoot(rootEl).render(
  <StrictMode>
    <ConsoleErrorBoundary>
      <App />
    </ConsoleErrorBoundary>
  </StrictMode>,
);
