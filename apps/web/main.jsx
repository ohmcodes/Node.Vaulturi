import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './libs/cryptoSetup.js';
import './assets/styles.css';
import App from './App.jsx';

// Desktop app only: cache the app itself, so it still opens when the server is unreachable.
if (window.vaulturiDesktop && import.meta.env.PROD) navigator.serviceWorker?.register('/sw.js').catch(() => {});

// Refuse to run inside a frame (defense in depth; the server also sends frame-ancestors 'none').
if (window.top !== window.self) {
  document.body.textContent = 'Refusing to run inside a frame.';
} else {
  createRoot(document.getElementById('root')).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
