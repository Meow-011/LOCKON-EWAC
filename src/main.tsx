/** LOCKON EWAC — Entry Point */
import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './fonts.css';
import './index.css';
import { installCspReporter, cspViolations } from './lib/cspReporter';
import { installAppLog } from './lib/appLog';
import { setWorkerUrl } from 'maplibre-gl';
import maplibreWorkerUrl from 'maplibre-gl/dist/maplibre-gl-worker.mjs?worker&url';

/*
  MapLibre v6 is ESM-only and, under a bundler, cannot find its own worker:
  `import.meta.url` does not resolve to the worker file inside Vite's module
  graph, so every map would start without one. Set once, here, before any map
  exists. The worker is a same-origin file in the build, which is also why the
  CSP no longer needs `blob:` in `worker-src` (v5 built it from a Blob URL).
*/
setWorkerUrl(maplibreWorkerUrl);


/*
  Before React renders, so a violation while the first chunk loads is caught.

  A wrong Content-Security-Policy fails silently: the browser blocks the
  request, the feature stops working, and nothing says why. This turns that into
  a console line naming the directive and the blocked URI.
*/
installCspReporter();

/*
  Also before React renders: an error nothing catches, and a promise rejected
  that nothing awaits, go to the app's own log by name and message, masked, as
  an error boundary's do (src/lib/appLog.ts). The built app has no console, so
  until this they went nowhere.
*/
installAppLog();

// Reachable from the console and from an automated smoke test, which is the
// only way to ask "did anything get blocked?" after the fact rather than
// needing to have been watching when it happened.
(window as unknown as Record<string, unknown>).__lockonCspViolations = cspViolations;

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
