/**
 * `sessionStorage` for zustand's `persist`, made safe to fail.
 *
 * Session, not local: what is kept here is the audit in front of the operator,
 * which has to survive a reload (the window refreshing, an engine reconnect that
 * reloads the page, a dev-mode hot reload) but not outlive the app. A sweep from
 * last week reappearing as "the current audit" when the app opens would be worse
 * than losing it; the History, in SQLite, is what keeps sweeps.
 *
 * Every access is guarded. Storage can be unavailable (tests under Node, a
 * locked-down WebView) and a write can exceed the quota on a very large sweep;
 * either way the app keeps working from memory, as it did before any of this.
 */
import { createJSONStorage } from 'zustand/middleware';

export const safeSessionStorage = createJSONStorage(() => ({
  getItem: (name: string) => {
    try { return globalThis.sessionStorage?.getItem(name) ?? null; } catch { return null; }
  },
  setItem: (name: string, value: string) => {
    try { globalThis.sessionStorage?.setItem(name, value); } catch { /* quota or unavailable */ }
  },
  removeItem: (name: string) => {
    try { globalThis.sessionStorage?.removeItem(name); } catch { /* unavailable */ }
  },
}));
