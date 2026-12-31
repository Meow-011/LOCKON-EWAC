/** LOCKON EWAC — Global Keyboard Shortcuts */
import { useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useUIStore } from '../stores/uiStore';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { pauseSurvey, resumeSurvey, startSurvey } from '../lib/surveyControl';

const NAV_KEYS: Record<string, string> = {
  '1': '/',
  '2': '/intrusion',
  '3': '/reports',
  '4': '/settings',
};

export function useKeyboardShortcuts() {
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      // Ignore when typing in input/textarea/contenteditable
      const target = e.target as HTMLElement;
      if (
        target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.isContentEditable
      ) {
        return;
      }

      // ── Ctrl+1 through Ctrl+4 — Quick navigation ──
      if (e.ctrlKey && !e.shiftKey && !e.altKey && NAV_KEYS[e.key]) {
        e.preventDefault();
        const path = NAV_KEYS[e.key];
        if (location.pathname !== path) {
          navigate(path);
        }
        return;
      }

      // ── Ctrl+B — Toggle sidebar ──
      if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key === 'b') {
        e.preventDefault();
        useUIStore.getState().toggleSidebar();
        return;
      }

      // ── Ctrl+S — Toggle wardriving scan ──
      if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key === 's') {
        e.preventDefault();
        // Held down, the key repeats some thirty times a second, and each
        // repeat was a press: a PAUSE and a RESUME written for every one.
        if (e.repeat) return;
        // The buttons' own functions, so an offline engine is said here too.
        if (useEngineStore.getState().scanning) pauseSurvey(' (Ctrl+S)');
        else if (useMissionStore.getState().activeMission) void resumeSurvey(' (Ctrl+S)');
        else void startSurvey();
        return;
      }

      // ── Ctrl+, — Jump to Settings ──
      if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key === ',') {
        e.preventDefault();
        if (location.pathname !== '/settings') {
          navigate('/settings');
        }
        return;
      }

      // ── F11 — Toggle fullscreen ──
      if (e.key === 'F11') {
        e.preventDefault();
        import('@tauri-apps/api/window').then(({ getCurrentWindow }) => {
          const win = getCurrentWindow();
          win.isFullscreen().then((isFs) => {
            win.setFullscreen(!isFs);
          });
        }).catch(console.error);
        return;
      }

      // ── Escape — Close drawers/modals ──
      if (e.key === 'Escape') {
        window.dispatchEvent(new CustomEvent('lockon:escape'));
        return;
      }
    };

    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [navigate, location.pathname]);
}
