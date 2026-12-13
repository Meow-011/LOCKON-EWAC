/** LOCKON EWAC — Global Keyboard Shortcuts */
import { useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useUIStore } from '../stores/uiStore';
import { useEngineStore } from '../stores/engineStore';
import { useMissionStore } from '../stores/missionStore';
import { engineIPC } from '../lib/ipc';
import { createMission, recordMissionEvent } from '../lib/wardrivingDB';
import type { Mission } from '../types/models';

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
        const { connected, scanning, config } = useEngineStore.getState();
        if (!connected) return;

        if (scanning) {
          // Stop scan
          engineIPC.send('stop_scan').catch(console.error);
          useEngineStore.getState().setScanning(false);
          // As the PAUSE button does: the report explains the stretch.
          const paused = useMissionStore.getState().activeMission;
          if (paused) {
            recordMissionEvent(paused.id, 'PAUSED', 'Paused by the operator (Ctrl+S).').catch(console.error);
            useMissionStore.getState().notePathPause();
          }
        } else {
          // Start scan — create mission if needed
          const { activeMission, startMission } = useMissionStore.getState();
          if (activeMission) {
            // Resume existing mission, in the mode it was recorded in; the
            // override switch only decides how a new mission starts.
            engineIPC.send('start_scan', {
              mission_id: activeMission.id,
              simulate: Number(activeMission.is_simulated) === 1,
              com_port: config.comPort,
              baud_rate: config.baudRate,
              interface_name: config.interfaceName,
              scan_interval: config.scanInterval,
            }).catch(console.error);
            useEngineStore.getState().setScanning(true);
            recordMissionEvent(activeMission.id, 'RESUMED', 'Resumed by the operator (Ctrl+S).').catch(console.error);
            useMissionStore.getState().notePathPause();
          } else {
            // Create new mission
            const missionName = `WARDESK-${new Date().toISOString().split('T')[0]}`;
            createMission(missionName, config.emulateHardware).then((missionId) => {
              const mission: Mission = {
                id: missionId,
                name: missionName,
                status: 'ACTIVE',
                start_time: new Date().toISOString(),
                created_at: new Date().toISOString(),
                is_simulated: config.emulateHardware ? 1 : 0,
              };
              startMission(mission);
              return engineIPC.send('start_scan', {
                mission_id: missionId,
                simulate: config.emulateHardware,
                com_port: config.comPort,
                baud_rate: config.baudRate,
                interface_name: config.interfaceName,
                scan_interval: config.scanInterval,
              }).then(() => {
                useEngineStore.getState().setScanning(true);
              });
            }).catch((err) => {
              // Ctrl+S used to fail completely silently here.
              console.error('[Scan] start failed:', err);
              window.dispatchEvent(new CustomEvent('lockon:toast', {
                detail: { message: `Could not start scan: ${err}`, type: 'error' },
              }));
            });
          }
        }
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
