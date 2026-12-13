/**
 * A Wi-Fi adapter that has stopped scanning mid-survey, and its return.
 *
 * A survey that hears nothing records nothing, which is right for an empty
 * street and exactly what airplane mode, a radio that did not come back after
 * resume, or a driver refusing every scan request also look like. The engine
 * tells them apart (`engine/scanner/scan_health.py`) and says so with
 * `scan_stalled`; `scan_resumed` when the radio is heard again. The survey is
 * never stopped for it: losing the adapter outright is `scan_error`'s.
 *
 * Shown as the other survey warnings are: a toast when it happens, and a
 * badge in the top bar for as long as it lasts (`scanStall` in the engine
 * store), cleared on recovery or when the survey is started or stopped.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`.
 */
import { engineIPC } from '../ipc';
import { useEngineStore } from '../../stores/engineStore';
import type { EngineMessage, ScanStall } from '../../types/engine';
import type { RouterContext } from './context';

/** The payload as a `ScanStall`, or null when it is not one. */
export function toScanStall(data: unknown): ScanStall | null {
  const d = (data ?? {}) as Record<string, unknown>;
  if (typeof d.message !== 'string' || !d.message) return null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  return {
    reason: typeof d.reason === 'string' ? d.reason : 'unknown',
    message: d.message,
    error_code: typeof d.error_code === 'string' ? d.error_code : null,
    cycles: num(d.cycles),
    seconds: num(d.seconds),
  };
}

export function registerScanHealthEvents(ctx: RouterContext): () => void {
  const { showEngineToast } = ctx;

  const unsubStalled = engineIPC.on('scan_stalled', (msg: EngineMessage) => {
    const stall = toScanStall(msg.data);
    if (!stall) return;
    useEngineStore.setState({ scanStall: stall });
    showEngineToast(`WI-FI: ${stall.message}`, 'warning', 12000);
  });

  const unsubResumed = engineIPC.on('scan_resumed', (msg: EngineMessage) => {
    const had = useEngineStore.getState().scanStall;
    useEngineStore.setState({ scanStall: null });
    if (!had) return;
    const data = (msg.data ?? {}) as { message?: unknown };
    showEngineToast(
      `WI-FI: ${typeof data.message === 'string' && data.message
        ? data.message : 'The Wi-Fi adapter is scanning again.'}`,
      'info', 6000,
    );
  });

  return () => {
    unsubStalled();
    unsubResumed();
  };
}
