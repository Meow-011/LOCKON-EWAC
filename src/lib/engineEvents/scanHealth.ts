/**
 * A Wi-Fi adapter that has stopped scanning mid-survey, and its return.
 *
 * A survey that hears nothing records nothing, which is right for an empty
 * street and exactly what airplane mode, a radio that did not come back after
 * resume, or a driver refusing every scan request also look like. The engine
 * tells them apart (`engine/scanner/scan_health.py`) and says so with
 * `scan_stalled`; `scan_resumed` when the radio is heard again. With a driver
 * that does not say when a scan has finished it sometimes cannot tell, and says
 * that instead (`certain: false`). The survey is
 * never stopped for it: losing the adapter outright is `scan_error`'s.
 *
 * Both are written into the mission's record, so the report says which part of
 * the route was driven with nothing listening. Through v2.1.4 they were not,
 * and that part was reported as surveyed.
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
import { STALL_DETAIL } from '../wifiOutages';
import { firstUnsureOfRun, wifiFaultOver, wifiFaultStarted } from './wifiFaults';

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
    unsure: d.certain === false,
  };
}

export function registerScanHealthEvents(ctx: RouterContext): () => void {
  const { showEngineToast } = ctx;

  const unsubStalled = engineIPC.on('scan_stalled', (msg: EngineMessage) => {
    const stall = toScanStall(msg.data);
    if (!stall) return;
    useEngineStore.setState({ scanStall: stall });
    const why = (msg.data as { why?: unknown }).why;
    const reason = typeof why === 'string' && why ? why : '';
    // Dated from the first bad scan: the engine waits for several before it says so.
    if (stall.unsure) {
      wifiFaultStarted('stall', 'SCAN_ERROR', reason || 'nothing was heard', stall.seconds, false);
      // With such a driver every quiet road is one; the badge shows each.
      if (!firstUnsureOfRun()) return;
    } else {
      wifiFaultStarted('stall', 'SCAN_ERROR', `${STALL_DETAIL}${reason ? `: ${reason}` : ''}.`, stall.seconds);
    }
    showEngineToast(`WI-FI: ${stall.message}`, 'warning', 12000);
  });

  const unsubResumed = engineIPC.on('scan_resumed', (msg: EngineMessage) => {
    wifiFaultOver(['stall'], 'The Wi-Fi adapter is scanning again.');
    const had = useEngineStore.getState().scanStall;
    useEngineStore.setState({ scanStall: null });
    if (!had || had.unsure) return;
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
