/**
 * What every group of engine handlers shares: the store actions, read through
 * `getState()`, and the few things routing cannot do itself.
 */
import { useEngineStore } from '../../stores/engineStore';
import { useMissionStore } from '../../stores/missionStore';
import { useIntrusionStore } from '../../stores/intrusionStore';

export type ToastType = 'error' | 'warning' | 'info' | 'success';

/**
 * The few things routing cannot do by itself.
 *
 * Deliberately small. Anything that can be expressed as "write this to a store"
 * belongs in a handler, not here — the point of the split is that the visible
 * surface is the exception rather than the rule.
 */
export interface EngineRouterHooks {
  /** Show a transient message to the operator. */
  showToast(message: string, type?: ToastType, duration?: number): void;
  /** Record a connection failure for the offline banner, or clear it with null. */
  setConnError(message: string | null): void;
  /**
   * Audible cue for a newly seen access point; louder for a high-risk one.
   *
   * Optional, and that is the point: a test registers the handlers without it
   * and the routing runs unchanged. Web Audio has nothing to say about whether
   * an access point was stored correctly.
   */
  sonarPing?(isHighRisk: boolean): void;
}

/**
 * Aliases, so the handlers read exactly as they did inside the component and
 * every move since could be verified rather than reviewed line by line.
 */
export function routerContext(hooks: EngineRouterHooks) {
  const setConnected = (v: boolean) => useEngineStore.getState().setConnected(v);
  const updateStatus = (...a: Parameters<ReturnType<typeof useEngineStore.getState>['updateStatus']>) =>
    useEngineStore.getState().updateStatus(...a);
  const setGpsFix = (...a: Parameters<ReturnType<typeof useEngineStore.getState>['setGpsFix']>) =>
    useEngineStore.getState().setGpsFix(...a);
  const addAccessPoint = (...a: Parameters<ReturnType<typeof useMissionStore.getState>['addAccessPoint']>) =>
    useMissionStore.getState().addAccessPoint(...a);
  const stopIntrusion = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['stopIntrusion']>) =>
    useIntrusionStore.getState().stopIntrusion(...a);
  const setProgress = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['setProgress']>) =>
    useIntrusionStore.getState().setProgress(...a);
  const addHost = (...a: Parameters<ReturnType<typeof useIntrusionStore.getState>['addHost']>) =>
    useIntrusionStore.getState().addHost(...a);
  const showEngineToast = hooks.showToast;
  const setConnError = hooks.setConnError;
  const playSonarPing = (isHighRisk: boolean) => hooks.sonarPing?.(isHighRisk);
  return {
    setConnected, updateStatus, setGpsFix, addAccessPoint, stopIntrusion,
    setProgress, addHost, showEngineToast, setConnError, playSonarPing,
  };
}

export type RouterContext = ReturnType<typeof routerContext>;
