/**
 * Passive LAN discovery: the hosts it hears, its state and its counts.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 *
 * These lived in `PassiveSigintView`, which is mounted only while LAN AUDIT
 * shows its PASSIVE tab. The engine sends a host's first sighting once, so a
 * host heard while the operator was on another tab or page never reached the
 * store, the archive or the report; and a capture that ended meanwhile stayed
 * ACTIVE. The view now only reads the store.
 */
import { engineIPC } from '../ipc';
import { usePassiveSigintStore, type PassiveHost } from '../../stores/passiveSigintStore';
import type { EngineMessage } from '../../types/engine';

export function registerPassiveEvents(): () => void {
  const store = () => usePassiveSigintStore.getState();

  const unsubHost = engineIPC.on('passive_host', (msg: EngineMessage) => {
    if (msg.data) store().addPassiveHost(msg.data as unknown as PassiveHost);
  });

  // The authoritative counts: `passive_host` is rate limited per host, so the
  // engine's summary is what says how busy the segment really is.
  const unsubSummary = engineIPC.on('passive_summary', (msg: EngineMessage) => {
    const feed = (msg.data as any)?.feed;
    store().applyPassiveSummary(
      feed && typeof feed.suppressed_repeat_events === 'number'
        ? { suppressed_repeat_events: feed.suppressed_repeat_events,
            min_interval_seconds: Number(feed.min_interval_seconds) || 0 }
        : null
    );
  });

  // The engine sends a terminal `passive_stopped` on every exit path, so this
  // covers errors, timeouts and cancellation alike.
  const unsubStopped = engineIPC.on('passive_stopped', () => store().setActive(false));

  // Which adapter the engine actually listens on, to name it in the header.
  const unsubStarted = engineIPC.on('passive_started', (msg: EngineMessage) => {
    const d = (msg.data ?? {}) as { interface?: unknown; address?: unknown };
    store().setListening({
      interface: typeof d.interface === 'string' && d.interface ? d.interface : null,
      address: typeof d.address === 'string' && d.address ? d.address : null,
    });
  });

  return () => {
    unsubHost();
    unsubSummary();
    unsubStopped();
    unsubStarted();
  };
}
