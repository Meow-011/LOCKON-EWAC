/**
 * Which network the rig is on: its context, joining one for an audit, and the
 * temporary profiles a join leaves behind.
 *
 * Registered by `registerEngineHandlers` in `src/lib/engineRouter.ts`, which
 * documents the contract every handler here keeps.
 */
import { engineIPC } from '../ipc';
import { visibleText } from '../html';
import { useEngineStore } from '../../stores/engineStore';
import type { EngineMessage, NetContext, JoinResult, JoinStage } from '../../types/engine';
import type { RouterContext } from './context';

export function registerNetworkEvents(ctx: RouterContext): () => void {
  const { showEngineToast } = ctx;

  /**
   * Which network this machine is on. Refreshed when the engine connects and
   * whenever a real scan starts, so the feed can show an IP for the one
   * access point that can honestly carry one.
   */
  const unsubNetContext = engineIPC.on('net_context', (msg: EngineMessage) => {
    useEngineStore.setState({ netContext: msg.data as unknown as NetContext });
  });

  /*
    Joining the network to be audited. The state carries the result and never
    the passphrase -- the request went straight to the engine.
  */
  const unsubJoinProgress = engineIPC.on('join_network_progress', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: string; stage?: string };
    useEngineStore.setState(s => ({
      join: { ...s.join, status: 'joining', ssid: d.ssid ?? s.join.ssid, stage: (d.stage as JoinStage) ?? null },
    }));
  });

  const unsubJoinDone = engineIPC.on('join_network_completed', (msg: EngineMessage) => {
    const result = msg.data as unknown as JoinResult;
    useEngineStore.setState({
      join: {
        status: result.ok ? 'done' : 'failed', ssid: result.ssid, stage: null,
        result, error: result.ok ? null : result.reason,
      },
    });
    if (!result.ok) {
      showEngineToast(`Could not join ${visibleText(result.ssid)}: ${result.reason ?? 'unknown reason'}`, 'error', 9000);
    } else if (result.bssid_matches === false) {
      showEngineToast(
        `Joined ${visibleText(result.ssid)} through ${result.bssid_joined}, not the radio that was selected. `
        + 'The audit covers the network; that specific access point was not the one joined.',
        'warning', 12000,
      );
    } else {
      showEngineToast(`Joined ${visibleText(result.ssid)}${result.ip ? ` as ${result.ip}` : ''}.`, 'success');
    }
    engineIPC.send('list_audit_profiles').catch(console.error);
  });

  const unsubJoinError = engineIPC.on('join_network_error', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: string | null; message?: string };
    useEngineStore.setState(s => ({
      join: { status: 'failed', ssid: d.ssid ?? s.join.ssid, stage: null, result: null, error: d.message ?? 'The join failed.' },
    }));
    showEngineToast(d.message ?? 'The join failed.', 'error', 9000);
  });

  const unsubForget = engineIPC.on('forget_network_completed', (msg: EngineMessage) => {
    const d = msg.data as { profile_name?: string; ok?: boolean; message?: string | null };
    if (d.ok) {
      showEngineToast('Temporary Wi-Fi profile removed. Windows will rejoin its usual network.', 'success');
      useEngineStore.setState({ join: { status: 'idle', ssid: null, stage: null, result: null, error: null } });
    } else {
      showEngineToast(d.message ?? 'The profile was not removed.', 'error', 9000);
    }
    engineIPC.send('list_audit_profiles').catch(console.error);
  });

  const unsubAuditProfiles = engineIPC.on('audit_profiles', (msg: EngineMessage) => {
    const names = (msg.data as { profiles?: unknown }).profiles;
    useEngineStore.setState({ auditProfiles: Array.isArray(names) ? names.filter((n): n is string => typeof n === 'string') : [] });
  });

  const unsubSavedProfile = engineIPC.on('saved_profile_status', (msg: EngineMessage) => {
    const d = msg.data as { ssid?: unknown; saved?: unknown };
    if (typeof d.ssid !== 'string') return;
    const saved = typeof d.saved === 'boolean' ? d.saved : null;
    useEngineStore.setState(s => ({ savedProfiles: { ...s.savedProfiles, [d.ssid as string]: saved } }));
  });

  return () => {
    unsubNetContext();
    unsubJoinProgress();
    unsubJoinDone();
    unsubJoinError();
    unsubForget();
    unsubAuditProfiles();
    unsubSavedProfile();
  };
}
