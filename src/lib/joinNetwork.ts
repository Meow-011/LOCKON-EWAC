/**
 * Joining the network an access point belongs to, so its LAN can be audited.
 *
 * The engine decides (engine/scanner/wlan_join.py); this mirrors its rules so the
 * target drawer can say *why* a network cannot be joined before the operator
 * types anything, and keeps the passphrase out of every store. If the two ever
 * disagree the engine wins: it validates the request again and refuses with its
 * own reason.
 */
import { engineIPC } from './ipc';
import { useEngineStore } from '../stores/engineStore';
import type { NetContext } from '../types/engine';

export type JoinFamily = 'OPEN' | 'WPA2' | 'WPA3';

export interface JoinPlan {
  family: JoinFamily | null;
  needsPassphrase: boolean;
  /** Why this network cannot be joined from here, or null when it can. */
  refusal: string | null;
}

const REFUSALS: Record<string, string> = {
  ENTERPRISE: '802.1X (Enterprise) networks need an account and certificate trust this cannot set up honestly. Join through Windows, then audit.',
  WEP: 'WEP is a legacy cipher. Join through Windows if this audit really needs it.',
  WPA: 'WPA1 (TKIP) is legacy. Join through Windows if this audit really needs it.',
  UNKNOWN: 'This network\'s security type was not reported, so it cannot be joined from here. Join through Windows, then audit.',
};

/** Mirrors `wlan_join.family_of`. */
export function familyOf(encryption: string | null | undefined, authType: string | null | undefined): string {
  const auth = (authType ?? '').toLowerCase();
  if (auth.includes('enterprise') || auth.includes('802.1x')) return 'ENTERPRISE';
  const enc = (encryption ?? '').toUpperCase();
  if (enc === 'OPEN' || enc === 'NONE') return 'OPEN';
  if (!enc) return 'UNKNOWN';
  if (enc.startsWith('WPA3')) return 'WPA3';
  if (enc.startsWith('WPA2')) return 'WPA2';
  if (enc.startsWith('WPA')) return 'WPA';
  if (enc.startsWith('WEP')) return 'WEP';
  return enc;
}

export function joinPlan(ap: { ssid?: string | null; encryption?: string | null; auth_type?: string | null }): JoinPlan {
  if (!ap.ssid) {
    return { family: null, needsPassphrase: false, refusal: 'A hidden network cannot be joined from here: its name is not broadcast.' };
  }
  const family = familyOf(ap.encryption, ap.auth_type);
  if (family === 'OPEN' || family === 'WPA2' || family === 'WPA3') {
    return { family, needsPassphrase: family !== 'OPEN', refusal: null };
  }
  return {
    family: null, needsPassphrase: false,
    refusal: REFUSALS[family] ?? `${family} networks cannot be joined from here. Join through Windows, then audit.`,
  };
}

/** What the drawer prints while a join is in progress. */
export const STAGE_TEXT: Record<string, string> = {
  // Not "adding": with no passphrase the saved profile is used and nothing is added.
  profile: 'Preparing the Wi-Fi profile…',
  connecting: 'Connecting…',
  address: 'Joined. Waiting for an address…',
};

/**
 * The radio a join uses.
 *
 * With two radios, the one that does not carry the default route: joining on
 * the radio this machine is using took it off its own network for the audit
 * while the second radio sat idle. A free (unconnected) radio is preferred to
 * one on another network. With one radio, the one netsh reported, as before.
 * Null lets Windows choose.
 */
export function joinInterface(net: NetContext | null | undefined): string | null {
  const radios = (net?.wireless_adapters ?? []).filter(a => a.interface);
  if (radios.length >= 2) {
    const spare = radios.filter(a => !a.default_route);
    const pick = spare.find(a => !a.connected) ?? spare[0];
    if (pick?.interface) return pick.interface;
  }
  return net?.interface ?? null;
}

/**
 * Ask the engine to join. The passphrase goes straight into the command and is
 * not kept anywhere: not in a store, not in the join state, not in a log.
 */
export async function startJoin(
  ap: { ssid?: string | null; ssid_hex?: string | null; bssid: string; encryption?: string | null; auth_type?: string | null },
  passphrase: string | null,
): Promise<void> {
  const plan = joinPlan(ap);
  if (plan.refusal || !ap.ssid) throw new Error(plan.refusal ?? 'This network cannot be joined.');
  useEngineStore.setState({
    join: { status: 'joining', ssid: ap.ssid, stage: null, result: null, error: null },
  });
  try {
    await engineIPC.send('join_network', {
      ssid: ap.ssid,
      // A name that is not UTF-8 is listed one character per octet; the
      // network is named by its octets (`AccessPoint.ssid_hex`).
      ...(ap.ssid_hex ? { ssid_hex: ap.ssid_hex } : {}),
      bssid: ap.bssid,
      encryption: ap.encryption ?? null,
      auth_type: ap.auth_type ?? null,
      passphrase: plan.needsPassphrase && passphrase ? passphrase : null,
      // A netsh adapter name, not the capture interface in Settings: those are
      // named differently, and netsh needs its own name for it.
      interface_name: joinInterface(useEngineStore.getState().netContext),
    });
  } catch (err) {
    useEngineStore.setState({
      join: { status: 'failed', ssid: ap.ssid, stage: null, result: null, error: String(err) },
    });
    throw err;
  }
}

/**
 * Ask whether Windows already remembers this network. The answer lands in
 * `engineStore.savedProfiles[ssid]`. Yes or no only: the stored passphrase is
 * never read, because a join without one lets Windows use it directly.
 */
export function checkSavedProfile(ssid: string): Promise<void> {
  return engineIPC.send('check_saved_profile', {
    ssid,
    // Windows keeps profiles per radio: asked of the one the join would use.
    interface_name: joinInterface(useEngineStore.getState().netContext),
  });
}

/**
 * Remove a temporary profile this tool created. Windows then rejoins its usual
 * network. From every radio: the join may have used either, and the name is this
 * tool's own, so nothing else can match it.
 */
export function forgetProfile(profileName: string): Promise<void> {
  return engineIPC.send('forget_network', {
    profile_name: profileName,
    interface_name: null,
  });
}
