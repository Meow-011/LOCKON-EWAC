/**
 * How a client proves it may join: a passphrase everyone shares, a per-user
 * login (802.1X), or nothing.
 *
 * `encryption` says how strong the cipher family is; it does not say this, and
 * in an organisation's audit this is often the finding: a corporate network on
 * a shared passphrase is one leaked password away from every device on it, and
 * revoking one person means changing it for everyone. The rule set scores
 * encryption only, so this is shown beside it and counted in the report, and
 * the operator -- who knows which networks are theirs -- reads it there.
 *
 * Read from `auth_type`, which comes from the WLAN API or netsh (see
 * engine/scanner/wlan_api.py). When neither answered, `auth_type` is empty and
 * the answer is `unknown`, never a guess: PyWiFi alone cannot tell Personal from
 * Enterprise, and calls WPA3 "WPA2".
 */

export type KeyManagement = 'open' | 'owe' | 'personal' | 'transition' | 'enterprise' | 'unknown';

interface ApSecurity {
  encryption?: string | null;
  auth_type?: string | null;
}

export function keyManagementOf(ap: ApSecurity): KeyManagement {
  const auth = (ap.auth_type ?? '').toLowerCase();
  const enc = (ap.encryption ?? '').toUpperCase();
  if (auth.includes('owe')) return 'owe';
  if (auth.includes('enterprise') || auth.includes('802.1x')) return 'enterprise';
  if (auth.includes('transition')) return 'transition';
  if (auth.includes('personal') || auth.includes('psk') || auth.includes('sae')) return 'personal';
  // WEP is a key every client shares; an open network has no key at all. Both
  // are known from the encryption alone, so they never count as unread.
  if (enc === 'WEP') return 'personal';
  if (enc === 'OPEN' || enc === 'NONE' || auth === 'open') return 'open';
  return 'unknown';
}

/** Short, for a table cell under the encryption family. */
export const KEY_MANAGEMENT_SHORT: Record<KeyManagement, string> = {
  open: 'no key',
  owe: 'OWE (no login)',
  personal: 'Personal',
  transition: 'WPA2 transition',
  enterprise: 'Enterprise',
  unknown: 'not read',
};

/** One sentence, for a tooltip or the target drawer. */
export const KEY_MANAGEMENT_EXPLANATION: Record<KeyManagement, string> = {
  open: 'No passphrase and no login: anyone in range can join.',
  owe: 'Enhanced Open: traffic is encrypted, but anyone in range can still join.',
  personal: 'Personal: one passphrase shared by every user. Anyone who has ever been given it can join, and removing one person means changing it for all.',
  transition: 'WPA3 transition mode: WPA3 is offered, but a WPA2 client is still accepted with the same shared passphrase, so the network is as strong as its WPA2 side.',
  enterprise: 'Enterprise (802.1X): each user signs in with their own credentials, which can be revoked one at a time.',
  unknown: 'Windows did not report how clients authenticate on this scan, so Personal or Enterprise is unknown and WPA3 may be shown as WPA2.',
};

/** The protected networks only, counted by how they authenticate. */
export interface KeyManagementCounts {
  personal: number;
  transition: number;
  enterprise: number;
  owe: number;
  unknown: number;
}

export function countKeyManagement(aps: ApSecurity[]): KeyManagementCounts {
  const counts: KeyManagementCounts = { personal: 0, transition: 0, enterprise: 0, owe: 0, unknown: 0 };
  for (const ap of aps) {
    const k = keyManagementOf(ap);
    if (k !== 'open') counts[k] += 1;
  }
  return counts;
}

/**
 * The report's sentence for one operation, or null when there is nothing
 * protected to describe.
 */
export function keyManagementSentence(aps: ApSecurity[]): string | null {
  const c = countKeyManagement(aps);
  const protectedTotal = c.personal + c.transition + c.enterprise + c.owe + c.unknown;
  if (protectedTotal === 0) return null;
  const parts = [
    `${c.personal} Personal (one shared passphrase)`,
    `${c.enterprise} Enterprise (802.1X, per-user login)`,
  ];
  if (c.transition) parts.push(`${c.transition} in WPA3 transition mode (WPA2 clients still accepted with the shared passphrase)`);
  if (c.owe) parts.push(`${c.owe} Enhanced Open`);
  let s = `KEY MANAGEMENT: of ${protectedTotal} protected access point(s), ${parts.join(', ')}.`;
  if (c.unknown) {
    s += ` For ${c.unknown}, Windows did not report how clients authenticate, so Personal or Enterprise is unknown and a WPA3 network among them may be listed as WPA2.`;
  }
  s += ' The rule set scores the encryption family only; whether a network that belongs to the organisation should be on a shared passphrase is for the reader to judge.';
  return s;
}
