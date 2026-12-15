/**
 * What an archive is, in words the operator reads at a glance in the list.
 *
 * The list showed the stored enum (`INTRUSION`, `WIFI_WARDRIVE`), the date and
 * `ID: <uuid>`, so two LAN audits of the same range or three drives on one day
 * could only be told apart by opening each. The kind, the size and the worst
 * of it are what tell them apart.
 */
import type { Report as IntelReport } from '../../stores/reportStore';
import { isWirelessReport } from './archive';
import { archivedApCount, archivedHostCount } from './archiveDigest';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** "Wi-Fi survey" or "LAN audit". */
export function archiveKind(r: IntelReport): string {
  return isWirelessReport(r) ? 'Wi-Fi survey' : 'LAN audit';
}

/**
 * The size and the worst of it: "312 APs · 14 high risk", "23 hosts · 2 critical".
 * A figure the archive does not carry is left out rather than shown as 0.
 */
export function archiveFacts(r: IntelReport): string {
  const s = r.summary ?? {};
  const parts: string[] = [];
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  if (isWirelessReport(r)) {
    // The summary column, or the size of the archive's own list when an older
    // one has none: from its digest, since a listed row carries no data.
    const aps = num(s.totalAPs) ?? archivedApCount(r);
    if (aps !== null) parts.push(plural(aps, 'AP'));
    if (typeof s.vulnerableAPs === 'number' && s.vulnerableAPs > 0) parts.push(`${s.vulnerableAPs} high risk`);
  } else {
    const hosts = num(s.totalNodes) ?? archivedHostCount(r);
    if (hosts !== null) parts.push(plural(hosts, 'host'));
    if (typeof s.criticalNodes === 'number' && s.criticalNodes > 0) parts.push(`${s.criticalNodes} critical`);
  }
  return parts.join(' · ');
}
