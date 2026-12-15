/**
 * What changed between two recorded sweeps: hosts that appeared or went, and
 * ports that opened or closed on a host both sweeps found.
 *
 * Only what both sweeps could have seen is compared. A QUICK sweep probes 9
 * ports and a DEEP one 43, so "port 3306 closed" between a DEEP sweep and a
 * QUICK one would be a port the second sweep never asked about. The ports are
 * narrowed to those both modes probe, and the result says so.
 */
import { tcpPorts, udpPorts } from '../components/intrusion/sweepModes';
import type { ScanMode } from '../components/intrusion/SweepConfigModal';
import { ipInCidr } from './cidr';

export interface ComparedHost {
  ip: string;
  hostname?: string | null;
  ports: { port: number; service: string }[];
}

export interface ComparedSweep {
  subnet: string;
  /** JSON of every subnet swept, `[{cidr, ssid}]` (migration 028); null for an older row. */
  subnets?: string | null;
  scan_mode: string;
  completed_at: string | null;
  hosts: ComparedHost[];
}

export interface PortChange { ip: string; port: number; service: string }

/** One subnet's share of a comparison, for a sweep of more than one. */
export interface SubnetDiff {
  cidr: string;
  added: number;
  gone: number;
  opened: number;
  closed: number;
}

export interface SweepDiff {
  added: ComparedHost[];
  gone: ComparedHost[];
  opened: PortChange[];
  closed: PortChange[];
  /** The ports compared when the modes differ; null when every port was. */
  comparedPorts: number[] | null;
  /** What a reader must know before trusting the lists. */
  caveats: string[];
  /**
   * The subnets both sweeps covered and that were compared, each with its count
   * of changes; null when a sweep's subnets are not recorded (before migration 028).
   */
  subnets: SubnetDiff[] | null;
}

const MODES = new Set(['QUICK', 'DEEP', 'STEALTH']);

function probedBy(mode: string): Set<number> | null {
  if (!MODES.has(mode)) return null;
  return new Set([...tcpPorts(mode as ScanMode), ...udpPorts(mode as ScanMode)].map(([p]) => p));
}

/** The subnet a session row names, without the " [SSID]" the page appends. */
export function sessionTarget(subnet: string): string {
  return subnet.split(' [')[0].trim();
}

/**
 * Every subnet a session swept, with its SSID: from `subnets` when the row has
 * it, otherwise the one subnet (and SSID) `subnet` names.
 */
export function sessionSubnets(session: { subnet: string; subnets?: string | null }): { cidr: string; ssid: string | null }[] {
  if (session.subnets) {
    try {
      const list = JSON.parse(session.subnets);
      if (Array.isArray(list)) {
        const out = list
          .filter(x => x && typeof x.cidr === 'string' && x.cidr)
          .map(x => ({ cidr: String(x.cidr), ssid: typeof x.ssid === 'string' && x.ssid ? x.ssid : null }));
        if (out.length > 0) return out;
      }
    } catch { /* an unreadable list: fall back to the row's own subnet */ }
  }
  const ssid = /\[(.*)\]\s*$/.exec(session.subnet)?.[1] ?? null;
  return [{ cidr: sessionTarget(session.subnet), ssid: ssid || null }];
}

/** The subnets the row records, or null when it predates the list. */
function recordedSubnets(sweep: ComparedSweep): string[] | null {
  return sweep.subnets ? sessionSubnets(sweep).map(s => s.cidr) : null;
}

/**
 * What a sweep from before the list (migration 028) covered, as far as it can
 * be told: the subnet its row names, and each of the other sweep's subnets it
 * found a host on. Its row names only the first subnet it swept, although it
 * may have swept more.
 */
function inferredSubnets(old: ComparedSweep, others: string[]): string[] {
  const own = sessionTarget(old.subnet);
  return [own, ...others.filter(c => c !== own && old.hosts.some(h => ipInCidr(h.ip, c)))];
}

const byIp = (a: { ip: string }, b: { ip: string }) => a.ip.localeCompare(b.ip, undefined, { numeric: true });

export function compareSweeps(before: ComparedSweep, after: ComparedSweep): SweepDiff {
  const caveats: string[] = [];
  let compared: Set<number> | null = null;
  if (before.scan_mode !== after.scan_mode) {
    const a = probedBy(before.scan_mode);
    const b = probedBy(after.scan_mode);
    if (a && b) {
      compared = new Set([...a].filter(p => b.has(p)));
      caveats.push(
        `The sweeps used different modes (${before.scan_mode}, ${after.scan_mode}): only the ${compared.size} ports both probe are compared.`,
      );
    } else {
      caveats.push('A sweep\'s mode is not recorded, so a port difference may be one sweep not asking.');
    }
  }
  /*
    Per subnet, when both sweeps record theirs. Only the subnets both covered are
    compared: a sweep of Wi-Fi and Ethernet against one of Wi-Fi alone called
    every Ethernet host gone, and against the reverse, new.
  */
  let nets0 = recordedSubnets(before);
  let nets1 = recordedSubnets(after);
  /*
    One sweep from before the list: it used to be compared whole, so the first
    comparison after the upgrade, against a sweep of Wi-Fi and Ethernet, called
    every Ethernet host new without a word. Its subnets are inferred instead,
    and the result says so.
  */
  if ((nets0 === null) !== (nets1 === null)) {
    const earlier = nets0 === null;
    const old = earlier ? before : after;
    const inferred = inferredSubnets(old, (earlier ? nets1 : nets0)!);
    if (earlier) nets0 = inferred; else nets1 = inferred;
    const outside = old.hosts.filter(h => !inferred.some(c => ipInCidr(h.ip, c))).length;
    caveats.push(`The ${earlier ? 'earlier' : 'later'} sweep was recorded before each sweep listed its subnets: `
      + `it is taken to have covered ${inferred.join(', ')} (the subnet it names, and any it found hosts on)`
      + (outside ? `; ${outside} of its hosts ${outside === 1 ? 'lies' : 'lie'} outside the other sweep's subnets and are not compared.` : '.'));
  }
  const common = nets0 && nets1 ? nets0.filter(c => nets1.includes(c)) : null;
  if (nets0 && nets1) {
    const onlyBefore = nets0.filter(c => !nets1.includes(c));
    const onlyAfter = nets1.filter(c => !nets0.includes(c));
    if (onlyBefore.length || onlyAfter.length) {
      const parts = [
        onlyBefore.length ? `${onlyBefore.join(', ')} only in the earlier` : '',
        onlyAfter.length ? `${onlyAfter.join(', ')} only in the later` : '',
      ].filter(Boolean).join('; ');
      caveats.push(common && common.length
        ? `The sweeps covered different subnets (${parts}): only ${common.join(', ')} ${common.length === 1 ? 'is' : 'are'} compared.`
        : `The sweeps covered no subnet in common (${parts}): nothing is compared.`);
    }
  } else if (sessionTarget(before.subnet) !== sessionTarget(after.subnet)) {
    caveats.push('The sweeps covered different targets: a host in one list may simply be outside the other sweep.');
  }
  if (!before.completed_at || !after.completed_at) {
    caveats.push('A sweep did not complete: a host or port it never reached reads as gone.');
  }

  const inScope = (h: ComparedHost) => common === null || common.some(c => ipInCidr(h.ip, c));
  const old = new Map(before.hosts.filter(inScope).map(h => [h.ip, h]));
  const now = new Map(after.hosts.filter(inScope).map(h => [h.ip, h]));
  const added = [...now.values()].filter(h => !old.has(h.ip)).sort(byIp);
  const gone = [...old.values()].filter(h => !now.has(h.ip)).sort(byIp);

  const opened: PortChange[] = [];
  const closed: PortChange[] = [];
  const counts = (p: number) => compared === null || compared.has(p);
  for (const h of now.values()) {
    const prev = old.get(h.ip);
    if (!prev) continue;
    const was = new Set(prev.ports.map(p => p.port));
    const is = new Set(h.ports.map(p => p.port));
    for (const p of h.ports) if (!was.has(p.port) && counts(p.port)) opened.push({ ip: h.ip, port: p.port, service: p.service });
    for (const p of prev.ports) if (!is.has(p.port) && counts(p.port)) closed.push({ ip: h.ip, port: p.port, service: p.service });
  }
  const order = (a: PortChange, b: PortChange) => byIp(a, b) || a.port - b.port;
  const within = (cidr: string) => (x: { ip: string }) => ipInCidr(x.ip, cidr);
  return {
    added, gone,
    opened: opened.sort(order), closed: closed.sort(order),
    comparedPorts: compared ? [...compared].sort((a, b) => a - b) : null,
    caveats,
    subnets: common === null ? null : common.map(cidr => ({
      cidr,
      added: added.filter(within(cidr)).length,
      gone: gone.filter(within(cidr)).length,
      opened: opened.filter(within(cidr)).length,
      closed: closed.filter(within(cidr)).length,
    })),
  };
}
