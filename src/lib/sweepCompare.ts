/**
 * What changed between two recorded sweeps: hosts that appeared or went, and
 * ports that opened or closed on a host both sweeps found.
 *
 * Only what both sweeps could have seen is compared. A QUICK sweep probes 9
 * ports and a DEEP one 44, so "port 3306 closed" between a DEEP sweep and a
 * QUICK one would be a port the second sweep never asked about. The ports are
 * narrowed to those both sweeps probed, and the result says so.
 *
 * Which ports a sweep probed is read from its row (migration 034), not from
 * this version's lists. Read from the lists, a DEEP sweep from v2.0.16 and one
 * from v2.0.17 were compared on port 3000, which only v2.0.17 probes, and every
 * host serving it was listed under PORTS OPENED with nothing said.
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
  /** JSON of the ports the sweep probed, `{tcp, udp}` (migration 034); null for an older row. */
  probed_ports?: string | null;
  completed_at: string | null;
  /** How it ended, from a saved archive of it, for a row that does not record it (`sweepEnd`). */
  archived_end?: SweepEnd | null;
  hosts: ComparedHost[];
}

/**
 * How a sweep ended: whether it was stopped before it finished (STOP SWEEP, the
 * engine's own aborted end, a disconnect), which subnets had probed their whole
 * plan by then, and which are known not to have.
 */
export interface SweepEnd {
  stopped: boolean;
  finished: string[];
  unfinished: string[];
}

export interface PortChange { ip: string; port: number; service: string }

/** One subnet's share of a comparison, for a sweep of more than one. */
export interface SubnetDiff {
  cidr: string;
  added: number;
  gone: number;
  /** Not found by the later sweep, which may never have reached them. */
  unseen: number;
  opened: number;
  closed: number;
}

export interface SweepDiff {
  added: ComparedHost[];
  gone: ComparedHost[];
  /**
   * Hosts the later sweep did not find on a subnet it did not finish. The row
   * counts the addresses reached and does not list them, so whether it looked
   * at these cannot be told: they are not called gone.
   */
  unseen: ComparedHost[];
  opened: PortChange[];
  closed: PortChange[];
  /** The ports compared when not every port either sweep probed was; null when every port was. */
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

/**
 * What a sweep of `mode` probes, as its session row records it: JSON
 * `{"tcp": [...], "udp": [...]}`, or null for a mode this version does not run.
 */
export function probedPortsRecord(mode: string): string | null {
  if (!MODES.has(mode)) return null;
  const numbers = (ports: readonly (readonly [number, string])[]) => ports.map(([p]) => p).sort((a, b) => a - b);
  return JSON.stringify({ tcp: numbers(tcpPorts(mode as ScanMode)), udp: numbers(udpPorts(mode as ScanMode)) });
}

/** The port numbers a row records as probed, by protocol; null when it records none. */
function recordedPorts(sweep: Pick<ComparedSweep, 'probed_ports'>): { tcp: Set<number>; udp: Set<number> } | null {
  if (!sweep.probed_ports) return null;
  try {
    const { tcp, udp } = JSON.parse(sweep.probed_ports);
    if (!Array.isArray(tcp) || !Array.isArray(udp)) return null;
    const numbers = (ports: unknown[]) => new Set(ports.filter((p): p is number => Number.isInteger(p)));
    return { tcp: numbers(tcp), udp: numbers(udp) };
  } catch {
    return null;   // unreadable: taken as unrecorded
  }
}

/** How a sweep that has just ended did, from the coverage its subnets recorded. */
export function sweepEndOf(
  scopes: readonly { subnet: string; finished?: boolean; aborted?: boolean; addressesNotReached?: number | null }[],
  stopped: boolean,
): SweepEnd {
  const done = scopes.filter(s => s.finished === true);
  // A subnet that stopped on an error of its own, in a sweep that went on to its end.
  const cut = scopes.filter(s => s.finished !== true && (s.aborted === true || (s.addressesNotReached ?? 0) > 0));
  return { stopped, finished: done.map(s => s.subnet), unfinished: cut.map(s => s.subnet) };
}

/**
 * How a sweep ended, as its row records it: `end` in `probed_ports`, beside the
 * ports, written from v2.1.5 on. Null for an older row, or one that cannot be
 * read. The readers of the ports take `tcp` and `udp` alone, so a version
 * without this key reads the ports as before.
 */
export function recordedEnd(sweep: { probed_ports?: string | null }): SweepEnd | null {
  if (!sweep.probed_ports) return null;
  try {
    const end = JSON.parse(sweep.probed_ports)?.end;
    if (!end || typeof end.stopped !== 'boolean') return null;
    const cidrs = (list: unknown) => (Array.isArray(list) ? list.filter((c): c is string => typeof c === 'string') : []);
    return { stopped: end.stopped, finished: cidrs(end.finished), unfinished: cidrs(end.unfinished) };
  } catch {
    return null;
  }
}

/** How a sweep ended: its row's record, else what a saved archive of it says; null when neither tells. */
export function sweepEnd(sweep: { probed_ports?: string | null; archived_end?: SweepEnd | null }): SweepEnd | null {
  return recordedEnd(sweep) ?? sweep.archived_end ?? null;
}

/**
 * What a sweep that did not finish leaves open: how to say it, and whether it
 * is known to have looked at an address. Null for one that ran to its end, or
 * whose row and archives do not tell.
 */
function cutShort(sweep: ComparedSweep): { how: string; looked: (ip: string) => boolean } | null {
  const end = sweepEnd(sweep);
  const on = (cidrs: string[]) => (ip: string) => cidrs.some(c => ipInCidr(ip, c));
  if (end?.stopped || !sweep.completed_at) {
    const finished = end?.finished ?? [];
    return {
      how: (end?.stopped ? 'was stopped before it finished' : 'did not complete')
        + (finished.length ? ` (it had finished ${finished.join(', ')})` : ''),
      looked: on(finished),
    };
  }
  if (!end?.unfinished.length) return null;
  const cut = on(end.unfinished);
  return { how: `did not finish ${end.unfinished.join(', ')}`, looked: ip => !cut(ip) };
}

/*
  What a sweep recorded before the list (migration 034) probed, as far as it can
  be told. Every version until then probed the same nine TCP ports in QUICK and
  STEALTH, and the same in DEEP but for one: v2.0.17 added port 3000. So such a
  sweep probed `sure` and may also have probed `also`.

  Frozen, and never to be changed with the lists in sweepModes.ts: a sweep from
  this version on records its own ports, so these describe only rows that
  already exist. Kept by protocol, because a port number names a different
  service over UDP: the retest reads `udp/161` and TCP 161 apart.
*/
const BASE_UNLISTED = [21, 22, 23, 80, 139, 443, 445, 3389, 8080];
const NONE: readonly number[] = [];
const UNLISTED: Record<string, Record<'tcp' | 'udp', { sure: readonly number[]; also: readonly number[] }>> = {
  QUICK: { tcp: { sure: BASE_UNLISTED, also: NONE }, udp: { sure: NONE, also: NONE } },
  STEALTH: { tcp: { sure: BASE_UNLISTED, also: NONE }, udp: { sure: NONE, also: NONE } },
  DEEP: {
    tcp: {
      sure: [
        ...BASE_UNLISTED,
        25, 53, 88, 110, 135, 143, 389, 636, 1433, 1521, 2049, 3306, 5000, 5432,
        5900, 5985, 5986, 6379, 6443, 8000, 8443, 8888, 9090, 9200, 9443, 11211, 27017,
      ],
      also: [3000],
    },
    udp: { sure: [53, 123, 137, 161, 500, 1900, 5353], also: NONE },
  },
};

/** The ports a sweep surely probed over one protocol, and those it may have. */
export interface Probed {
  sure: Set<number>;
  maybe: Set<number>;
}

/**
 * The ports a sweep surely probed, and those it may have, by protocol: both its
 * record when it has one, otherwise what every version before the record probed
 * in its mode; null when neither its record nor its mode tells.
 *
 * The retest delta reads it too (`sweepCoverage` in findingsDB.ts), so the
 * frozen list above stays in this one place.
 */
export function portsProbedBy(
  sweep: Pick<ComparedSweep, 'scan_mode' | 'probed_ports'>,
): { tcp: Probed; udp: Probed; recorded: boolean } | null {
  const listed = recordedPorts(sweep);
  if (listed) {
    return { tcp: { sure: listed.tcp, maybe: listed.tcp }, udp: { sure: listed.udp, maybe: listed.udp }, recorded: true };
  }
  if (!MODES.has(sweep.scan_mode)) return null;
  const unlisted = UNLISTED[sweep.scan_mode];
  const probed = ({ sure, also }: { sure: readonly number[]; also: readonly number[] }) =>
    ({ sure: new Set(sure), maybe: new Set([...sure, ...also]) });
  return { tcp: probed(unlisted.tcp), udp: probed(unlisted.udp), recorded: false };
}

/**
 * The same, with TCP and UDP as one list, as COMPARE reads them: a sweep's
 * ports table holds each port's number and not its protocol.
 */
function probedBy(sweep: ComparedSweep): { sure: Set<number>; maybe: Set<number>; recorded: boolean } | null {
  const ports = portsProbedBy(sweep);
  if (!ports) return null;
  return {
    sure: new Set([...ports.tcp.sure, ...ports.udp.sure]),
    maybe: new Set([...ports.tcp.maybe, ...ports.udp.maybe]),
    recorded: ports.recorded,
  };
}

const portList = (ports: number[]) =>
  ports.length === 1 ? `port ${ports[0]}` : `ports ${ports.slice(0, -1).join(', ')} and ${ports[ports.length - 1]}`;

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
  const a = probedBy(before);
  const b = probedBy(after);
  if (a && b) {
    // Only the ports both surely probed, in one mode too: a port one of them
    // never asked about reads as opened or closed.
    const both = new Set([...a.sure].filter(p => b.sure.has(p)));
    const left = [...new Set([...a.maybe, ...b.maybe])].filter(p => !both.has(p)).sort((x, y) => x - y);
    if (before.scan_mode !== after.scan_mode) {
      compared = both;
      caveats.push(
        `The sweeps used different modes (${before.scan_mode}, ${after.scan_mode}): only the ${both.size} ports both probe are compared.`,
      );
    } else if (left.length) {
      compared = both;
      const them = left.length === 1 ? 'it is' : 'they are';
      if (!a.recorded || !b.recorded) {
        const who = !a.recorded && !b.recorded ? 'The sweeps were' : `The ${a.recorded ? 'later' : 'earlier'} sweep was`;
        caveats.push(`${who} recorded before each sweep listed the ports it probed, and not every version probes `
          + `${portList(left)} in a ${before.scan_mode} sweep, so ${them} not compared.`);
      } else {
        caveats.push(`The sweeps probed different ports: ${portList(left)}, probed by only one of them, `
          + `${left.length === 1 ? 'is' : 'are'} not compared.`);
      }
    }
  } else if (before.scan_mode !== after.scan_mode) {
    caveats.push('A sweep\'s mode is not recorded, so a port difference may be one sweep not asking.');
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
  /*
    A sweep that did not finish. This was read from `completed_at` alone, which
    STOP SWEEP and the engine's aborted end both write: a sweep stopped after 8
    of 40 hosts listed the other 32 as gone, with nothing said.
  */
  const cutBefore = cutShort(before);
  const cutAfter = cutShort(after);
  if (cutBefore) caveats.push(`The earlier sweep ${cutBefore.how}: a host listed as new may be one it never reached.`);
  if (cutAfter) {
    caveats.push(`The later sweep ${cutAfter.how}: a host it did not find where it had not finished is listed as not seen, `
      + 'not as gone, because it may never have been reached.');
  }

  const inScope = (h: ComparedHost) => common === null || common.some(c => ipInCidr(h.ip, c));
  const old = new Map(before.hosts.filter(inScope).map(h => [h.ip, h]));
  const now = new Map(after.hosts.filter(inScope).map(h => [h.ip, h]));
  const added = [...now.values()].filter(h => !old.has(h.ip)).sort(byIp);
  const missing = [...old.values()].filter(h => !now.has(h.ip)).sort(byIp);
  const gone = missing.filter(h => !cutAfter || cutAfter.looked(h.ip));
  const unseen = missing.filter(h => !gone.includes(h));
  // Rows from before v2.1.5 that no archive explains, where it could matter.
  const untold = (sweep: ComparedSweep) => !!sweep.completed_at && sweepEnd(sweep) === null;
  const untoldCaveat = (which: string, reads: string) =>
    `The ${which} sweep was recorded before v2.1.5, the first version to record that a sweep was stopped. `
    + `If it was, a host it never reached reads as ${reads}.`;
  if (untold(before) && added.length) caveats.push(untoldCaveat('earlier', 'new'));
  if (untold(after) && gone.length) caveats.push(untoldCaveat('later', 'gone'));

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
    added, gone, unseen,
    opened: opened.sort(order), closed: closed.sort(order),
    comparedPorts: compared ? [...compared].sort((a, b) => a - b) : null,
    caveats,
    subnets: common === null ? null : common.map(cidr => ({
      cidr,
      added: added.filter(within(cidr)).length,
      gone: gone.filter(within(cidr)).length,
      unseen: unseen.filter(within(cidr)).length,
      opened: opened.filter(within(cidr)).length,
      closed: closed.filter(within(cidr)).length,
    })),
  };
}
