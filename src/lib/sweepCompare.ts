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

export interface ComparedHost {
  ip: string;
  hostname?: string | null;
  ports: { port: number; service: string }[];
}

export interface ComparedSweep {
  subnet: string;
  scan_mode: string;
  completed_at: string | null;
  hosts: ComparedHost[];
}

export interface PortChange { ip: string; port: number; service: string }

export interface SweepDiff {
  added: ComparedHost[];
  gone: ComparedHost[];
  opened: PortChange[];
  closed: PortChange[];
  /** The ports compared when the modes differ; null when every port was. */
  comparedPorts: number[] | null;
  /** What a reader must know before trusting the lists. */
  caveats: string[];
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
  if (sessionTarget(before.subnet) !== sessionTarget(after.subnet)) {
    caveats.push('The sweeps covered different targets: a host in one list may simply be outside the other sweep.');
  }
  if (!before.completed_at || !after.completed_at) {
    caveats.push('A sweep did not complete: a host or port it never reached reads as gone.');
  }

  const old = new Map(before.hosts.map(h => [h.ip, h]));
  const now = new Map(after.hosts.map(h => [h.ip, h]));
  const added = after.hosts.filter(h => !old.has(h.ip)).sort(byIp);
  const gone = before.hosts.filter(h => !now.has(h.ip)).sort(byIp);

  const opened: PortChange[] = [];
  const closed: PortChange[] = [];
  const counts = (p: number) => compared === null || compared.has(p);
  for (const h of after.hosts) {
    const prev = old.get(h.ip);
    if (!prev) continue;
    const was = new Set(prev.ports.map(p => p.port));
    const is = new Set(h.ports.map(p => p.port));
    for (const p of h.ports) if (!was.has(p.port) && counts(p.port)) opened.push({ ip: h.ip, port: p.port, service: p.service });
    for (const p of prev.ports) if (!is.has(p.port) && counts(p.port)) closed.push({ ip: h.ip, port: p.port, service: p.service });
  }
  const order = (a: PortChange, b: PortChange) => byIp(a, b) || a.port - b.port;
  return {
    added, gone,
    opened: opened.sort(order), closed: closed.sort(order),
    comparedPorts: compared ? [...compared].sort((a, b) => a - b) : null,
    caveats,
  };
}
