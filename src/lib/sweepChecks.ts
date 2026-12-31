/**
 * What the SMB and TLS checks recorded in a LAN archive established, host by
 * host and port by port.
 *
 * A finding the rule set did not raise means two different things: the check
 * ran and saw nothing, or the check never ran. Up to v2.1.0 nothing that reads
 * an archive could tell them apart for these checks, so:
 *
 *   - the method appendix said every DEEP sweep from v2.0.7 on read SMB signing
 *     and SMBv1, an archive from v2.0.18 included;
 *   - a retest against a baseline from before v2.1.0 called an SMB finding, or a
 *     weak cipher family that build could not offer, NEWLY FOUND, when the
 *     baseline had never asked;
 *   - and a DEEP retest could never say a fixed SMB or TLS finding was gone: it
 *     was NOT RE-CHECKED whatever the sweep had read.
 *
 * Read from an archive's stored data, not from the app's state, so the retest
 * reads the baseline's archive straight out of `intel_reports`. Every value is
 * checked for its type: a check that could not complete leaves `null` (the
 * engine's tri-state fields), and a `null` is never read as a pass.
 *
 * From v2.1.4 the same record says where the checks the operator runs by hand
 * ran (INSPECT, WEB EXPOSURE, the SMB drawer's share check), which MAC address
 * each host answered with, and which hosts a sweep names as not probed: the
 * review of v2.1.3 found unchanged problems from a check run only at the retest
 * listed as NEWLY FOUND, and a host that moved address read as remediated.
 */
import { smbObservations, tlsObservations, type ServiceObservation } from './riskEngine';
import { WEB_PORTS } from './constants';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** The TLS versions the deprecated-version probe tries (`check_deprecated_tls`). */
const DEPRECATED_TLS = ['TLSv1.0', 'TLSv1.1'];

/** Whether a host record lists `port` open over TCP. The sweep marks a UDP port `protocol: 'UDP'`. */
export function tcpPortOpen(host: unknown, port: number): boolean {
  return isObj(host) && Array.isArray(host.open_ports) && host.open_ports.some((p: any) =>
    isObj(p) && Number(p.port) === port && String(p.protocol ?? '').toUpperCase() !== 'UDP');
}

/** The port a TLS record is about, as the rule set reads it (`tlsObservations`): 443 when it names none. */
export function tlsPortOf(payload: unknown): number {
  return isObj(payload) && typeof payload.port === 'number' ? payload.port : 443;
}

/**
 * The checks an SMB record settled either way, as `445:<code>`: signing read
 * (`signing_required` true or false), SMBv1 asked (`smbv1_enabled` true or
 * false). A `null` is a read that did not complete.
 */
export function smbSettled(payload: unknown): string[] {
  if (!isObj(payload)) return [];
  return [
    ...(typeof payload.signing_required === 'boolean' ? ['445:smb_signing'] : []),
    ...(typeof payload.smbv1_enabled === 'boolean' ? ['445:smb_v1_enabled'] : []),
  ];
}

/**
 * The checks a TLS record settled either way, as `<port>:<code>`: the ones
 * that would have raised that code had the server given cause.
 *
 * The certificate's own fields are null until its dates were read. TLS 1.0
 * and 1.1 are settled only when each was accepted or refused, none left
 * untested. The weak cipher audit only when no family was left untested and
 * the negotiated suite was read (no `error`); an archive from before the
 * families were listed (v2.0.10) settles nothing there. HSTS only when the
 * request was answered (`enabled` true or false).
 */
export function tlsSettled(payload: unknown): string[] {
  if (!isObj(payload)) return [];
  const codes: string[] = [];
  if (typeof payload.expired === 'boolean') codes.push('tls_certificate_expired');
  if (typeof payload.self_signed === 'boolean') codes.push('tls_certificate_self_signed');
  if (typeof payload.not_yet_valid === 'boolean') codes.push('tls_certificate_not_yet_valid');
  if (typeof payload.expired === 'boolean' && typeof payload.days_until_expiry === 'number') codes.push('tls_certificate_expiring');
  if (typeof payload.signature_algorithm === 'string' && payload.signature_algorithm) codes.push('tls_signature_sha1');
  const dep = payload.deprecated_tls;
  if (isObj(dep) && Array.isArray(dep.untested) && dep.untested.length === 0) {
    const answered = new Set([...(Array.isArray(dep.accepted) ? dep.accepted : []), ...(Array.isArray(dep.refused) ? dep.refused : [])]
      .map((v: any) => (isObj(v) ? v.version : v)));
    if (DEPRECATED_TLS.every(v => answered.has(v))) codes.push('tls_deprecated_version');
  }
  const audit = payload.cipher_audit;
  if (isObj(audit) && !audit.error && Array.isArray(audit.families_not_tested) && audit.families_not_tested.length === 0) {
    codes.push('tls_weak_cipher');
  }
  if (typeof payload.hsts?.enabled === 'boolean') codes.push('tls_no_hsts');
  const port = tlsPortOf(payload);
  return codes.map(c => `${port}:${c}`);
}

/** The codes a record raised, as `<port>:<code>`, through the rule set's own reading of it. */
function raised(observations: ServiceObservation[]): string[] {
  return observations.filter(o => o.code && !o.detail).map(o => `${o.port ?? '-'}:${o.code}`);
}

/** The weak cipher families a TLS record left untested, and those it settled (accepted or refused). */
function familiesOf(payload: Record<string, any>): { untested: string[]; settled: string[] } {
  const audit = isObj(payload.cipher_audit) ? payload.cipher_audit : {};
  const names = (list: unknown) => (Array.isArray(list) ? list : [])
    .map((v: any) => (isObj(v) ? v.family : v))
    .filter((v: unknown): v is string => typeof v === 'string' && v !== '');
  return {
    untested: names(audit.families_not_tested),
    settled: [...names(audit.families_accepted), ...names(audit.families_refused)],
  };
}

/** What one LAN archive's records establish. Hosts are keyed by their address, upper-cased as fingerprints are. */
export interface ArchiveChecks {
  /** Hosts the archive lists with TCP 445 open: those a DEEP sweep asks about SMB. */
  smbOpen: Set<string>;
  /** `<HOST>|<port>` for every TCP port the archive lists open on a host. */
  tcpOpen: Set<string>;
  /** `<HOST>|<port>:<code>` the DEEP sweep's own check (`host.smb`, `host.ssl_cert`) settled either way. */
  sweepSettled: Set<string>;
  /** The same, settled or raised by the sweep's own check: it ran there, and a finding it raised is its own. */
  sweepRan: Set<string>;
  /** `<HOST>|<port>:<code>` settled by any record: the sweep's, or a check run from the drawer. */
  settled: Set<string>;
  /**
   * Per `<HOST>|<port>` that any TLS record is about, the sweep's or the
   * drawer's: the weak cipher families those records left untested, and those
   * one settled. A host and port with no entry had no TLS check recorded.
   */
  families: Map<string, { untested: Set<string>; settled: Set<string> }>;
  /** Per `<HOST>|<port>`: the family of each weak suite a TLS record saw; null for one only negotiated. */
  weak: Map<string, (string | null)[]>;
  /**
   * Per host, the ports INSPECT (the vulnerability scan) looked at: those its
   * checks ran on to the end (`ports_examined`), each web port whose exposure
   * check ran at least in part (`ports_incomplete`, unless `reached: false`),
   * and the port of each finding it raised. `'all'` for a record from before
   * `ports_examined`, which cannot say which. A host with no entry was not
   * inspected in this archive, or its scan did not run (`error`).
   */
  inspected: Map<string, Set<number> | 'all'>;
  /**
   * Hosts the web exposure check looked at: a WEB EXPOSURE run from the drawer
   * on any port, or INSPECT on any web port. By host, not by port: a run that
   * meets a redirect to HTTPS on the same address follows it to whatever port
   * it names, and the archive does not keep where it went.
   */
  webChecked: Set<string>;
  /** `<HOST>|<port>` where the SMB drawer's null-session share check was answered (`shares` a list, empty or not). */
  sharesRead: Set<string>;
  /** Per host, the MAC addresses its host records give it, lower case with colons. */
  macs: Map<string, Set<string>>;
  /** Every host the archive has a host record for. */
  hosts: Set<string>;
  /**
   * Hosts a sweep scope names as not probed (`failedHosts`: the probe failed,
   * up to 20 named a subnet). Counted with `addressesNotReached`; the other
   * addresses a stopped sweep never reached are counted, not named.
   */
  unprobed: Set<string>;
}

export function emptyChecks(): ArchiveChecks {
  return {
    smbOpen: new Set(), tcpOpen: new Set(), sweepSettled: new Set(), sweepRan: new Set(), settled: new Set(),
    families: new Map(), weak: new Map(),
    inspected: new Map(), webChecked: new Set(), sharesRead: new Set(), macs: new Map(), hosts: new Set(), unprobed: new Set(),
  };
}

/**
 * A MAC address as the engine writes it (`aa:bb:cc:dd:ee:ff`), from any case
 * and either separator; null for anything else, and for the all-zero and
 * broadcast addresses, which name no device.
 */
export function macOf(value: unknown): string | null {
  const mac = String(value ?? '').trim().toLowerCase().replace(/-/g, ':');
  if (!/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/.test(mac)) return null;
  return mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff' ? null : mac;
}

/** A port number from an archive's list, or null. */
function portNumber(value: unknown): number | null {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : null;
}

/**
 * The ports one INSPECT record looked at, or `'all'` for a record from before
 * `ports_examined` (v2.0.x), which cannot say; null for a scan that did not
 * run (`error` and no list).
 */
function inspectedPorts(record: Record<string, any>): Set<number> | 'all' | null {
  if (!Array.isArray(record.ports_examined)) return record.error ? null : 'all';
  const ports = [
    ...record.ports_examined,
    // A web port whose exposure check ran in part, or tested every path before
    // STOP cut its header check; not one a stopped scan never reached.
    ...(Array.isArray(record.ports_incomplete) ? record.ports_incomplete : [])
      .filter((p: any) => isObj(p) && p.reached !== false).map((p: any) => p.port),
    // A finding's own port: a redirect followed to HTTPS on another port.
    ...(Array.isArray(record.findings) ? record.findings : []).map((f: any) => (isObj(f) ? f.port : null)),
  ];
  return new Set(ports.map(portNumber).filter((p): p is number => p !== null));
}

function countOf(s: Record<string, any>, camel: string, snake: string): number | null {
  for (const raw of [s[camel], s[snake]]) {
    if (raw === null || raw === undefined || raw === '') continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return null;
}

/** A sweep stopped before it finished: the addresses it probed, of those it planned; null where not recorded. */
export interface StoppedSweep {
  reached: number | null;
  planned: number | null;
}

/**
 * Whether the sweep an archive holds was stopped before it finished, as the
 * coverage section reads it (`aborted` on the archive or on a subnet's scope),
 * with the figures its scopes record, summed over its subnets: probed, and
 * planned (`addressesPlanned`, or probed plus not reached). A subnet that ran
 * to its end left nothing unreached; on a stopped one a figure it does not
 * record makes the sum unknown. Null for a sweep not recorded as stopped.
 */
export function sweepStopped(raw: unknown): StoppedSweep | null {
  if (!isObj(raw)) return null;
  const scopes = (Array.isArray(raw.sweepScopes) ? raw.sweepScopes : []).filter(isObj);
  if (raw.aborted !== true && !scopes.some(s => s.aborted === true)) return null;
  let reached: number | null = scopes.length > 0 ? 0 : null;
  let planned: number | null = reached;
  for (const s of scopes) {
    const probed = countOf(s, 'addressesProbed', 'addresses_probed');
    const notReached = countOf(s, 'addressesNotReached', 'addresses_not_reached') ?? (s.aborted === true ? null : 0);
    const plan = countOf(s, 'addressesPlanned', 'addresses_planned')
      ?? (probed !== null && notReached !== null ? probed + notReached : null);
    reached = reached === null || probed === null ? null : reached + probed;
    planned = planned === null || plan === null ? null : planned + plan;
  }
  return { reached, planned };
}

/** A list an archive keeps per subject, or its single older field (`smbEnum`, `tlsInspection`). */
function recordsOf(raw: Record<string, any>, listKey: string, singleKey: string): Record<string, any>[] {
  if (Array.isArray(raw[listKey])) return raw[listKey].filter(isObj);
  return isObj(raw[singleKey]) ? [raw[singleKey]] : [];
}

/** What the records in one archive's stored data establish. Anything unreadable establishes nothing. */
export function archiveChecks(raw: unknown, into: ArchiveChecks = emptyChecks()): ArchiveChecks {
  if (!isObj(raw)) return into;
  const tls = (host: string, payload: Record<string, any>, sweep: boolean) => {
    for (const k of tlsSettled(payload)) {
      into.settled.add(`${host}|${k}`);
      if (sweep) { into.sweepSettled.add(`${host}|${k}`); into.sweepRan.add(`${host}|${k}`); }
    }
    if (sweep) for (const k of raised(tlsObservations(payload))) into.sweepRan.add(`${host}|${k}`);
    const service = `${host}|${tlsPortOf(payload)}`;
    const { untested, settled } = familiesOf(payload);
    const fam = into.families.get(service) ?? { untested: new Set<string>(), settled: new Set<string>() };
    untested.forEach(f => fam.untested.add(f));
    settled.forEach(f => fam.settled.add(f));
    into.families.set(service, fam);
    const weak = Array.isArray(payload.cipher_audit?.weak) ? payload.cipher_audit.weak : [];
    if (weak.length) {
      into.weak.set(service, [...(into.weak.get(service) ?? []),
        ...weak.map((w: any) => (isObj(w) && typeof w.family === 'string' && w.family ? w.family : null))]);
    }
  };
  const smb = (host: string, payload: Record<string, any>, sweep: boolean) => {
    for (const k of smbSettled(payload)) {
      into.settled.add(`${host}|${k}`);
      if (sweep) { into.sweepSettled.add(`${host}|${k}`); into.sweepRan.add(`${host}|${k}`); }
    }
    if (sweep) for (const k of raised(smbObservations(payload))) into.sweepRan.add(`${host}|${k}`);
  };
  const key = (v: unknown) => String(v ?? '').trim().toUpperCase();

  for (const h of Array.isArray(raw.hosts) ? raw.hosts : []) {
    if (!isObj(h) || !key(h.ip)) continue;
    const host = key(h.ip);
    into.hosts.add(host);
    if (tcpPortOpen(h, 445)) into.smbOpen.add(host);
    for (const p of Array.isArray(h.open_ports) ? h.open_ports : []) {
      const port = isObj(p) ? Number(p.port) : NaN;
      if (Number.isInteger(port) && port > 0 && String(p.protocol ?? '').toUpperCase() !== 'UDP') into.tcpOpen.add(`${host}|${port}`);
    }
    if (isObj(h.ssl_cert)) tls(host, h.ssl_cert, true);
    if (isObj(h.smb)) smb(host, h.smb, true);
    // The engine's reading of the ARP table; none for a host it could not
    // find there (a routed subnet, an empty cache).
    const mac = macOf(h.mac);
    if (mac) into.macs.set(host, (into.macs.get(host) ?? new Set<string>()).add(mac));
  }
  for (const s of recordsOf(raw, 'smbEnums', 'smbEnum')) {
    if (!key(s.target)) continue;
    smb(key(s.target), s, false);
    // `shares` stays null until the share question is answered: `[]` is an answer.
    if (Array.isArray(s.shares)) into.sharesRead.add(`${key(s.target)}|${typeof s.port === 'number' ? s.port : 445}`);
  }
  for (const t of recordsOf(raw, 'tlsInspections', 'tlsInspection')) {
    if (key(t.target ?? t.ip)) tls(key(t.target ?? t.ip), t, false);
  }
  /*
    The checks the operator runs by hand, from the service observations: one
    entry per INSPECT of a host (with the ports it examined), and one per WEB
    EXPOSURE run from the drawer (`source: 'web_exposure'`).
  */
  for (const o of Array.isArray(raw.serviceObservations) ? raw.serviceObservations : []) {
    if (!isObj(o) || !key(o.target)) continue;
    const host = key(o.target);
    if (o.source === 'web_exposure') {
      into.webChecked.add(host);
      continue;
    }
    const ports = inspectedPorts(o);
    if (ports === null) continue;
    const held = into.inspected.get(host);
    if (ports === 'all' || held === 'all') into.inspected.set(host, 'all');
    else into.inspected.set(host, new Set([...(held ?? []), ...ports]));
    if (ports === 'all' || [...ports].some(p => WEB_PORTS.includes(p))) into.webChecked.add(host);
  }
  for (const s of Array.isArray(raw.sweepScopes) ? raw.sweepScopes : []) {
    const failed = isObj(s) ? (s.failedHosts ?? s.failed_hosts) : null;
    for (const f of Array.isArray(failed) ? failed : []) if (isObj(f) && key(f.ip)) into.unprobed.add(key(f.ip));
  }
  return into;
}
