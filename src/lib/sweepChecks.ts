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
 *
 * From v2.1.5 it also says what a CVE match rests on: the product and version
 * read on each port, the Windows version the SMB service reported, and the CVE
 * data the sweep matched against. A baseline keeps the part of all this a
 * retest reads (`packChecks`), and a retest reads that, so deleting its archive
 * changes no answer.
 */
import { smbObservations, tlsObservations, type ServiceObservation } from './riskEngine';
import { WEB_PORTS } from './constants';
import { parseDbTime } from './time';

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

/** The kinds of evidence `cveFindingsForPort` files a port's CVEs under, one finding each. */
export type CveKind = 'banner' | 'backport' | 'inferred';

/** One CVE match on a port, and the product and version it rests on; null where the archive does not say. */
export interface CveRead {
  id: string;
  kind: CveKind;
  name: string | null;
  version: string | null;
  /** The port the version was read on: another one for an OpenSSL a plain-HTTP header names. */
  from: number;
  /** A product the Server header names beside the service, not the service itself. */
  library: boolean;
}

/** What one port's record says the service is. */
export interface ServiceRead {
  /** The service's own product and version (`service_name`, `service_version`). */
  name: string | null;
  version: string | null;
  /** Every product read there with a version, the Server header's others included. */
  products: { name: string; version: string }[];
  cves: CveRead[];
}

/** Which CVE data a sweep matched against: when it was generated (epoch ms) and how many entries it held. */
export interface CveDataRead {
  at: number | null;
  entries: number | null;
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
  /** Per `<HOST>|<port>`, what each archive's record of that TCP port says the service is. */
  services: Map<string, ServiceRead[]>;
  /**
   * Hosts whose Windows version the DEEP sweep itself read over SMB
   * (`host.smb`), which the advisories inferred from it rest on. Not the
   * drawer's SMB check: it raises none of them.
   */
  windowsRead: Set<string>;
  /** The CVE data each archive with a host in it was matched against, one entry an archive. */
  cveData: CveDataRead[];
  /** Read from what a baseline kept, and hosts were left out of that to bound its size (`packChecks`). */
  truncated: boolean;
}

export function emptyChecks(): ArchiveChecks {
  return {
    smbOpen: new Set(), tcpOpen: new Set(), sweepSettled: new Set(), sweepRan: new Set(), settled: new Set(),
    families: new Map(), weak: new Map(),
    inspected: new Map(), webChecked: new Set(), sharesRead: new Set(), macs: new Map(), hosts: new Set(), unprobed: new Set(),
    services: new Map(), windowsRead: new Set(), cveData: [], truncated: false,
  };
}

const textOf = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);

/** "Name/1.2.3" as a Server header writes a product. */
const HEADER_PRODUCT = /([A-Za-z][A-Za-z0-9-]*)\/(\d+\.\d[0-9A-Za-z.]*)/g;

/** What one port's record says the service is, and the CVEs matched there with what each rests on. */
function serviceRead(p: Record<string, any>, port: number): ServiceRead {
  const name = textOf(p.service_name);
  const version = textOf(p.service_version);
  const products: ServiceRead['products'] = name && version ? [{ name, version }] : [];
  for (const m of (textOf(p.server_header) ?? '').matchAll(HEADER_PRODUCT)) products.push({ name: m[1], version: m[2] });
  const cves: CveRead[] = [];
  for (const c of Array.isArray(p.cves) ? p.cves : []) {
    const id = isObj(c) ? textOf(c.cve)?.toUpperCase() : null;
    if (!id) continue;
    // "OpenSSL 1.0.1e": a product the header names beside the service. Without it, the service's own.
    const matched = /^(\S.*?)\s+(\S+)$/.exec(textOf(c.matched_product) ?? '');
    const from = portNumber(c.matched_on_port) ?? port;
    cves.push({
      id, from,
      kind: c.possibly_backported === true ? 'backport' : c.inferred === true ? 'inferred' : 'banner',
      // Moved here from another port, it is not this port's service even where no product is named.
      name: matched ? matched[1] : from === port ? name : null,
      version: matched ? matched[2] : from === port ? version : null,
      library: matched !== null || from !== port || name?.toLowerCase() === 'openssl',
    });
  }
  return { name, version, products, cves };
}

/**
 * Whether an SMB service's version names a Windows release, as the engine reads
 * it (`_nt_version` in cve_db.py): "Windows 6.1 build 7601". Build 0 is what
 * Samba answers, and says nothing about Windows.
 */
const namesWindowsVersion = (v: unknown): boolean => {
  const m = /^\s*Windows \d+\.\d+(?: build (\d+))?\s*$/.exec(String(v ?? ''));
  return m !== null && m[1] !== '0';
};

function cveDataRead(v: unknown): CveDataRead {
  const data = isObj(v) ? v : {};
  return {
    at: parseDbTime(textOf(data.generated_at))?.getTime() ?? null,
    entries: typeof data.entry_count === 'number' && Number.isFinite(data.entry_count) ? data.entry_count : null,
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
      if (!Number.isInteger(port) || port <= 0 || String(p.protocol ?? '').toUpperCase() === 'UDP') continue;
      const service = `${host}|${port}`;
      into.tcpOpen.add(service);
      into.services.set(service, [...(into.services.get(service) ?? []), serviceRead(p, port)]);
    }
    if (isObj(h.ssl_cert)) tls(host, h.ssl_cert, true);
    if (isObj(h.smb)) {
      smb(host, h.smb, true);
      if (namesWindowsVersion(h.smb.os_version)) into.windowsRead.add(host);
    }
    // The engine's reading of the ARP table; none for a host it could not
    // find there (a routed subnet, an empty cache).
    const mac = macOf(h.mac);
    if (mac) into.macs.set(host, (into.macs.get(host) ?? new Set<string>()).add(mac));
  }
  if (Array.isArray(raw.hosts) && raw.hosts.length > 0) into.cveData.push(cveDataRead(raw.cveData));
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

// ── What a baseline keeps of its archive (v2.1.5) ───────────────────────────

/** What `packChecks` writes for one host. Each key is left out where there is nothing to say. */
interface PackedHost {
  /** 1 where a check is recorded for a host the archive holds no host record of. */
  x?: 1;
  /** TCP ports open. */
  t?: number[];
  /** MAC addresses. */
  m?: string[];
  /** The SMB readings any record settled, and the checks the sweep's own run settled or raised, as `<port>:<code>`. */
  s?: string[];
  r?: string[];
  /** Per port: the weak cipher families left untested, and those settled. */
  f?: [number, string[], string[]][];
  /** The ports INSPECT looked at; whether the web exposure check ran; the ports whose shares were read. */
  i?: number[] | 'all';
  w?: 1;
  h?: number[];
  /** Per port, each CVE matched: id, kind, product, version, the port that was read on, and 1 for a header's library. */
  c?: [number, [string, CveKind, string | null, string | null, number, 0 | 1][]][];
  /**
   * Per port where a version was read: the port, 1 where the first product is
   * the service itself (0 where the Server header alone names them), then each
   * product and its version. An open port with no entry gave no version.
   */
  v?: [number, 0 | 1, ...string[]][];
  /** 1 where the sweep read the Windows version over SMB. */
  q?: 1;
}

export interface PackedChecks {
  hosts: Record<string, PackedHost>;
  unprobed: string[];
  cve: [number | null, number | null][];
  truncated?: true;
}

/**
 * The most characters of host records a baseline keeps: some 1,500 hosts of an
 * ordinary office. Past it the hosts with no finding are left out first, and
 * nothing is claimed about a host left out (`truncated`).
 */
export const PACKED_HOSTS_LIMIT = 256 * 1024;

const CVE_KINDS: readonly CveKind[] = ['banner', 'backport', 'inferred'];

/**
 * The part of an archive's checks a retest reads from the baseline's side, in
 * the shape a baseline keeps it: `unpackChecks` gives back checks that answer
 * every such question alike.
 *
 * `subjects` are the hosts the baseline has a finding on, upper-cased. Only
 * they have their MAC addresses kept, as only a baseline finding is compared by
 * MAC address, and they are kept first when `limit` leaves hosts out.
 */
export function packChecks(checks: ArchiveChecks, subjects: ReadonlySet<string>, limit = PACKED_HOSTS_LIMIT): PackedChecks {
  const hosts = new Map<string, PackedHost>();
  const of = (host: string): PackedHost => {
    const held = hosts.get(host);
    if (held) return held;
    const made: PackedHost = checks.hosts.has(host) ? {} : { x: 1 };
    hosts.set(host, made);
    return made;
  };
  const split = (key: string): [PackedHost, string] => {
    const at = key.indexOf('|');
    return [of(key.slice(0, at)), key.slice(at + 1)];
  };
  checks.hosts.forEach(of);
  for (const k of checks.tcpOpen) { const [h, port] = split(k); (h.t ??= []).push(Number(port)); }
  for (const [host, macs] of checks.macs) if (subjects.has(host)) of(host).m = [...macs];
  for (const k of checks.settled) { const [h, code] = split(k); if (SMB_READINGS.has(code)) (h.s ??= []).push(code); }
  for (const k of checks.sweepRan) { const [h, code] = split(k); (h.r ??= []).push(code); }
  for (const [k, fam] of checks.families) { const [h, port] = split(k); (h.f ??= []).push([Number(port), [...fam.untested], [...fam.settled]]); }
  for (const [host, ports] of checks.inspected) of(host).i = ports === 'all' ? 'all' : [...ports];
  for (const host of checks.webChecked) of(host).w = 1;
  for (const k of checks.sharesRead) { const [h, port] = split(k); (h.h ??= []).push(Number(port)); }
  for (const [k, reads] of checks.services) {
    const cves = reads.flatMap(r => r.cves);
    if (!cves.length) continue;
    const [h, port] = split(k);
    (h.c ??= []).push([Number(port), cves.map(c => [c.id, c.kind, c.name, c.version, c.from, c.library ? 1 : 0])]);
  }
  for (const [k, reads] of checks.services) {
    for (const r of reads) {
      // The service's own is first in `products`; its Server header often names it again.
      const named = new Map(r.products.map(p => [`${p.name}/${p.version}`, p]));
      if (!named.size) continue;
      const [h, port] = split(k);
      (h.v ??= []).push([Number(port), r.name && r.version ? 1 : 0, ...[...named.values()].flatMap(p => [p.name, p.version])]);
    }
  }
  for (const host of checks.windowsRead) of(host).q = 1;

  const packed: PackedChecks = {
    hosts: {}, unprobed: [...checks.unprobed], cve: checks.cveData.map(d => [d.at, d.entries]),
    ...(checks.truncated ? { truncated: true as const } : {}),
  };
  let size = 0;
  for (const wanted of [true, false]) {
    for (const [host, record] of hosts) {
      if (subjects.has(host) !== wanted) continue;
      const cost = host.length + JSON.stringify(record).length + 4;
      if (size + cost > limit) { packed.truncated = true; continue; }
      size += cost;
      packed.hosts[host] = record;
    }
  }
  return packed;
}

/** The SMB readings `uncheckedInBaseline` asks of the baseline. */
const SMB_READINGS = new Set(['445:smb_signing', '445:smb_v1_enabled']);

/**
 * The checks a baseline kept (`packChecks`), or null for anything that is not
 * in that shape. A value of the wrong type inside it is dropped: it then
 * establishes nothing, as in an archive.
 */
export function unpackChecks(value: unknown): ArchiveChecks | null {
  if (!isObj(value) || !isObj(value.hosts) || !Array.isArray(value.unprobed) || !Array.isArray(value.cve)) return null;
  const list = (v: unknown): any[] => (Array.isArray(v) ? v : []);
  const strings = (v: unknown) => list(v).filter((s): s is string => typeof s === 'string' && s !== '');
  const ports = (v: unknown) => list(v).map(portNumber).filter((p): p is number => p !== null);
  const numberOrNull = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

  const into = emptyChecks();
  into.truncated = value.truncated === true;
  strings(value.unprobed).forEach(h => into.unprobed.add(h));
  for (const d of value.cve) if (Array.isArray(d)) into.cveData.push({ at: numberOrNull(d[0]), entries: numberOrNull(d[1]) });
  for (const [host, h] of Object.entries(value.hosts)) {
    if (!isObj(h)) { into.truncated = true; continue; }
    if (h.x !== 1) into.hosts.add(host);
    for (const port of ports(h.t)) {
      into.tcpOpen.add(`${host}|${port}`);
      if (port === 445) into.smbOpen.add(host);
    }
    const macs = strings(h.m).map(macOf).filter((m): m is string => m !== null);
    if (macs.length) into.macs.set(host, new Set(macs));
    strings(h.s).forEach(k => into.settled.add(`${host}|${k}`));
    strings(h.r).forEach(k => into.sweepRan.add(`${host}|${k}`));
    for (const f of list(h.f)) {
      const port = portNumber(Array.isArray(f) ? f[0] : null);
      if (port) into.families.set(`${host}|${port}`, { untested: new Set(strings(f[1])), settled: new Set(strings(f[2])) });
    }
    if (h.i === 'all') into.inspected.set(host, 'all');
    else if (Array.isArray(h.i)) into.inspected.set(host, new Set(ports(h.i)));
    if (h.w === 1) into.webChecked.add(host);
    ports(h.h).forEach(p => into.sharesRead.add(`${host}|${p}`));
    if (h.q === 1) into.windowsRead.add(host);
    for (const entry of list(h.v)) {
      const port = portNumber(Array.isArray(entry) ? entry[0] : null);
      if (!port) continue;
      const products: ServiceRead['products'] = [];
      for (let i = 2; i + 1 < entry.length; i += 2) {
        const [name, version] = [textOf(entry[i]), textOf(entry[i + 1])];
        if (name && version) products.push({ name, version });
      }
      const own = entry[1] === 1 ? products[0] : undefined;
      into.services.set(`${host}|${port}`, [...(into.services.get(`${host}|${port}`) ?? []),
        { name: own?.name ?? null, version: own?.version ?? null, products, cves: [] }]);
    }
    for (const entry of list(h.c)) {
      const port = portNumber(Array.isArray(entry) ? entry[0] : null);
      if (!port) continue;
      const cves = list(entry[1]).filter(c => Array.isArray(c) && textOf(c[0]) && CVE_KINDS.includes(c[1])).map((c): CveRead => ({
        id: c[0], kind: c[1], name: textOf(c[2]), version: textOf(c[3]), from: portNumber(c[4]) ?? port, library: c[5] === 1,
      }));
      // Beside the version read there, not as a second reading of the port.
      const [read = { name: null, version: null, products: [], cves: [] }, ...rest] = into.services.get(`${host}|${port}`) ?? [];
      into.services.set(`${host}|${port}`, [{ ...read, cves: [...read.cves, ...cves] }, ...rest]);
    }
  }
  return into;
}
