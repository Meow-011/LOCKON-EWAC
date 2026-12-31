/**
 * Whether a retest read the evidence a baseline finding rests on.
 *
 * A finding that is gone was called NO LONGER SEEN when its subject was seen
 * again: a CVE match when the sweep probed the port, a rogue verdict or a
 * security mode when the access point was heard. The review of v2.1.4 found
 * that this claims fixes nobody observed. A service that hides its version, or
 * did not answer in time, matches no CVE. CVE data older than the baseline's
 * does not hold the advisory. A rogue access point heard without the network it
 * copies is compared with nothing. And an access point whose security the
 * adapter could not read raises nothing.
 *
 * So each rule here asks for the reading that would have raised the finding
 * again. Without it the answer is no, and the finding is NOT RE-CHECKED.
 */
import { encryptionRuleKey } from './riskEngine';
import { parseDbTime } from './time';
import type { ArchiveChecks, CveDataRead, CveKind, CveRead, ServiceRead } from './sweepChecks';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

/*
  The advisories inferred from the Windows version rather than from a banner:
  `OS_INFERRED_CVES` in engine/scanner/cve_db.py, which owns them, and which
  tests/database.test.mjs reads to fail if this copy drifts. Only a DEEP sweep
  reads the SMB version they rest on.
*/
export const OS_INFERRED_CVE_IDS: readonly string[] = ['CVE-2017-0144', 'CVE-2019-0708'];

/*
  The ports those advisories are filed on: the keys of `OS_INFERRED_CVES`, read
  by the same test. An advisory inferred on any other port rests on a banner
  (vsftpd 2.3.4, Redis 5.0, an OpenSSL named over plain HTTP), which every mode
  reads, so a port only needs to have been probed.
*/
export const OS_INFERRED_PORTS: readonly number[] = [445, 3389];

// ── CVE matches ─────────────────────────────────────────────────────────────

/** A CVE finding's fingerprint, read: its host, its port, and the kind of evidence or the one CVE it names. */
export interface CveKey {
  host: string;
  port: number;
  /** Null for a finding from before rule set 7, one per CVE (`…|service_cve|80:CVE-2021-41773`). */
  kind: CveKind | null;
  cve: string | null;
  /** Inferred from the Windows version the SMB service reports, which only a DEEP sweep reads. */
  fromWindows: boolean;
}

export function cveKeyOf(fingerprint: string): CveKey | null {
  const [type, host = '', category, key = ''] = String(fingerprint ?? '').split('|');
  const m = /^(\d+)(?::(.+))?$/.exec(key);
  if (type !== 'HOST' || category !== 'service_cve' || !m) return null;
  const port = Number(m[1]);
  const suffix = m[2] ?? '';
  const kind = suffix === '' ? 'banner' : suffix === 'backport' || suffix === 'inferred' ? suffix : null;
  const cve = kind === null ? suffix.toUpperCase() : null;
  return {
    host: host.toUpperCase(), port, kind, cve,
    fromWindows: cve !== null ? OS_INFERRED_CVE_IDS.includes(cve) : kind === 'inferred' && OS_INFERRED_PORTS.includes(port),
  };
}

/** The CVE matches a finding is made of, from the records of the side it is on; empty when they do not hold it. */
function matchesOf(key: CveKey, checks: ArchiveChecks | null): CveRead[] {
  return (checks?.services.get(`${key.host}|${key.port}`) ?? []).flatMap(r => r.cves)
    .filter(c => (key.cve !== null ? c.id === key.cve : c.kind === key.kind));
}

/**
 * Whether two CVE findings with different fingerprints are one issue: the same
 * host and port, and a CVE in common.
 *
 * One unchanged flaw is filed under another kind when what surrounds it
 * changes: another port of the host now names a distribution, so the match is
 * possibly backported; or the baseline is from before rule set 7, one finding
 * per CVE. It read NO LONGER SEEN beside NEWLY FOUND. Where one side's records
 * do not name its CVEs, the host, the port and whether the match rests on the
 * Windows version decide, which can only keep an issue open.
 */
export function sameCveIssue(a: CveKey, aChecks: ArchiveChecks | null, b: CveKey, bChecks: ArchiveChecks | null): boolean {
  if (a.host !== b.host || a.port !== b.port) return false;
  const ids = (key: CveKey, checks: ArchiveChecks | null) => (key.cve !== null ? [key.cve] : matchesOf(key, checks).map(c => c.id));
  const left = ids(a, aChecks);
  const right = new Set(ids(b, bChecks));
  if (left.length === 0 || right.size === 0) return a.fromWindows === b.fromWindows;
  return left.some(id => right.has(id));
}

/** A version's parts: "7.2p2" is 7, 2, p, 2. */
const partsOf = (version: string): string[] => version.toLowerCase().match(/\d+|[a-z]+/g) ?? [];

/**
 * Whether two readings can be of one version: equal, or one of them only says
 * less ("2.4" and "2.4.49", "8.9" and "8.9p1").
 */
function mayBeSameVersion(a: string, b: string): boolean {
  const [short, long] = [partsOf(a), partsOf(b)].sort((x, y) => x.length - y.length);
  return short.every((part, i) => part === long[i]);
}

/** A product's name as the comparison reads it: its first word. "OpenSSH_for_Windows" is OpenSSH. */
const productKey = (name: string): string =>
  (name.toLowerCase().replace(/^microsoft[\s_-]+/, '').match(/[a-z0-9]+/) ?? [''])[0];

/**
 * Whether this sweep read a product the baseline matched, and found another
 * version of it: on the port it was read on, or the one it was reported on. A
 * service that is another product now, with a version of its own, was replaced.
 *
 * A library the Server header names (OpenSSL) must be named again, and not
 * with the baseline's version on any port of the host: its advisories are
 * reported on one port of those that name it, so they can move.
 */
function versionMovedOn(was: CveRead, host: string, port: number, now: ArchiveChecks): boolean {
  if (!was.name || !was.version) return false;
  const wasVersion = was.version;
  const name = productKey(was.name);
  const at = (p: number): ServiceRead[] => now.services.get(`${host}|${p}`) ?? [];
  const versionsIn = (reads: ServiceRead[]) =>
    reads.flatMap(r => r.products).filter(p => productKey(p.name) === name).map(p => p.version);
  const here = was.from === port ? at(port) : [...at(port), ...at(was.from)];
  const versions = versionsIn(here);
  if (versions.some(v => mayBeSameVersion(v, wasVersion))) return false;
  if (was.library) return versions.length > 0 && !libraryStillNamed(was, host, now);
  if (versions.length > 0) return true;
  return here.length > 0 && here.every(r => r.name !== null && r.version !== null
    && productKey(r.name) !== name && productKey(r.name) !== 'openssl' && !mayBeSameVersion(r.version, wasVersion));
}

/** Whether any port of the host still names a header's library with the version the baseline matched. */
function libraryStillNamed(was: CveRead, host: string, now: ArchiveChecks): boolean {
  const { name, version } = was;
  if (!was.library || !name || !version) return false;
  return [...now.services].some(([service, reads]) => service.startsWith(`${host}|`)
    && reads.some(r => r.products.some(p => productKey(p.name) === productKey(name) && mayBeSameVersion(p.version, version))));
}

/** Whether a sweep's CVE data can hold everything the baseline's did: known on both sides, and neither older nor smaller. */
function cveDataCovers(now: CveDataRead[], then: CveDataRead[]): boolean {
  const covers = (n: CveDataRead, t: CveDataRead) =>
    n.at !== null && t.at !== null && n.at >= t.at && n.entries !== null && t.entries !== null && n.entries >= t.entries;
  return then.length > 0 && now.length > 0 && now.every(n => then.every(t => covers(n, t)));
}

/**
 * Whether one retest sweep, which probed the port and found it open, read what
 * a baseline's CVE finding rests on, so that its absence is an observation.
 *
 *   - Inferred from the Windows version (EternalBlue, BlueKeep): that sweep
 *     itself read the host's Windows version over SMB.
 *   - Matched from a version: the baseline's record says which products and
 *     versions, each was read again with another version, and the sweep's CVE
 *     data is at least the baseline's.
 */
export function cveEvidenceRead(key: CveKey, then: ArchiveChecks | null, now: ArchiveChecks): boolean {
  if (key.fromWindows) return now.windowsRead.has(key.host);
  const matches = matchesOf(key, then);
  return !!then && matches.length > 0
    && cveDataCovers(now.cveData, then.cveData)
    && matches.every(c => versionMovedOn(c, key.host, key.port, now));
}

/**
 * Whether a port found closed settles a CVE finding on it. It does, except for
 * a library the host still names with that version on another port: its
 * advisories are reported there now.
 */
export function cveGoneWithPort(key: CveKey, then: ArchiveChecks | null, now: ArchiveChecks): boolean {
  return !matchesOf(key, then).some(c => libraryStillNamed(c, key.host, now));
}

// ── Access points ───────────────────────────────────────────────────────────

/** One access point as one survey archive holds it, as far as the retest reads it. */
export interface ApRead {
  bssid: string;
  /** The network name it displays; empty when hidden or not read. */
  name: string;
  encryption: string | null;
  auth: string | null;
  cipher: string | null;
  /** The engine compared it with its neighbours: a verdict was given, whatever it was. */
  scored: boolean;
  /** The verdict raises a rogue finding. */
  flagged: boolean;
  indicators: { code: string; weight: number }[] | null;
  /** First and last heard, epoch ms. */
  from: number | null;
  to: number | null;
}

const readText = (v: unknown): string | null =>
  (typeof v === 'string' && v.trim() && !/^unknown$/i.test(v.trim()) ? v.trim() : null);

/** A name as it displays, near enough to group access points: the engine's own rule is `_ssid_key`. */
function shownName(ssid: unknown): string {
  if (typeof ssid !== 'string' || ssid.includes('<Hidden>')) return '';
  return ssid.normalize('NFKC').replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '').trim();
}

const RAISED = new Set(['SUSPECTED', 'LIKELY', 'CONFIRMED']);

/** The access points in one archive's stored data. Anything unreadable is left out. */
export function apReads(raw: unknown): ApRead[] {
  const rows = isObj(raw) ? raw.accessPoints ?? raw.aps : null;
  return (Array.isArray(rows) ? rows : []).filter(isObj).flatMap((ap): ApRead[] => {
    const bssid = String(ap.bssid ?? '').trim().toUpperCase();
    if (!bssid) return [];
    const verdict = String(ap.rogue_verdict ?? '').trim().toUpperCase();
    // An older archive holds the boolean alone, reported as suspected (`rogueVerdictOf`).
    const flagged = verdict ? RAISED.has(verdict) : !!ap.is_evil_twin;
    return [{
      bssid, name: shownName(ap.ssid),
      encryption: readText(ap.encryption), auth: readText(ap.auth_type), cipher: readText(ap.cipher),
      scored: verdict !== '', flagged,
      indicators: Array.isArray(ap.rogue_indicators)
        ? ap.rogue_indicators.filter(isObj).map((i: any) => ({ code: String(i.code ?? ''), weight: Number(i.weight) || 0 }))
        : null,
      from: parseDbTime(ap.first_seen)?.getTime() ?? null,
      to: parseDbTime(ap.last_seen)?.getTime() ?? null,
    }];
  });
}

/**
 * Whether a survey read what a security finding rests on: the mode, and for a
 * finding that rests on the ciphers or the key management (TKIP still accepted,
 * WPA3 transition), those too. A WPA2 network heard with no cipher read says
 * nothing about TKIP.
 */
export function encryptionRead(fingerprint: string, ap: ApRead): boolean {
  const rule = String(fingerprint ?? '').split('|')[3] ?? '';
  const mode = encryptionRuleKey(ap.encryption, ap.auth, ap.cipher);
  if (!mode || mode === 'UNKNOWN') return false;
  if (!/^WPA[23]/.test(mode)) return true;
  if (rule === 'WPA' || rule === 'WPA2TKIP') return ap.cipher !== null && ap.auth !== null;
  return rule !== 'WPA3TRANSITION' || ap.auth !== null;
}

/** What a rogue verdict at the baseline rests on, as a baseline keeps it. */
export interface RogueBasis {
  /** The access points of the same name it was compared with. */
  peers: string[];
  /** All of them have to be heard again, not one: every one was marked too, so none is known to be the network copied. */
  all: boolean;
  /** An indicator compared the key management, so it has to be read again. */
  auth: boolean;
  /** Without readings that change by themselves the verdict would not have been raised (`TRANSIENT`). */
  passing: boolean;
}

/*
  Indicators that change with nothing done to the device: how long the radio has
  been up, which is stronger where the operator stands, and which channel a
  radio picked. WEIGHTS and SUSPECTED_AT in engine/scanner/evil_twin.py.
*/
const TRANSIENT = new Set(['fresh_boot', 'signal_outlier', 'channel_conflict']);
const SUSPECTED_AT = 25;
/** The most access points kept as what one rogue was compared with. */
const PEERS_KEPT = 64;

/** What each rogue verdict in one survey rests on, by BSSID. */
export function rogueBases(aps: ApRead[]): Map<string, RogueBasis> {
  const out = new Map<string, RogueBasis>();
  for (const ap of aps) {
    if (!ap.flagged) continue;
    const same = ap.name ? aps.filter(o => o.bssid !== ap.bssid && o.name === ap.name) : [];
    const genuine = same.filter(o => !o.flagged);
    const peers = [...new Set((genuine.length ? genuine : same).map(o => o.bssid))];
    out.set(ap.bssid, {
      // Bounded, as a baseline keeps it. Any one of the genuine ones will do; of a set
      // needed whole, a part would settle what the whole has to.
      peers: genuine.length ? peers.slice(0, PEERS_KEPT) : peers.length <= PEERS_KEPT ? peers : [],
      all: genuine.length === 0,
      auth: !!ap.indicators?.some(i => i.code === 'key_management_mismatch'),
      passing: weightOf(ap, () => true) >= SUSPECTED_AT && weightOf(ap, code => !TRANSIENT.has(code)) < SUSPECTED_AT,
    });
  }
  return out;
}

const weightOf = (ap: ApRead, counts: (code: string) => boolean): number =>
  (ap.indicators ?? []).filter(i => counts(i.code)).reduce((sum, i) => sum + i.weight, 0);

/** The bases a baseline kept, from its stored JSON; anything not in shape is left out. */
export function unpackRogueBases(value: unknown): Map<string, RogueBasis> | null {
  if (!isObj(value)) return null;
  const out = new Map<string, RogueBasis>();
  for (const [bssid, b] of Object.entries(value)) {
    if (!isObj(b) || !Array.isArray(b.peers)) continue;
    out.set(bssid, {
      peers: b.peers.filter((p: unknown): p is string => typeof p === 'string'),
      all: b.all === true, auth: b.auth === true, passing: b.passing === true,
    });
  }
  return out;
}

/** The engine compares access points heard within this long of each other (`PEER_WINDOW_S`). */
const PEER_WINDOW_MS = 30_000;

/** Whether the times two access points were heard leave room for the engine to have compared them. */
function heardTogether(a: ApRead, b: ApRead): boolean {
  if (a.from === null || a.to === null || b.from === null || b.to === null) return true;
  return Math.max(a.from, b.from) - Math.min(a.to, b.to) <= PEER_WINDOW_MS;
}

/**
 * Whether one survey repeated the comparison a rogue verdict came from: it
 * scored the access point, heard it together with the network it was compared
 * with under one name, and read the security of both.
 *
 * `basis` is null where nothing says what the baseline compared it with (one
 * recorded before v2.1.5 whose archive is gone). Then an access point of the
 * same name that the baseline did not mark (`marked`) stands for the network.
 */
export function rogueComparisonRepeated(bssid: string, basis: RogueBasis | null, marked: ReadonlySet<string>, aps: ApRead[]): boolean {
  if (basis?.passing) return false;
  const subject = aps.find(a => a.bssid === bssid);
  const needsAuth = basis?.auth ?? true;
  const readable = (a: ApRead) => a.encryption !== null && (!needsAuth || a.auth !== null);
  if (!subject || !subject.scored || !subject.name || !readable(subject)) return false;
  const heard = new Set(aps.filter(a => a.bssid !== bssid && a.name === subject.name && readable(a) && heardTogether(subject, a))
    .map(a => a.bssid));
  if (!basis) return [...heard].some(b => !marked.has(b));
  return basis.peers.length > 0 && (basis.all ? basis.peers.every(p => heard.has(p)) : basis.peers.some(p => heard.has(p)));
}
