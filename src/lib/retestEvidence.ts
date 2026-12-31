/**
 * Whether one visit read the evidence a finding of the other rests on.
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
 *
 * The same holds the other way round (the review of the v2.1.5 candidate). A
 * CVE only the retest matched was NEWLY FOUND on a server nothing had changed
 * on, because the baseline had read no version there or had older CVE data. So
 * the same rules are asked of the baseline, and where it did not read what a
 * new finding rests on, the finding is NOT CHECKED IN THE BASELINE.
 */
import { wpsMeasured } from './apRisk';
import { textHash } from './report/archiveDigest';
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
 * Whether this sweep read a product the other visit matched, and found another
 * version of it: on the port it was read on, or the one it was reported on. A
 * service that is another product now, with a version of its own, was replaced.
 *
 * A library the Server header names (OpenSSL) must be named here too, and not
 * with the matched version on any port of the host: its advisories are
 * reported on one port of those that name it, so they can move.
 */
function anotherVersionRead(was: CveRead, host: string, port: number, now: ArchiveChecks): boolean {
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

/** Whether any port of the host names a header's library with the version the other visit matched. */
function libraryStillNamed(was: CveRead, host: string, now: ArchiveChecks): boolean {
  const { name, version } = was;
  if (!was.library || !name || !version) return false;
  return [...now.services].some(([service, reads]) => service.startsWith(`${host}|`)
    && reads.some(r => r.products.some(p => productKey(p.name) === productKey(name) && mayBeSameVersion(p.version, version))));
}

/**
 * How much smaller than the other data set one may be and still hold what it
 * did. The count alone cannot be asked to grow. An update asks NVD for every
 * tracked product again and is kept only when every request was answered
 * (`fetch_from_nvd`), so newer data is a whole answer, never a part of one. But
 * the figure counts claims, not advisories: a download of 2026-12-20 held
 * 34,770 for 3,161, and up to 284 for one, which NVD replacing its list of
 * releases with a range turns into one. An old record that drops out of the
 * newest 1,000 kept for a product lowers it too. And until v2.1.5 it left out
 * the built-in list between an update and the next start, so one data set had
 * two figures. Nor did growth ever show that nothing had dropped out: one
 * product's new records hide another's loss.
 *
 * What it does tell is data of another kind: the built-in list, 22 entries,
 * against a download of tens of thousands. That is far outside this.
 */
const CVE_ENTRIES_KEPT = 0.95;

/** Whether one side's CVE data can hold everything the other's did: known on both sides, no older, and not a smaller kind of data. */
export function cveDataCovers(ours: CveDataRead[], theirs: CveDataRead[]): boolean {
  const covers = (o: CveDataRead, t: CveDataRead) =>
    o.at !== null && t.at !== null && o.at >= t.at
    && o.entries !== null && t.entries !== null && o.entries >= t.entries * CVE_ENTRIES_KEPT;
  return theirs.length > 0 && ours.length > 0 && ours.every(o => theirs.every(t => covers(o, t)));
}

/**
 * Whether a sweep that found the port open read what a CVE finding of the other
 * visit (`found`) rests on, so that the finding's absence from it (`asked`) is
 * an observation. Asked of a retest sweep for a baseline finding that is gone,
 * and of the baseline for a finding only the retest has.
 *
 *   - Inferred from the Windows version (EternalBlue, BlueKeep): that sweep
 *     itself read the host's Windows version over SMB.
 *   - Matched from a version: the records of `found` say which products and
 *     versions, `asked` read each with another version, and its CVE data can
 *     hold what the other's did (`cveDataCovers`).
 */
export function cveEvidenceRead(key: CveKey, found: ArchiveChecks | null, asked: ArchiveChecks): boolean {
  if (key.fromWindows) return asked.windowsRead.has(key.host);
  const matches = matchesOf(key, found);
  return !!found && matches.length > 0
    && cveDataCovers(asked.cveData, found.cveData)
    && matches.every(c => anotherVersionRead(c, key.host, key.port, asked));
}

/**
 * Whether the baseline lists a new CVE finding's port open and did not read
 * there what the finding rests on, so it may have been there all along. A port
 * it does not list open was closed or not probed: the service is what is new.
 */
export function cveUnreadThen(key: CveKey, then: ArchiveChecks, now: ArchiveChecks | null): boolean {
  return then.tcpOpen.has(`${key.host}|${key.port}`) && !cveEvidenceRead(key, now, then);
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
  /** Its WPS was read from the beacon. */
  wps: boolean;
  /** First and last heard, epoch ms. */
  from: number | null;
  to: number | null;
}

const readText = (v: unknown): string | null =>
  (typeof v === 'string' && v.trim() && !/^unknown$/i.test(v.trim()) ? v.trim() : null);

/** A name as it displays, near enough to group access points: the engine's own rule is `_ssid_key`. */
function shownName(ssid: unknown): string {
  if (typeof ssid !== 'string' || ssid.includes('<Hidden>')) return '';
  // As the scorer does: the Braille blank and white-space controls are a space, other controls nothing.
  return ssid.normalize('NFKC')
    .replace(/[\u2800\t\n\v\f\r]/g, ' ')
    .replace(/[\p{Cf}\p{Cc}\p{Default_Ignorable_Code_Point}]/gu, '')
    .normalize('NFKC').trim();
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
      wps: wpsMeasured(ap),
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

// ── What a baseline survey left unread of an access point it heard (v2.1.5) ──

/**
 * What a survey could not have raised about each access point it heard, by
 * BSSID; nothing for one it read in full. As letters, which is how a baseline
 * keeps it, so that a survey of thousands of access points stays small:
 *
 *   m  its security mode was not read
 *   c  nor the ciphers and key management a TKIP finding rests on
 *   k  nor the key management alone (WPA3 transition mode)
 *   w  its WPS was not read
 *   *  its rogue score rests on no comparison: not scored, no name, no security read
 *   :  it was compared with nothing under its name, whose hash follows. Only
 *      a hash, so the baseline holds no network name, and an access point that
 *      took another name since is not covered: copying that name is new.
 */
export function surveyGaps(aps: ApRead[]): Map<string, string> {
  const byName = new Map<string, ApRead[]>();
  for (const ap of aps) {
    if (!ap.name || ap.encryption === null) continue;
    const same = byName.get(ap.name);
    if (same) same.push(ap); else byName.set(ap.name, [ap]);
  }
  const out = new Map<string, string>();
  for (const ap of aps) {
    const compared = ap.scored && ap.name !== '' && ap.encryption !== null;
    const alone = compared && !(byName.get(ap.name) ?? []).some(o => o.bssid !== ap.bssid && heardTogether(ap, o));
    const gaps = (encryptionRead('|||', ap) ? '' : 'm')
      + (encryptionRead('|||WPA2TKIP', ap) ? '' : 'c')
      + (encryptionRead('|||WPA3TRANSITION', ap) ? '' : 'k')
      + (ap.wps ? '' : 'w')
      + (compared ? '' : '*')
      + (alone ? `:${nameMark(ap.name)}` : '');
    if (gaps) out.set(ap.bssid, gaps);
  }
  return out;
}

const nameMark = (name: string): string => textHash(name).slice(-6);

/**
 * Whether the baseline's survey heard this new finding's access point without
 * reading what the finding rests on. `gaps` is what `surveyGaps` says of it at
 * the baseline, and `now` is how this export read it.
 */
export function apUnreadThen(finding: { category: string | null; fingerprint: string }, gaps: string, now: ApRead[]): boolean {
  // The letters end where the hash starts: hex has a "c" of its own.
  const [letters, name = null] = gaps.split(':');
  if (finding.category === 'wps') return letters.includes('w');
  if (finding.category === 'encryption') {
    const rule = String(finding.fingerprint ?? '').split('|')[3] ?? '';
    return letters.includes(rule === 'WPA' || rule === 'WPA2TKIP' ? 'c' : rule === 'WPA3TRANSITION' ? 'k' : 'm');
  }
  if (finding.category !== 'rogue_ap') return false;
  const flagged = now.filter(ap => ap.flagged);
  return letters.includes('*')
    || flagged.some(ap => ap.name !== '' && nameMark(ap.name) === name)
    || (letters.includes('k') && flagged.some(ap => ap.indicators?.some(i => i.code === 'key_management_mismatch')));
}

/** The most characters of `surveyGaps` a baseline keeps: over 10,000 access points with nothing read in full. */
export const GAPS_LIMIT = 256 * 1024;

/** `surveyGaps` as a baseline keeps it; `more` where some were left out, about which nothing is then known. */
export interface PackedGaps { aps: Record<string, string>; more?: true }

export function packGaps(gaps: ReadonlyMap<string, string>, limit = GAPS_LIMIT): PackedGaps {
  const packed: PackedGaps = { aps: {} };
  let size = 0;
  for (const [bssid, letters] of gaps) {
    size += bssid.length + letters.length + 6;
    if (size > limit) { packed.more = true; break; }
    packed.aps[bssid] = letters;
  }
  return packed;
}

/** What a baseline kept (`packGaps`), or null for anything else. */
export function unpackGaps(value: unknown): { gaps: Map<string, string>; more: boolean } | null {
  if (!isObj(value) || !isObj(value.aps)) return null;
  return {
    gaps: new Map(Object.entries(value.aps).filter((e): e is [string, string] => typeof e[1] === 'string')),
    more: value.more === true,
  };
}

/**
 * How long a survey's Wi-Fi was known not to be scanning while the rest of it
 * was recorded, and in how many stretches; `unsure`, the seconds in which it is
 * not known whether it was.
 */
export interface WifiOutages { count: number; seconds: number; unsure?: number }

/**
 * The Wi-Fi outages an archive's coverage records, or null for none known. They
 * are an entry of `unrecorded_spans` (JSON) of the shape
 * `{"wifi": {"outages": [{"seconds": n, …}]}}`, with `unsure: true` on one that
 * is not known to be an outage. An archive from before they were logged has none.
 */
export function wifiOutagesOf(raw: unknown): WifiOutages | null {
  let spans: unknown = isObj(raw) && isObj(raw.coverage) ? raw.coverage.unrecorded_spans : null;
  if (typeof spans === 'string') {
    try { spans = JSON.parse(spans); } catch { return null; }
  }
  const outages = (Array.isArray(spans) ? spans : [])
    .flatMap((s): unknown[] => (isObj(s) && isObj(s.wifi) && Array.isArray(s.wifi.outages) ? s.wifi.outages : []))
    .flatMap(o => (isObj(o) && typeof o.seconds === 'number' && Number.isFinite(o.seconds) && o.seconds > 0
      ? [{ seconds: o.seconds, unsure: o.unsure === true }] : []));
  if (outages.length === 0) return null;
  const known = outages.filter(o => !o.unsure);
  const total = (list: typeof outages) => list.reduce((n, o) => n + o.seconds, 0);
  const unsure = total(outages.filter(o => o.unsure));
  return { count: known.length, seconds: total(known), ...(unsure ? { unsure } : {}) };
}
