/**
 * WHAT THIS REPORT CANNOT TELL YOU: the limits a reader must hold the findings
 * against, a line each, on the executive summary.
 *
 * Each of these was already stated somewhere in the document, at length and in
 * the section it belongs to -- a coverage gap under SURVEY COVERAGE, the WPS
 * denominator under WPS EXPOSURE, mirror-ambiguous positions under POSITION
 * QUALITY. A reader who stopped at the summary met none of them. They are
 * gathered here so the two pages most people read carry every limit that
 * changes how the counts on them may be read, and only the limits that apply
 * to this document: a line is printed only when its condition holds.
 */
import {
  apsOf, dedupeApsByBssid, hostsOf, isWirelessReport, serviceObservationsOf, surveyKindsOf, sweepModeOf,
  sweepScopesOf, tlsInspectionsOf, wpsMeasured,
} from '../archive';
import { WEB_PORTS } from '../../constants';
import { describeUnsure, formatMetres, formatSpan, outageTimes, outageTotals, wifiOf } from '../../coverageDB';
import { RECEIVE_ANTENNA_MAX_DBI } from '../../localization';
import { untestedCipherFamilies } from '../../riskEngine';
import { archiveChecks, tcpPortOpen } from '../../sweepChecks';
import { tcpPorts, udpPorts } from '../../../components/intrusion/sweepModes';
import type { Report } from '../../../stores/reportStore';
import type { ReportData } from '../assemble';
import { positionCodes } from '../positionCodes';
import { savedByOf } from '../savedBy';
import { QUICK_TCP_PORTS } from './methodAppendix';
import { scopeFigures } from './sweepCoverage';
import { surveyedAps } from './positions';

/** The first position method whose R and F make room for a receiving antenna of up to 9 dBi (v2.1.3). */
export const ANTENNA_ALLOWANCE_SINCE_METHOD = 5;
/** The first position method that marks a placed network heard at two groups of places, G (v2.1.4). */
export const TWO_GROUPS_SINCE_METHOD = 6;
/** The first position method whose device pass keeps G (v2.1.5): method 6's could drop it. */
export const TWO_GROUPS_KEPT_SINCE_METHOD = 7;

/**
 * The position method that placed a survey's networks, as it recorded when it
 * was saved (`savedBy`), or 0 for one that recorded none: saved before
 * v2.1.1, so placed by method 3 or earlier. Codes are frozen with the survey,
 * so a limit that depends on the method is the survey's, not this build's.
 */
function positionMethodOf(report: Report): number {
  return savedByOf(report)?.positionMethod ?? 0;
}

/**
 * Each web service, as "host:port", whose exposure check did not test every
 * path: from the drawer's runs and from the vulnerability scan's web ports. A
 * run that did test every path there settles it: a drawer run that says so, a
 * web port the scan examined, or one whose every path it tested before STOP
 * left its header check undone (`exposure_complete`), which was named here as
 * not every path tested. (A scan that lists `ports_incomplete` examined a web
 * port only when every path was tested; one from before it did may have
 * examined a port nothing answered on, so it settles nothing.)
 */
export function incompleteWebChecks(observations: any[]): string[] {
  const where = new Set<string>();
  const settled = new Set<string>();
  for (const o of observations ?? []) {
    if (o?.source === 'web_exposure') {
      const key = `${o.target}:${o.port}`;
      if (o.complete === false) where.add(key);
      else if (o.complete === true) settled.add(key);
    } else if (Array.isArray(o?.ports_incomplete)) {
      for (const p of o.ports_incomplete) {
        if (p?.port != null) (p.exposure_complete === true ? settled : where).add(`${o.target}:${p.port}`);
      }
      for (const p of Array.isArray(o.ports_examined) ? o.ports_examined : []) {
        if (WEB_PORTS.includes(Number(p))) settled.add(`${o.target}:${p}`);
      }
    }
  }
  return [...where].filter(k => !settled.has(k));
}

/**
 * Each TLS service, as "host:port (families)", whose cipher audit could not test
 * every weak suite family: the DEEP sweep's check of each host, and the
 * drawer's inspections.
 *
 * Up to v2.0.18 that was RC4, 3DES, DES and EXPORT on every service, since the
 * engine's OpenSSL cannot offer them, and nothing in the report said so for
 * the sweep's checks: the drawer's had a callout under SUBNET SWEEP COVERAGE,
 * the sweep's none, so a host's empty weak-cipher row read as a refusal.
 */
export function untestedTlsFamilies(report: Report): string[] {
  const byService = new Map<string, Set<string>>();
  const add = (payload: any, host: unknown) => {
    const families = untestedCipherFamilies(payload);
    if (families.length === 0) return;
    const key = `${String(host ?? 'an unrecorded host')}${payload?.port != null ? `:${payload.port}` : ''}`;
    const named = byService.get(key) ?? new Set<string>();
    for (const f of families) named.add(f.family);
    byService.set(key, named);
  };
  for (const h of hostsOf(report)) {
    if (h.ssl_cert && typeof h.ssl_cert === 'object') add(h.ssl_cert, h.ip ?? h.ssl_cert.ip);
  }
  for (const t of tlsInspectionsOf(report)) add(t, t.target ?? t.ip);
  return [...byService].map(([service, named]) => `${service} (${[...named].join(', ')})`);
}

/**
 * Each TLS service, as "host:port (checks)", where the TLS 1.0 or 1.1 probe or
 * the HSTS request did not complete and no other record of that service
 * settled it: the DEEP sweep's check of each host, and the drawer's
 * inspections.
 *
 * Read from `deprecated_tls.untested` and `hsts.enabled === null`, as the card
 * reads them. (`inconclusive` names them too, but it also carries the cipher
 * audit's standing caveat on every run, so it is not a list of failures.) Up
 * to v2.1.0 the sweep's card graded such a service A+ and nothing in the
 * report named it, so a missing finding read as TLS 1.0 refused, or HSTS sent.
 */
export function openTlsChecks(report: Report): string[] {
  const open = new Map<string, Set<string>>();
  const settled = new Set<string>();
  const read = (payload: any, host: unknown) => {
    if (!payload || typeof payload !== 'object') return;
    const service = `${String(host ?? 'an unrecorded host')}${payload.port != null ? `:${payload.port}` : ''}`;
    const dep = payload.deprecated_tls;
    const versions = (list: unknown) => (Array.isArray(list) ? list : [])
      .map((v: any) => (v && typeof v === 'object' ? v.version : v)).filter((v: unknown) => typeof v === 'string' && v);
    for (const v of [...versions(dep?.accepted), ...versions(dep?.refused)]) settled.add(`${service}|${v}`);
    const checks = [...versions(dep?.untested)];
    if (typeof payload.hsts?.enabled === 'boolean') settled.add(`${service}|HSTS`);
    else if (payload.hsts && typeof payload.hsts === 'object' && payload.hsts.enabled === null) checks.push('HSTS');
    if (checks.length === 0) return;
    const named = open.get(service) ?? new Set<string>();
    for (const c of checks) named.add(c);
    open.set(service, named);
  };
  for (const h of hostsOf(report)) {
    if (h.ssl_cert && typeof h.ssl_cert === 'object') read(h.ssl_cert, h.ip ?? h.ssl_cert.ip);
  }
  for (const t of tlsInspectionsOf(report)) read(t, t.target ?? t.ip);
  return [...open]
    .map(([service, named]) => [service, [...named].filter(c => !settled.has(`${service}|${c}`))] as const)
    .filter(([, named]) => named.length > 0)
    .map(([service, named]) => `${service} (${named.join(', ')})`);
}

/**
 * Each host a sweep lists with TCP 445 open where no record says whether SMB
 * signing is required or SMBv1 is accepted: neither the DEEP sweep's own
 * reading (`host.smb`, v2.1.0 on) nor the drawer's SMB check. Named alone when
 * both are missing, with the one missing otherwise. This machine is left out,
 * as it is from the findings.
 */
export function unreadSmbHosts(report: Report): string[] {
  const checks = archiveChecks(report.rawData);
  const out: string[] = [];
  for (const h of hostsOf(report)) {
    if (h.isSelf === true || !tcpPortOpen(h, 445)) continue;
    const key = String(h.ip ?? '').trim().toUpperCase();
    if (!key) continue;
    const missing = [
      ...(checks.settled.has(`${key}|445:smb_signing`) ? [] : ['signing']),
      ...(checks.settled.has(`${key}|445:smb_v1_enabled`) ? [] : ['SMBv1']),
    ];
    if (missing.length === 2) out.push(String(h.ip));
    else if (missing.length === 1) out.push(`${h.ip} (${missing[0]} only)`);
  }
  return out;
}

const listed = (items: string[], max = 6, separator = ', ') => (items.length <= max
  ? items.join(separator)
  : `${items.slice(0, max).join(separator)} and ${items.length - max} more`);

export function limitLines(data: ReportData): string[] {
  const { reportsArray, coverageSections, allFindings, capabilities, cveData } = data;
  const kinds = surveyKindsOf(reportsArray);
  const lines: string[] = [];

  // Where the survey did not go, or went without recording.
  for (const s of coverageSections) {
    const name = s.report.targetName;
    if (s.error || !s.missionId || !s.row) {
      lines.push(`${name}: no coverage record could be read, so where and for how long the survey went is not established.`);
      continue;
    }
    const unrecorded = s.row.unrecorded_seconds ?? 0;
    const gaps = s.row.gap_count ?? 0;
    if (unrecorded > 0 || gaps > 0) {
      lines.push(`${name}: ${unrecorded > 0 && s.row.duration_seconds
        ? `for ${formatSpan(unrecorded)} of ${formatSpan(s.row.duration_seconds)} nothing was recorded${gaps > 0 ? `, and the GPS dropped out ${gaps} time(s)` : ''}`
        : `the GPS dropped out ${gaps} time(s)`}. Nothing can be said about what was in range then (SURVEY COVERAGE).`);
    }
    const down = outageTotals(s.row);
    if (down.seconds > 0) {
      lines.push(`${name}: the Wi-Fi was not scanning from ${listed(down.outages.map(o => `${outageTimes(o)}, ${o.reason}`), 3, '; ')}. `
        + `${down.metres > 0 ? `The ${formatMetres(down.metres)} driven then was` : 'What was passed then was'} not surveyed: networks there are not in this report (SURVEY COVERAGE).`);
    }
    const quiet = describeUnsure(s.row);
    if (quiet) lines.push(`${name}: whether the Wi-Fi was scanning is ${quiet} (SURVEY COVERAGE).`);
    if (!wifiOf(s.row)?.logged && !s.report.simulated) {
      lines.push(`${name}: surveyed before v2.1.5, which did not log every time the Wi-Fi adapter stopped scanning, so part of the route may have been driven with nothing listening (SURVEY COVERAGE).`);
    }
  }
  if (kinds.wireless) {
    lines.push('Only what was in radio range along the route, while the survey ran, was observed: a network that was off, out of range or not broadcasting is not in this report, and an area with no findings may not have been covered.');
  }

  // How much of each LAN range was probed.
  for (const r of reportsArray.filter(r => !isWirelessReport(r))) {
    const figures = sweepScopesOf(r).map(scopeFigures);
    if (figures.length === 0) {
      lines.push(`${r.targetName}: how much of the address range was probed was not recorded, so the host count may not be the whole subnet.`);
      continue;
    }
    const short = figures.filter(f => f.ratio === null || f.ratio < 1 || f.aborted);
    if (short.length === 0) continue;
    lines.push(`${r.targetName}: ${short.map(f => (f.inRange !== null && f.probed !== null
      ? `${f.probed} of ${f.inRange} addresses in ${f.subnet} were probed${f.aborted ? ' before the sweep was stopped' : ''}`
      : `coverage of ${f.subnet} was not recorded`)).join('; ')}. Nothing is said about the rest (SUBNET SWEEP COVERAGE).`);
  }

  // How much of each host a QUICK or STEALTH sweep asked. Only the appendix
  // said so, and a reader who stopped at the summary took the probed-address
  // counts above for a full look at each host (review of v2.1.2). The count is
  // the appendix's own.
  for (const r of reportsArray.filter(r => !isWirelessReport(r))) {
    const mode = sweepModeOf(r);
    if (mode !== 'QUICK' && mode !== 'STEALTH') continue;
    lines.push(`${r.targetName}: the sweep ran in ${mode} mode, which asks each host only ${QUICK_TCP_PORTS} TCP ports. Nothing is said about a service on any other port; a DEEP sweep asks ${tcpPorts('DEEP').length} TCP and ${udpPorts('DEEP').length} UDP ports (appendix).`);
  }

  // Web services where a missing file finding says nothing.
  for (const r of reportsArray.filter(r => !isWirelessReport(r))) {
    const where = incompleteWebChecks(serviceObservationsOf(r));
    if (where.length === 0) continue;
    lines.push(`${r.targetName}: the web exposure check did not test every path on ${listed(where)}. It was stopped, some requests got no answer or were refused or failed (HTTP 429 or 5xx), or the server answered most paths with a redirect or an error that says nothing about the path asked. No finding there does not mean the files are absent.`);
  }

  // TLS services where a missing weak-cipher finding says nothing about some families.
  for (const r of reportsArray.filter(r => !isWirelessReport(r))) {
    const where = untestedTlsFamilies(r);
    if (where.length === 0) continue;
    lines.push(`${r.targetName}: the TLS check could not test every weak cipher family on ${listed(where)}. Those families were not offered, or their offer got no answer that could be read, so no weak-cipher finding there does not mean the server refuses them.`);
  }

  // TLS services where TLS 1.0/1.1 or HSTS was not established.
  for (const r of reportsArray.filter(r => !isWirelessReport(r))) {
    const where = openTlsChecks(r);
    if (where.length === 0) continue;
    lines.push(`${r.targetName}: the TLS check could not complete every probe on ${listed(where)}. Those probes could not be made, or got no answer that could be read, so no finding there does not mean the server refuses TLS 1.0 and 1.1, or sends HSTS.`);
  }

  // DEEP sweeps that recorded no SMB signing or SMBv1 reading on a host with 445 open.
  for (const r of reportsArray.filter(r => !isWirelessReport(r) && sweepModeOf(r) === 'DEEP')) {
    const where = unreadSmbHosts(r);
    if (where.length === 0) continue;
    lines.push(`${r.targetName}: the DEEP sweep did not record whether SMB signing is required or SMBv1 is accepted on ${listed(where)}, which had port 445 open. No SMB finding there does not mean signing is required or SMBv1 is off.`);
  }

  const suspected = allFindings.filter(f => f.confidence === 'SUSPECTED').length;
  if (suspected > 0) {
    lines.push(`${suspected} finding(s) are SUSPECTED: indicators only, which need checking by hand before anything is done about them.`);
  }

  if (kinds.wireless) {
    // WPS: three states, not two. Unmeasured is not WPS-free.
    const aps = dedupeApsByBssid(reportsArray.filter(isWirelessReport).flatMap(r => apsOf(r)));
    const measured = aps.filter(wpsMeasured).length;
    if (aps.length > 0 && measured === 0) {
      lines.push(`WPS was not assessed: none of the ${aps.length} networks has a WPS reading, so the absence of a WPS finding is the absence of a measurement.`);
    } else if (measured < aps.length) {
      lines.push(`WPS was read from the beacons of ${measured} of ${aps.length} networks; the other ${aps.length - measured} were not measured, which is not the same as WPS being off.`);
    }

    // A network with any code that means no position: no fix (U), moves with
    // the rig (R), heard too far apart (F). F was left out, so those networks
    // were counted nowhere here. Counted once each, whatever codes it has.
    const counts = { M: 0, S: 0, G: 0 };
    let none = 0;
    let notFixed = 0;
    // R or F frozen by a method before the antenna allowance, and placed
    // networks from surveys placed before G existed.
    let notFixedEarlier = 0;
    let placedUnchecked = 0;
    // Placed with their device by the method whose device pass could drop G.
    let mayHaveLostG = 0;
    for (const { report, ap } of surveyedAps(reportsArray)) {
      const codes = positionCodes(ap);
      const method = positionMethodOf(report);
      if (codes.some(c => c === 'U' || c === 'R' || c === 'F')) none++;
      if (codes.some(c => c === 'R' || c === 'F')) {
        notFixed++;
        if (method < ANTENNA_ALLOWANCE_SINCE_METHOD) notFixedEarlier++;
      } else if (method < TWO_GROUPS_SINCE_METHOD && !codes.some(c => c === 'U' || c === 'S')) placedUnchecked++;
      else if (method >= TWO_GROUPS_SINCE_METHOD && method < TWO_GROUPS_KEPT_SINCE_METHOD
        && codes.includes('D') && !codes.includes('G')) mayHaveLostG++;
      for (const c of codes) if (c in counts) counts[c as keyof typeof counts]++;
    }
    const parts = [
      none > 0 ? `${none} have no position` : '',
      counts.M > 0 ? `${counts.M} have two equally likely positions (M)` : '',
      counts.G > 0 ? `${counts.G} were heard at two groups of places and may be two radios (G)` : '',
      counts.S > 0 ? `${counts.S} were not passed closely enough to place (S)` : '',
    ].filter(Boolean);
    lines.push(`Every position is estimated from signal strength, not surveyed${parts.length ? `: of the networks, ${parts.join(', ')}` : ''}. Read the 95% radius, not the coordinate (POSITIONS).`);
    // R and F rest on a bound that makes room for the receiving antenna up to
    // a stated gain. Through one of more gain a fixed access point is read
    // louder than the bound allows, and can be given either code. The codes
    // are frozen when a survey is saved, so the bound is the one its method
    // used: before method 5, F allowed only for 0 dBi and a reflection (6 dB),
    // and R rested on 300 m alone, which holds for a transmitter radiating
    // about 6 dBm. Through the recommended 5 to 9 dBi antenna either could be
    // wrong.
    if (notFixed > 0) {
      const marked = `${notFixed} network(s) are marked R or F (moves with the rig, heard too far apart)`;
      const earlier = `in surveys placed by position method ${ANTENNA_ALLOWANCE_SINCE_METHOD - 1} or earlier, whose rules allowed at most for a 0 dBi receiving antenna (6 dB): through a 5 to ${RECEIVE_ANTENNA_MAX_DBI} dBi antenna, a fixed access point can be marked so there`;
      const current = `assume a receiving antenna of up to ${RECEIVE_ANTENNA_MAX_DBI} dBi: through one of more gain, a fixed access point can be marked so (appendix).`;
      lines.push(notFixedEarlier === 0
        ? `${marked}. Both rules ${current}`
        : notFixedEarlier === notFixed
          ? `${marked}, all ${earlier} (appendix).`
          : `${marked}, ${notFixedEarlier} of them ${earlier}. The rules of the later surveys ${current}`);
    }
    // G is new with method 6. A survey placed before it was never checked, so
    // its placed networks carry no G whatever they were.
    if (placedUnchecked > 0) {
      lines.push(`${placedUnchecked} placed network(s) are in surveys placed before position method ${TWO_GROUPS_SINCE_METHOD}, which were not checked for two groups of places (G): any of them may be two radios with one address, placed where neither is (appendix).`);
    }
    if (mayHaveLostG > 0) {
      lines.push(`${mayHaveLostG} network(s) placed with their device (D) are in surveys placed by position method ${TWO_GROUPS_SINCE_METHOD}, which could drop the mark for two groups of places (G) there: any of them may be two radios with one address (appendix).`);
    }

    lines.push('Findings are not filtered by ownership: a neighbour\'s network in radio range is reported like yours. Confirm which networks are yours before acting.');

    const unavailable: string[] = Array.isArray((capabilities as any)?.unavailable_features) ? (capabilities as any).unavailable_features : [];
    if (!capabilities) {
      lines.push('Which 802.11 features this equipment could exercise was not recorded, so an absence of a finding may be a limit of the equipment (appendix).');
    } else if (unavailable.length > 0) {
      lines.push(`${unavailable.length} 802.11 feature(s) could not run on this equipment (${unavailable.join(', ')}); a test that could not run looks like a clean result (appendix).`);
    }
  }

  if (kinds.lan) {
    if (!cveData) lines.push('The age of the CVE data is unknown, so the absence of a CVE finding says nothing (appendix).');
    // An archive saved since v2.1.0 states the age at the save; any other figure reads as before.
    else if (cveData.stale && cveData.age_at === 'saved') lines.push(`The CVE data was past its freshness threshold when the sweep was saved${cveData.age_days != null ? ` (${cveData.age_days} days old)` : ''}: a vulnerability published since cannot appear here (appendix).`);
    else if (cveData.stale) lines.push(`The CVE data is past its freshness threshold${cveData.age_days != null ? ` (${cveData.age_days} days old)` : ''}: a vulnerability published since cannot appear here (appendix).`);
  }
  return lines;
}
