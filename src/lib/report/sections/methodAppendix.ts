/**
 * LOCKON EWAC — the report's method and limitations appendix.
 *
 * The section that decides whether the rest of the document is evidence.
 * Every severity above it is a label; this is where a reader finds the rule set
 * that produced the label, the vintage of the CVE data behind it, which
 * estimator placed a coordinate, and -- the part that is easy to leave out --
 * what this hardware was *unable* to test. A capture that could not run and a
 * CVE list that is three years old are each indistinguishable from a clean
 * result unless the document says so in its own words.
 */
import autoTable from 'jspdf-autotable';
import { describeLocalizationMethodology, LOCALIZATION_VERSION } from '../../localization';
import {
  LOCATION_METHOD_NOTE, SEVERITY_RGB, apsOf, ascii, dirbusterOf, hostsOf, isWirelessReport,
  locationMethodLabel, serviceObservationsOf, sessionIdOf, smbEnumsOf, surveyKindsOf, sweepModeOf,
} from '../archive';
import { defaultCredsOf } from '../../apRisk';
import { tcpPorts } from '../../../components/intrusion/sweepModes';
import { bandLimitSentence, describeWifiBands } from '../../bandSupport';
import { WEB_PORTS } from '../../constants';
import type { Report as IntelReport } from '../../../stores/reportStore';
import type { Severity } from '../../riskEngine';
import { archiveChecks, type ArchiveChecks } from '../../sweepChecks';
import type { ReportData } from '../assemble';
import { TABLE_MARGIN } from '../geometry';
import type { PdfLayout } from '../layout';
import { SAVED_BY_SINCE, savedByOf } from '../savedBy';
import { formatLocalWithZone } from '../../time';

/**
 * The community strings a DEEP sweep tried before v2.0.7, for archives from then.
 * The sweep now sends one SNMPv3 discovery request with no community string.
 */
export const SNMP_COMMUNITIES = ['public', 'private', 'community', 'snmp', 'monitor', 'admin'];

/**
 * How many TCP ports a QUICK or STEALTH sweep asks each host: `TARGET_PORTS` in
 * engine/scanner/lan_probe.py, as the Sweep Configurator lists it
 * (`sweepModes.ts`, which a component test holds to the engine). Every version
 * has asked the same ones (`sweepCompare.ts`). The summary's limits read it from
 * here too, so the two cannot state different numbers.
 */
export const QUICK_TCP_PORTS = tcpPorts('QUICK').length;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** "the DEEP sweep" or "the 3 DEEP sweeps". */
const the = (n: number, one: string) => n === 1 ? `the ${one}` : `the ${n} ${one}s`;
const andList = (xs: string[]) => xs.length < 2 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`;

/**
 * How many hosts these DEEP sweeps found with TCP 445 open, and on how many
 * the sweep's own SMB read recorded whether signing is required and whether
 * SMBv1 is accepted. One count per sweep and host, so a sweep saved twice is
 * counted once.
 */
export function smbReadCounts(reports: IntelReport[]): { open: number; signing: number; smbv1: number } {
  const bySweep = new Map<string, ArchiveChecks>();
  for (const r of reports) {
    const sweep = sessionIdOf(r) ?? `report ${r.id}`;
    bySweep.set(sweep, archiveChecks(r.rawData, bySweep.get(sweep)));
  }
  const counts = { open: 0, signing: 0, smbv1: 0 };
  for (const checks of bySweep.values()) {
    for (const host of checks.smbOpen) {
      counts.open++;
      if (checks.sweepSettled.has(`${host}|445:smb_signing`)) counts.signing++;
      if (checks.sweepSettled.has(`${host}|445:smb_v1_enabled`)) counts.smbv1++;
    }
  }
  return counts;
}

/**
 * What the DEEP sweeps did on port 445, as their archives recorded it.
 *
 * It was one sentence for every DEEP sweep from v2.0.7 on: "...and from v2.1.0
 * also read from that reply whether signing is required and asked, with one
 * more negotiate, whether SMBv1 is accepted". A sweep from v2.0.18 read
 * neither, and the version the appendix printed was the one making the PDF,
 * so a host with 445 open and no SMB finding read as signing required and
 * SMBv1 off. The hosts are counted now, and the readings recorded on them.
 */
function smbSentence({ open, signing, smbv1 }: { open: number; signing: number; smbv1: number }): string {
  if (open === 0) return 'found no host with port 445 open, so began no SMB session setup';
  const setup = `began an SMB session setup without credentials on port 445 of ${open === 1 ? 'the one host' : `the ${open} hosts`} found with it open, to read the Windows version from the server's reply (no login completes)`;
  if (signing === open && smbv1 === open) {
    return `${setup}, and from that reply read whether signing is required, and asked with one more negotiate whether SMBv1 is accepted, on ${open === 1 ? 'that host' : `all ${open}`}`;
  }
  if (signing === 0 && smbv1 === 0) return `${setup}, but did not record SMB signing or SMBv1 on ${open === 1 ? 'it' : 'any of them'}`;
  if (open === 1) {
    return signing
      ? `${setup}, and recorded whether signing is required on it but not whether SMBv1 is accepted`
      : `${setup}, and recorded with one more negotiate whether SMBv1 is accepted on it but not whether signing is required`;
  }
  const of = (n: number) => (n === open ? `all ${open}` : n === 0 ? 'none' : `${n} of the ${open}`);
  if (signing === smbv1) {
    return `${setup}, and recorded whether signing is required and, with one more negotiate, whether SMBv1 is accepted on ${of(signing)}`;
  }
  return `${setup}, and recorded whether signing is required on ${of(signing)} and, with one more negotiate, whether SMBv1 is accepted on ${of(smbv1)}`;
}

/** "a" alone, or "a: 2 archives; b: 1 archive" when they differ. */
function grouped(labels: string[], noun: string): string {
  const groups = new Map<string, number>();
  for (const label of labels) groups.set(label, (groups.get(label) ?? 0) + 1);
  return groups.size === 1 ? labels[0] : [...groups].map(([label, n]) => `${label}: ${plural(n, noun)}`).join('; ');
}

const NOT_RECORDED = `not recorded (saved before ${SAVED_BY_SINCE})`;

/**
 * The builds that saved the archives, as each recorded it (`savedBy`, v2.1.1
 * on). The application version above it is the build making the PDF, which
 * says nothing about the build that ran a sweep or placed a survey.
 */
export function savedByLine(reports: IntelReport[]): string {
  return grouped(reports.map(r => {
    const stamp = savedByOf(r);
    return stamp ? (stamp.app ?? 'a build with no version stamped') : NOT_RECORDED;
  }), 'archive');
}

/**
 * The position method that placed each survey's access points, as recorded
 * when it was saved. The appendix printed this build's version for every
 * survey: "version 3" under positions frozen by version 2. When what was
 * recorded is not this build's method, it says the one described below is.
 */
export function positionMethodLine(reports: IntelReport[], current: number): string {
  const labels = reports.filter(isWirelessReport).map(r => {
    const method = savedByOf(r)?.positionMethod;
    return method ? `version ${method}` : NOT_RECORDED;
  });
  const text = grouped(labels, 'survey');
  return labels.every(l => l === `version ${current}`)
    ? text
    : `${text}. The method described below is this build's, version ${current}`;
}

/**
 * What authentication was attempted, and what was out of scope, for the
 * archives actually in this document.
 *
 * These were two fixed sentences: "the only authentication attempted is the
 * default credential check" (every DEEP sweep also tries SNMP community
 * strings, and the inspections try anonymous FTP and SMB null sessions) and
 * "wired infrastructure ... and application-layer testing were out of scope"
 * in documents holding a LAN sweep and web exposure results.
 */
export function assessmentScopeLines(reports: IntelReport[]): string[] {
  const lan = reports.filter(r => !isWirelessReport(r));
  const wireless = reports.length - lan.length;
  const outOfScope = ['cloud services', 'physical security', 'social engineering'];

  if (lan.length === 0) {
    return [
      'No authentication of any kind was attempted. Every archive in this document is a wireless survey, which listens to what access points broadcast and does not connect to or log in to any of them.',
      `${andList(['Wired infrastructure', 'application-layer testing', ...outOfScope])} were all out of scope.`,
    ];
  }

  const modeOf = new Map(lan.map(r => [r, sweepModeOf(r)]));
  const deepAll = lan.filter(r => modeOf.get(r) === 'DEEP');
  // Swept by a build that tries no password and no community string.
  const deepFree = deepAll.filter(r => (r.rawData as any)?.credentialFree === true);
  const deep = deepAll.filter(r => !deepFree.includes(r));
  const light = lan.filter(r => modeOf.get(r) === 'QUICK' || modeOf.get(r) === 'STEALTH');
  const unknown = lan.filter(r => !modeOf.get(r));
  // Recorded since the archive kept it; before that, an accepted login is the
  // only proof the check ran, and nothing proves it did not.
  const credsOn = deep.filter(r => (r.rawData as any)?.defaultCredentialCheck === true
    || hostsOf(r).some(h => defaultCredsOf(h).length > 0));
  const credsOff = deep.filter(r => !credsOn.includes(r) && (r.rawData as any)?.defaultCredentialCheck === false);
  const credsUnrecorded = deep.length - credsOn.length - credsOff.length;

  const observations = lan.flatMap(r => serviceObservationsOf(r));
  const ftpHosts = new Set(observations
    .filter(o => o?.source !== 'web_exposure' && Array.isArray(o?.ports_examined) && o.ports_examined.includes(21))
    .map(o => String(o.target)));
  const smbHosts = new Set(lan.flatMap(r => smbEnumsOf(r)).map(s => String(s?.target ?? '')));
  /*
    Each web service the exposure check was run on, or begun on: from the
    drawer, and from the vulnerability scan, which runs it on every web port it
    finds. Only the drawer's runs were counted, so a document whose web ports
    were checked by the scan alone called application-layer testing out of
    scope. (A port begun on and not finished is in the limits on the summary;
    one a stopped scan never reached, `reached: false`, was not begun; one
    whose paths were all tested before STOP, `exposure_complete`, was run.)
  */
  const webServices = new Set<string>();
  for (const o of observations) {
    if (o?.source === 'web_exposure') {
      webServices.add(`${o.target}:${o.port}`);
      continue;
    }
    for (const p of Array.isArray(o?.ports_examined) ? o.ports_examined : []) {
      if (WEB_PORTS.includes(Number(p))) webServices.add(`${o.target}:${p}`);
    }
    for (const p of Array.isArray(o?.ports_incomplete) ? o.ports_incomplete : []) {
      if (p?.port != null && p?.reached !== false) webServices.add(`${o.target}:${p.port}`);
    }
  }
  const webRuns = webServices.size;
  const dirHits = lan.some(r => dirbusterOf(r).hits.length > 0);

  const attempted: string[] = [];
  if (deepFree.length) {
    attempted.push(`${the(deepFree.length, 'DEEP sweep')} ${smbSentence(smbReadCounts(deepFree))}; ${deepFree.length === 1 ? 'it' : 'they'} tried no password and no SNMP community string, and asked UDP 161 with one SNMPv3 discovery request that carries neither`);
  }
  if (deep.length) {
    attempted.push(`${deepFree.length ? `${the(deep.length, 'DEEP sweep')} recorded before v2.0.7` : the(deep.length, 'DEEP sweep')} sent an SNMP request with each of the community strings ${SNMP_COMMUNITIES.join(', ')} to UDP 161 on every host it probed, so an agent that answers only to a community other than "public" is found, and on port 445 began an SMB session setup without credentials, only to read the Windows version from the server's reply (no login completes)`);
    if (credsOn.length) {
      attempted.push(`the default credential check (a short list of factory logins against SSH, FTP and HTTP Basic auth) was switched on for ${credsOn.length === deep.length ? (deep.length === 1 ? 'it' : 'all of them') : `${credsOn.length} of them`}`);
    }
  }
  if (ftpHosts.size) attempted.push(`the service inspection tried an anonymous FTP login on ${plural(ftpHosts.size, 'host')}`);
  if (smbHosts.size) attempted.push(`the SMB enumeration opened an anonymous (null) session on ${plural(smbHosts.size, 'host')}`);

  const lines: string[] = [];
  // "Nothing else" is a claim only when every sweep's settings are known.
  const complete = credsUnrecorded === 0 && unknown.length === 0;
  if (attempted.length) {
    lines.push(`Authentication attempted: ${attempted.join('; ')}.${complete ? ' No other authentication was attempted.' : ''}`);
  } else if (complete) {
    lines.push('No authentication of any kind was attempted: the LAN sweeps here connect to a fixed set of ports and read what the services announce, and no login was tried.');
  }
  if (light.length) {
    lines.push(`${plural(light.length, 'LAN sweep')} ran in QUICK or STEALTH mode, which probes ${QUICK_TCP_PORTS} TCP ports, tries no SNMP community string and no login, and says nothing about default credentials.`);
  }
  if (credsOff.length) {
    lines.push(`The default credential check was off for ${plural(credsOff.length, 'DEEP sweep')}, so ${credsOff.length === 1 ? 'it says' : 'they say'} nothing about default credentials.`);
  }
  if (credsUnrecorded > 0) {
    lines.push(`Whether the default credential check was switched on is not recorded for ${plural(credsUnrecorded, 'DEEP sweep')} (archived before this was kept) and no factory login was accepted there; if it ran, it tried a short list of factory logins against SSH, FTP and HTTP Basic auth.`);
  }
  if (unknown.length) {
    lines.push(`The sweep mode of ${plural(unknown.length, 'LAN archive')} is not recorded, so whether SNMP community strings or the default credential check were tried there cannot be stated.`);
  }

  const app = webRuns || dirHits
    ? `Application-layer testing went no further than ${webRuns ? `the web exposure check (one request each for a fixed list of files and pages a web server should never serve, on ${plural(webRuns, 'port')})` : 'directory enumeration'}: no application logic, session handling or input validation was tested.`
    : null;
  if (!app) outOfScope.unshift('application-layer testing');
  lines.push(
    `Wired infrastructure was assessed only as far as ${the(lan.length, 'LAN archive')} in this document ${lan.length === 1 ? 'reaches' : 'reach'}, from the network position of the machine that ran ${lan.length === 1 ? 'it' : 'them'}${wireless ? `; ${the(wireless, 'wireless survey')} assessed no wired network` : ''}.`,
    ...(app ? [app] : []),
    `${andList(outOfScope).replace(/^./, c => c.toUpperCase())} were all out of scope.`,
  );
  return lines;
}

/**
 * Write the appendix onto the document.
 *
 * Takes the whole `ReportData` rather than a narrowed set of fields on purpose:
 * this section reads from nearly every part of it.
 *
 * It was five pages: every rule's score in a table, the signal model's
 * constants, a radius-to-confidence conversion row, a paragraph on an
 * estimator the survey may not have used, and three statements of what the
 * positions cannot do. It now keeps what makes a severity traceable (the rule
 * set's name and version, the bands, the confidence scale), what a reader
 * needs to weigh a coordinate (the estimators that were used, the 95% radius,
 * the mirror and device rules, the limitations), what the equipment could not
 * test, what was out of scope, and the integrity statement. The rules that rate
 * access points travel with the application, under the rule set's name and
 * version, in the CRITERIA panel; a rule for a host or service is stated with
 * the issues it raised, under FINDINGS. The appendix said the panel held the
 * rule set "in full", which was true of the access-point rules only.
 */
export function renderMethodAppendix(layout: PdfLayout, data: ReportData): void {
  const { doc, tocEntries, fit, sectionHeading, paragraph, callout } = layout;
  const {
    allSimulated, anySimulated, appVersion, capabilities, cveData,
    engineMethodology, engineVersion, evilTwinMethod, methodology,
    reportsArray, simulatedReports,
  } = data;
  /*
    Which kinds of survey this document holds. The rogue-AP method, position
    estimation and the 802.11 feature list describe a wireless survey, and the
    CVE vintage describes matches against LAN hosts; each printed in a document
    that held none of either, as though the measurement had been taken.
  */
  const kinds = surveyKindsOf(reportsArray);
  const subheading = (y: number, title: string): number => {
    y = fit(y, 20);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.setTextColor(0, 0, 0);
    doc.text(title, layout.left(), y);
    return y + 4.5;
  };
  const small = { size: 8, color: [80, 80, 80] as [number, number, number], lead: 3.5 };

  doc.addPage('a4', 'portrait');
  tocEntries.push({ title: 'APPENDIX: METHOD AND LIMITATIONS', page: (doc as any).internal.getNumberOfPages() });
  let appY = sectionHeading('APPENDIX: METHOD AND LIMITATIONS');

  // -- Versions --
  autoTable(doc, {
    startY: appY,
    head: [['TOOLING AND RULE SET', '']],
    body: [
      ['Application version', ascii(appVersion ? `${appVersion}, which made this PDF` : 'not stamped into this build')],
      // Each archive's own, as recorded when it was saved (v2.1.1 on).
      ['Archives saved by', ascii(savedByLine(reportsArray))],
      ['Engine version', ascii(`${engineVersion || 'engine not reachable at export time'}${engineMethodology?.platform ? ` (${engineMethodology.platform})` : ''}`)],
      // Every finding here is assessed at export by this rule set, whatever
      // build saved the archive, so it is this build's.
      ['Risk rule set', `${methodology.id} version ${methodology.version}`],
      // Positions have their own version: they changed without any severity
      // changing (v2: networks pooled by device, the parked radius re-sized).
      // They are frozen when a survey is saved, so it is the survey's own.
      ...(kinds.wireless ? [['Position method', ascii(positionMethodLine(reportsArray, LOCALIZATION_VERSION))]] : []),
      ...(kinds.wireless ? [['Rogue-AP rule set', evilTwinMethod?.name
        ? ascii(`${evilTwinMethod.name} version ${evilTwinMethod.version ?? '?'}`)
        : 'engine not reachable at export time; the verdicts were read from the archived observations']] : []),
      // The clock the cover and the page header use, at the same instant.
      ['Report generated', formatLocalWithZone(data.generatedAt, { seconds: true })],
      ['Archives consolidated', String(reportsArray.length)],
    ],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', fontSize: 8 },
    styles: { fontSize: 8, cellPadding: 1.6, overflow: 'linebreak', textColor: [0, 0, 0] },
    columnStyles: { 0: { cellWidth: 44, fontStyle: 'bold' } },
    margin: TABLE_MARGIN,
  });
  appY = (doc as any).lastAutoTable.finalY + 6;

  // -- How a severity is produced: the bands on one row, the confidence scale --
  appY = subheading(appY, 'SEVERITY AND CONFIDENCE');
  const bands = methodology.bands.map((band, idx) => {
    const upper = idx === 0 ? 100 : methodology.bands[idx - 1].min - 1;
    return { level: band.level, range: `${band.min}-${upper}` };
  });
  autoTable(doc, {
    startY: appY,
    head: [bands.map(b => b.level)],
    body: [bands.map(b => b.range)],
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.5, halign: 'center' },
    styles: { fontSize: 8, cellPadding: 1.4, textColor: [0, 0, 0], halign: 'center', font: 'courier' },
    margin: TABLE_MARGIN,
    didParseCell: (cell) => {
      if (cell.section !== 'head') return;
      const level = cell.cell.text[0] as Severity;
      if (SEVERITY_RGB[level]) cell.cell.styles.fillColor = SEVERITY_RGB[level];
    },
  });
  appY = (doc as any).lastAutoTable.finalY + 2;
  autoTable(doc, {
    startY: appY,
    head: [['CONFIDENCE', 'MEANING IN THIS DOCUMENT']],
    body: Object.entries(methodology.confidence_meaning).map(([k, v]) => [k, ascii(v)]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: 255, fontStyle: 'bold', fontSize: 7.5 },
    styles: { fontSize: 8, cellPadding: 1.6, overflow: 'linebreak', textColor: [0, 0, 0] },
    columnStyles: { 0: { cellWidth: 28, fontStyle: 'bold' } },
    margin: TABLE_MARGIN,
  });
  appY = (doc as any).lastAutoTable.finalY + 3;
  appY = paragraph(
    ascii(`A score from 0 to 100 sets the severity through the bands above; every issue under FINDINGS states its score. The score each rule assigns is part of rule set ${methodology.id} version ${methodology.version}. The rules that rate access points are listed in full in the application's CRITERIA panel; a rule for a host or service is stated with the issues it raised, under FINDINGS.`),
    appY, small,
  );
  appY += 4;

  if (kinds.wireless) {
    // -- Rogue APs, in a paragraph --
    appY = subheading(appY, 'ROGUE AP / EVIL TWIN METHODOLOGY');
    if (evilTwinMethod) {
      const thresholds = evilTwinMethod.thresholds ?? {};
      appY = paragraph(
        ascii(
          'Access points sharing a non-hidden SSID are grouped, and each is scored for how far its beacons deviate from the rest of its group. Indicator weights are summed; the verdict thresholds are '
          + Object.entries(thresholds).map(([k, v]) => `${k} at ${v}`).join(', ')
          + `, and an access point is reported as an evil twin at ${evilTwinMethod.reported_as_evil_twin_at ?? 'LIKELY'} or above. Weights: `
          + Object.entries(evilTwinMethod.weights ?? {}).map(([k, v]) => `${k}=${v}`).join(', ') + '.'
          + (evilTwinMethod.legitimate_encryption_pairs?.length
            ? ` Scored at zero as normal transition or mixed-mode deployments: ${evilTwinMethod.legitimate_encryption_pairs.map(pair => pair.join(' + ')).join('; ')}.`
            : '')
          + ((evilTwinMethod.limitations ?? []).length ? ` Limits: ${(evilTwinMethod.limitations ?? []).join(' ')}` : ''),
        ),
        appY, small,
      );
    } else {
      appY = paragraph(
        'The engine was not reachable when this report was generated, so its indicator weights and thresholds are not printed; the verdicts were read from the archived observations as recorded at scan time. What holds regardless: the analysis is beacon-only, with no client-side or over-the-air authentication check; WPA2/WPA3 transition mode and legacy mixed mode are treated as legitimate; a clone that matches vendor, channel and signal profile can score below the reporting threshold; and hidden or blank SSIDs are excluded from grouping.',
        appY, small,
      );
    }
    appY += 4;

    // -- Positions: the estimators that were used, and what the radius means --
    const loc = describeLocalizationMethodology();
    appY = subheading(appY, 'POSITION ESTIMATION');
    const used = new Set<string>();
    for (const r of reportsArray.filter(isWirelessReport)) {
      for (const ap of apsOf(r)) if (typeof ap?.location_method === 'string') used.add(ap.location_method);
    }
    const lines = [
      `Range is inferred from received power with a log-distance path loss model (${loc.reference_power_2g4_dbm} dBm at 1 m on 2.4 GHz, exponent ${loc.path_loss_exponent}, ${loc.shadowing_sigma_db} dB shadowing). ${loc.band_correction}`,
      `The 95% radius: ${loc.error_radius_meaning} It is the number to read; the CSV's confidence figure is derived from it and is not a probability. A route whose cross-track / along-track ratio is below ${loc.linearity_ambiguous_below} is treated as a line, and the position as mirror-ambiguous (code M). ${loc.receiver_error}`,
      `Not one fixed transmitter (codes R and F): ${loc.moving_rule} ${loc.apart_rule}`,
      `Maybe two radios (code G): ${loc.two_groups_rule}`,
      `Networks and devices: ${loc.device_rule}`,
      ...[...used].map(m => `${locationMethodLabel(m)}: ${LOCATION_METHOD_NOTE[m] ?? 'not described in this build.'}`),
    ];
    for (const line of lines) appY = paragraph(ascii(`- ${line}`), fit(appY, 8), small);
    appY += 1.5;
    appY = paragraph('Limits of these positions:', fit(appY, 12), { ...small, bold: true, color: [0, 0, 0] });
    for (const limitation of loc.limitations) appY = paragraph(ascii(`- ${limitation}`), fit(appY, 8), small);
    appY += 4;
  }

  // -- CVE data vintage (LAN only: no wireless check matches a CVE) --
  if (kinds.lan) {
    appY = subheading(appY, 'CVE DATA VINTAGE');
    if (cveData) {
      const ageDays = cveData.age_days ?? null;
      const stale = !!cveData.stale;
      /*
        An archive saved since v2.1.0 records the age the data had when the
        sweep was saved (`cveDataAsSaved`), and says so. Any other figure is the
        engine's, from when the page last asked it, and keeps the wording it
        always had, so an older archive reads as before.
      */
      const asOf = cveData.age_at === 'saved' ? 'when the sweep was saved' : 'when this report was generated';
      appY = callout(
        appY,
        stale ? 'CVE DATA IS STALE - FINDINGS REFLECT AN OLD VINTAGE' : 'CVE DATA VINTAGE',
        ascii(
          `The CVE matches in this document were produced against a data set generated ${cveData.generated_at ?? 'at an unrecorded time'}`
          + (ageDays !== null ? `, which was ${ageDays} day(s) old ${asOf}` : '')
          + `. It holds ${cveData.entry_count ?? 'an unrecorded number of'} entr(ies)`
          + (cveData.source ? ` and came from ${cveData.source}` : '') + '. '
          + (cveData.coverage_note ? `${cveData.coverage_note} ` : '')
          + 'A vulnerability published after that date cannot appear here, and an entry later withdrawn or rescored may. '
          + (stale
            ? 'This data set is past its freshness threshold. Update it and re-run before treating the absence of a CVE finding as meaningful.'
            : 'Re-run against updated data before treating the absence of a CVE finding as meaningful.')
        ),
        stale ? [254, 242, 242] : [239, 246, 255],
        stale ? [220, 38, 38] : [37, 99, 235],
        stale ? [220, 38, 38] : [37, 99, 235]
      );
    } else {
      appY = callout(
        appY,
        'CVE DATA VINTAGE UNKNOWN',
        'The age and provenance of the CVE data could not be established when this report was generated, because the engine was not reachable and no vintage was cached. Any CVE finding in this document is therefore of unknown vintage and the absence of a CVE finding says nothing at all. Re-export with the engine running to record the vintage.',
        [254, 252, 232], [234, 179, 8], [161, 98, 7]
      );
    }
  }

  // -- Hardware capability --
  appY = subheading(appY, 'ADAPTER AND HARDWARE CAPABILITY');
  if (capabilities) {
    const caps = capabilities as any;
    const yesNo = (value: unknown) =>
      value === true ? 'YES' : value === false ? 'NO' : 'UNKNOWN';
    autoTable(doc, {
      startY: appY,
      head: [['Platform', 'Elevated', 'scapy', 'Npcap', 'Raw socket', 'Wi-Fi bands']],
      body: [[
        ascii(`${caps.platform ?? 'unknown'}${caps.platform_release ? ` ${caps.platform_release}` : ''}`),
        yesNo(caps.elevated),
        ascii(caps.scapy?.available ? `available${caps.scapy.version ? ` ${caps.scapy.version}` : ''}` : `NOT AVAILABLE${caps.scapy?.error ? ` - ${caps.scapy.error}` : ''}`),
        caps.npcap?.available === true ? 'present' : caps.npcap?.available === false ? 'NOT PRESENT' : 'UNKNOWN',
        yesNo(caps.raw_socket?.available),
        ascii(describeWifiBands(caps.wifi_bands)),
      ]],
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.5 },
      styles: { fontSize: 7.5, cellPadding: 1.4, overflow: 'linebreak', textColor: [0, 0, 0] },
      margin: TABLE_MARGIN,
      didParseCell: (cell) => {
        if (cell.section !== 'body') return;
        const text = cell.cell.text.join(' ');
        if (/NOT AVAILABLE|NOT PRESENT|NOT SUPPORTED/.test(text)) {
          cell.cell.styles.textColor = [220, 38, 38];
          cell.cell.styles.fontStyle = 'bold';
        } else if (/UNKNOWN/.test(text)) {
          cell.cell.styles.textColor = [161, 98, 7];
          cell.cell.styles.fontStyle = 'bold';
        }
      },
    });
    appY = (doc as any).lastAutoTable.finalY + 3;
    if (caps.summary) {
      appY = paragraph(ascii(`Probe summary: ${caps.summary}`), appY, small);
      appY += 2;
    }

    // The 802.11 features limit a wireless survey and nothing else; the probe
    // above (packet library, capture driver, raw socket) is what a sweep uses.
    if (kinds.wireless) {
      // WPS is not among them: it is read from the beacon elements the WLAN API
      // returns with every scan, and needs neither Npcap nor monitor mode.
      const unavailable: string[] = Array.isArray(caps.unavailable_features) ? caps.unavailable_features : [];
      const unconfirmed: string[] = Array.isArray(caps.unconfirmed_features) ? caps.unconfirmed_features : [];
      const features = caps.features && typeof caps.features === 'object' ? caps.features : {};
      const named = (names: string[]) => names.map(name => {
        const requires = features[name]?.requires;
        return `${name}${requires ? ` (requires ${requires})` : ''}`;
      }).join('; ');
      // A band the adapter cannot tune, or may not, limits what was heard
      // whatever the features could do, so it is said after any of the three.
      const bandLimit = bandLimitSentence(caps.wifi_bands);
      if (unavailable.length > 0) {
        appY = callout(
          appY,
          `${unavailable.length} 802.11 FEATURE(S) WERE UNAVAILABLE - A COVERAGE LIMITATION`,
          ascii(`These could not run on this machine: ${named(unavailable)}. A test that could not be performed produces a result indistinguishable from a clean one, so read every absence in this document against this list. It is a limit of the equipment and privilege level, not evidence that the targets are secure.`),
          [254, 252, 232], [234, 179, 8], [161, 98, 7]
        );
      } else if (unconfirmed.length > 0) {
        // Not "every capability was available": a feature whose precondition
        // was never verified is a limitation of the same kind.
        appY = paragraph(
          ascii(`No 802.11 capability was blocked on this machine, but these could run without their precondition being confirmed: ${named(unconfirmed)}. A result from these that found nothing is inconclusive, not clean.`),
          appY, { size: 8, color: [161, 98, 7] }
        );
        appY += 3;
      } else {
        appY = paragraph(
          bandLimit
            ? 'Every 802.11 capability this build probes for was available on this machine.'
            : 'Every 802.11 capability this build probes for was available on this machine, so no finding in this document is limited by adapter capability.',
          appY, { size: 8, color: [13, 148, 136] }
        );
        appY += 3;
      }
      if (bandLimit) {
        appY = paragraph(ascii(bandLimit), appY, { size: 8, color: [161, 98, 7] });
        appY += 3;
      }
    }
  } else {
    appY = callout(
      appY,
      'HARDWARE CAPABILITY NOT RECORDED',
      kinds.wireless
        ? 'No capability probe was available when this report was generated, so this document cannot state which 802.11 features the rig could actually exercise. Any absence of a capture-based finding is therefore unexplained: it may mean the target was sound, or it may mean the adapter could never have produced the result. Re-export with the engine running to record the capability report.'
        : 'No capability probe was available when this report was generated, so this document cannot state whether the packet library, capture driver and raw sockets the sweep relies on were available. Re-export with the engine running to record the capability report.',
      [254, 252, 232], [234, 179, 8], [161, 98, 7]
    );
  }

  // -- What this assessment did not cover --
  appY = subheading(appY + 1, 'WHAT THIS ASSESSMENT DID NOT COVER');
  const notCovered: string[] = [
    // The rule set's own list carries a wireless-only line (the BSS Load
    // station count) and LAN-only lines (CVE matching, inferred advisories,
    // service configuration); each says nothing about a document without that
    // kind of survey.
    ...methodology.limitations.filter(l =>
      (kinds.wireless || !/access point/i.test(l)) && (kinds.lan || !/CVE|advisor|service/i.test(l))),
    kinds.wireless
      ? 'No passphrase was cracked, no traffic was intercepted and no network was disrupted to produce this document. This tool surveys and inspects; it does not attack.'
      : 'No password was cracked, no traffic was intercepted and no network was disrupted to produce this document. This tool surveys and inspects; it does not attack.',
    ...assessmentScopeLines(reportsArray),
    ...(kinds.wireless ? [
      'Anything outside the surveyed area and the observation window was not assessed, and access points that were off, out of range or not beaconing during the survey do not appear. See SURVEY COVERAGE for the extent that was.',
    ] : []),
    ...(kinds.lan ? [
      'Addresses outside the swept ranges, and hosts that were off or did not answer during the sweep, were not assessed. See SUBNET SWEEP COVERAGE for how much of each range was probed.',
    ] : []),
  ];
  if (anySimulated) {
    notCovered.unshift(
      allSimulated
        ? 'Every operation in this report came from the hardware simulator. Nothing in it is field-verified and nothing in it evidences real exposure.'
        : `${simulatedReports.length} of the ${reportsArray.length} operations in this report came from the hardware simulator and are not field-verified.`
    );
  }
  for (const item of notCovered) {
    appY = paragraph(ascii(`- ${item}`), fit(appY, 8), small);
  }
  appY += 3;

  appY = fit(appY, 16);
  appY = paragraph(
    'INTEGRITY OF THIS FILE: a digest cannot appear inside the bytes it measures. The short digest stamped on the cover and in the page footers is the SHA-256 of this document as built, before that stamp was applied. The digest of the file as delivered is computed after stamping and recorded in the local archive against this report id, where the application displays it in full; that recorded value is the one to verify a received copy against.',
    appY, { size: 8, color: [37, 99, 235], lead: 3.5 }
  );
}
