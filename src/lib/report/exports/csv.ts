/**
 * The CSV an operator opens in a spreadsheet.
 *
 * Moved out of `ReportsPage` verbatim. It is a pure function from an archive to a
 * string, and it was three hundred lines inside a React component where nothing
 * could assert against it -- `tests/csv.test.mjs` covered `csvRow`, the cell
 * escaper, and nothing covered which cells were written or what went in them.
 *
 * Two hazards at once, and both are `csvRow`'s job: RFC 4180 quoting, because an
 * SSID containing `"` used to shift every following column, and formula
 * injection, because an SSID is chosen by whoever owns the access point and a
 * cell beginning `=` is a program to a spreadsheet.
 *
 * A survey's rows are in the KMZ's order (`apFolders.ts`): worst level first,
 * then by issue, the issue with the most access points first, then by name. The
 * first columns say where a row is filed and which network it is, so the file
 * opened in a spreadsheet reads the way the KMZ's folders do: SEVERITY, ISSUE,
 * SSID, BSSID, ENCRYPTION and POSITION. The long text is last, so it does not
 * push the short columns off the screen. It used to be the access points in the
 * order the archive held them, the severity in column 29 and no issue at all,
 * which the owner found hard to read beside the KMZ.
 */
import { csvRow } from '../../csv';
import { visibleText } from '../../html';
import { assessReport, hostsOf, isWirelessReport, PROVENANCE_LABEL, provenanceOf } from '../archive';
import {
  APART_LABEL, apMirror, formatLocationConfidence, isHeardApart, isHeardAtTwoGroups, isMirrorAmbiguous, isMovingWithRig,
  isUnresolved, MOVING_LABEL, positionCaveats, TWO_GROUPS_LABEL,
} from '../../position';
import { toHostInput, worstOf, wpsLabel } from '../../apRisk';
import { finiteNumber } from '../../numbers';
import { SEVERITY_ORDER, type Finding, type Severity } from '../../riskEngine';
import { apExportRows, exportTime } from './apRows';
import { inFolderOrder, NO_FINDING } from './apFolders';
import { issueOf } from '../findingGroups';
import { positionCodeCell } from '../positionCodes';
import type { Report as IntelReport } from '../../../stores/reportStore';
import type { RetestDelta } from '../../findingsDB';

/** The first letter capitalised: "moves with the rig" as a cell. */
const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/**
 * The POSITION column: where the access point is, in the KMZ's words. Placed,
 * "Placed, heard at two groups of places" (one that may be two radios with one
 * address), "1 of 2 possible positions" (a placed one on a straight stretch of
 * route), "Heard, not placed" (the KMZ's folder for those it rings where they
 * were heard), or why it has no position at all, which the KMZ leaves out.
 * Two groups is named before the mirror: both are in POSITION_CODES, and it is
 * the larger doubt.
 */
export function positionStatus(ap: any, fix: { lat: number; lon: number } | null): string {
  if (isHeardApart(ap)) return sentence(APART_LABEL);
  if (isMovingWithRig(ap)) return sentence(MOVING_LABEL);
  if (!fix) return 'No position';
  if (isUnresolved(ap)) return 'Heard, not placed';
  if (isHeardAtTwoGroups(ap)) return `Placed, ${TWO_GROUPS_LABEL}`;
  if (isMirrorAmbiguous(ap)) return '1 of 2 possible positions';
  return 'Placed';
}

/**
 * Metres as the PDF and the KMZ print them: whole metres from 10 up, one
 * decimal below. A radius of 37.48291 m claimed a precision the estimate does
 * not have, and made the column unreadable. Blank when absent.
 */
function metres(value: unknown): number | '' {
  const m = finiteNumber(value);
  if (m === null) return '';
  return Math.abs(m) >= 10 ? Math.round(m) : Math.round(m * 10) / 10;
}

/**
 * What SEVERITY says for the computer that ran the sweep. The PDF's HOSTS table
 * notes it "THIS MACHINE: ran the sweep, not assessed".
 */
export const NOT_ASSESSED = 'not assessed';

/**
 * The SEVERITY cell: `level`, the worst finding's, when there is a finding.
 * Otherwise why there is none: "No finding", as the PDF and the KMZ say, or "not
 * assessed" for the computer that ran the sweep, which the rule set leaves out
 * (`assessHost`). It was the level `worstOf` gives an empty list, INFO, which
 * read as a finding at INFO: 43 such rows beside a PDF that counted no INFO
 * finding, and the auditor's own laptop graded like a host under audit. A real
 * INFO finding still prints INFO.
 */
export function severityCell(level: Severity, findings: readonly unknown[], notAssessed = false): string {
  if (findings.length > 0) return level;
  return notAssessed ? NOT_ASSESSED : NO_FINDING;
}

/**
 * Every finding, worst first, as the KMZ card lists them: its level and its
 * issue. The rest of a title is the network's name and BSSID, which are in
 * their own columns on the same row.
 */
function findingsCell(findings: readonly Finding[]): string {
  return [...findings]
    .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.risk_score - a.risk_score)
    .map(f => `${f.severity} ${issueOf(f.title)}`)
    .join(' | ');
}

/** The archive as CSV text, without the byte-order mark the caller prepends. */
export function buildCsv(report: IntelReport): string {
    let csvContent = '';

    if (isWirelessReport(report)) {
      // The previous header carried no coordinates at all, which is the entire
      // point of a wardrive, and no WPS or rogue verdict either.
      // Every coordinate column is followed by the uncertainty that belongs to
      // it. A consumer that reads LATITUDE/LONGITUDE and ignores the rest has
      // at least been handed the mirror candidate and the ambiguity flag.
      // RADIO_TYPE / CONNECTED_STATIONS / CHANNEL_UTILIZATION_PCT come from the
      // `netsh wlan` parser and are persisted by migration 015. They reached
      // the live feed and the archive but no export, which is the gap that
      // migration named: an open network carrying a dozen devices is a
      // different finding from an open network with none, and only the first
      // one has anybody's traffic on it. An empty cell means the adapter
      // published no value — never zero, which would read as a measurement.
      csvContent += csvRow([
        // Where the row is filed, as the KMZ files it, and which network it is.
        'SEVERITY', 'ISSUE', 'SSID', 'BSSID', 'ENCRYPTION', 'POSITION',
        // The finding: CONFIDENCE is the headline finding's, the one ISSUE names.
        'CONFIDENCE', 'RISK_SCORE', 'WPS', 'ROGUE_VERDICT',
        'VENDOR', 'CHANNEL', 'FREQUENCY_MHZ', 'BAND', 'RADIO_TYPE',
        'RSSI_DBM', 'CONNECTED_STATIONS', 'CHANNEL_UTILIZATION_PCT',
        'LATITUDE', 'LONGITUDE', 'LOCATION_ERROR_M', 'LOCATION_MODE_ERROR_M', 'LOCATION_METHOD', 'LOCATION_RESOLVED', 'LOCATION_CONFIDENCE',
        'GEOMETRY_AMBIGUOUS', 'MIRROR_LATITUDE', 'MIRROR_LONGITUDE', 'MIRROR_SEPARATION_M',
        'GEOMETRY_CROSS_TRACK_M', 'GEOMETRY_ALONG_TRACK_M',
        'FIRST_SEEN', 'LAST_SEEN', 'DATA_SOURCE',
        // The long text last. WHAT_TO_DO is the KMZ card's boxed fix, for the
        // finding ISSUE names. POSITION_CODES is the PDF's Pos. column (M, S, R,
        // F, G, D, E, A, N, U; legend under POSITIONS), so a row in the report
        // can be found here and sorted, beside the notes it codes.
        'WHAT_TO_DO', 'FINDINGS', 'POSITION_CODES', 'POSITION_NOTES',
      ]);
      /*
        Every access point, positioned or not -- a CSV is an inventory and a
        radio that could not be placed still belongs in it. What changes is the
        coordinate columns: they are written from `fix`, so a row the geospatial
        exports refuse to draw leaves them blank here rather than printing
        `0.000000, 0.000000` as though it were a measurement.
      */
      for (const { row: { ap, findings, verdict, fix }, filing } of inFolderOrder(apExportRows(report))) {
        const mirror = apMirror(ap);
        const ambiguous = isMirrorAmbiguous(ap);
        csvContent += csvRow([
          severityCell(filing.level, findings),
          filing.issue,
          visibleText(ap.ssid),
          ap.bssid ?? '',
          ap.encryption ?? 'Unknown',
          positionStatus(ap, fix),
          filing.headline?.confidence ?? '',
          findings.length ? Math.max(...findings.map(f => f.risk_score)) : 0,
          wpsLabel(ap),
          verdict,
          ap.vendor ?? 'Unknown',
          ap.channel ?? '',
          ap.frequency ?? '',
          ap.band ?? '',
          ap.radio_type ?? '',
          ap.rssi ?? '',
          typeof ap.connected_stations === 'number' ? ap.connected_stations : '',
          typeof ap.channel_utilization_pct === 'number' ? ap.channel_utilization_pct : '',
          fix ? fix.lat.toFixed(6) : '',
          fix ? fix.lon.toFixed(6) : '',
          metres(ap.location_error_m),
          metres(ap.location_mode_error_m),
          ap.location_method ?? '',
          // 0 when no position could be derived; see isUnresolved.
          isUnresolved(ap) ? 0 : 1,
          formatLocationConfidence(ap.location_confidence),
          ambiguous ? 1 : 0,
          mirror ? mirror.lat.toFixed(6) : '',
          mirror ? mirror.lon.toFixed(6) : '',
          metres(mirror?.distanceM),
          metres(ap.geometry_cross_track_m),
          metres(ap.geometry_along_track_m),
          exportTime(ap.first_seen) ?? '',
          exportTime(ap.last_seen) ?? '',
          PROVENANCE_LABEL[provenanceOf(report)].code,
          filing.headline?.remediation ?? '',
          findingsCell(findings),
          positionCodeCell(ap),
          positionCaveats(ap).join(' | '),
        ]);
      }
    } else {
      csvContent += csvRow([
        'IP', 'HOSTNAME', 'OS', 'OPEN_PORTS', 'CVE_COUNT', 'SNMP_COMMUNITIES',
        'DEFAULT_LOGINS_ACCEPTED', 'SEVERITY', 'CONFIDENCE', 'RISK_SCORE', 'FINDINGS', 'DATA_SOURCE',
      ]);
      /*
        Every finding the PDF has for a host, not only its ports.

        Rows were scored with `assessHost` alone, so what the inspections found --
        an unauthenticated Redis, an anonymous share, an expired certificate --
        was CRITICAL in the PDF and on screen and LOW or INFO here. The same
        `assessReport` the document uses, grouped by host.
      */
      /*
        A finding whose subject is not a host row still has to reach the CSV.

        Rows were written for hosts only, matched on the IP, so what the PDF
        filed elsewhere vanished here: a rogue DHCP server (a NETWORK finding
        against the swept subnet) and every web path found (filed under the
        URL's `host:port`). A `host:port` now joins its host's row; anything
        else gets a row of its own after the hosts, its subject in IP and its
        kind in HOSTNAME, so the header stays as it was.
      */
      const hosts = hostsOf(report);
      const hostKeys = new Set(hosts.map(h => String(h.ip ?? '').toUpperCase()));
      const rowKey = (subject: string): string => {
        const key = subject.toUpperCase();
        if (hostKeys.has(key)) return key;
        const m = /^\[(.+)\]:\d+$/.exec(key) ?? /^([^:]+):\d+$/.exec(key);
        return m && hostKeys.has(m[1]) ? m[1] : key;
      };
      const byHost = new Map<string, ReturnType<typeof assessReport>>();
      const others = new Map<string, { subject: string; type: string }>();
      for (const f of assessReport(report)) {
        const key = rowKey(String(f.subject_id));
        byHost.set(key, [...(byHost.get(key) ?? []), f]);
        if (!hostKeys.has(key) && !others.has(key)) {
          others.set(key, { subject: String(f.subject_id), type: String(f.subject_type ?? 'OTHER') });
        }
      }
      for (const h of hosts) {
        const input = toHostInput(h, !!report.simulated);
        const findings = byHost.get(String(h.ip ?? '').toUpperCase()) ?? [];
        const worst = worstOf(findings);
        const ports = (h.open_ports || []).map((p: any) => p.port).join(';');
        const cveCount = (h.open_ports || [])
          .reduce((acc: number, p: any) => acc + (Array.isArray(p.cves) ? p.cves.length : 0), 0);
        csvContent += csvRow([
          h.ip ?? '',
          h.hostname ?? '',
          h.os ?? '',
          ports,
          cveCount,
          (h.snmp_communities || []).length,
          // Services, not passwords: the CSV travels further than the report.
          (input.default_creds ?? []).map(c => `${c.service ?? 'service'}:${c.port ?? '?'}`).join(';'),
          severityCell(worst.severity, findings, input.isSelf === true),
          worst.confidence ?? '',
          findings.length ? Math.max(...findings.map(f => f.risk_score)) : 0,
          findings.map(f => f.title).join(' | '),
          PROVENANCE_LABEL[provenanceOf(report)].code,
        ]);
      }
      for (const [key, { subject, type }] of others) {
        const findings = byHost.get(key) ?? [];
        const worst = worstOf(findings);
        csvContent += csvRow([
          subject,
          `[${type}]`,
          '', '', '', '', '',
          severityCell(worst.severity, findings),
          worst.confidence ?? '',
          findings.length ? Math.max(...findings.map(f => f.risk_score)) : 0,
          findings.map(f => f.title).join(' | '),
          PROVENANCE_LABEL[provenanceOf(report)].code,
        ]);
      }
    }

  return csvContent;
}

/** The retest's groups, in the order the PDF's RETEST section lists them. */
export const RETEST_GROUPS = [
  ['STILL OPEN', 'still_open'],
  ['NEWLY FOUND', 'newly_found'],
  ['NOT CHECKED IN THE BASELINE', 'not_checked_then'],
  ['NO LONGER SEEN', 'no_longer_seen'],
  ['NOT RE-CHECKED', 'not_rechecked'],
] as const;

/**
 * The retest as CSV, without the byte-order mark the caller prepends: one row
 * for every finding of every group, in the PDF's group order and, within a
 * group, in the order the PDF prints them.
 *
 * The PDF prints at most 60 rows a group and says how many it left out; in the
 * review of v2.1.3 that was 60 of 318 STILL OPEN, and the other 258 appeared
 * nowhere (idea 2). A file of its own rather than rows in the archive's CSV,
 * which is one row per access point or host and stays so; and one file per
 * click, because a second download from the same click would meet WebView2's
 * prompt for multiple downloads.
 *
 * It is the delta the export's report data holds (`ReportData.retest`), so it
 * lists what the PDF compared, sorted into groups as the PDF sorted them.
 *
 * From v2.1.5 it also says when the baseline's data was gathered, what that
 * time is, and that its sweep was stopped, as the PDF does above its counts: a
 * reader of the CSV alone took data four weeks old as gathered the day it was
 * recorded, and a host the sweep never reached as new (the review of v2.1.4).
 * And the date of the CVE data each side was matched against, as the PDF shows
 * them side by side. The new columns come last, so the ones before them keep
 * their places.
 */
export function buildRetestCsv(delta: RetestDelta): string {
  let out = csvRow([
    'RETEST', 'SEVERITY', 'SUBJECT', 'FINDING', 'RISK_SCORE',
    'SUBJECT_TYPE', 'CATEGORY', 'FINGERPRINT', 'BASELINE', 'BASELINE_RECORDED',
    'BASELINE_GATHERED', 'BASELINE_GATHERED_FROM', 'BASELINE_SWEEP_STOPPED',
    'BASELINE_CVE_DATA', 'RETEST_CVE_DATA',
  ]);
  // When the baseline was recorded, UTC with a Z, as the other CSVs write times.
  const recorded = exportTime(delta.baseline_at) ?? '';
  const gathered = exportTime(delta.baseline_gathered_at) ?? '';
  const gatheredFrom = !gathered ? '' : delta.baseline_gathered_from === 'sweep' ? 'Sweep ended' : 'Archive saved';
  const { reached = null, planned = null } = delta.baseline_stopped ?? {};
  const stopped = !delta.baseline_stopped ? ''
    : reached !== null && planned !== null ? `Stopped after ${reached} of ${planned} planned addresses`
    : 'Stopped, addresses reached not recorded';
  // One date an archive, each once. Blank for a side with no LAN archive.
  const dataDates = (data: RetestDelta['baseline_cve_data']) =>
    [...new Set(data.map(d => exportTime(d.at) ?? 'Not recorded'))].join('; ');
  const [cveThen, cveNow] = [dataDates(delta.baseline_cve_data), dataDates(delta.retest_cve_data)];
  for (const [group, key] of RETEST_GROUPS) {
    for (const f of delta[key]) {
      out += csvRow([
        group,
        f.severity,
        f.subject_id,
        f.title,
        f.risk_score,
        f.subject_type ?? '',
        f.category ?? '',
        f.fingerprint,
        delta.baseline_label ?? '',
        recorded,
        gathered,
        gatheredFrom,
        stopped,
        cveThen,
        cveNow,
      ]);
    }
  }
  return out;
}
