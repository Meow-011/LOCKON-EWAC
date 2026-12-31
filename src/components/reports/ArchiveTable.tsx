/** The DATA TABLE view: access points or hosts, each with the rule set's worst severity. */
import { useState } from 'react';
import type { Report as IntelReport } from '../../stores/reportStore';
import { SEVERITY_ORDER } from '../../lib/riskEngine';
import { finiteNumber } from '../../lib/numbers';
import { visibleText } from '../../lib/html';
import { severityClasses } from '../../lib/severityStyle';
import { signalTextClass } from '../../lib/signalStyle';
import { defaultCredsOf } from '../../lib/apRisk';
import { wpsVersion2OrLater } from '../../lib/riskEngine';
import {
  AMBIGUOUS_FLAG, apMirror, formatCoord, formatErrorRadius, formatLocationConfidence, formatMetres,
  isHeardAtTwoGroups, isMirrorAmbiguous, isMovingWithRig, isWirelessReport, locationMethodLabel, locationMethodNote, locationNotesOf,
  movingLabelOf, positionCaveats, rogueVerdictOf, TWO_GROUPS_LABEL, wpsObserved, type worstBySubject,
} from '../../lib/report/archive';
import type { ViewMode, SortConfig } from './ArchiveDataViews';
import { KEY_MANAGEMENT_EXPLANATION, KEY_MANAGEMENT_SHORT, keyManagementOf } from '../../lib/keyManagement';
import { CriteriaPanel } from '../common/CriteriaPanel';
import { criteriaTargetOfAp, type CriteriaTarget } from '../../lib/criteria';
import { deviceShareLabel, hiddenSiblingLabel, isPlacedWithDevice, PLACED_WITH_DEVICE_LABEL } from '../../lib/devices';

/*
  Was a local table whose thresholds sat 10 dB above `ScanFeed`'s, so an access
  point at -65 dBm was "good" here and "fair" in the live feed it came from.
  Now shared; this table is one band stricter than it used to be, which is the
  correction.
*/
const getSignalColor = signalTextClass;

export function ArchiveTable({ selectedReport, tableData, sortConfig, handleSort, subjectSeverity, setFocusBssid, setViewMode }: {
  selectedReport: IntelReport;
  tableData: any[];
  sortConfig: SortConfig;
  handleSort: (key: string) => void;
  subjectSeverity: ReturnType<typeof worstBySubject>;
  setFocusBssid: (bssid: string | null) => void;
  setViewMode: (mode: ViewMode) => void;
}) {
  /** The CRITERIA panel, opened on the rule behind one row's rating. */
  const [criteria, setCriteria] = useState<CriteriaTarget | null>(null);
  return (
    <div className="overflow-auto h-full custom-scrollbar">
      <CriteriaPanel target={criteria} onClose={() => setCriteria(null)} />
      <table className="w-full text-left text-xs font-mono text-gray-300 relative">
        <thead className="bg-[#080b11] border-b border-space-500/50 sticky top-0 shadow-sm z-10">
          {isWirelessReport(selectedReport) ? (
            <tr>
              {/*
                One column for the network, not two.

                The BSSID is the identifier and the SSID is
                the name, and a reader scanning the table
                wants them together anyway — the pairing is
                what identifies an access point when several
                share a name. Stacking them returns a whole
                column's width to POSITION, which is the
                column that was actually being squeezed.

                Both sorts survive: the header offers each.
              */}
              <th className="p-3 font-tactical text-gray-500 tracking-widest">
                <button
                  onClick={() => handleSort('ssid')}
                  className="hover:text-white transition-colors font-tactical tracking-widest"
                  title="Sort by network name"
                >
                  SSID {sortConfig?.key === 'ssid' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
                </button>
                <span className="text-space-500 mx-1">/</span>
                <button
                  onClick={() => handleSort('bssid')}
                  className="hover:text-white transition-colors font-tactical tracking-widest"
                  title="Sort by BSSID"
                >
                  BSSID {sortConfig?.key === 'bssid' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
                </button>
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('encryption')}>
                ENCRYPTION {sortConfig?.key === 'encryption' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-center" title="WPS exposure. An unlocked WPS PIN yields the passphrase regardless of its strength.">
                WPS
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-center" title="Rogue / evil-twin verdict. SUSPECTED means indicators were present, not that the access point is hostile.">
                ROGUE
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('latitude')} title="Estimated position, the radius containing roughly 95% of the estimate, and the estimator that produced it. Not a surveyed location. A row marked AMBIGUOUS has a second, equally good position on the other side of the route.">
                POSITION (95%) {sortConfig?.key === 'latitude' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-center" title="Worst severity from the single risk rule set, with the confidence attached to it.">
                SEVERITY
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-right cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('rssi')}>
                RSSI {sortConfig?.key === 'rssi' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
            </tr>
          ) : (
            <tr>
              <th className="p-3 font-tactical text-gray-500 tracking-widest cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('ip')}>
                IP ADDRESS {sortConfig?.key === 'ip' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('hostname')}>
                HOSTNAME {sortConfig?.key === 'hostname' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest cursor-pointer hover:text-white transition-colors" onClick={() => handleSort('os')}>
                OS {sortConfig?.key === 'os' ? (sortConfig.direction === 'asc' ? '▲' : '▼') : ''}
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest">
                SERVICES
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-center" title="Worst severity from the single risk rule set, with the confidence attached to it.">
                SEVERITY
              </th>
              <th className="p-3 font-tactical text-gray-500 tracking-widest text-right">
                DETAILS
              </th>
            </tr>
          )}
        </thead>
        <tbody className="divide-y divide-space-500/20">
          {isWirelessReport(selectedReport) ? (
            tableData.map((ap: any, i: number) => {
              const sev = subjectSeverity(ap.bssid);
              const rogue = rogueVerdictOf(ap).verdict;
              return (
                <tr key={i} className="hover:bg-space-800/30 transition-colors cursor-pointer" onClick={() => { setFocusBssid(ap.bssid); setViewMode('MAP'); }}>
                  <td className="p-3 max-w-[240px]">
                    {/* The row's click, for the keyboard: a table row takes no focus. */}
                    <button
                      type="button"
                      onClick={e => { e.stopPropagation(); setFocusBssid(ap.bssid); setViewMode('MAP'); }}
                      aria-label={`${ap.ssid ? visibleText(ap.ssid) : '<Hidden>'} (${ap.bssid}): show on the map`}
                      className={`block max-w-full text-left font-bold truncate rounded focus:outline-none focus-visible:ring-1 focus-visible:ring-neon-400 ${SEVERITY_ORDER[sev.severity] >= SEVERITY_ORDER.HIGH ? 'text-risk-critical' : 'text-white'}`}
                    >
                      {ap.ssid ? visibleText(ap.ssid) : '<Hidden>'}
                    </button>
                    {/* Never truncated: a partial MAC address
                        identifies nothing, and this is the
                        field a reader uses to match a row
                        against a capture or an audit line. */}
                    <div className="text-[10px] text-neon-400 font-mono tracking-tight mt-0.5">
                      {ap.bssid}
                    </div>
                    {/* The device it is broadcast by. Its security stays its
                        own; this says how many networks one box accounts for,
                        and names a hidden one by its sibling. */}
                    {(hiddenSiblingLabel(ap) || deviceShareLabel(ap)) && (
                      <div data-testid="device-line" className="text-[9px] text-gray-500 mt-0.5 leading-snug">
                        {hiddenSiblingLabel(ap) && <span className="block text-gray-400">{hiddenSiblingLabel(ap)}</span>}
                        {deviceShareLabel(ap) && <span className="block">{deviceShareLabel(ap)}</span>}
                      </div>
                    )}
                  </td>
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] ${SEVERITY_ORDER[sev.severity] >= SEVERITY_ORDER.HIGH ? 'bg-risk-critical/20 text-risk-critical' : 'bg-space-800 text-gray-400'}`}>
                      {ap.encryption}
                    </span>
                    <div
                      className="text-[9px] text-gray-500 mt-1"
                      title={KEY_MANAGEMENT_EXPLANATION[keyManagementOf(ap)]}
                    >
                      {KEY_MANAGEMENT_SHORT[keyManagementOf(ap)]}
                    </div>
                  </td>
                  <td className="p-3 text-center">
                    {wpsObserved(ap) ? (
                      <span
                        title={ap.wps_locked
                          ? 'WPS is advertised but the access point is rate-limiting PIN attempts. Lockout behaviour varies between firmware versions.'
                          : 'WPS is advertised and the access point was not locked when heard. WPS 2.0 requires a PIN lockout and WPS 1.0 does not; whether the PIN method is enabled cannot be seen from the beacon.'}
                        className={`px-1.5 py-0.5 rounded text-[9px] font-tactical border ${ap.wps_locked
                          ? 'bg-amber-400/10 text-amber-300 border-amber-400/40'
                          // Coloured as rule set 9 scores it: unlocked 2.0 is MEDIUM, 1.0 HIGH.
                          : wpsVersion2OrLater(ap.wps_version)
                            ? 'bg-risk-medium/15 text-risk-medium border-risk-medium/40'
                            : 'bg-risk-critical/15 text-risk-critical border-risk-critical/40'}`}
                      >
                        {ap.wps_locked ? 'LOCKED' : wpsVersion2OrLater(ap.wps_version) ? 'UNLOCKED 2.0' : 'UNLOCKED'}
                      </span>
                    ) : (
                      <span
                        className="text-gray-600 text-[9px] font-tactical"
                        title="WPS was not measured for this access point. A survey from v2.0.7 reads it from the beacon on every scan; this record has no such reading, so this is an absent measurement, not an access point confirmed to have WPS disabled."
                      >
                        not measured
                      </span>
                    )}
                  </td>
                  <td className="p-3 text-center">
                    {rogue && rogue !== 'CLEAR' ? (
                      <span
                        title="Rogue-AP indicators were observed. SUSPECTED is not an accusation: transition-mode, mesh and hotspot deployments produce the same pattern. See the PDF's rogue-AP section for the indicator reasons."
                        className={`px-1.5 py-0.5 rounded text-[9px] font-tactical border ${rogue === 'CONFIRMED'
                          ? 'bg-risk-critical/20 text-risk-critical border-risk-critical/50'
                          : 'bg-amber-400/10 text-amber-300 border-amber-400/40'}`}
                      >
                        {rogue}
                      </span>
                    ) : (
                      <span className="text-gray-600">-</span>
                    )}
                  </td>
                  <td className="p-3 text-[10px]">
                    {/* A hotspot in the car, or one heard at places too far
                        apart: the coordinate it carries is the receiver's, so
                        none is shown. */}
                    {isMovingWithRig(ap) ? (
                      <span className="block" title={positionCaveats(ap).join('\n\n')}>
                        <span className="inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border bg-amber-400/10 text-amber-300 border-amber-400/40">
                          {movingLabelOf(ap).toUpperCase()}
                        </span>
                        <span className="mt-0.5 block text-[9px] text-amber-200/80 leading-snug">not placed</span>
                      </span>
                    ) : typeof ap.latitude === 'number' && typeof ap.longitude === 'number' ? (
                      <span
                        className="text-gray-300"
                        title={[
                          `${locationMethodLabel(ap.location_method)} (confidence figure ${formatLocationConfidence(ap.location_confidence)}, derived from the radius below - not a probability).`,
                          `Uncertainty: ${formatErrorRadius(ap.location_error_m)}, the radius containing roughly 95% of the posterior.`,
                          locationMethodNote(ap.location_method),
                          ...positionCaveats(ap),
                        ].join('\n\n')}
                      >
                        {formatCoord(ap.latitude, ap.longitude)}
                        {/* The radius belongs with the coordinate, not in a tooltip.
                            A lat/lon with no stated uncertainty reads as a surveyed fix. */}
                        <span className={`block ${finiteNumber(ap.location_error_m) === null ? 'text-amber-400/80' : 'text-gray-400'}`}>
                          {formatErrorRadius(ap.location_error_m)}
                        </span>
                        <span className="block text-gray-500">
                          {locationMethodLabel(ap.location_method)} / {formatLocationConfidence(ap.location_confidence)}
                        </span>
                        {isPlacedWithDevice(ap) && (
                          <span data-testid="placed-with-device" className="block text-gray-400">{PLACED_WITH_DEVICE_LABEL}</span>
                        )}
                        {isHeardAtTwoGroups(ap) && (
                          <span data-testid="two-groups" className="mt-1 block">
                            <span
                              className="inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border bg-amber-400/10 text-amber-300 border-amber-400/40"
                              title="Heard strongly at two groups of places, and the readings of each fall off towards a transmitter of its own. One fixed access point could still be heard at both, so it is placed, but this position and its radius may be neither radio's: two radios with this address, or one carried between the places, would explain the readings."
                            >
                              TWO GROUPS
                            </span>
                            <span className="mt-0.5 block text-[9px] text-amber-200/80 leading-snug">
                              {TWO_GROUPS_LABEL}: may be two radios
                            </span>
                          </span>
                        )}
                        {isMirrorAmbiguous(ap) && (
                          <span className="mt-1 block">
                            <span
                              className="inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border bg-amber-400/10 text-amber-300 border-amber-400/40"
                              title="The route past this access point was effectively a straight line, so the measurements fit a position on either side of it equally well. Which side is correct cannot be determined from this data. Re-driving with at least one turn in the route resolves it."
                            >
                              {AMBIGUOUS_FLAG}
                            </span>
                            <span className="mt-0.5 block text-[9px] text-amber-200/80 leading-snug">
                              1 of 2 candidates
                              {apMirror(ap)
                                ? `, other at ${formatCoord(apMirror(ap)!.lat, apMirror(ap)!.lon)} (${formatMetres(apMirror(ap)!.distanceM)} apart)`
                                : ' - the alternative was not recorded'}
                            </span>
                          </span>
                        )}
                        {/* The estimator writes its caveats for the reader; show them. */}
                        {/* Folded: a paragraph per row made one access point
                            fill the screen. Still in the page, one click away. */}
                        {locationNotesOf(ap).length > 0 && (
                          <details
                            data-testid="location-notes"
                            className="mt-1 block text-[9px] text-gray-500 leading-snug"
                            onClick={e => e.stopPropagation()}
                          >
                            <summary className="cursor-pointer select-none hover:text-gray-300">
                              {locationNotesOf(ap).length === 1 ? '1 note' : `${locationNotesOf(ap).length} notes`}
                            </summary>
                            {locationNotesOf(ap).map((note, n) => (
                              <span key={n} className="block">- {note}</span>
                            ))}
                          </details>
                        )}
                      </span>
                    ) : (
                      <span className="text-gray-600" title="Detected without a usable GPS fix. It was seen; it simply cannot be placed on a map.">no fix</span>
                    )}
                  </td>
                  {/* Severity on the chip, confidence spelled out under it: the
                      two squeezed into one chip wrapped into "CRITICAL /" over
                      "CONF" in a narrow column. */}
                  <td className="p-3 text-center whitespace-nowrap">
                    <span
                      data-testid="severity-chip"
                      title={sev.confidence
                        ? `Severity ${sev.severity} at ${sev.confidence} confidence. Severity is how serious the issue would be; confidence is how sure this tool is that it is real.`
                        : 'No finding was raised against this access point by the risk rule set.'}
                      className={`inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border ${severityClasses(sev.severity).chip}`}
                    >
                      {sev.severity}
                    </span>
                    {sev.confidence && (
                      <span className="block mt-0.5 text-[8px] font-tactical tracking-wider text-gray-500">{sev.confidence}</span>
                    )}
                    {/* The rule behind the chip. Not a row click: that opens the map. */}
                    <button
                      type="button"
                      data-testid="why-rating"
                      onClick={e => { e.stopPropagation(); setCriteria(criteriaTargetOfAp(ap, !!selectedReport.simulated)); }}
                      className="block mx-auto mt-1 text-[9px] font-mono text-neon-400 hover:text-neon-300 underline underline-offset-2 whitespace-nowrap"
                    >
                      Why this rating?
                    </button>
                  </td>
                  <td className={`p-3 text-right font-tech tabular-nums tracking-wider whitespace-nowrap ${getSignalColor(ap.rssi)}`}>{ap.rssi} dBm</td>
                </tr>
              );
            })
          ) : (
            tableData.map((h: any, i: number) => (
              <tr key={i} className="hover:bg-space-800/30 transition-colors">
                <td className="p-3 text-neon-400 font-mono tracking-tight">{h.ip}</td>
                <td className="p-3 text-white truncate max-w-[200px]">{h.hostname ? visibleText(h.hostname) : '<Unknown>'}</td>
                <td className="p-3 text-gray-400 truncate max-w-[150px]" title={h.os ? visibleText(h.os) : undefined}>{h.os ? visibleText(h.os) : '<Unknown>'}</td>
                <td className="p-3">
                  <div className="flex flex-wrap gap-1 max-w-[150px]">
                    {/* A list or nothing: a string here (`"22"`) has `slice` but no `map`. */}
                    {(Array.isArray(h.open_ports) ? h.open_ports : []).slice(0, 3).map((p: any, portIdx: number) => (
                      <span key={portIdx} className="px-1.5 py-0.5 bg-space-800 text-gray-300 rounded text-[9px] font-mono border border-space-500/30">
                        {p?.port}
                      </span>
                    ))}
                    {Array.isArray(h.open_ports) && h.open_ports.length > 3 && (
                      <span className="px-1.5 py-0.5 bg-space-800 text-gray-500 rounded text-[9px] font-mono border border-space-500/10">
                        +{(h.open_ports.length - 3)}
                      </span>
                    )}
                  </div>
                </td>
                <td className="p-3 text-center whitespace-nowrap">
                  {(() => {
                    const sev = subjectSeverity(h.ip);
                    return (
                      <>
                        <span
                          title={sev.confidence
                            ? `Severity ${sev.severity} at ${sev.confidence} confidence, from the single risk rule set. This replaces a filter on a risk_score column that nothing ever wrote, which made this count permanently zero.`
                            : 'No finding was raised against this host by the risk rule set.'}
                          className={`inline-block px-1.5 py-0.5 rounded text-[9px] font-tactical border ${severityClasses(sev.severity).chip}`}
                        >
                          {sev.severity}
                        </span>
                        {sev.confidence && (
                          <span className="block mt-0.5 text-[8px] font-tactical tracking-wider text-gray-500">{sev.confidence}</span>
                        )}
                      </>
                    );
                  })()}
                </td>
                <td className="p-3 text-right">
                  <div className="flex flex-col items-end gap-1">
                    {(h.snmp_communities || []).length > 0 && (
                      <span className="text-[9px] text-amber-400 bg-amber-400/10 px-1.5 rounded border border-amber-400/20">SNMP DISCOVERED</span>
                    )}
                    {defaultCredsOf(h).length > 0 && (
                      <span className="text-[9px] text-risk-critical bg-risk-critical/10 px-1.5 rounded border border-risk-critical/20">DEFAULT LOGIN ACCEPTED</span>
                    )}
                  </div>
                </td>
              </tr>
            ))
          )}
          {tableData.length === 0 && (
            <tr>
              <td colSpan={10} className="p-10 text-center text-gray-600 font-mono italic">No targets matching your criteria.</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
