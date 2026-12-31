import { motion, AnimatePresence } from 'framer-motion';
import { encryptionBadgeTitle, encryptionTextClass } from '../../lib/severityStyle';
import { encryptionRuleKey, encryptionRuleText } from '../../lib/riskEngine';
import { KEY_MANAGEMENT_EXPLANATION, KEY_MANAGEMENT_SHORT, keyManagementOf } from '../../lib/keyManagement';
import { signalBarClass } from '../../lib/signalStyle';
import { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useEngineStore } from '../../stores/engineStore';
import { useUIStore } from '../../stores/uiStore';
import { useMissionStore } from '../../stores/missionStore';
import { coordinatePair } from '../../lib/numbers';
import { visibleText } from '../../lib/html';
import { isHighRiskAp } from '../../lib/apRisk';
import { apMirror, formatMetres, isHeardApart, isHeardAtTwoGroups, isMirrorAmbiguous, isMovingWithRig } from '../../lib/position';
import { joinPlan, startJoin, checkSavedProfile, STAGE_TEXT } from '../../lib/joinNetwork';
import type { AccessPoint } from '../../types/models';
import { CriteriaPanel } from '../common/CriteriaPanel';
import { criteriaTargetOfAp, type CriteriaTarget } from '../../lib/criteria';

function getBearing(lat1: number, lon1: number, lat2: number, lon2: number) {
  const dLon = (lon2 - lon1) * Math.PI / 180;
  lat1 = lat1 * Math.PI / 180;
  lat2 = lat2 * Math.PI / 180;
  const y = Math.sin(dLon) * Math.cos(lat2);
  const x = Math.cos(lat1) * Math.sin(lat2) - Math.sin(lat1) * Math.cos(lat2) * Math.cos(dLon);
  return (Math.atan2(y, x) * 180 / Math.PI + 360) % 360;
}

/**
 * What the encryption actually means, per family.
 *
 * The old text told every high-risk radio it was "highly vulnerable to immediate
 * decryption vector attacks", including an OPEN network, which has nothing to
 * decrypt. Each family has its own weakness and the reader should be told which.
 */
export function securityExplanation(
  encryption: string | undefined, authType?: string, cipher?: string, oweTransitionBssid?: string,
): string {
  const key = encryptionRuleKey(encryption, authType, cipher, oweTransitionBssid);
  switch (key) {
    case 'OPEN':
      return 'No Wi-Fi encryption. Anyone in range can read this network\'s traffic; '
        + 'anything sensitive on it depends entirely on HTTPS or a VPN.';
    case 'WEP':
      return 'WEP is broken: its key can be recovered from captured traffic in minutes. '
        + 'Treat traffic on this network as readable and replace WEP with WPA2/WPA3.';
    // These follow the ciphers read, so the finding's own sentence is used.
    case 'WPA':
    case 'WPAPSK':
      return `${encryptionRuleText(key, encryption, authType, cipher).rationale} Move this network to WPA2-AES or WPA3.`;
    case 'WPA2':
      return 'WPA2 protects traffic with a shared passphrase, so its strength is the '
        + 'passphrase\'s. WPS, if enabled, is a separate weakness.';
    case 'WPA2TKIP':
      return `${encryptionRuleText(key, encryption, authType, cipher).rationale} Set the network to WPA2-AES only, or WPA3.`;
    case 'WPA3TRANSITION':
      return 'WPA3 transition mode also accepts WPA2-PSK clients, so it is only as strong '
        + 'as its WPA2 side: a long random passphrase is what protects it.';
    case 'OWE_TRANSITION_OPEN':
      return 'The open half of an Enhanced Open (OWE) transition pair: a client that supports OWE '
        + 'is moved to the encrypted network, and one that does not joins here, readable by anyone in range.';
    case 'OWE':
      return 'Enhanced Open (OWE): traffic is encrypted per client, but no credential is '
        + 'asked, so anyone in range can join. Treat it as a guest network.';
    case 'WPA3':
      return 'WPA3 (SAE) resists offline password guessing. No Wi-Fi-layer weakness is '
        + 'inferred from the beacon.';
    default:
      return 'The security mode could not be read from the beacon, so nothing is inferred '
        + 'about it.';
  }
}

function bandLabel(ap: AccessPoint): string | null {
  const band = ap.band ?? (ap.frequency
    ? (ap.frequency >= 5925 ? '6G' : ap.frequency >= 4900 ? '5G' : '2.4G')
    : null);
  if (!band) return null;
  const name = band === '2.4G' ? '2.4 GHz' : band === '5G' ? '5 GHz' : '6 GHz';
  return ap.frequency ? `${name} (${ap.frequency} MHz)` : name;
}

const normalizeMac = (mac: string | null | undefined) =>
  (mac || '').toUpperCase().replace(/[^0-9A-F]/g, '');

export function TargetDrawer() {
  const navigate = useNavigate();
  const selectedBssid = useUIStore(s => s.selectedBssid);
  const setSelectedBssid = useUIStore(s => s.setSelectedBssid);
  const accessPoints = useMissionStore(s => s.accessPoints);

  // The accepted fix, like the map marker: a parked receiver's raw scatter would
  // swing the bearing arrow while the operator stands still holding the rig.
  const egoLat = useEngineStore(s => s.acceptedLatitude);
  const egoLon = useEngineStore(s => s.acceptedLongitude);
  const egoHeading = useEngineStore(s => s.acceptedHeading);
  const netContext = useEngineStore(s => s.netContext);
  const egoFix = coordinatePair(egoLat, egoLon);

  const ap = selectedBssid ? accessPoints.get(selectedBssid) : null;
  const targetFix = ap ? coordinatePair(ap.latitude, ap.longitude) : null;
  const [rssiHistory, setRssiHistory] = useState<number[]>([]);
  const historyOf = useRef<string | null>(null);

  /*
    One effect, so a new selection starts from its current reading.

    There were two: append on a new RSSI, clear on a new selection. On a new
    selection both ran, the append first, so the clear wiped the first sample;
    and a steady RSSI never appended again, so the sparkline stayed empty.
  */
  useEffect(() => {
    const reading = ap?.rssi ? [ap.rssi] : [];
    const fresh = historyOf.current !== selectedBssid;
    historyOf.current = selectedBssid;
    setRssiHistory(prev => (fresh ? reading : [...prev, ...reading].slice(-20)));
  }, [selectedBssid, ap?.rssi]);

  // One verdict, from the rule set that produces every other severity in the app.
  const highRisk = ap ? isHighRiskAp(ap, !!(ap as any).simulated) : false;

  /*
    Which network a LAN audit would actually sweep.

    A sweep covers the network this machine is joined to, not the radio in the
    drawer. Offering LAN AUDIT on an access point the machine is not associated
    with would audit some other network under this one's name.
  */
  const joinedHere = !!(ap && netContext?.connected && (
    (netContext.bssid && normalizeMac(netContext.bssid) === normalizeMac(ap.bssid))
    || (!!ap.ssid && netContext.ssid === ap.ssid)
  ));

  const handleAudit = () => {
    if (!joinedHere) return;
    setSelectedBssid(null);
    navigate('/intrusion');
  };

  /*
    CONNECT & AUDIT: join this network from here instead of through Windows.

    The engine adds a temporary profile, joins, and reports which radio Windows
    actually joined (it joins by SSID). The passphrase lives only in this
    component until it is sent, and is cleared the moment it is.
  */
  const engineConnected = useEngineStore(s => s.connected);
  const join = useEngineStore(s => s.join);
  const plan = ap ? joinPlan(ap) : null;
  const joining = join.status === 'joining';
  const [connectOpen, setConnectOpen] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [auditAfterJoin, setAuditAfterJoin] = useState<string | null>(null);
  /** The CRITERIA panel, opened on the rule behind this radio's rating. */
  const [criteria, setCriteria] = useState<CriteriaTarget | null>(null);

  useEffect(() => {
    setConnectOpen(false);
    setPassphrase('');
    setAuditAfterJoin(null);
    setCriteria(null);
  }, [selectedBssid]);

  // Whether Windows already remembers this network, asked each time the panel
  // opens (a profile may have been added or removed in Windows since). Only yes
  // or no comes back; the stored passphrase is never read.
  const savedHere = useEngineStore(s => (ap?.ssid ? s.savedProfiles[ap.ssid] : undefined));
  const needsPassphrase = !!plan?.needsPassphrase;
  useEffect(() => {
    if (connectOpen && needsPassphrase && ap?.ssid && engineConnected) {
      checkSavedProfile(ap.ssid).catch(() => { /* the panel keeps its generic hint */ });
    }
  }, [connectOpen, needsPassphrase, ap?.ssid, engineConnected]);
  const usesSavedProfile = needsPassphrase && savedHere === true && !passphrase;
  const passphraseMissing = needsPassphrase && savedHere === false && !passphrase;

  // Once the join has landed and this machine is on the network, go to the audit
  // -- unless Windows joined a different radio, or no address came, which the
  // operator should read first.
  useEffect(() => {
    if (!auditAfterJoin || !ap || ap.bssid !== auditAfterJoin) return;
    if (join.status === 'failed') {
      setAuditAfterJoin(null);
      return;
    }
    if (join.status === 'done' && joinedHere) {
      setAuditAfterJoin(null);
      if (join.result?.bssid_matches !== false && join.result?.ip) {
        setConnectOpen(false);
        setSelectedBssid(null);
        navigate('/intrusion');
      }
    }
  }, [auditAfterJoin, ap, join.status, join.result, joinedHere, navigate, setSelectedBssid]);

  const submitJoin = async () => {
    if (!ap || !plan || plan.refusal || joining || passphraseMissing) return;
    const secret = passphrase;
    setPassphrase('');
    setAuditAfterJoin(ap.bssid);
    try {
      await startJoin(ap, secret || null);
    } catch {
      setAuditAfterJoin(null);
    }
  };
  const joinNotice = join.status === 'done' && join.result && ap && join.ssid === ap.ssid
    && (join.result.bssid_matches === false || !join.result.ip)
    ? join.result : null;

  return (
    <>
    <AnimatePresence>
      {selectedBssid && ap && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setSelectedBssid(null)}
            className="fixed inset-0 bg-space-950/60 backdrop-blur-sm z-40 lg:hidden"
          />

          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', damping: 25, stiffness: 200 }}
            className="fixed right-0 top-0 bottom-0 w-full md:w-[34rem] bg-space-900 border-l border-space-500/30 shadow-2xl z-50 flex flex-col"
          >
            <div className="flex items-center justify-between p-4 border-b border-space-500/20 bg-space-800/50">
              <div className="flex items-center gap-3">
                <div className={`w-2 h-2 rounded-full ${highRisk ? 'bg-risk-critical' : 'bg-risk-low'}`} />
                <h2 className="text-lg font-bold text-white font-tactical tracking-wider">ACCESS POINT</h2>
              </div>
              <button
                onClick={() => setSelectedBssid(null)}
                className="p-1 px-2 text-gray-400 hover:text-white rounded bg-space-700/50 hover:bg-space-600 transition-colors uppercase font-tactical text-xs"
              >
                Close
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-6">

              <div>
                <h3 className="text-[10px] font-mono text-gray-500 mb-1">NETWORK IDENTITY</h3>
                <div className="text-2xl font-medium text-white truncate mb-1">
                  {ap.ssid ? visibleText(ap.ssid) : '(Hidden SSID)'}
                </div>
                <div className="flex items-center gap-2 mt-2">
                  <span className="text-sm font-mono text-neon-400 bg-neon-500/10 px-2 py-0.5 rounded border border-neon-500/20">
                    {ap.bssid}
                  </span>
                </div>
              </div>

              <div className={`glass-card p-4 border-l-4 overflow-hidden ${
                highRisk
                  ? 'border-l-risk-critical bg-gradient-to-r from-risk-critical/10 to-transparent'
                  : 'border-l-risk-low bg-gradient-to-r from-risk-low/10 to-transparent'
              }`}>
                <div className="flex items-center justify-between gap-3 mb-2">
                  <h3 className={`text-[10px] font-mono ${highRisk ? 'text-risk-critical' : 'text-risk-low'}`}>
                    SECURITY ASSESSMENT
                  </h3>
                  {/* The rule behind this rating, from the same rule set. */}
                  <button
                    type="button"
                    data-testid="why-rating"
                    onClick={() => setCriteria(criteriaTargetOfAp(ap, !!(ap as any).simulated))}
                    className="text-[10px] font-mono text-neon-400 hover:text-neon-300 underline underline-offset-2"
                  >
                    Why this rating?
                  </button>
                </div>
                <div className="flex items-center justify-between mb-3">
                  <span className="text-sm text-gray-300">Security Layer</span>
                  <span
                    title={encryptionBadgeTitle(ap.encryption, ap.auth_type, ap.cipher, ap.owe_transition_bssid)}
                    className={`text-sm font-mono font-bold ${encryptionTextClass(ap.encryption, ap.auth_type, ap.cipher, ap.owe_transition_bssid)}`}
                  >{ap.encryption || 'UNKNOWN'}</span>
                </div>
                <p className="text-xs text-gray-400 leading-relaxed font-mono" data-testid="security-explanation">
                  {securityExplanation(ap.encryption, ap.auth_type, ap.cipher, ap.owe_transition_bssid)}
                </p>
                {/* How clients authenticate: scored the same, not the same finding. */}
                <div className="flex items-center justify-between mt-3 mb-1">
                  <span className="text-sm text-gray-300">Key Management</span>
                  <span className="text-sm font-mono text-gray-200" data-testid="key-management">
                    {KEY_MANAGEMENT_SHORT[keyManagementOf(ap)]}
                  </span>
                </div>
                <p className="text-xs text-gray-400 leading-relaxed font-mono" data-testid="key-management-explanation">
                  {KEY_MANAGEMENT_EXPLANATION[keyManagementOf(ap)]}
                  {ap.auth_type ? ` (${ap.auth_type}${ap.cipher ? ` / ${ap.cipher}` : ''})` : ''}
                </p>
              </div>

              <div>
                <h3 className="text-[10px] font-mono text-gray-500 mb-3 border-b border-space-500/20 pb-1">TELEMETRY & HARDWARE</h3>
                <div className="grid grid-cols-2 gap-3">
                  <div className="p-3 bg-space-800/30 rounded border border-space-500/20">
                    <div className="text-xs text-gray-500 mb-1">Last Signal</div>
                    <div className="flex items-end gap-2">
                      <div className="text-lg font-mono text-white tabular-nums leading-none">
                        {ap.rssi ? `${ap.rssi} dBm` : 'N/A'}
                      </div>
                      {ap.rssi && (
                        <div className="flex-1 h-1.5 bg-space-950 rounded-full overflow-hidden mb-1">
                          <div
                            className={`h-full transition-all duration-500 ${signalBarClass(ap.rssi)}`}
                            style={{ width: `${Math.max(0, Math.min(100, (ap.rssi + 100) * 1.5))}%` }}
                          />
                        </div>
                      )}
                    </div>
                    {rssiHistory.length > 1 && (
                      <div className="mt-3 pt-3 border-t border-space-500/10">
                        <div className="text-[9px] font-mono text-gray-500 mb-1">SIGNAL HISTORY</div>
                        <div className="h-8 flex items-end gap-[2px] opacity-80">
                          {rssiHistory.map((val, i) => {
                            const height = Math.max(5, Math.min(100, (val + 100) * 1.5));
                            const isLast = i === rssiHistory.length - 1;
                            return (
                              <div
                                key={i}
                                className={`flex-1 rounded-t-sm transition-all duration-300 ${isLast ? 'bg-white' : val >= -60 ? 'bg-signal-strong' : val >= -80 ? 'bg-signal-fair' : 'bg-signal-dead'}`}
                                style={{ height: `${height}%` }}
                              />
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="p-3 bg-space-800/30 rounded border border-space-500/20">
                    <div className="text-xs text-gray-500 mb-1">Channel</div>
                    <div className="text-sm font-mono text-white leading-none mt-1.5">
                      {ap.channel ? `CH ${ap.channel}` : 'Unknown'}
                    </div>
                    {bandLabel(ap) && (
                      <div className="text-[10px] font-mono text-gray-500 mt-1.5">{bandLabel(ap)}</div>
                    )}
                  </div>

                  {/*
                    Direction, in its own card. It used to sit inside the channel
                    card, so "NO GPS FIX" appeared under a frequency.

                    For a radio no estimator could place, `ap.latitude` is the
                    receiver's own position and the arrow would point at the
                    operator's feet; for a mirror-ambiguous one it points at one of
                    two equally good candidates. Both are stated under the dial.
                  */}
                  <div className="col-span-2 p-3 bg-space-800/30 rounded border border-space-500/20">
                    <div className="text-xs text-gray-500 mb-1">Direction</div>
                    {targetFix && egoFix ? (
                      <div className="flex items-center gap-4">
                        <div className="relative w-12 h-12 shrink-0 rounded-full border border-space-500/30 bg-space-950 flex items-center justify-center">
                          <div className="absolute w-full h-[1px] bg-space-500/20" />
                          <div className="absolute h-full w-[1px] bg-space-500/20" />
                          <div className="absolute inset-1 rounded-full border border-space-500/10" />
                          <div
                            className="absolute w-full h-full transition-transform duration-500"
                            style={{
                              transform: `rotate(${getBearing(egoFix.lat, egoFix.lon, targetFix.lat, targetFix.lon) - (egoHeading ?? 0)}deg)`
                            }}
                          >
                            <svg className="absolute -top-1.5 left-1/2 -translate-x-1/2 w-3 h-3 text-neon-400" viewBox="0 0 24 24" fill="currentColor">
                              <polygon points="12 2 20 22 12 17 4 22 12 2" />
                            </svg>
                          </div>
                        </div>
                        {isHeardApart(ap) ? (
                          <div className="text-[10px] font-mono text-amber-400/90 leading-snug">
                            NOT A BEARING — this address was heard at places too far apart for one fixed
                            transmitter, so it has no position to point at.
                          </div>
                        ) : isMovingWithRig(ap) ? (
                          <div className="text-[10px] font-mono text-amber-400/90 leading-snug">
                            NOT A BEARING — this radio moves with the rig (a hotspot or a device in the
                            vehicle), so it has no position to point at.
                          </div>
                        ) : ap.location_resolved === false ? (
                          <div className="text-[10px] font-mono text-amber-400/90 leading-snug">
                            NOT A BEARING — this radio was never located, so the dial points at
                            where it was heard from. Move, and it will resolve.
                          </div>
                        ) : isHeardAtTwoGroups(ap) ? (
                          <div className="text-[10px] font-mono text-amber-400/90 leading-snug">
                            DIRECTION IN DOUBT — heard at two groups of places, so this may be two radios
                            with one address and the estimate neither of them.
                          </div>
                        ) : isMirrorAmbiguous(ap) ? (
                          <div className="text-[10px] font-mono text-amber-400/90 leading-snug">
                            1 OF 2 DIRECTIONS{apMirror(ap)?.distanceM != null
                              ? ` — the other candidate is ${formatMetres(apMirror(ap)!.distanceM)} away`
                              : ' — the other fits equally well'}. Turn a corner to rule one out.
                          </div>
                        ) : (
                          <div className="text-[10px] font-mono text-gray-500 leading-snug">
                            Bearing from your position to the estimated location.
                          </div>
                        )}
                      </div>
                    ) : (
                      // Which side is missing, because they are different problems:
                      // one is solved by waiting for satellites and the other by driving.
                      <div className="text-[10px] font-mono text-gray-500 py-2">
                        {egoFix ? 'NO POSITION FOR THIS RADIO' : 'NO GPS FIX'}
                      </div>
                    )}
                  </div>

                  <div className="col-span-2 p-3 bg-space-800/30 rounded border border-space-500/20 flex justify-between items-center">
                    <div>
                      <div className="text-xs text-gray-500 mb-1">Vendor</div>
                      <div className="text-sm text-white truncate max-w-[200px]" title={ap.vendor || 'Unknown'}>
                        {ap.vendor || 'Unknown'}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-xs text-gray-500 mb-1">First Detected</div>
                      <div className="text-xs font-mono text-gray-400">
                        {ap.first_seen ? ap.first_seen.split('.')[0] : 'Unknown'}
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              <div className="pt-4 border-t border-space-500/20 flex flex-col gap-2">
                <div className="flex gap-3">
                  <button
                    onClick={() => navigator.clipboard.writeText(ap.bssid)}
                    className="flex-1 flex items-center justify-center gap-2 bg-space-800 hover:bg-space-700 border border-space-500/30 text-gray-300 hover:text-white font-tactical tracking-wider py-2 rounded text-xs transition-colors group"
                  >
                    <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5 opacity-50 group-hover:opacity-100 transition-opacity" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                    COPY BSSID
                  </button>
                  {joinedHere ? (
                    <button
                      onClick={handleAudit}
                      className="flex-1 flex items-center justify-center gap-2 font-tactical tracking-wider py-2 rounded text-xs transition-all border bg-neon-500/10 border-neon-500/50 text-neon-400 hover:bg-neon-500 hover:text-space-950"
                    >
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="22" y1="12" x2="18" y2="12"/><line x1="6" y1="12" x2="2" y2="12"/><line x1="12" y1="6" x2="12" y2="2"/><line x1="12" y1="22" x2="12" y2="18"/></svg>
                      LAN AUDIT
                    </button>
                  ) : (
                    <button
                      data-testid="connect-audit"
                      onClick={() => setConnectOpen(v => !v)}
                      disabled={!!plan?.refusal || !engineConnected || joining}
                      aria-expanded={connectOpen}
                      title={plan?.refusal ?? (!engineConnected ? 'The engine is not connected.' : undefined)}
                      className={`flex-1 flex items-center justify-center gap-2 font-tactical tracking-wider py-2 rounded text-xs transition-all border ${
                        !plan?.refusal && engineConnected && !joining
                          ? 'bg-neon-500/10 border-neon-500/50 text-neon-400 hover:bg-neon-500/20'
                          : 'bg-space-950 border-space-500/10 text-gray-600 cursor-not-allowed opacity-60'
                      }`}
                    >
                      <svg xmlns="http://www.w3.org/2000/svg" className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>
                      {joining && join.ssid === ap.ssid ? 'CONNECTING…' : 'CONNECT & AUDIT'}
                    </button>
                  )}
                </div>
                {!joinedHere && (
                  <p className="text-[10px] font-mono text-gray-500 leading-relaxed" data-testid="audit-hint">
                    A LAN audit sweeps the network this machine is joined to
                    {netContext?.connected && netContext.ssid
                      ? <> — currently <span className="text-gray-300">{visibleText(netContext.ssid)}</span></>
                      : ' — currently none'}
                    .{' '}
                    {plan?.refusal
                      ? <span className="text-risk-high">{plan.refusal}</span>
                      : <>CONNECT &amp; AUDIT joins {ap.ssid ? <span className="text-gray-300">{visibleText(ap.ssid)}</span> : 'this network'} from here.</>}
                  </p>
                )}
                {!joinedHere && connectOpen && plan && !plan.refusal && (
                  <div data-testid="join-panel" className="rounded border border-neon-500/30 bg-space-900/70 p-3 space-y-2 text-[10px] font-mono">
                    <p className="text-gray-400 leading-relaxed">
                      {netContext?.connected && netContext.ssid
                        ? <>This machine will leave <span className="text-gray-200">{visibleText(netContext.ssid)}</span> and join <span className="text-gray-200">{visibleText(ap.ssid)}</span>.</>
                        : <>This machine will join <span className="text-gray-200">{visibleText(ap.ssid)}</span>.</>}
                      {' '}
                      {usesSavedProfile
                        ? <>Windows already has a saved profile for this network and connects with it. Nothing is added, and LOCKON never reads the stored passphrase.</>
                        : <>A temporary Wi-Fi profile is added, set to connect manually. Remove it from LAN AUDIT when the audit is done.</>}
                    </p>
                    {plan.needsPassphrase && (
                      <div>
                        <label htmlFor="join-passphrase" className="block text-gray-500 mb-1">PASSPHRASE ({plan.family})</label>
                        <input
                          id="join-passphrase"
                          data-testid="join-passphrase"
                          type="password"
                          autoComplete="off"
                          spellCheck={false}
                          value={passphrase}
                          onChange={e => setPassphrase(e.target.value)}
                          onKeyDown={e => { if (e.key === 'Enter') submitJoin(); }}
                          disabled={joining}
                          className="w-full bg-space-950 border border-space-500/30 text-white rounded px-2 py-1.5 text-xs font-mono focus:outline-none focus:border-neon-500/50"
                        />
                        <p data-testid="join-saved-hint" className={`mt-1 ${savedHere === true ? 'text-risk-low' : 'text-gray-600'}`}>
                          {savedHere === true
                            ? 'Saved in Windows: leave this empty to connect with it.'
                            : savedHere === false
                              ? 'Windows has no saved profile for this network, so the passphrase is needed.'
                              : 'Leave it empty to use the profile Windows already has for this network, if it has one.'}
                        </p>
                      </div>
                    )}
                    <div className="flex gap-2">
                      <button
                        data-testid="join-submit"
                        onClick={submitJoin}
                        disabled={joining || passphraseMissing}
                        className="flex-1 py-1.5 rounded border border-neon-500/50 bg-neon-500/10 text-neon-400 hover:bg-neon-500 hover:text-space-950 font-tactical tracking-wider disabled:opacity-50"
                      >
                        JOIN &amp; AUDIT
                      </button>
                      <button
                        onClick={() => { setConnectOpen(false); setPassphrase(''); }}
                        disabled={joining}
                        className="px-3 py-1.5 rounded border border-space-500/30 bg-space-800 text-gray-300 hover:bg-space-700 font-tactical tracking-wider disabled:opacity-50"
                      >
                        CANCEL
                      </button>
                    </div>
                    {joining && join.ssid === ap.ssid && (
                      <p data-testid="join-status" className="text-neon-400">{(join.stage && STAGE_TEXT[join.stage]) || 'Starting…'}</p>
                    )}
                    {join.status === 'failed' && join.ssid === ap.ssid && (
                      <p data-testid="join-error" className="text-risk-high leading-relaxed">{join.error}</p>
                    )}
                  </div>
                )}
                {joinNotice && (
                  <p data-testid="join-notice" className="text-[10px] font-mono text-risk-high leading-relaxed">
                    {joinNotice.bssid_matches === false
                      ? <>Windows joined {visibleText(joinNotice.ssid)} through {joinNotice.bssid_joined}, not this radio ({ap.bssid}). A LAN audit covers the network; it says nothing about this access point in particular.</>
                      : <>Joined {visibleText(joinNotice.ssid)}, but no IPv4 address has been assigned yet. There is nothing to sweep until DHCP answers.</>}
                  </p>
                )}
              </div>

            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
    <CriteriaPanel target={criteria} onClose={() => setCriteria(null)} />
    </>
  );
}
