/**
 * The bar that says where the rig is and what it is doing.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * It holds the coordinate readout, which Phase 22 found printing
 * `${latitude.toFixed(4)}°N ${longitude.toFixed(4)}°E` with the hemisphere
 * letters written in — so a fix south of the equator or west of Greenwich read as
 * **"-13.7563°N"**, a minus sign and a letter saying opposite things, in the
 * figure an operator checks most often. The offline-basemap card had been fixed
 * for exactly that and the fix did not travel, because each surface had its own
 * formatter.
 *
 * `degreesWithHemisphere` is covered by `tests/numbers.test.mjs`. What was not
 * covered is that this bar uses it, and the distinction matters: the defect was
 * never in the formatting, it was in a surface not calling one.
 *
 * The scan controls are here too. They send commands to the sidecar, and the
 * thing worth pinning is which command — stopping a scan and starting one are not
 * recoverable from each other by an operator watching a progress bar.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

import { TopBar } from '../../src/components/layout/TopBar';
import { useEngineStore } from '../../src/stores/engineStore';
import { useMissionStore } from '../../src/stores/missionStore';
import { engineIPC } from '../../src/lib/ipc';
import { sqlCalls, resetSqlStub, whenSql } from './stubs/plugin-sql';
import { useReportStore } from '../../src/stores/reportStore';

/** Commands sent to the sidecar during one test. */
let sent: { cmd: string; data?: unknown }[] = [];

/**
 * Render the bar.
 *
 * `mission` matters: the scan controls live inside
 * `{activeMission ? ...}`, so without one the bar offers only "Start Scan" and
 * the archive. That is the component's own rule -- those controls belong to a
 * mission -- and encoding it here keeps the tests from asserting against a state
 * the application never shows.
 */
function mount(engine: Record<string, unknown> = {}, mission: unknown = null) {
  useEngineStore.setState({
    connected: true, scanning: false, gpsLocked: false,
    latitude: null, longitude: null,
    ...engine,
  } as any);
  useMissionStore.setState({ activeMission: mission, elapsedSeconds: 0, totalAPs: 0 } as any);
  return render(<MemoryRouter><TopBar /></MemoryRouter>);
}

const MISSION = { id: 1, name: 'TEST MISSION' };

const setConnected = (v: boolean) => { (engineIPC as unknown as { _connected: boolean })._connected = v; };

beforeEach(() => {
  sent = [];
  setConnected(true);
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string, data?: unknown) => {
    sent.push({ cmd, data });
  };
  useMissionStore.setState({ activeMission: null, elapsedSeconds: 0, totalAPs: 0 } as any);
});

describe('the coordinate readout', () => {
  test('a southern, western fix is not printed with N and E', () => {
    /*
      The defect exactly: `-13.7563°N` is a minus sign and a hemisphere letter
      contradicting each other. Sydney and New York are the two cases that catch
      each axis.
    */
    mount({ gpsLocked: true, latitude: -33.8688, longitude: 151.2093 });
    expect(screen.getByText(/33\.8688°S/)).toBeTruthy();
    expect(screen.queryByText(/-33/)).toBeNull();
  });

  test('a western longitude is W, not a negative E', () => {
    mount({ gpsLocked: true, latitude: 40.7128, longitude: -74.006 });
    expect(screen.getByText(/74\.0060°W/)).toBeTruthy();
    expect(screen.queryByText(/-74/)).toBeNull();
  });

  test('the readout is absent until there is a fix', () => {
    // Not a zero, not a placeholder: "we do not know yet" shown as nothing.
    mount({ gpsLocked: true, latitude: null, longitude: null });
    expect(screen.queryByText(/°[NSEW]/)).toBeNull();
  });

  test('exactly 0, 0 is an absent fix and the equator is not', () => {
    /*
      `coordinatePair` decides, through `formatFix`, so this bar and the map agree
      about which pairs are positions.
    */
    const { unmount } = mount({ gpsLocked: true, latitude: 0, longitude: 0 });
    expect(screen.queryByText(/°[NSEW]/)).toBeNull();
    unmount();

    mount({ gpsLocked: true, latitude: 0, longitude: 100.5018 });
    expect(screen.getByText(/0\.0000°N/)).toBeTruthy();
  });
});

describe('the engine state', () => {
  test('each of the three states is named', () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ connected: true, scanning: true }, 'SCANNING'],
      [{ connected: true, scanning: false }, 'READY'],
      [{ connected: false }, 'OFFLINE'],
    ];
    for (const [state, label] of cases) {
      const { unmount } = mount(state);
      expect(screen.getByText(label), label).toBeTruthy();
      unmount();
    }
  });
});

describe('the scan controls', () => {
  test('pausing a running scan sends stop_scan, and not a fresh start', () => {
    /*
      The two are not recoverable from each other by an operator watching the
      screen: a pause that silently started a new scan would overwrite the mission
      they were about to archive.
    */
    mount({ scanning: true }, MISSION);
    fireEvent.click(screen.getByRole('button', { name: /Pause/i }));

    expect(sent.map(s => s.cmd)).toContain('stop_scan');
    expect(sent.map(s => s.cmd)).not.toContain('start_scan');
  });

  test('resuming sends start_scan, and not a stop', () => {
    mount({ scanning: false }, MISSION);
    fireEvent.click(screen.getByRole('button', { name: /Resume/i }));

    expect(sent.map(s => s.cmd)).toContain('start_scan');
    expect(sent.map(s => s.cmd)).not.toContain('stop_scan');
  });

  test('a pause and a resume are written down against the mission', async () => {
    // So the report can say "paused by the operator" for a stretch with no
    // data, instead of counting it as surveyed (migration 024).
    const events = () => sqlCalls.filter(c => /INSERT\s+INTO\s+mission_events/i.test(c.sql));
    const { unmount } = mount({ scanning: true }, MISSION);
    fireEvent.click(screen.getByRole('button', { name: /Pause/i }));
    await vi.waitFor(() => expect(events()).toHaveLength(1));
    // The fourth binding is the time; null is "now". A sleep passes its own.
    expect(events()[0].args).toEqual([MISSION.id, 'PAUSED', 'Paused by the operator.', null]);
    unmount();
    mount({ scanning: false }, MISSION);
    fireEvent.click(screen.getByRole('button', { name: /Resume/i }));
    await vi.waitFor(() => expect(events()).toHaveLength(2));
    expect(events()[1].args).toEqual([MISSION.id, 'RESUMED', 'Resumed by the operator.', null]);
  });

  test('RESUME with the engine offline, or refusing the command, stays PAUSED and says so', async () => {
    /*
      It showed SCANNING and wrote RESUMED before knowing whether the engine had
      taken the command, so the report called the next stretch recorded.
    */
    resetSqlStub();
    for (const match of ['journal_mode', 'SELECT', 'INSERT', 'UPDATE', 'PRAGMA']) whenSql({ match, rows: [] });
    const events = () => sqlCalls.filter(c => /INSERT\s+INTO\s+mission_events/i.test(c.sql));
    const toasts: string[] = [];
    const onToast = (e: Event) => toasts.push((e as CustomEvent).detail.message);
    window.addEventListener('lockon:toast', onToast);
    try {
      setConnected(false);
      mount({ connected: false, scanning: false }, MISSION);
      const pauses = useMissionStore.getState().pathPauses.length;
      fireEvent.click(screen.getByRole('button', { name: /Resume/i }));
      expect(sent).toEqual([]);
      expect(toasts.at(-1)).toMatch(/the survey stays PAUSED\. Wait for READY, then press RESUME/);

      setConnected(true);
      (engineIPC as unknown as { send: unknown }).send = async () => { throw new Error('pipe closed'); };
      fireEvent.click(screen.getByRole('button', { name: /Resume/i }));
      await vi.waitFor(() => expect(toasts.at(-1)).toMatch(/Could not resume, so the survey stays PAUSED: .*pipe closed/));
      expect(useEngineStore.getState().scanning).toBe(false);
      expect(events()).toHaveLength(0);
      expect(useMissionStore.getState().pathPauses.length).toBe(pauses);
    } finally {
      window.removeEventListener('lockon:toast', onToast);
    }
  });

  test('there is no WPS scan button: WPS is read from every beacon', () => {
    // The monitor-mode sniff it started came back inconclusive on nearly every
    // adapter. The engine now reads the WPS element from the beacon data the
    // WLAN API returns with each scan, so there is nothing to press.
    mount({ scanning: false }, MISSION);
    expect(screen.queryByRole('button', { name: /WPS/i })).toBeNull();
  });

  test('the controls belong to a mission, and are absent without one', () => {
    // Not an oversight: there is nothing to pause until a mission is running.
    mount({ scanning: false }, null);
    expect(screen.queryByRole('button', { name: /Pause/i })).toBeNull();
  });
});

describe('starting a scan', () => {
  const missionInserts = () => sqlCalls.filter(c => /INSERT\s+INTO\s+missions/i.test(c.sql));

  test('with the engine down, no mission row is written and the operator is told why', () => {
    /*
      The send throws when the engine is down, but `createMission` ran first, so
      every failed start left a mission ACTIVE for ever. Found by driving the
      built app after its engine had been stopped underneath it.
    */
    resetSqlStub();
    setConnected(false);
    const toasts: string[] = [];
    const onToast = (e: Event) => toasts.push((e as CustomEvent).detail.message);
    window.addEventListener('lockon:toast', onToast);
    try {
      mount({ connected: false }, null);
      fireEvent.click(screen.getByRole('button', { name: /Start Scan/i }));
      expect(missionInserts()).toHaveLength(0);
      expect(sent.map(s => s.cmd)).not.toContain('start_scan');
      expect(toasts.join(' ')).toMatch(/engine is not connected/i);
    } finally {
      window.removeEventListener('lockon:toast', onToast);
      setConnected(false);
    }
  });

  test('with the engine up, the mission is created and the scan is sent', async () => {
    resetSqlStub();
    for (const match of ['journal_mode', 'SELECT', 'INSERT', 'UPDATE', 'PRAGMA']) whenSql({ match, rows: [] });
    setConnected(true);
    try {
      mount({ connected: true }, null);
      fireEvent.click(screen.getByRole('button', { name: /Start Scan/i }));
      await vi.waitFor(() => expect(sent.map(s => s.cmd)).toContain('start_scan'));
      expect(missionInserts().length).toBeGreaterThan(0);
    } finally {
      setConnected(false);
    }
  });
});

describe('the simulation badge', () => {
  /*
    The report marks a simulated survey on every page. The live screen did not,
    so while one ran it looked exactly like a measured survey.
  */
  test('a simulated mission is labelled as one while it runs', () => {
    useEngineStore.setState(s => ({ config: { ...s.config, emulateHardware: true } }) as any);
    mount({ scanning: true }, { ...MISSION, is_simulated: 1 });
    expect(screen.getByTestId('simulation-badge').textContent).toBe('SIMULATED SURVEY');
  });

  test('with the override on and no mission, the next scan is announced as simulated', () => {
    useEngineStore.setState(s => ({ config: { ...s.config, emulateHardware: true } }) as any);
    mount({ scanning: false }, null);
    expect(screen.getByTestId('simulation-badge').textContent).toBe('SIMULATION ON');
  });

  test('a measured survey carries no badge', () => {
    useEngineStore.setState(s => ({ config: { ...s.config, emulateHardware: false } }) as any);
    mount({ scanning: true }, { ...MISSION, is_simulated: 0 });
    expect(screen.queryByTestId('simulation-badge')).toBeNull();
  });
});

describe('the security detail badge', () => {
  /*
    On a Windows not set to English, netsh's labels differ and it yields
    nothing. The scan still lists access points, so without this nothing showed
    that WPA3 was being reported as WPA2.
  */
  test('shown when neither source could describe the access points', () => {
    useEngineStore.setState({ securityDetail: 'none' });
    mount({ scanning: true }, { ...MISSION, is_simulated: 0 });
    expect(screen.getByTestId('security-detail-badge').textContent).toBe('SECURITY DETAIL UNAVAILABLE');
  });

  test('absent when either source answered, or before a scan', () => {
    for (const v of ['wlanapi', 'netsh', null] as const) {
      useEngineStore.setState({ securityDetail: v });
      const { unmount } = mount({ scanning: true }, { ...MISSION, is_simulated: 0 });
      expect(screen.queryByTestId('security-detail-badge')).toBeNull();
      unmount();
    }
    useEngineStore.setState({ securityDetail: null });
  });
});

describe('the reading age badge', () => {
  /*
    With netsh answering instead of the WLAN API, security detail is present
    but the time each reading was heard is not, so a reading the adapter has
    not re-heard is counted again at the car's new position.
  */
  test('shown when netsh answered instead of the WLAN API', () => {
    useEngineStore.setState({ securityDetail: 'netsh' });
    mount({ scanning: true }, { ...MISSION, is_simulated: 0 });
    expect(screen.getByTestId('reading-age-badge').textContent).toBe('POSITIONS LESS PRECISE');
    useEngineStore.setState({ securityDetail: null });
  });

  test('absent with the WLAN API, in a simulated survey, and before a scan', () => {
    for (const [v, sim] of [['wlanapi', 0], [null, 0], ['netsh', 1]] as const) {
      useEngineStore.setState({ securityDetail: v });
      const { unmount } = mount({ scanning: true }, { ...MISSION, is_simulated: sim });
      expect(screen.queryByTestId('reading-age-badge')).toBeNull();
      unmount();
    }
    useEngineStore.setState({ securityDetail: null });
  });

  test('with neither source, the security badge says positions suffer too', () => {
    useEngineStore.setState({ securityDetail: 'none' });
    mount({ scanning: true }, { ...MISSION, is_simulated: 0 });
    expect(screen.getByTestId('security-detail-badge').getAttribute('title')).toContain('less precise');
    expect(screen.queryByTestId('reading-age-badge')).toBeNull();
    useEngineStore.setState({ securityDetail: null });
  });
});

describe('the scan stall badge', () => {
  /*
    The adapter is there but has stopped scanning -- airplane mode, a radio that
    did not come back after resume. Nothing is heard, which on screen looks like
    an empty street; the badge says otherwise for as long as it lasts.
  */
  const STALL = {
    reason: 'scan_request_refused', error_code: '0x80342002', cycles: 6, seconds: 15,
    message: 'The Wi-Fi adapter has not been scanning for 15 s (6 cycles): the radio is off.',
  };

  test('shown while the engine says the radio is not scanning, with its reason', () => {
    mount({ scanning: true, scanStall: STALL }, { ...MISSION, is_simulated: 0 });
    const badge = screen.getByTestId('scan-stall-badge');
    expect(badge.textContent).toBe('WI-FI NOT SCANNING');
    expect(badge.getAttribute('title')).toContain('the radio is off');
    useEngineStore.setState({ scanStall: null } as any);
  });

  test('when the engine cannot tell, it does not say the radio is not scanning', () => {
    mount({ scanning: true, scanStall: { ...STALL, unsure: true, message: 'It is not known whether it is scanning.' } }, { ...MISSION, is_simulated: 0 });
    expect(screen.getByTestId('scan-stall-badge').textContent).toBe('NO WI-FI HEARD');
    useEngineStore.setState({ scanStall: null } as any);
  });

  test('absent once it is back, and cleared when the survey is stopped', () => {
    const { unmount } = mount({ scanning: true, scanStall: null }, { ...MISSION, is_simulated: 0 });
    expect(screen.queryByTestId('scan-stall-badge')).toBeNull();
    unmount();
    useEngineStore.setState({ scanStall: STALL } as any);
    useEngineStore.getState().setScanning(false);
    expect(useEngineStore.getState().scanStall).toBeNull();
  });
});

describe('the archive button', () => {
  /*
    The label returned to ARCHIVE 2.5 s after SAVED, and a second press wrote a
    second identical report. Two were found in a real database, two seconds
    apart; merged into one PDF they count every access point twice.
  */
  test('the same survey is not archived twice', async () => {
    const AP = { bssid: 'AA:BB:CC:00:00:01', ssid: 'x', encryption: 'WPA2' };
    useReportStore.setState({ reports: [{
      id: 'WIFI-1', type: 'WIFI_WARDRIVE', targetName: 'FIELD SCAN 12:20:18', timestamp: 1,
      summary: {}, rawData: { missionId: 'M1', accessPoints: [AP], pathCoords: [[100, 13]] },
    }] } as any);
    useMissionStore.setState({
      activeMission: null, lastMissionId: 'M1', viewingMissionId: null, totalAPs: 1,
      accessPoints: new Map([[AP.bssid, AP]]), pathCoords: [[100, 13]],
    } as any);
    const toasts: string[] = [];
    const onToast = (e: Event) => toasts.push((e as CustomEvent).detail.message);
    window.addEventListener('lockon:toast', onToast);
    try {
      render(<MemoryRouter><TopBar /></MemoryRouter>);
      fireEvent.click(screen.getByRole('button', { name: /^Save to Archive$/i }));
      await vi.waitFor(() => expect(toasts.some(t => t.includes('Already archived as "FIELD SCAN 12:20:18"'))).toBe(true));
      expect(useReportStore.getState().reports).toHaveLength(1);
    } finally {
      window.removeEventListener('lockon:toast', onToast);
      useReportStore.setState({ reports: [] });
    }
  });
});

/*
  Simulated or measured is a fact about how a mission was recorded, not about
  the Simulation Override switch at the moment someone presses a button.

  The archive was stamped simulated whenever the override happened to be on, so
  a replayed field survey archived with the switch on became SIMULATED in its
  PDF; and RESUME sent the switch's current value, so a paused field mission
  resumed with the switch on carried on as a simulation under the same id.
*/
describe('simulated or measured', () => {
  const AP = { bssid: 'AA:BB:CC:00:00:09', ssid: 'x', encryption: 'WPA2', simulated: false };
  let stored: any[];

  function archiveState(missionSimulated: boolean, overrideOn: boolean) {
    stored = [];
    useReportStore.setState({ reports: [], addReport: async (r: any) => { stored.push(r); } } as any);
    useEngineStore.setState({
      connected: true, scanning: false,
      config: { ...useEngineStore.getState().config, emulateHardware: overrideOn },
    } as any);
    useMissionStore.setState({
      activeMission: null, viewingMissionId: 'M-REPLAY', lastMissionId: 'M-REPLAY',
      lastMissionSimulated: missionSimulated, totalAPs: 1,
      accessPoints: new Map([[AP.bssid, AP]]), pathCoords: [],
    } as any);
  }

  test('a replayed field survey archived with the override on stays field data', async () => {
    archiveState(false, true);
    render(<MemoryRouter><TopBar /></MemoryRouter>);
    fireEvent.click(screen.getByRole('button', { name: /^Save to Archive$/i }));
    await vi.waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].simulated).toBe(false);
  });

  test('a mission recorded as simulated is archived as simulated with the override off', async () => {
    archiveState(true, false);
    render(<MemoryRouter><TopBar /></MemoryRouter>);
    fireEvent.click(screen.getByRole('button', { name: /^Save to Archive$/i }));
    await vi.waitFor(() => expect(stored).toHaveLength(1));
    expect(stored[0].simulated).toBe(true);
  });

  test('resume runs the mission the way it was recorded, and names it', () => {
    useEngineStore.setState({ config: { ...useEngineStore.getState().config, emulateHardware: false } } as any);
    mount({ scanning: false }, { id: 'M-SIM', name: 'REHEARSAL', is_simulated: 1 });
    fireEvent.click(screen.getByRole('button', { name: /Resume/i }));
    const start = sent.find(s => s.cmd === 'start_scan')!.data as any;
    expect(start.simulate).toBe(true);
    expect(start.mission_id).toBe('M-SIM');
  });

  test('a field mission resumed with the override on is still measured', () => {
    useEngineStore.setState({ config: { ...useEngineStore.getState().config, emulateHardware: true } } as any);
    mount({ scanning: false }, { id: 'M-FIELD', name: 'FIELD', is_simulated: 0 });
    fireEvent.click(screen.getByRole('button', { name: /Resume/i }));
    expect((sent.find(s => s.cmd === 'start_scan')!.data as any).simulate).toBe(false);
  });
});

