/**
 * The Settings page's long-running work: the CVE update, the engine log, the
 * hardware test, the antenna benchmark and the purge.
 *
 *     npm run test:components
 *
 * Written against the single 2,000-line page before it was split into cards,
 * so the split had something to answer to. The cards already tested on their
 * own (readiness, adapter, basemap, report, local data) are in
 * settingsCards.test.tsx and localData.test.tsx.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

vi.mock('../../src/lib/basemap', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/lib/basemap')>()),
  registerBasemapProtocol: () => ({}),
  basemapCoverage: async () => ({ minZoom: 0, maxZoom: 14, bounds: [100.33, 13.49, 102.2, 15.0] }),
}));

import { SettingsPage } from '../../src/pages/SettingsPage';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore } from '../../src/stores/engineStore';
import { useUIStore } from '../../src/stores/uiStore';
import { useReportStore } from '../../src/stores/reportStore';
import { useIntrusionStore } from '../../src/stores/intrusionStore';
import { useAuditResultsStore } from '../../src/stores/auditResultsStore';
import { useMissionStore } from '../../src/stores/missionStore';
import { whenSql, resetSqlStub, sqlCalls } from './stubs/plugin-sql';
import { invoked, whenInvoke } from './stubs/api-core';

function emit(event: string, data: Record<string, unknown> = {}) {
  const listeners = (engineIPC as unknown as {
    listeners: Map<string, ((m: unknown) => void)[]>;
  }).listeners;
  for (const h of [...(listeners.get(event) ?? [])]) h({ event, data, ts: 'test' });
}

let sent: { cmd: string; args: any }[];

function renderPage() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'INSERT INTO antenna_benchmarks', result: { rowsAffected: 1, lastInsertId: 41 } });
  whenSql({ match: 'COUNT(*)', rows: [{ n: 3 }] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: 'DELETE', result: { rowsAffected: 1 } });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenSql({ match: 'VACUUM', result: { rowsAffected: 0 } });
  whenSql({ match: '', result: { rowsAffected: 0 } });
  whenInvoke('basemap_status', () => ({ installed: true, path: 'C:\\x\\basemap.pmtiles', size_bytes: 47_000_000 }));
  whenInvoke('db_transaction', () => [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]);
  whenInvoke('clear_web_cache', () => undefined);
  (engineIPC as unknown as { send: unknown }).send = async (cmd: string, args?: unknown) => {
    sent.push({ cmd, args });
  };
  return render(<SettingsPage />);
}

beforeEach(() => {
  resetSqlStub();
  sent = [];
  useEngineStore.setState({
    connected: true, cveInfo: null,
    wifiInterfaces: ['Wi-Fi'], comPorts: [],
    config: { ...useEngineStore.getState().config, interfaceName: 'Wi-Fi', comPort: 'COM3', baudRate: 9600 },
  } as any);
});

describe('the CVE update', () => {
  test('says where it is, and on success how much it loaded', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Update now/i }));
    expect(sent.map(s => s.cmd)).toContain('update_cve_db');
    expect(screen.getByRole('button', { name: /Updating…/i })).toBeTruthy();

    act(() => emit('cve_update_started'));
    expect(await screen.findByText('Contacting NVD…')).toBeTruthy();
    act(() => emit('cve_update_progress', { product: 'mysql', current: 2, total: 21 }));
    expect(await screen.findByText('Fetching mysql (2/21)…')).toBeTruthy();
    act(() => emit('cve_update_complete', {
      origin: 'snapshot+seed', source: 'NVD', generated_at: '2026-12-03T03:27:33+00:00', age_days: 0,
      stale: false, entry_count: 34647, product_count: 21, coverage_note: 'Limited to the 21 products.',
    }));
    expect(await screen.findByText(/Updated: 34647 entries across 21 products/)).toBeTruthy();
    expect(useEngineStore.getState().cveInfo?.entry_count).toBe(34647);
  });

  test('a failed update names the data still in force', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Update now/i }));
    act(() => emit('cve_update_error', { message: 'NVD returned 503', retained: { generated_at: '2026-11-29T08:00:00+00:00' } }));
    expect(await screen.findByText('Update failed: NVD returned 503. Still using data generated 29 Nov 2026.')).toBeTruthy();
    expect(screen.getByRole('button', { name: /Update now/i })).toBeTruthy();
  });

  // Finding 6 of the review of v2.1.3: "…keeping the existing snapshot.. Still using data…".
  test('a reason that ends with a full stop of its own is not given a second', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Update now/i }));
    // engine/cve_feed.py's own words when NVD sends nothing it can use.
    act(() => emit('cve_update_error', {
      message: 'NVD returned no version-pinned entries; keeping the existing snapshot.',
      retained: { generated_at: '2026-11-29T08:00:00+00:00' },
    }));
    expect(await screen.findByText('Update failed: NVD returned no version-pinned entries; keeping the existing snapshot. Still using data generated 29 Nov 2026.')).toBeTruthy();
    // Nor when there is no data left to name, and whoever wrote the stop.
    act(() => emit('cve_update_error', { message: "NVD request failed for 'nginx:nginx': timed out." }));
    expect(await screen.findByText("Update failed: NVD request failed for 'nginx:nginx': timed out.")).toBeTruthy();
  });
});

describe('the CVE update and a lost engine', () => {
  test('a disconnect mid-update gives the button back and says the update was interrupted', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Update now/i }));
    act(() => emit('cve_update_started'));
    expect(await screen.findByRole('button', { name: /Updating…/i })).toBeTruthy();
    act(() => emit('disconnected'));
    expect(await screen.findByText(/Update interrupted: the engine disconnected/)).toBeTruthy();
    expect(screen.queryByText('Contacting NVD…')).toBeNull();
    expect(screen.getByRole('button', { name: /Update now/i })).toBeTruthy();
  });
});

describe('the engine log', () => {
  test('is fetched on request and an error line reads as one', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Load log/i }));
    expect(sent).toContainEqual({ cmd: 'get_engine_log', args: { lines: 300 } });
    act(() => emit('engine_log', { path: 'C:\\logs\\engine.log', lines: ['INFO started', 'ERROR adapter vanished'] }));
    expect(await screen.findByText('C:\\logs\\engine.log')).toBeTruthy();
    expect(screen.getByText('ERROR adapter vanished').className).toMatch(/risk-critical/);
  });
});

describe('the hardware test', () => {
  test('sends the configured ports, streams its log, and an engine that dies says so', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /TEST HARDWARE/i }));
    expect(sent).toContainEqual({ cmd: 'test_hardware', args: { com_port: 'COM3', baud_rate: 9600, interface_name: 'Wi-Fi' } });

    act(() => emit('diagnostic_log', { message: 'GPS: no NMEA on COM3' }));
    expect(await screen.findByText(/GPS: no NMEA on COM3/)).toBeTruthy();

    act(() => emit('disconnected'));
    expect(await screen.findByText(/ENGINE UPLINK LOST/)).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'DISMISS' }));
    expect(screen.queryByText(/ENGINE UPLINK LOST/)).toBeNull();
  });

  test('a disconnect with nothing running is not reported as an abandoned run', async () => {
    renderPage();
    act(() => emit('disconnected'));
    await new Promise(r => setTimeout(r, 20));
    expect(screen.queryByText(/ENGINE UPLINK LOST/)).toBeNull();
  });
});

describe('the antenna benchmark', () => {
  test('a result is stored, with unknown channels counted apart from 6 GHz', async () => {
    renderPage();
    await userEvent.type(await screen.findByPlaceholderText(/Label \(e\.g\./), 'Stock antenna');
    await userEvent.click(screen.getByRole('button', { name: /RUN BENCHMARK/i }));
    expect(sent.find(s => s.cmd === 'run_benchmark')?.args).toEqual({ interface_name: 'Wi-Fi' });

    act(() => emit('benchmark_progress', { aps_found: 7 }));
    expect(await screen.findByText(/7 APs found/)).toBeTruthy();

    act(() => emit('benchmark_result', {
      interface: 'Wi-Fi', total_aps: 4, duration_ms: 12000,
      rssi_values: [-45, -58, -67, -80], channels: [1, 36, null, 0],
    }));
    expect(await screen.findByText('Stock antenna')).toBeTruthy();

    const insert = sqlCalls.find(c => c.sql.includes('INSERT INTO antenna_benchmarks'))!;
    expect(insert).toBeTruthy();
    // label, interface, total, 2g, 5g, 6g ...
    expect(insert.args.slice(0, 6)).toEqual(['Stock antenna', 'Wi-Fi', 4, 1, 1, 0]);
  });

  test('the history dates a run by the stored UTC instant, in local time', async () => {
    // 20:00 UTC on the 8th is 03:00 on the 9th in Bangkok. Read as local,
    // SQLite's zone-less stamp printed the 8th.
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Bangkok';
    try {
      whenSql({ match: 'FROM antenna_benchmarks', rows: [{
        id: 7, label: 'Yagi', interface_name: 'Wi-Fi 2', total_aps: 9, aps_2g: 5, aps_5g: 4, aps_6g: 0,
        min_rssi: -82, max_rssi: -40, avg_rssi: -61, band_excellent: 1, band_good: 3, band_fair: 3, band_weak: 2,
        scan_duration_ms: 12000, notes: null, created_at: '2026-12-08 20:00:00',
      }] });
      renderPage();
      await userEvent.click(await screen.findByRole('button', { name: /VIEW HISTORY \(1\)/i }));
      expect(await screen.findByText('09 Dec 26')).toBeTruthy();
    } finally {
      process.env.TZ = tz;
    }
  });

  test('a failure clears the run and says why', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /RUN BENCHMARK/i }));
    act(() => emit('benchmark_error', { message: 'adapter busy' }));
    expect(await screen.findByText('BENCHMARK FAILED — adapter busy')).toBeTruthy();
    expect(screen.getByRole('button', { name: /RUN BENCHMARK/i })).toBeTruthy();
  });
});

describe('the purge', () => {
  test('deletes only after the phrase is typed, then clears the engine too', async () => {
    // Copies held in memory that outlived the purge: the archive list was read
    // once at start-up and still exported deleted archives afterwards.
    useReportStore.setState({ reports: [{ id: 'WIFI-1', targetName: 'old', type: 'WIFI_WARDRIVE', timestamp: 0 } as any] });
    useIntrusionStore.setState({ hosts: { '10.0.0.5': { ip: '10.0.0.5', open_ports: [] } as any } });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const input = await screen.findByPlaceholderText('PURGE');
    // Enabled once the footprint has been read and the phrase typed, in any case.
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);

    await userEvent.type(input, 'purge');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);
    expect(await screen.findByText(/PURGE COMPLETE/)).toBeTruthy();
    expect(sent.map(s => s.cmd)).toContain('purge_data');
    expect(useReportStore.getState().reports).toEqual([]);
    expect(useIntrusionStore.getState().hosts).toEqual({});
  });

  /*
    A failed VACUUM was a row with rowsAffected -1. The done view listed only
    rows above zero and summed every row, so it read "PURGE COMPLETE — 47
    ROW(S) DELETED" for 48 deleted rows and never said they were still
    readable in the file.
  */
  test('a rewrite that fails is said, and is not counted as a row', async () => {
    whenSql({ match: 'VACUUM', throws: 'database is locked' });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);

    // 16 tables at 3 rows each.
    expect(await screen.findByText(/48 ROW\(S\) DELETED/)).toBeTruthy();
    expect(screen.queryByText(/PURGE COMPLETE/)).toBeNull();
    expect(screen.getByText(/deleted rows may still be readable in the file: Error: database is locked/)).toBeTruthy();
    const said = screen.getByText(/still be read from\s+ewac\.db/).textContent!;
    // It said to purge once more, which EXECUTE PURGE refuses with nothing left to delete.
    expect(said).not.toMatch(/purge once more/);
    expect(said).toMatch(/open it again: it finishes the rewrite as it opens/);
    // Asked for with the deletes, and not taken back.
    const steps = (invoked.find(c => c.cmd === 'db_transaction')!.args as any).steps;
    expect(steps.at(-1).sql).toMatch(/INSERT INTO maintenance_flags .*'reclaim_pending', 'pending'/s);
    expect(sqlCalls.some(c => c.sql.includes("SET value = 'done'"))).toBe(false);
  });

  test('a rewrite still waiting is said at the next review, with every table empty', async () => {
    whenSql({ match: 'COUNT(*)', rows: [{ n: 0 }] });
    whenSql({ match: 'SELECT value FROM maintenance_flags', rows: [{ value: 'pending' }] });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    expect((await screen.findByTestId('rewrite-waiting')).textContent).toMatch(/The app does it the next time it opens/);
    expect(screen.getByText(/already empty/)).toBeTruthy();
  });

  // Item 13 of the review of v2.1.3: a reason with a full stop of its own was given a second.
  test('a purge that fails ends its reason with one full stop, and goes no further', async () => {
    renderPage();
    // Any reason that ends with a full stop of its own.
    whenInvoke('db_transaction', () => { throw 'The database is in use by another program.'; });
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);
    expect(await screen.findByText('Purge failed: The database is in use by another program. '
      + 'Nothing is guaranteed to have been deleted — re-check the footprint.')).toBeTruthy();
    expect(sent.map(s => s.cmd)).not.toContain('purge_data');
  });

  test('the browser-side copies of the LAN audit go too, not only memory', async () => {
    useIntrusionStore.setState({
      activeSsid: 'CORP-WIFI', targetSubnet: '10.0.0.0/24',
      hosts: { '10.0.0.5': { ip: '10.0.0.5', open_ports: [] } as any },
    });
    useAuditResultsStore.getState().save({ tlsByTarget: { '10.0.0.5:443': { target: '10.0.0.5' } } });
    expect(sessionStorage.getItem('lockon-lan-audit')).toContain('CORP-WIFI');
    expect(sessionStorage.getItem('lockon-audit-results')).toContain('10.0.0.5');

    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);
    expect(await screen.findByText(/ROW\(S\) DELETED/)).toBeTruthy();

    for (const key of ['lockon-lan-audit', 'lockon-audit-results']) {
      const stored = sessionStorage.getItem(key) ?? '';
      expect(stored, key).not.toContain('10.0.0.5');
      expect(stored, key).not.toContain('CORP-WIFI');
    }
    // A preference is not collected data, and stays.
    expect(useEngineStore.getState().config.interfaceName).toBe('Wi-Fi');
  });

  test('is refused while a survey is open, and says why', async () => {
    /*
      A purge mid-survey deleted the mission the engine was recording into:
      every later sighting was skipped and START SCAN showed over a running scan.
    */
    useMissionStore.getState().startMission({ id: 'M-LIVE', name: 'LIVE' } as any);
    try {
      renderPage();
      const review = await screen.findByRole('button', { name: /REVIEW & PURGE/i }) as HTMLButtonElement;
      expect(review.disabled).toBe(true);
      expect(screen.getByTestId('purge-busy').textContent).toMatch(/Wi-Fi survey first/);
      // Ended: the button comes back without leaving the page.
      act(() => useMissionStore.getState().stopMission());
      await waitFor(() => expect(review.disabled).toBe(false));
      expect(screen.queryByTestId('purge-busy')).toBeNull();
    } finally {
      useMissionStore.getState().reset();
    }
  });

  /*
    BACK UP NOW, and the copy made before an update, leave full copies of the
    database in Downloads. PURGE said it deleted "every row of collected
    intelligence" and never mentioned them.
  */
  test('says before and after that the copies in Downloads are not deleted', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const kept = /Copies of the database in your Downloads folder \(LOCKON-EWAC-backup-\*\.db\) are not deleted by this: delete those yourself\./;
    expect(await screen.findByText(kept)).toBeTruthy();

    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);
    expect(await screen.findByText(/PURGE COMPLETE/)).toBeTruthy();
    expect(screen.getByText(/\(LOCKON-EWAC-backup-\*\.db\) were not\s+deleted: delete those yourself before passing this machine on\./))
      .toBeTruthy();
  });

  test('cancel returns without deleting anything', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    await userEvent.click(await screen.findByRole('button', { name: /CANCEL/i }));
    expect(screen.queryByPlaceholderText('PURGE')).toBeNull();
    expect(sent.map(s => s.cmd)).not.toContain('purge_data');
    expect(invoked.map(c => c.cmd)).not.toContain('clear_web_cache');
  });

  /*
    Review of v2.1.0, item 17. WebView2 caches every map tile the page fetches,
    so after a purge its cache still showed the streets around each site
    surveyed online. The host empties that cache and nothing else of the
    profile: local storage, where the settings are, is kept.
  */
  test('empties the map tile cache too, after the database, and says so', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);

    expect(await screen.findByText(/PURGE COMPLETE/)).toBeTruthy();
    const order = invoked.map(c => c.cmd);
    expect(order).toContain('db_transaction');
    expect(order.lastIndexOf('clear_web_cache')).toBeGreaterThan(order.lastIndexOf('db_transaction'));
    expect(order.filter(c => c === 'clear_web_cache')).toHaveLength(1);
    expect(screen.getByTestId('purge-cache').textContent).toMatch(/map tile cache was emptied/);
    expect(useEngineStore.getState().config.interfaceName).toBe('Wi-Fi');
  });

  test('a cache that could not be emptied is said, with the folder to delete', async () => {
    renderPage();
    whenInvoke('clear_web_cache', () => { throw new Error('WebView2 did not finish within 30 seconds'); });
    await userEvent.click(await screen.findByRole('button', { name: /REVIEW & PURGE/i }));
    const go = await screen.findByRole('button', { name: 'EXECUTE PURGE' }) as HTMLButtonElement;
    await userEvent.type(await screen.findByPlaceholderText('PURGE'), 'PURGE');
    await waitFor(() => expect(go.disabled).toBe(false));
    await userEvent.click(go);

    // The rows are still deleted: the cache does not undo the purge.
    expect(await screen.findByText(/PURGE COMPLETE/)).toBeTruthy();
    const said = screen.getByTestId('purge-cache').textContent ?? '';
    expect(said).toMatch(/could not be emptied \(.*did not finish within 30 seconds\)/);
    expect(said).toContain('%LOCALAPPDATA%\\com.lockon.ewac\\EBWebView\\Default\\Cache');
  });
});

describe('the simulation override', () => {
  /*
    The switch could be flipped mid-mission, and resume used it, so one
    mission id could hold a field survey and a simulation. A mission keeps the
    mode it was recorded in; the switch waits until it is ended.
  */
  test('is a switch with a name and a state, and flips the setting', async () => {
    useMissionStore.setState({ activeMission: null } as any);
    useEngineStore.setState({ config: { ...useEngineStore.getState().config, emulateHardware: false } } as any);
    renderPage();
    const sw = await screen.findByRole('switch', { name: /Simulation override/i });
    expect(sw.getAttribute('aria-checked')).toBe('false');
    await userEvent.click(sw);
    expect(useEngineStore.getState().config.emulateHardware).toBe(true);
    expect(sw.getAttribute('aria-checked')).toBe('true');
  });

  test('is locked while a mission is active or paused, and says why', async () => {
    useMissionStore.setState({ activeMission: { id: 'M1', name: 'RUN', status: 'ACTIVE', is_simulated: 0 } } as any);
    useEngineStore.setState({ config: { ...useEngineStore.getState().config, emulateHardware: false } } as any);
    renderPage();
    const sw = await screen.findByRole('switch', { name: /Simulation override/i }) as HTMLButtonElement;
    expect(sw.disabled).toBe(true);
    expect(screen.getByText(/Locked while a mission is running or paused/)).toBeTruthy();
    await userEvent.click(sw);
    expect(useEngineStore.getState().config.emulateHardware).toBe(false);
    useMissionStore.setState({ activeMission: null } as any);
  });
});

describe('preferences', () => {
  test('choosing a vehicle stores it and draws it from public/map/vehicles', async () => {
    renderPage();
    await userEvent.click(await screen.findByText('HATCHBACK'));
    expect(useUIStore.getState().egoVehicle).toBe('car3.svg');
    expect(screen.getAllByRole('img').some(i => i.getAttribute('src') === '/map/vehicles/car3.svg')).toBe(true);
  });

  test('a config change says it is saving, then that it saved', async () => {
    renderPage();
    const name = await screen.findByTestId('operator-name');
    await userEvent.type(name, 'A');
    expect(await screen.findByText(/SAVING\.\.\./)).toBeTruthy();
    expect(await screen.findByText(/CONFIG SAVED/, undefined, { timeout: 2000 })).toBeTruthy();
  });
});

vi.setConfig({ testTimeout: 15000 });
