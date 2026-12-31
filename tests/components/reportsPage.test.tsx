/**
 * The archive page: the list, the header, the summary, the table and the
 * exports that are not the PDF.
 *
 *     npm run test:components
 *
 * Written against the single 1,775-line page before it was split into
 * components, so the split had something to answer to. The PDF's blob lifetime
 * and the import's provenance stamp have their own files
 * (pdfBlobLifecycle.test.tsx, importProvenance.test.tsx).
 *
 * `ReportMap` is replaced: it runs MapLibre, which needs WebGL. What is checked
 * is what the page hands it.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

vi.mock('../../src/components/reports/ReportMap', () => ({
  ReportMap: ({ report, focusBssid }: { report: { id: string }; focusBssid: string | null }) => (
    <div data-testid="report-map">{`map:${report.id}:${focusBssid ?? 'none'}`}</div>
  ),
}));

import { ReportsPage } from '../../src/pages/ReportsPage';
import { useReportStore } from '../../src/stores/reportStore';
import { whenSql, resetSqlStub, sqlCalls } from './stubs/plugin-sql';
import { whenInvoke, invoked } from './stubs/api-core';
import { objectUrls } from './setup';

const LAN = {
  id: 'LAN-1',
  type: 'INTRUSION' as const,
  targetName: 'Branch Office LAN',
  timestamp: '2026-09-20T09:00:00.000Z',
  summary: { totalNodes: 3, criticalNodes: 0, totalAps: 0, vulnerableAps: 0 },
  origin: 'LIVE',
  rawData: {
    hosts: [
      { ip: '10.0.0.5', hostname: 'nas', os: 'Linux', open_ports: [{ port: 22 }, { port: 80 }, { port: 443 }, { port: 445 }], status: 'up' },
      { ip: '10.0.0.9', hostname: 'printer', os: 'Network Printer', open_ports: [], status: 'up', snmp_communities: ['public'] },
      { ip: '10.0.0.2', hostname: null, os: null, open_ports: [], status: 'up' },
    ],
    credentials: [],
    serviceObservations: [],
    sweepScopes: [],
  },
};

const WIFI = {
  id: 'WIFI-1',
  type: 'WARDRIVING' as const,
  targetName: 'Port Kestrel drive',
  timestamp: '2026-09-21T09:00:00.000Z',
  summary: { totalNodes: 0, criticalNodes: 0, totalAps: 2, vulnerableAps: 1 },
  origin: 'IMPORTED',
  simulated: true,
  rawData: {
    accessPoints: [
      { bssid: 'aa:bb:cc:00:00:01', ssid: 'CafeOpen', encryption: 'OPEN', rssi: -50, latitude: 13.9, longitude: 100.62, location_error_m: 40, location_method: 'gpr', location_confidence: 0.7 },
      { bssid: 'aa:bb:cc:00:00:02', ssid: 'HomeNet', encryption: 'WPA2', rssi: -71 },
    ],
  },
};

function scriptSql() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'COUNT(*)', rows: [{ n: 4 }] });
  whenSql({ match: 'SELECT id FROM assessment_baselines', rows: [{ id: 7 }] });
  whenSql({ match: 'assessment_baselines', rows: [] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: '', rows: [], result: { rowsAffected: 1 } });
}

let clipboard: string[];

beforeEach(() => {
  resetSqlStub();
  scriptSql();
  clipboard = [];
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (t: string) => { clipboard.push(t); } },
  });
  useReportStore.setState({ reports: [LAN as never, WIFI as never], loadError: null });
});

async function openExportMenu() {
  await userEvent.click(await screen.findByRole('button', { name: /EXPORT/i }));
}

describe('the list', () => {
  test('selects the first archive, and a click selects another', async () => {
    render(<ReportsPage />);
    expect(await screen.findByText('SAVED ARCHIVES (2)')).toBeTruthy();
    expect(screen.getByText('SOURCE: LIVE HARDWARE')).toBeTruthy();

    await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
    expect(await screen.findByText('SOURCE: IMPORTED SIMULATOR ARCHIVE')).toBeTruthy();
    expect(screen.getByText('SIMULATED DATA')).toBeTruthy();
  });

  test('each row says what kind of archive it is, how big, and the worst of it', async () => {
    // The stored enum, the date and a UUID told two archives of one day apart only by opening them.
    render(<ReportsPage />);
    await screen.findByText('SAVED ARCHIVES (2)');
    const lan = document.querySelector('[data-report-row="LAN-1"]') as HTMLElement;
    const wifi = document.querySelector('[data-report-row="WIFI-1"]') as HTMLElement;
    expect(lan.textContent).toMatch(/LAN audit/);
    expect(lan.querySelector('[data-testid="archive-facts"]')!.textContent).toMatch(/^\d+ hosts?/);
    expect(wifi.textContent).toMatch(/Wi-Fi survey/);
    expect(wifi.querySelector('[data-testid="archive-facts"]')!.textContent).toBe('2 APs');
    expect(lan.textContent).not.toMatch(/ID: /);
  });

  test('multi-select names a mixed selection before the merge', async () => {
    render(<ReportsPage />);
    await userEvent.click(await screen.findByRole('button', { name: /MULTI/ }));
    expect(screen.queryByRole('button', { name: /IMPORT/ })).toBeNull();
    await userEvent.click(document.querySelector('[data-report-row="LAN-1"]')!);
    await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
    expect(await screen.findByText(/MIXED SELECTION: 1 of 2 operations are SIMULATED/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /MERGE TO PDF \(2\)/ })).toBeTruthy();
  });

  test('an archive that is not one is refused with a reason', async () => {
    const { container } = render(<ReportsPage />);
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    await userEvent.upload(input, new File(['{"id":"x"}'], 'x.json', { type: 'application/json' }));
    expect(await screen.findByText(/INVALID ARCHIVE/)).toBeTruthy();
  });
});

describe('the header', () => {
  test('rename on Enter, and Escape leaves the name alone', async () => {
    render(<ReportsPage />);
    await userEvent.click(await screen.findByTitle('Rename Report'));
    const input = screen.getByDisplayValue('Branch Office LAN');
    await userEvent.clear(input);
    await userEvent.type(input, 'HQ LAN{Enter}');
    await waitFor(() => expect(useReportStore.getState().reports.find(r => r.id === 'LAN-1')?.targetName).toBe('HQ LAN'));

    await userEvent.click(screen.getByTitle('Rename Report'));
    await userEvent.type(screen.getByDisplayValue('HQ LAN'), 'X{Escape}');
    expect(useReportStore.getState().reports.find(r => r.id === 'LAN-1')?.targetName).toBe('HQ LAN');
  });

  test('purge removes the archive and selects the next', async () => {
    render(<ReportsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'PURGE' }));
    await waitFor(() => expect(useReportStore.getState().reports.map(r => r.id)).toEqual(['WIFI-1']));
    expect(await screen.findByText('SOURCE: IMPORTED SIMULATOR ARCHIVE')).toBeTruthy();
  });

  test('a purge that fails says so and leaves the archive listed and open', async () => {
    resetSqlStub();
    whenSql({ match: 'DELETE FROM intel_reports', throws: 'database is locked' });
    scriptSql();
    render(<ReportsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'PURGE' }));
    expect(await screen.findByText(/The archive was not deleted: database is locked/)).toBeTruthy();
    expect(useReportStore.getState().reports.map(r => r.id)).toEqual(['LAN-1', 'WIFI-1']);
    expect(screen.getByText('SOURCE: LIVE HARDWARE')).toBeTruthy();
  });

  test('archives that cannot be read are not "no reports", and can be tried again', async () => {
    resetSqlStub();
    let locked = true;
    whenSql({ match: 'FROM intel_reports ORDER BY timestamp', rows: () => {
      if (locked) throw new Error('database is locked');
      return [{ id: 'LAN-1', type: 'INTRUSION', target_name: 'Branch Office LAN', timestamp: 1, origin: 'LOCAL', digest: null }];
    } });
    scriptSql();
    useReportStore.setState({ reports: [] });
    await useReportStore.getState().loadReports();
    render(<ReportsPage />);
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not read the saved archives: database is locked/);
    expect(screen.queryByText('No reports generated yet.')).toBeNull();
    locked = false;
    await userEvent.click(screen.getByRole('button', { name: 'TRY AGAIN' }));
    expect(await screen.findByText('SAVED ARCHIVES (1)')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  test('the table\'s map focus works from the keyboard', async () => {
    render(<ReportsPage />);
    await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
    const name = await screen.findByRole('button', { name: 'HomeNet (aa:bb:cc:00:00:02): show on the map' });
    name.focus();
    await userEvent.keyboard('{Enter}');
    expect((await screen.findByTestId('report-map')).textContent).toBe('map:WIFI-1:aa:bb:cc:00:00:02');
  });

  test('the spatial exports are disabled for a LAN sweep, with the reason', async () => {
    render(<ReportsPage />);
    await openExportMenu();
    const kmz = screen.getByRole('menuitem', { name: /KMZ/ }) as HTMLButtonElement;
    expect(kmz.disabled).toBe(true);
    expect(kmz.title).toBe('This archive is a LAN sweep and carries no coordinates.');
  });

  test('CSV is handed to the download handler and says so', async () => {
    render(<ReportsPage />);
    await openExportMenu();
    await userEvent.click(screen.getByRole('menuitem', { name: /^CSV/ }));
    expect(await screen.findByText(/CSV HANDED TO DOWNLOAD HANDLER: .*\.csv/)).toBeTruthy();
    expect(objectUrls.created.length).toBeGreaterThan(0);
  });

  test('the retest CSV waits for a baseline, then holds every row of the comparison', async () => {
    /*
      Review of v2.1.3, retest-report idea 2: the PDF prints at most 60 rows a
      retest group, and the rest appeared nowhere. The baseline names a host
      this sweep did not reach, so its finding is NOT RE-CHECKED, and every
      finding of the sweep is one the baseline does not hold.
    */
    resetSqlStub();
    whenSql({ match: 'FROM assessment_baselines ORDER BY', rows: [{ id: 7, label: 'BEFORE THE FIX', created_at: '2026-09-01 08:00:00', finding_count: 1 }] });
    whenSql({ match: 'FROM assessment_baselines WHERE id', rows: [{ label: 'BEFORE THE FIX', created_at: '2026-09-01 08:00:00', finding_count: 1, session_id: null, mission_id: null }] });
    whenSql({
      match: 'FROM baseline_findings',
      rows: [{
        fingerprint: 'HOST|10.0.0.77|default_creds|22', subject_type: 'HOST', subject_id: '10.0.0.77',
        category: 'default_creds', title: 'Default login accepted on 10.0.0.77', severity: 'HIGH', risk_score: 75,
      }],
    });
    scriptSql();
    const made = vi.spyOn(URL, 'createObjectURL');
    try {
      render(<ReportsPage />);
      await openExportMenu();
      const item = screen.getByRole('menuitem', { name: /RETEST CSV/ }) as HTMLButtonElement;
      expect(item.disabled).toBe(true);
      expect(item.title).toBe('Choose a baseline under COMPARE AGAINST first.');

      await userEvent.click(screen.getByRole('menuitem', { name: /BEFORE THE FIX/ }));
      await waitFor(() => expect((screen.getByRole('menuitem', { name: /RETEST CSV/ }) as HTMLButtonElement).disabled).toBe(false));
      await userEvent.click(screen.getByRole('menuitem', { name: /RETEST CSV/ }));
      expect(await screen.findByText(/RETEST CSV HANDED TO DOWNLOAD HANDLER: Branch_Office_LAN_LAN-1-retest\.csv, \d+ row\(s\)/)).toBeTruthy();

      // `Blob.text()` decodes as UTF-8 and so drops the byte-order mark: read the bytes.
      const lastBlob = () => made.mock.calls[made.mock.calls.length - 1][0] as Blob;
      const bytes = new Uint8Array(await lastBlob().arrayBuffer());
      expect([...bytes.slice(0, 3)]).toEqual([0xEF, 0xBB, 0xBF]);
      const text = new TextDecoder().decode(bytes);
      expect(text.startsWith('"RETEST","SEVERITY","SUBJECT","FINDING","RISK_SCORE",')).toBe(true);
      const rows = text.trim().split('\r\n').slice(1);
      expect(rows).toContain('"NOT RE-CHECKED","HIGH","10.0.0.77","Default login accepted on 10.0.0.77","75","HOST","default_creds","HOST|10.0.0.77|default_creds|22","BEFORE THE FIX","2026-09-01T08:00:00Z","","","","","Not recorded"');
      expect(rows.some(r => r.startsWith('"NEWLY FOUND",') && r.includes('"10.0.0.9"'))).toBe(true);
      // The archive's own CSV is untouched by the choice: one row per host.
      await openExportMenu();
      await userEvent.click(screen.getByRole('menuitem', { name: /^CSV/ }));
      await screen.findByText(/^CSV HANDED TO DOWNLOAD HANDLER/);
      const csv = await lastBlob().text();
      expect(csv).not.toMatch(/RETEST|NOT RE-CHECKED|10\.0\.0\.77/);
      expect(csv.trim().split('\r\n')).toHaveLength(1 + LAN.rawData.hosts.length);
    } finally {
      made.mockRestore();
    }
  });

  test('a baseline that holds only a count gives no retest CSV, and says why', async () => {
    // As the PDF says in its place: an earlier version kept the count and not the findings.
    resetSqlStub();
    whenSql({ match: 'FROM assessment_baselines ORDER BY', rows: [{ id: 3, label: 'OLD COUNT', created_at: '2026-08-01 08:00:00', finding_count: 4 }] });
    whenSql({ match: 'FROM assessment_baselines WHERE id', rows: [{ label: 'OLD COUNT', created_at: '2026-08-01 08:00:00', finding_count: 4, session_id: null, mission_id: null }] });
    whenSql({ match: 'FROM baseline_findings', rows: [] });
    scriptSql();
    render(<ReportsPage />);
    await openExportMenu();
    await userEvent.click(screen.getByRole('menuitem', { name: /OLD COUNT/ }));
    await waitFor(() => expect((screen.getByRole('menuitem', { name: /RETEST CSV/ }) as HTMLButtonElement).disabled).toBe(false));
    const before = objectUrls.created.length;
    await userEvent.click(screen.getByRole('menuitem', { name: /RETEST CSV/ }));
    expect(await screen.findByText(/RETEST CSV EXPORT FAILED: baseline "OLD COUNT" was recorded by an earlier version, which kept only a count of its findings; record a new baseline from the archive it should describe — no file was written\./)).toBeTruthy();
    expect(objectUrls.created.length).toBe(before);
  });

  test('JSON goes to the clipboard, unmodified', async () => {
    render(<ReportsPage />);
    await openExportMenu();
    await userEvent.click(screen.getByRole('menuitem', { name: /JSON TO CLIPBOARD/ }));
    expect(await screen.findByText(/RAW JSON COPIED TO CLIPBOARD/)).toBeTruthy();
    expect(JSON.parse(clipboard[0])).toEqual(LAN.rawData);
  });

  test('a baseline is recorded for this mission and not selected', async () => {
    // The baseline and the findings it is a baseline of are written together.
    whenInvoke('db_transaction', (args: any) => args.steps.map(() => 1));
    render(<ReportsPage />);
    await openExportMenu();
    await userEvent.click(screen.getByRole('menuitem', { name: /Record this as a baseline/ }));
    expect(await screen.findByText(/BASELINE RECORDED — "Branch Office LAN — /)).toBeTruthy();
    const tx = invoked.find(c => c.cmd === 'db_transaction')!.args as { steps: { sql: string; values: unknown[] }[] };
    expect(tx.steps[0].sql).toContain('INSERT INTO assessment_baselines');
    // With the archive it was recorded from, so a retest can date it and read its checks (v2.1.4).
    const notes = JSON.parse(String(tx.steps[0].values[5]));
    expect([notes.v, notes.source]).toEqual([1, { kind: 'sweep', archive_id: 'LAN-1', saved_at: Date.parse('2026-09-20T09:00:00.000Z') }]);
    // And what a retest reads of it, for when that archive is deleted (v2.1.5).
    expect(Object.keys(notes.kept.checks.hosts).sort()).toEqual(LAN.rawData.hosts.map((h: any) => h.ip).sort());
    expect(tx.steps.slice(1).every(s => s.sql.includes('INSERT INTO baseline_findings'))).toBe(true);
    // 'No comparison' is still the choice.
    expect(screen.getByRole('menuitem', { name: /No comparison/ }).getAttribute('aria-checked') ?? 'true').not.toBe('false');
  });

  test('the toast closes on its X', async () => {
    render(<ReportsPage />);
    await openExportMenu();
    await userEvent.click(screen.getByRole('menuitem', { name: /JSON TO CLIPBOARD/ }));
    const message = await screen.findByText(/RAW JSON COPIED TO CLIPBOARD/);
    const toast = message.closest('div.fixed') as HTMLElement;
    await userEvent.click(within(toast).getByRole('button'));
    await waitFor(() => expect(screen.queryByText(/RAW JSON COPIED TO CLIPBOARD/)).toBeNull());
  });
});

describe('the summary and the table', () => {
  test('a LAN sweep counts nodes, lists hosts, and searches and sorts them', async () => {
    render(<ReportsPage />);
    expect(await screen.findByText('TOTAL NODES')).toBeTruthy();
    expect(screen.getByText('LAN / Subnet')).toBeTruthy();
    expect(screen.getByText('+1')).toBeTruthy();
    expect(screen.getByText('SNMP DISCOVERED')).toBeTruthy();

    const ips = () => [...document.querySelectorAll('tbody tr td:first-child')].map(td => td.textContent);
    await userEvent.click(screen.getByText(/^IP ADDRESS/));
    expect(ips()).toEqual(['10.0.0.9', '10.0.0.5', '10.0.0.2']);
    await userEvent.click(screen.getByText(/^IP ADDRESS/));
    expect(ips()).toEqual(['10.0.0.2', '10.0.0.5', '10.0.0.9']);

    await userEvent.type(screen.getByPlaceholderText('Search targets...'), 'printer');
    expect(ips()).toEqual(['10.0.0.9']);
    await userEvent.type(screen.getByPlaceholderText('Search targets...'), 'zzz');
    expect(screen.getByText('No targets matching your criteria.')).toBeTruthy();
  });

  test('a wireless row opens the map on that access point', async () => {
    render(<ReportsPage />);
    await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
    expect(await screen.findByText('TOTAL APs')).toBeTruthy();
    expect(screen.getAllByText('not measured')).toHaveLength(2);
    expect(screen.getByText('no fix')).toBeTruthy();

    await userEvent.click(screen.getByText('HomeNet'));
    expect(await screen.findByTestId('report-map')).toBeTruthy();
    expect(screen.getByTestId('report-map').textContent).toBe('map:WIFI-1:aa:bb:cc:00:00:02');

    await userEvent.click(screen.getByRole('button', { name: 'RAW JSON' }));
    expect(screen.getByText(/"CafeOpen"/)).toBeTruthy();
  });

  test('a row says which device it is on, and names a hidden network by its sibling', async () => {
    const device = { device_id: 'aa:bb:cc:00:00:10', device_networks: 2 };
    const grouped = {
      ...WIFI,
      id: 'WIFI-DEV',
      rawData: {
        accessPoints: [
          { bssid: 'aa:bb:cc:00:00:10', ssid: 'Office', encryption: 'WPA2', rssi: -60, ...device, device_index: 1, device_named_ssid: null,
            latitude: 13.9, longitude: 100.62, location_error_m: 30, location_method: 'bayesian_grid', location_pooled: true },
          { bssid: 'aa:bb:cc:00:00:11', ssid: '', encryption: 'WPA2', rssi: -66, ...device, device_index: 2, device_named_ssid: 'Office' },
          { bssid: 'dd:ee:ff:00:00:01', ssid: 'Cafe', encryption: 'WPA2', rssi: -70, device_id: 'dd:ee:ff:00:00:01', device_networks: 1, device_index: 1 },
        ],
      },
    };
    useReportStore.setState({ reports: [grouped as never] });
    render(<ReportsPage />);
    expect(await screen.findByText('networks (BSSIDs) seen, from about 2 devices')).toBeTruthy();
    const lines = screen.getAllByTestId('device-line').map(el => el.textContent);
    expect(lines).toContain('1 of 2 networks on this device');
    expect(lines).toContain('hidden network on the same device as Office2 of 2 networks on this device');
    expect(lines).toHaveLength(2);
    expect(screen.getByTestId('placed-with-device').textContent).toBe('placed with its device');
  });

  test('a row heard at two groups of places says it may be two radios', async () => {
    // v2.1.4: placed, with its coordinate, and marked as the report marks it (G).
    const twoGroups = {
      ...WIFI,
      id: 'WIFI-TWO',
      rawData: {
        accessPoints: [
          { bssid: '00:00:5e:00:53:b1', ssid: 'Copied', encryption: 'WPA2', rssi: -48,
            latitude: 19.8421, longitude: -141.2367, location_error_m: 180, location_method: 'bayesian_grid', location_two_groups: true },
          { bssid: '00:00:5e:00:53:b2', ssid: 'Plain', encryption: 'WPA2', rssi: -60,
            latitude: 19.8431, longitude: -141.2367, location_error_m: 30, location_method: 'bayesian_grid' },
        ],
      },
    };
    useReportStore.setState({ reports: [twoGroups as never] });
    render(<ReportsPage />);
    expect(await screen.findByText('Copied')).toBeTruthy();
    const marked = screen.getAllByTestId('two-groups');
    expect(marked).toHaveLength(1);
    expect(marked[0].textContent).toBe('TWO GROUPSheard at two groups of places: may be two radios');
  });

  test('the view stays where it was when another archive is selected', async () => {
    render(<ReportsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'RAW JSON' }));
    await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
    expect(await screen.findByText(/"CafeOpen"/)).toBeTruthy();
  });
});

/*
  SURVEY MAP, on a window too short for the summary and the map together.

  The tabs and the map sat in a box with `overflow: hidden` that flex shrank
  to what the summary left, under a pane with a floor taller than that: the
  map's bottom edge, REPLAY with it, was cut off, and `scrollIntoView` on the
  pane scrolled the clipping box itself, which pushed the tab row out of it
  with no scrollbar to bring it back. jsdom lays nothing out, so the geometry
  is given: where the column and the box are on screen.
*/
describe('the survey map on a short window', () => {
  const at = (el: Element, top: number, bottom: number) => {
    (el as any).getBoundingClientRect = () => ({ top, bottom, height: bottom - top, left: 0, right: 800, width: 800, x: 0, y: top });
  };
  /** The column's scroll position, which jsdom does not keep. */
  const scrollOf = (el: Element) => {
    let y = 0;
    Object.defineProperty(el, 'scrollTop', { configurable: true, get: () => y, set: v => { y = v; } });
    return () => y;
  };

  async function openMap(column: [number, number], box: [number, number]) {
    const proto = Element.prototype as any;
    const hadIt = 'scrollIntoView' in proto;
    if (!hadIt) proto.scrollIntoView = () => {};
    const spy = vi.spyOn(proto, 'scrollIntoView').mockImplementation(() => {});
    try {
      render(<ReportsPage />);
      await userEvent.click(document.querySelector('[data-report-row="WIFI-1"]')!);
      await screen.findByText('TOTAL APs');
      const scroller = screen.getByTestId('archive-scroll');
      const views = screen.getByTestId('archive-views');
      at(scroller, ...column);
      at(views, ...box);
      const scrolled = scrollOf(scroller);
      await userEvent.click(screen.getByRole('button', { name: 'SURVEY MAP' }));
      expect(await screen.findByTestId('report-map')).toBeTruthy();
      return { scrolled: scrolled(), scroller, views, scrollIntoView: spy.mock.calls.length };
    } finally {
      spy.mockRestore();
      if (!hadIt) delete proto.scrollIntoView;
    }
  }

  test('the column scrolls until the whole box, tabs to the map\'s bottom edge, is in view', async () => {
    // A 600 px column; the box starts 300 px down it and is as tall as the column.
    const r = await openMap([100, 700], [400, 952]);
    expect(r.scrolled).toBe(252);
    expect(r.scrollIntoView).toBe(0);
  });

  test('on a window shorter than the box, the tab row wins over the map\'s bottom edge', async () => {
    const r = await openMap([100, 500], [400, 952]);
    // The box's top lands on the column's top: the tabs stay on screen.
    expect(r.scrolled).toBe(300);
  });

  test('nothing between the tab row and the scrolling column clips or scrolls', async () => {
    const r = await openMap([100, 700], [400, 952]);
    const tabs = screen.getByRole('button', { name: 'SURVEY MAP' });
    for (let el = tabs.parentElement; el && el !== r.scroller; el = el.parentElement) {
      expect(el.className).not.toMatch(/overflow-/);
    }
    expect(r.scroller.className).toMatch(/overflow-y-auto/);
    expect(r.scroller.contains(r.views)).toBe(true);
    // The map's pane is inside the box, and the tabs are not inside the pane.
    const pane = screen.getByTestId('archive-pane');
    expect(r.views.contains(pane)).toBe(true);
    expect(pane.contains(tabs)).toBe(false);
    expect(pane.contains(screen.getByTestId('report-map'))).toBe(true);
  });
});

/*
  An archive listed from the database carries no data (`listReports`): the
  page reads it when the archive is selected. Every start of the app used to
  read and parse every archive's data to show this list.
*/
describe('an archive listed without its data', () => {
  const listed = (id: string) => ({ ...LAN, id, rawData: undefined, digest: { hosts: 3, aps: null, path: 0, missionId: null, len: 1, hash: '0' } });

  test('is read when it is selected, and shown only once it has arrived', async () => {
    const realRows = [{ raw_data: JSON.stringify(LAN.rawData) }];
    let asked: unknown[] = [];
    resetSqlStub();
    whenSql({ match: 'SELECT raw_data FROM intel_reports', rows: (args) => { asked = args; return realRows; } });
    scriptSql();
    useReportStore.setState({ reports: [listed('LAN-LISTED') as never] });

    render(<ReportsPage />);
    // Never the figures of an empty sweep while it reads.
    expect(screen.queryByText('nas')).toBeNull();
    expect(await screen.findByText('nas')).toBeTruthy();
    expect(asked).toEqual(['LAN-LISTED']);
    expect(screen.queryByTestId('archive-loading')).toBeNull();
  });

  test('that is no longer in the database says so instead of showing an empty archive', async () => {
    resetSqlStub();
    whenSql({ match: 'SELECT raw_data FROM intel_reports', rows: [] });
    scriptSql();
    useReportStore.setState({ reports: [listed('LAN-GONE') as never] });

    render(<ReportsPage />);
    expect((await screen.findByTestId('archive-loading')).textContent).toMatch(/could not be read: archive LAN-GONE is not in the database/);
  });

  test('a merge reads the data of every archive it merges', async () => {
    resetSqlStub();
    const stored: Record<string, unknown> = { 'LAN-A': LAN.rawData, 'WIFI-A': WIFI.rawData };
    whenSql({ match: 'SELECT raw_data FROM intel_reports', rows: (args) => [{ raw_data: JSON.stringify(stored[args[0] as string]) }] });
    scriptSql();
    useReportStore.setState({ reports: [listed('LAN-A') as never, { ...WIFI, id: 'WIFI-A', rawData: undefined } as never] });

    render(<ReportsPage />);
    await screen.findByText('nas');
    await userEvent.click(screen.getByRole('button', { name: /MULTI/ }));
    await userEvent.click(document.querySelector('[data-report-row="LAN-A"]')!);
    await userEvent.click(document.querySelector('[data-report-row="WIFI-A"]')!);
    await userEvent.click(screen.getByRole('button', { name: /MERGE TO PDF \(2\)/ }));
    await waitFor(() => expect(sqlCalls.filter(c => c.sql.includes('SELECT raw_data')).map(c => c.args[0])).toContain('WIFI-A'));
  });
});

vi.setConfig({ testTimeout: 20000 });
