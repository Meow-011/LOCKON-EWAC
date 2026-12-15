/**
 * An archive with bad data must not take the app down, and must be deletable.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The Reports page worked out its figures in its own render, under the one
 * error boundary that wraps the whole app. An archive whose data broke an
 * assumption -- `open_ports: "22"`, an access point that is `null`, a field that
 * is an object where text belongs -- threw there, and every screen became
 * SYSTEM FAULT. The page opens on the newest archive, so REINITIALIZE opened the
 * same one and faulted again; PURGE, deleting every archive, was the only way
 * back. Imports are now checked on the way in (normaliseArchive.ts), but an
 * archive already stored is whatever it is, so the archive view has a boundary
 * of its own with a way out.
 *
 * `ReportMap` is replaced, as in reportsPage.test.tsx: it needs WebGL.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

vi.mock('../../src/components/reports/ReportMap', () => ({
  ReportMap: ({ report }: { report: { id: string } }) => <div data-testid="report-map">{`map:${report.id}`}</div>,
}));

import { ReportsPage } from '../../src/pages/ReportsPage';
import { useReportStore } from '../../src/stores/reportStore';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';

const GOOD = {
  id: 'GOOD-1', type: 'WIFI_WARDRIVE' as const, targetName: 'Good survey', timestamp: 1765000000000,
  summary: { totalAPs: 1 },
  rawData: { accessPoints: [{ bssid: 'AA:BB:CC:00:00:01', ssid: 'HomeNet', encryption: 'WPA2', rssi: -60 }] },
};

/** Newest, so it is what the page opens on. Stored before imports were checked. */
const BROKEN = {
  id: 'BROKEN-1', type: 'WIFI_WARDRIVE' as const, targetName: 'From a file', timestamp: 1766000000000,
  origin: 'IMPORTED', summary: {},
  rawData: { accessPoints: [null, { bssid: 'AA:BB:CC:00:00:09', ssid: 'X', encryption: { kind: 'WPA2' } }] },
};

function scriptSql() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'FROM intel_reports WHERE id', rows: [{ n: 0 }] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: '', rows: [], result: { rowsAffected: 1 } });
}

beforeEach(() => {
  resetSqlStub();
  scriptSql();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe('an archive whose data cannot be drawn', () => {
  test('is replaced by a notice, the page and the list stay, and it can be deleted', async () => {
    useReportStore.setState({ reports: [BROKEN as never, GOOD as never] });
    render(<ReportsPage />);

    expect(await screen.findByTestId('archive-fault')).toBeTruthy();
    expect(screen.getByText('SAVED ARCHIVES (2)')).toBeTruthy();

    // Another archive can be picked from the list.
    await userEvent.click(document.querySelector('[data-report-row="GOOD-1"]')!);
    expect(await screen.findByText('HomeNet')).toBeTruthy();
    expect(screen.queryByTestId('archive-fault')).toBeNull();

    // And the broken one deleted from its own notice.
    await userEvent.click(document.querySelector('[data-report-row="BROKEN-1"]')!);
    await userEvent.click(await screen.findByRole('button', { name: 'DELETE THIS ARCHIVE' }));
    await waitFor(() => expect(useReportStore.getState().reports.map(r => r.id)).toEqual(['GOOD-1']));
    expect(await screen.findByText('HomeNet')).toBeTruthy();
  });

  test('a LAN archive whose open ports are not a list is drawn, not faulted', async () => {
    // `toHostInput` called `.filter` on the string; the table called `.map`.
    const lan = {
      id: 'LAN-BAD', type: 'INTRUSION' as const, targetName: 'LAN', timestamp: 1766000000000, summary: {},
      rawData: { hosts: [null, { ip: '10.0.0.5', hostname: 'nas', open_ports: '22' }] },
    };
    useReportStore.setState({ reports: [lan as never] });
    render(<ReportsPage />);
    expect(await screen.findByText('10.0.0.5')).toBeTruthy();
    expect(screen.queryByTestId('archive-fault')).toBeNull();
  });
});

describe('importing a malformed file', () => {
  test('it is repaired on the way in, shown, and the operator is told', async () => {
    useReportStore.setState({ reports: [] });
    const { container } = render(<ReportsPage />);
    const file = {
      id: 'IMPORTED-BAD', type: 'INTRUSION', targetName: 'Their LAN', timestamp: '2099-01-01T00:00:00Z',
      summary: { totalNodes: '1' },
      rawData: { hosts: [{ ip: '10.0.0.7', hostname: 'printer', open_ports: '22', os: { name: 'Linux' } }] },
    };
    await userEvent.upload(
      container.querySelector('input[type="file"]') as HTMLInputElement,
      new File([JSON.stringify(file)], 'their.json', { type: 'application/json' }),
    );

    const notice = await screen.findByText(/ARCHIVE IMPORTED/);
    expect(notice.textContent).toMatch(/malformed field\(s\) were corrected or dropped/);
    const stored = useReportStore.getState().reports.find(r => r.id === 'IMPORTED-BAD')!;
    expect('open_ports' in stored.rawData.hosts[0]).toBe(false);
    expect('os' in stored.rawData.hosts[0]).toBe(false);
    expect(stored.timestamp).toBeLessThanOrEqual(Date.now());
    expect(stored.summary.totalNodes).toBe(1);
    expect(await screen.findByText('10.0.0.7')).toBeTruthy();
    expect(screen.queryByTestId('archive-fault')).toBeNull();
  });
});

describe('a name with invisible format characters', () => {
  test('is shown with a marker in the table and the list, and stored as it was', async () => {
    // U+202E reverses what follows: this SSID displayed as "CORP-GUEST".
    const spoof = '‮TSEUG-PROC';
    const archive = {
      ...GOOD, targetName: `Drive​ 1`,
      rawData: { accessPoints: [{ bssid: 'AA:BB:CC:00:00:02', ssid: spoof, encryption: 'OPEN', rssi: -50 }] },
    };
    useReportStore.setState({ reports: [archive as never] });
    render(<ReportsPage />);

    expect(await screen.findByText('⟨U+202E⟩TSEUG-PROC')).toBeTruthy();
    expect(document.querySelector('[data-report-row="GOOD-1"]')!.textContent).toContain('Drive⟨U+200B⟩ 1');
    expect(document.body.textContent).not.toContain('‮');
    expect(useReportStore.getState().reports[0].rawData.accessPoints[0].ssid).toBe(spoof);
  });
});
