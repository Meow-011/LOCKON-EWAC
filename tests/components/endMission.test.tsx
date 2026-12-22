/**
 * Ending a mission, and what the operator is told after saving.
 *
 *     npm run test:components
 *
 * Why this exists. END MISSION ended the mission on the click and said nothing
 * more: the survey reached INTEL ARCHIVE only if the operator found ARCHIVE in
 * the top bar, a LAN audit was saved from another page as another archive, and
 * putting the two in one PDF was MULTI in INTEL ARCHIVE, which nothing named.
 * Ending by mistake could not be taken back either.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Routes, Route, useLocation } from 'react-router-dom';

vi.mock('../../src/components/reports/ReportMap', () => ({
  ReportMap: () => <div data-testid="report-map" />,
}));

import { TopBar } from '../../src/components/layout/TopBar';
import { ArchiveNextSteps, gapText } from '../../src/components/common/ArchiveNextSteps';
import { surveyArchiveName } from '../../src/lib/archiveSurvey';
import { ReportsPage } from '../../src/pages/ReportsPage';
import { useEngineStore } from '../../src/stores/engineStore';
import { useMissionStore } from '../../src/stores/missionStore';
import { useReportStore, type Report } from '../../src/stores/reportStore';
import { useUIStore } from '../../src/stores/uiStore';
import { sqlCalls, whenSql } from './stubs/plugin-sql';
import { combineCandidates, routeLengthM, formatDistance, formatDuration } from '../../src/lib/missionDebrief';

const HOUR = 3600 * 1000;
const NOW = Date.parse('2026-12-10T11:00:00Z');

const ap = (n: number, extra: Record<string, unknown> = {}) => ({
  bssid: `AA:BB:CC:00:00:0${n}`, ssid: `net${n}`, encryption: 'WPA2', rssi: -60, ...extra,
});

let stored: Report[];
let toasts: string[];
const onToast = (e: Event) => toasts.push((e as CustomEvent).detail.message);

/** Where the router is, so a test can see that a button sent the operator to INTEL ARCHIVE. */
function Where() {
  return <div data-testid="where">{useLocation().pathname}</div>;
}

function mountMission(aps: ReturnType<typeof ap>[], path: [number, number][] = []) {
  useEngineStore.setState({ connected: true, scanning: false } as any);
  useMissionStore.setState({
    activeMission: { id: 'M1', name: 'WARDESK-2026-12-10', is_simulated: 0 },
    lastMissionId: null, viewingMissionId: null, lastMissionSimulated: null,
    elapsedSeconds: 347, totalAPs: aps.length, highRiskCount: 1,
    accessPoints: new Map(aps.map(a => [a.bssid, a])), pathCoords: path,
  } as any);
  return render(
    <MemoryRouter>
      <TopBar />
      <Routes><Route path="*" element={<Where />} /></Routes>
    </MemoryRouter>,
  );
}

// The operator's end, not the database's own close of missions left ACTIVE when it opens.
const missionUpdates = () => sqlCalls.filter(c => /UPDATE\s+missions\s+SET\s+status/i.test(c.sql) && /'OPERATOR'/.test(c.sql));
const dialog = (id: string) => within(screen.getByTestId(id));

beforeEach(() => {
  stored = [];
  toasts = [];
  window.addEventListener('lockon:toast', onToast);
  for (const match of ['journal_mode', 'SELECT', 'INSERT', 'UPDATE', 'PRAGMA']) whenSql({ match, rows: [], result: { rowsAffected: 1 } });
  useReportStore.setState({ reports: [], addReport: async (r: Report) => { stored.push(r); useReportStore.setState(s => ({ reports: [r, ...s.reports] })); } } as any);
  useUIStore.setState({ reportsIntent: null });
  return () => window.removeEventListener('lockon:toast', onToast);
});

describe('END MISSION asks first', () => {
  test('the click opens the panel and ends nothing; KEEP SURVEYING leaves the mission running', () => {
    mountMission([ap(1)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    expect(screen.getByRole('dialog', { name: /END MISSION: WARDESK-2026-12-10/ })).toBeTruthy();
    expect(missionUpdates()).toHaveLength(0);
    expect(document.activeElement?.textContent).toBe('KEEP SURVEYING');

    fireEvent.click(dialog('end-mission').getByRole('button', { name: 'KEEP SURVEYING' }));
    expect(useMissionStore.getState().activeMission).not.toBeNull();
    expect(missionUpdates()).toHaveLength(0);
  });

  test('it states the duration, route, access points and high-risk count', () => {
    // Two fixes about 1.1 km apart along a meridian.
    mountMission([ap(1), ap(2)], [[100.6, 13.9], [100.6, 13.91]]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    const d = dialog('end-mission');
    expect(d.getByText('5:47')).toBeTruthy();
    expect(d.getByText('1.1 km')).toBeTruthy();
    expect(d.getByText('2')).toBeTruthy();
    expect(d.getByText('1')).toBeTruthy();
    expect(d.queryByTestId('unresolved-warning')).toBeNull();
  });

  test('access points with no position are named, while they can still be fixed by driving on', () => {
    mountMission([ap(1, { location_resolved: false }), ap(2, { location_resolved: false }), ap(3)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    const warning = screen.getByTestId('unresolved-warning').textContent;
    expect(warning).toMatch(/2 of the 3 access points have no position/);
    // Not only a receiver that did not move: one heard from only two places too.
    expect(warning).toMatch(/did not move far enough past them, or heard them from only two places/);
  });

  test('a hotspot that moved with the rig is named apart, not as something driving on would fix', () => {
    mountMission([ap(1, { location_resolved: false, location_moving: true }), ap(2, { location_resolved: false }), ap(3)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    expect(screen.getByTestId('unresolved-warning').textContent).toMatch(/1 of the 3 access points have no position/);
    expect(screen.getByTestId('moving-note').textContent).toMatch(/1 access point\(s\) moved with the rig/);
  });

  test('one heard too far apart is named apart from a hotspot in the vehicle', () => {
    mountMission([
      ap(1, { bssid: '00:00:5E:00:53:51', location_resolved: false, location_moving: true, location_apart: true }),
      ap(2, { bssid: '00:00:5E:00:53:52', location_resolved: false, location_moving: true }),
      ap(3, { bssid: '00:00:5E:00:53:53' }),
    ]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    expect(screen.getByTestId('moving-note').textContent).toMatch(/^1 access point\(s\) moved with the rig/);
    const apart = screen.getByTestId('apart-note').textContent;
    expect(apart).toMatch(/^1 access point\(s\) were heard at places too far apart for one fixed transmitter/);
    // What would explain it, a loud fixed access point among them, not a verdict.
    expect(apart).toMatch(/a radio carried between the places, two radios with the same address, or a\s+long-range or elevated access point/);
    expect(apart).not.toMatch(/more than one radio/);
    expect(screen.queryByTestId('unresolved-warning')).toBeNull();
  });

  test('with nothing heard END MISSION ends it, saves nothing, and says why', async () => {
    mountMission([]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    fireEvent.click(dialog('end-mission').getByRole('button', { name: 'END MISSION' }));
    await vi.waitFor(() => expect(useMissionStore.getState().activeMission).toBeNull());
    expect(missionUpdates()).toHaveLength(1);
    expect(stored).toHaveLength(0);
    await vi.waitFor(() => expect(toasts.join(' ')).toMatch(/Nothing was heard, so there was nothing to save/));
    expect(screen.queryByTestId('archive-next-steps')).toBeNull();
  });

  test('there is one way to end a survey that heard something: END MISSION, which saves it', () => {
    // END ONLY and END & SAVE were two answers to a question nobody needed asked.
    mountMission([ap(1)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    const d = dialog('end-mission');
    expect(d.queryByRole('button', { name: 'END ONLY' })).toBeNull();
    expect(d.queryByRole('button', { name: 'END & SAVE' })).toBeNull();
    expect(d.getByText(/ends the survey and saves it to the ARCHIVE/)).toBeTruthy();
  });

  test('END MISSION writes the mission end before the archive, then says what to do next', async () => {
    let endWrittenFirst = false;
    useReportStore.setState({
      addReport: async (r: Report) => { endWrittenFirst = missionUpdates().length === 1; stored.push(r); },
    } as any);
    mountMission([ap(1), ap(2)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    fireEvent.click(dialog('end-mission').getByRole('button', { name: 'END MISSION' }));

    const next = await screen.findByTestId('archive-next-steps');
    expect(stored).toHaveLength(1);
    expect(endWrittenFirst).toBe(true);
    expect(stored[0].rawData.missionId).toBe('M1');
    expect(useMissionStore.getState().activeMission).toBeNull();
    await vi.waitFor(() => expect(screen.queryByTestId('end-mission')).toBeNull());
    expect(within(next).getByText(/SAVED TO THE ARCHIVE/)).toBeTruthy();
    expect(within(next).getByText(/2 access points/)).toBeTruthy();
    // Named as the top bar named it, not "FIELD SCAN 7:31:03 PM".
    expect(stored[0].targetName).toBe('WARDESK-2026-12-10');
  });

  test('a survey archive is named by its mission and the time it started', () => {
    const start = new Date(2026, 11, 10, 18, 5);
    expect(surveyArchiveName({ name: 'WARDESK-2026-12-10', startTime: start.toISOString() }))
      .toBe('WARDESK-2026-12-10 18:05');
    // A replay read from SQLite: UTC with no zone, shown in local time.
    const utc = start.toISOString().slice(0, 19).replace('T', ' ');
    expect(surveyArchiveName({ name: 'WARDESK-2026-12-10', startTime: utc })).toBe('WARDESK-2026-12-10 18:05');
    expect(surveyArchiveName({ name: 'WARDESK-2026-12-10', startTime: null })).toBe('WARDESK-2026-12-10');
    // No mission known: when it was saved, on a 24-hour clock.
    expect(surveyArchiveName(null, new Date(2026, 11, 10, 19, 31))).toBe('FIELD SCAN 2026-12-10 19:31');
  });

  test('a save that fails after the mission ended says so, and does not claim a save', async () => {
    useReportStore.setState({ addReport: async () => { throw new Error('SQLITE_BUSY'); } } as any);
    mountMission([ap(1)]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    fireEvent.click(dialog('end-mission').getByRole('button', { name: 'END MISSION' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/has ended, but it was NOT saved: SQLITE_BUSY/);
    expect(useMissionStore.getState().activeMission).toBeNull();
    expect(screen.queryByTestId('archive-next-steps')).toBeNull();
  });

  test('with nothing heard there is nothing to save, and no button offering to', () => {
    mountMission([]);
    fireEvent.click(screen.getByRole('button', { name: /^End Mission$/i }));
    const d = dialog('end-mission');
    expect(d.getByRole('button', { name: 'END MISSION' })).toBeTruthy();
    expect(d.getByText(/nothing to save/)).toBeTruthy();
  });
});

const WIFI: Report = { id: 'WIFI-1', type: 'WIFI_WARDRIVE', targetName: 'FIELD SCAN 6:05:18 PM', timestamp: NOW, summary: { totalAPs: 75 }, rawData: { accessPoints: [] } };
const LAN_NEAR: Report = { id: 'LAN-1', type: 'INTRUSION', targetName: '192.168.1.0/24', timestamp: NOW - 3 * HOUR, summary: { totalNodes: 14 }, rawData: { hosts: [] } };
const LAN_NEARER: Report = { id: 'LAN-2', type: 'INTRUSION', targetName: '10.0.0.0/24', timestamp: NOW + HOUR, summary: { totalNodes: 3 }, rawData: { hosts: [] } };
const LAN_OLD: Report = { id: 'LAN-OLD', type: 'INTRUSION', targetName: '172.16.0.0/24', timestamp: NOW - 48 * HOUR, summary: {}, rawData: {} };
const WIFI_OTHER: Report = { id: 'WIFI-2', type: 'WIFI_WARDRIVE', targetName: 'other drive', timestamp: NOW - HOUR, summary: {}, rawData: {} };

describe('what to do next', () => {
  test('a LAN audit from the same half-day is offered for one PDF; an old one and another survey are not', () => {
    expect(combineCandidates(WIFI, [WIFI, LAN_NEAR, LAN_NEARER, LAN_OLD, WIFI_OTHER]).map(r => r.id))
      .toEqual(['LAN-2', 'LAN-1']);
    // And the other way round, from a LAN audit.
    expect(combineCandidates(LAN_NEAR, [WIFI, LAN_NEAR, LAN_NEARER, WIFI_OTHER]).map(r => r.id))
      .toEqual(['WIFI-2', 'WIFI-1']);
  });

  function mountNext(saved: Report) {
    return render(
      <MemoryRouter>
        <ArchiveNextSteps saved={saved} onClose={() => {}} />
        <Routes><Route path="*" element={<Where />} /></Routes>
      </MemoryRouter>,
    );
  }

  test('COMBINE sends the operator to the ARCHIVE with both ticked', () => {
    useReportStore.setState({ reports: [WIFI, LAN_NEAR, LAN_OLD] });
    mountNext(WIFI);
    expect(screen.queryByTestId('next-combine-LAN-OLD')).toBeNull();
    fireEvent.click(screen.getByTestId('next-combine-LAN-1'));
    expect(useUIStore.getState().reportsIntent).toEqual({ select: ['WIFI-1', 'LAN-1'], exportPdf: false });
    expect(screen.getByTestId('where').textContent).toBe('/reports');
  });

  test('EXPORT PDF asks the ARCHIVE to build this one', () => {
    useReportStore.setState({ reports: [WIFI] });
    mountNext(WIFI);
    fireEvent.click(screen.getByTestId('next-pdf'));
    expect(useUIStore.getState().reportsIntent).toEqual({ select: ['WIFI-1'], exportPdf: true });
  });

  test('with nothing to combine, it says how the two are put together and why none is offered', () => {
    useReportStore.setState({ reports: [WIFI, LAN_OLD] });
    mountNext(WIFI);
    const text = screen.getByTestId('archive-next-steps').textContent ?? '';
    expect(text).toMatch(/press MULTI, tick them, and MERGE TO PDF/);
    expect(text).toMatch(/No LAN audit was saved within 12 hours/);
    expect(screen.queryByTestId('combine-group')).toBeNull();
    // With nothing to combine, OPEN REPORT is the step picked out.
    expect(screen.getByTestId('next-open').dataset.picked).toBe('true');
  });

  /*
    Two cards both read "COMBINE WITH WI-FI SURVEY", told apart only by the
    small print, and the note under them repeated how MULTI works.
  */
  test('archives to combine with are one group, each row named, the closest picked out', () => {
    useReportStore.setState({ reports: [WIFI, LAN_NEAR, LAN_NEARER] });
    mountNext(WIFI);
    const group = screen.getByTestId('combine-group');
    expect(group.textContent).toMatch(/Combine into one PDF with a LAN audit/);
    const nearer = screen.getByTestId('next-combine-LAN-2');
    expect(nearer.textContent).toMatch(/^10\.0\.0\.0\/24CLOSEST IN TIME/);
    expect(nearer.textContent).toMatch(/1 h after this · 3 hosts/);
    expect(nearer.dataset.picked).toBe('true');
    const near = screen.getByTestId('next-combine-LAN-1');
    expect(near.textContent).toMatch(/3 h before this · 14 hosts/);
    expect(near.textContent).not.toMatch(/CLOSEST/);
    expect(near.dataset.picked).toBeUndefined();
    expect(screen.getByTestId('next-open').dataset.picked).toBeUndefined();
    // How MULTI works is said once, in the group, not again underneath.
    const text = screen.getByTestId('archive-next-steps').textContent ?? '';
    expect(text.match(/MERGE TO PDF/g)).toHaveLength(1);
  });

  test('OPEN REPORT promises a LAN audit no map and no KMZ or GeoJSON', () => {
    useReportStore.setState({ reports: [LAN_NEAR] });
    mountNext(LAN_NEAR);
    const lan = screen.getByTestId('next-open').textContent ?? '';
    expect(lan).toMatch(/the summary and the host table\. Export it as PDF or CSV/);
    expect(lan).not.toMatch(/map|KML|KMZ|GeoJSON/);
  });

  test('how far apart two archives were saved', () => {
    expect(gapText(20_000)).toBe('saved within a minute of this');
    expect(gapText(-41 * 60_000)).toBe('41 min before this');
    expect(gapText(86 * 60_000)).toBe('1 h 26 min after this');
    expect(gapText(-3 * HOUR)).toBe('3 h before this');
  });
});

describe('the ARCHIVE opens where it was sent', () => {
  test('two archives arrive ticked under MULTI, ready to merge, and the request is used once', () => {
    useReportStore.setState({ reports: [WIFI, LAN_NEAR, LAN_OLD] });
    useUIStore.setState({ reportsIntent: { select: ['WIFI-1', 'LAN-1'] } });
    render(<MemoryRouter><ReportsPage /></MemoryRouter>);
    expect(screen.getByRole('button', { name: /MERGE TO PDF \(2\)/ })).toBeTruthy();
    expect(useUIStore.getState().reportsIntent).toBeNull();
  });

  test('one archive arrives selected, not the newest', () => {
    useReportStore.setState({ reports: [LAN_NEARER, WIFI] });
    useUIStore.setState({ reportsIntent: { select: ['WIFI-1'] } });
    render(<MemoryRouter><ReportsPage /></MemoryRouter>);
    expect(screen.getByRole('heading', { name: /FIELD SCAN 6:05:18 PM/ })).toBeTruthy();
  });
});

describe('the figures', () => {
  test('route length and the formats', () => {
    expect(routeLengthM([[100.6, 13.9], [100.6, 13.91]])).toBeGreaterThan(1100);
    expect(routeLengthM([[100.6, 13.9], [100.6, 13.91]])).toBeLessThan(1115);
    expect(routeLengthM([[100.6, 13.9]])).toBe(0);
    expect(formatDistance(42.4)).toBe('42 m');
    expect(formatDistance(1234)).toBe('1.2 km');
    expect(formatDuration(347)).toBe('5:47');
    expect(formatDuration(3725)).toBe('1:02:05');
  });
});
