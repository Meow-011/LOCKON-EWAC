/**
 * Settings diagrams draw the setting as it is, and the readiness tiles share one row.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * Four Settings cards gained a drawing of what they do: the scan interval as a
 * timeline, the hardware interfaces as a data path, the benchmark score as its
 * parts, the offline basemap as the order a map falls back in. A drawing is a
 * claim, and one written from numbers of its own would be free to disagree with
 * the setting beside it. So these tests hold each drawing to the value it is
 * given -- the interval on the slider, the saved adapter and port, the override,
 * the table the SCORE is computed from, the archive the card read -- and each to
 * having a name a screen reader can read.
 *
 * And the readiness card's four tiles: three of them filled a row and the 6 GHz
 * tile wrapped alone under them.
 */
import { describe, expect, test, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';

import { SettingsPage } from '../../src/pages/SettingsPage';
import { RfTuningCard, MEASURED_SCAN_S } from '../../src/components/settings/RfTuningCard';
import {
  BenchmarkScoreBar, DiagramFrame, diagramWidthFor, MapSourceChain, ScanCycleTimeline, SurveyDataPath, TIMELINE_S, scanSchedule, styleHost,
} from '../../src/components/settings/SettingsDiagrams';
import { BENCHMARK_SCORE_PARTS, benchmarkScore, benchmarkScoreParts } from '../../src/components/settings/benchmarkScore';
import type { BenchmarkResult } from '../../src/lib/benchmarkDB';
import { MAP_STYLES } from '../../src/lib/constants';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore } from '../../src/stores/engineStore';
import { whenSql, resetSqlStub } from './stubs/plugin-sql';
import { whenInvoke } from './stubs/api-core';

function scriptBaseline() {
  whenSql({ match: 'journal_mode', rows: [{ journal_mode: 'wal' }] });
  whenSql({ match: 'SELECT', rows: [] });
  whenSql({ match: 'PRAGMA', rows: [] });
  whenSql({ match: '', result: { rowsAffected: 0 } });
}

function setConfig(changes: Partial<ReturnType<typeof useEngineStore.getState>['config']>) {
  useEngineStore.setState(s => ({ config: { ...s.config, ...changes } }));
}

beforeEach(() => {
  resetSqlStub();
  (engineIPC as unknown as { send: unknown }).send = async () => undefined;
});

describe('the readiness tiles', () => {
  const caps = (extra: Record<string, unknown> = {}) => ({
    platform: 'Windows', elevated: true,
    scapy: { available: true }, npcap: { available: true, service_state: 'RUNNING' }, raw_socket: { available: true },
    interfaces: [],
    features: { wifi_scan: { ready: true, confirmed: true, requires: 'a wireless adapter' } },
    unavailable_features: [], unconfirmed_features: [], summary: '',
    ...extra,
  });
  const SIX_GHZ_NOTE = '802.11ax/be is listed, but that does not mean 6 GHz: most Wi-Fi 6 adapters cannot tune it.';

  test('are four, in one row at the normal window width and two by two below it', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({
      capabilities: caps({ wifi_bands: { adapter: 'Wi-Fi', source: 'driver', bands: { '6 GHz': { state: 'unknown', source: 'radio types', note: SIX_GHZ_NOTE } } } }) as any,
    });
    render(<SettingsPage />);
    const grid = await screen.findByTestId('readiness-tiles');
    const classes = grid.className.split(/\s+/);
    expect(classes).toContain('grid-cols-2');
    expect(classes).toContain('lg:grid-cols-4');
    expect(classes.some(c => /^(sm|md):grid-cols-3$/.test(c))).toBe(false);
    const tiles = within(grid).getAllByTestId('readiness-tile');
    expect(tiles.map(t => t.firstElementChild!.textContent)).toEqual(['NPCAP DRIVER', 'RAW L2 SOCKET', 'ELEVATED', 'WI-FI 6 GHZ BAND']);
    // The long 6 GHz sentence wraps inside its quarter rather than widening it.
    const six = tiles[3];
    expect(six.className).toContain('min-w-0');
    const detail = within(six).getByText(SIX_GHZ_NOTE);
    expect(detail.className).toContain('break-words');
  });

  test('are still four when the engine is old, or Npcap cannot be judged', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({
      capabilities: caps({ elevated: false, npcap: { available: null, note: 'not checked' }, raw_socket: { available: false } }) as any,
    });
    render(<SettingsPage />);
    const tiles = within(await screen.findByTestId('readiness-tiles')).getAllByTestId('readiness-tile');
    expect(tiles).toHaveLength(4);
    expect(within(tiles[3]).getByText('not reported by this engine')).toBeTruthy();
  });
});

describe('the scan timeline', () => {
  test('a cycle is the interval or the scan, whichever is longer', () => {
    // Below the length of a scan the interval changes nothing: the measured
    // table behind RECOMMENDED_INTERVAL_S, 20-23 scans a minute at 1-3 s.
    for (const s of [1, 2, 3]) {
      expect(scanSchedule(s, MEASURED_SCAN_S)).toMatchObject({ cycleS: MEASURED_SCAN_S, perMinute: 20 });
      expect(scanSchedule(s, MEASURED_SCAN_S).starts).toHaveLength(TIMELINE_S / MEASURED_SCAN_S);
    }
    expect(scanSchedule(5, MEASURED_SCAN_S)).toMatchObject({ cycleS: 5, perMinute: 12, starts: [0, 5, 10, 15, 20, 25] });
    expect(scanSchedule(10, MEASURED_SCAN_S).starts).toEqual([0, 10, 20]);
  });

  test('is drawn from the slider, and moves with it', () => {
    setConfig({ scanInterval: 5 });
    const update = vi.fn((c: { scanInterval?: number }) => setConfig(c));
    const { rerender } = render(<RfTuningCard updateConfig={update} />);
    const figure = screen.getByRole('img', { name: /Scan timeline at an interval of 5 seconds/ });
    expect(figure.querySelectorAll('[data-scan]')).toHaveLength(6);
    expect(figure.querySelector('[data-part="per-minute"]')!.textContent).toContain('about 12 a minute');

    fireEvent.change(screen.getByLabelText('Scan interval in seconds'), { target: { value: '1' } });
    rerender(<RfTuningCard updateConfig={update} />);
    const now = screen.getByTestId('scan-cycle-timeline');
    expect(now.getAttribute('aria-label')).toContain('interval of 1 seconds');
    expect(now.querySelectorAll('[data-scan]')).toHaveLength(10);
    expect(now.querySelector('[data-part="verdict"]')!.textContent).toContain('the scan sets the pace');
  });

  test('the paragraph and the drawing use one scan length', () => {
    setConfig({ scanInterval: 2 });
    render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.getByTestId('scan-interval-why').textContent).toContain(`a scan takes about ${MEASURED_SCAN_S} s`);
    expect(screen.getByTestId('scan-cycle-timeline').getAttribute('aria-label')).toContain(`A scan takes about ${MEASURED_SCAN_S} seconds`);
  });

  test('a half-second interval is written as one', () => {
    render(<ScanCycleTimeline intervalS={4.5} scanS={MEASURED_SCAN_S} />);
    expect(screen.getByTestId('scan-cycle-timeline').querySelector('[data-part="verdict"]')!.textContent)
      .toBe('4.5 s: each scan, then 1.5 s with no probe requests');
  });
});

describe('the data path', () => {
  test('names the saved adapter, port and baud rate, and where readings go', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    useEngineStore.setState({ wifiInterfaces: ['Intel BE200'], comPorts: [] } as any);
    setConfig({ interfaceName: 'Intel BE200', comPort: 'COM7', baudRate: 4800, scanInterval: 2.5, emulateHardware: false });
    render(<SettingsPage />);
    const figure = await screen.findByRole('img', { name: /Wi-Fi adapter Intel BE200 is asked to scan every 2\.5 seconds/ });
    expect(figure.getAttribute('aria-label')).toContain('COM7 at 4800 bps');
    expect(figure.querySelector('[data-node="adapter"]')!.textContent).toContain('Intel BE200');
    expect(figure.querySelector('[data-node="gps"]')!.textContent).toContain('COM7 · 4800 bps');
    expect(figure.querySelector('[data-node="database"]')!.textContent).toContain('ewac.db');
    expect(figure.querySelector('[data-node="scenario"]')).toBeNull();
    expect(figure.querySelector('[data-edge="adapter>engine"]')!.getAttribute('data-on-path')).toBe('true');
  });

  test('with the override on, the scenario stands in for both sources', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    setConfig({ interfaceName: 'Intel BE200', comPort: 'COM7', emulateHardware: true });
    render(<SettingsPage />);
    const figure = await screen.findByTestId('survey-data-path');
    expect(figure.getAttribute('aria-label')).toMatch(/Simulation override is on: a scenario of 11 access points/);
    const scenario = figure.querySelector('[data-node="scenario"]')!;
    expect(scenario.textContent).toContain('not used: Intel BE200');
    expect(scenario.textContent).toContain('not used: GPS on COM7');
    expect(figure.querySelector('[data-node="adapter"]')).toBeNull();
    expect(figure.querySelector('[data-node="database"]')!.textContent).toContain('mission marked simulated');
  });

  test('no adapter saved is said, not left blank', () => {
    render(<SurveyDataPath adapter={null} comPort="COM3" baudRate={9600} intervalS={3} simulated={false} scenarioAps={11} />);
    expect(screen.getByRole('img', { name: /Wi-Fi adapter none selected/ })).toBeTruthy();
  });
});

describe('the benchmark score', () => {
  const result = (over: Partial<BenchmarkResult> = {}): BenchmarkResult => ({
    id: 1, label: 'x', interface_name: 'Wi-Fi', total_aps: 32, aps_2g: 20, aps_5g: 12, aps_6g: 0,
    min_rssi: -88, max_rssi: -38, avg_rssi: -67, band_excellent: 4, band_good: 7, band_fair: 9, band_weak: 12,
    scan_duration_ms: 12000, notes: null, created_at: '2026-12-01 10:00:00', ...over,
  });

  /** The formula as it was written inline in the card before it became a table. */
  const before = (b: BenchmarkResult) => {
    if (b.total_aps === 0) return 0;
    const apScore = Math.min(b.total_aps / 50, 1) * 40;
    const avgScore = b.avg_rssi ? Math.max(0, Math.min(1, (b.avg_rssi + 90) / 40)) * 30 : 0;
    const sensScore = b.min_rssi ? Math.max(0, Math.min(1, (Math.abs(b.min_rssi) - 50) / 50)) * 20 : 0;
    const qualityScore = ((b.band_excellent + b.band_good) / b.total_aps) * 10;
    return Math.round(Math.min(100, apScore + avgScore + sensScore + qualityScore));
  };

  test('is the same number it always was', () => {
    expect(BENCHMARK_SCORE_PARTS.reduce((n, p) => n + p.weight, 0)).toBe(100);
    const cases = [
      result(), result({ total_aps: 0, avg_rssi: null, min_rssi: null }), result({ total_aps: 80, avg_rssi: -40, min_rssi: -100, band_excellent: 60, band_good: 20 }),
      result({ total_aps: 3, avg_rssi: -95, min_rssi: -45, band_excellent: 0, band_good: 0 }), result({ avg_rssi: null, min_rssi: null }),
    ];
    for (const c of cases) expect(benchmarkScore(c)).toBe(before(c));
  });

  test('without a run, the bar is the rule: every part at its weight', () => {
    render(<BenchmarkScoreBar result={null} />);
    const figure = screen.getByRole('img', { name: /Benchmark score out of 100, in 4 parts/ });
    const parts = [...figure.querySelectorAll('[data-part][data-weight]')];
    expect(parts.map(p => [p.getAttribute('data-part'), p.getAttribute('data-weight')]))
      .toEqual(BENCHMARK_SCORE_PARTS.map(p => [p.key, String(p.weight)]));
    expect(figure.querySelector('[data-part="total"]')).toBeNull();
    for (const p of BENCHMARK_SCORE_PARTS) expect(figure.textContent).toContain(p.rule);
  });

  test('with a run, each part shows what it earned and the total is the SCORE', () => {
    const r = result();
    render(<BenchmarkScoreBar result={r} />);
    const figure = screen.getByTestId('benchmark-score-bar');
    const earned = benchmarkScoreParts(r);
    for (const { part, points } of earned) {
      expect(figure.querySelector(`[data-part="${part.key}"]`)!.getAttribute('data-points')).toBe(points.toFixed(1));
    }
    expect(figure.querySelector('[data-part="total"]')!.textContent).toContain(`This run: ${benchmarkScore(r)} of 100`);
    expect(figure.getAttribute('aria-label')).toContain(`Score for this run: ${benchmarkScore(r)}.`);
  });

  test('the card shows the rule before there is a run', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false }));
    render(<SettingsPage />);
    expect(await screen.findByText('HOW THE SCORE IS MADE')).toBeTruthy();
    expect(screen.getByTestId('benchmark-score-bar').querySelector('[data-part="total"]')).toBeNull();
  });
});

describe('which map is drawn', () => {
  test('the online host is read from the style chosen', () => {
    expect(styleHost(MAP_STYLES.DARK)).toBe(new URL(MAP_STYLES.DARK).host);
    expect(styleHost(MAP_STYLES.SATELLITE)).toBe(new URL(MAP_STYLES.SATELLITE.sources.satellite.tiles[0]).host);
    const { unmount } = render(<MapSourceChain mapStyle="SATELLITE" archive="unknown" />);
    expect(screen.getByTestId('map-source-chain').querySelector('[data-node="online"]')!.textContent)
      .toContain(styleHost(MAP_STYLES.SATELLITE)!);
    unmount();
  });

  test('with an archive, offline lands on it; without one, on the grid; unread, on neither', () => {
    const { unmount } = render(<MapSourceChain mapStyle="DARK" archive="ready" zoom={{ min: 0, max: 14 }} />);
    let figure = screen.getByRole('img', { name: /Offline, this machine would draw the archive/ });
    expect(figure.querySelector('[data-node="archive"]')!.getAttribute('data-on-path')).toBe('true');
    expect(figure.querySelector('[data-node="archive"]')!.textContent).toContain('installed · z0–z14');
    expect(figure.querySelector('[data-node="grid"]')!.getAttribute('data-on-path')).toBeNull();
    unmount();

    const second = render(<MapSourceChain mapStyle="DARK" archive="none" />);
    figure = screen.getByRole('img', { name: /Offline, this machine would draw the flat grid/ });
    expect(figure.querySelector('[data-node="grid"]')!.getAttribute('data-on-path')).toBe('true');
    expect(figure.querySelector('[data-node="archive"]')!.textContent).toContain('not installed');
    second.unmount();

    render(<MapSourceChain mapStyle="DARK" archive="unknown" />);
    figure = screen.getByTestId('map-source-chain');
    expect(figure.querySelectorAll('[data-node][data-on-path]')).toHaveLength(0);
    expect(figure.querySelector('[data-part="offline-verdict"]')).toBeNull();
  });

  test('the card draws it from the archive it read', async () => {
    scriptBaseline();
    whenInvoke('basemap_status', () => ({ installed: false, path: 'C:\\x\\basemap.pmtiles' }));
    setConfig({ mapStyle: 'DARK' });
    render(<SettingsPage />);
    const figure = await screen.findByTestId('map-source-chain');
    expect(figure.querySelector('[data-node="grid"]')!.getAttribute('data-on-path')).toBe('true');
  });
});

describe('the frame', () => {
  test('a drawing is laid out for the card it is in, not drawn at one width and stretched', () => {
    // Left at 640 units in a max-w-3xl box it filled half a wide card; scaled
    // to the card it became poster-sized. Laid out again, the text keeps its size.
    expect(diagramWidthFor(0)).toBe(640);
    expect(diagramWidthFor(600)).toBe(640);
    expect(diagramWidthFor(1200)).toBe(1000);
    expect(diagramWidthFor(5000)).toBe(1100);
    const rect = Element.prototype.getBoundingClientRect;
    Element.prototype.getBoundingClientRect = function () { return { width: 1200, height: 0 } as DOMRect; };
    try {
      render(<DiagramFrame title="T"><BenchmarkScoreBar result={null} /></DiagramFrame>);
      expect(screen.getByTestId('benchmark-score-bar').getAttribute('viewBox')).toBe('0 0 1000 ' + screen.getByTestId('benchmark-score-bar').getAttribute('viewBox')!.split(' ')[3]);
    } finally {
      Element.prototype.getBoundingClientRect = rect;
    }
  });
});
