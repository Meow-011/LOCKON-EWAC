/**
 * The survey map in the Reports page.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * This is the other map, and it has carried defects the live one had already been
 * fixed for — twice. The heatmap weighted an access point with **no reading** at
 * the top of its scale, and the same heatmap was drawn *over* the uncertainty
 * rings so switching it on erased them. Both were corrected on the live map and
 * neither reached here for six phases, because the two were separate
 * implementations and nothing compared them.
 *
 * `check:map` now holds their layer definitions to each other. What it cannot see
 * is the data: which access points reach the source, with what properties, under
 * which filter. That is what this covers.
 */
import { describe, expect, test, beforeEach, afterEach, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';

import { ReportMap } from '../../src/components/reports/ReportMap';
import { instances, markers, popups, resetMapStub } from './stubs/maplibre-gl';

const AP = (over: Record<string, unknown> = {}) => ({
  bssid: 'AA:BB:CC:DD:EE:01',
  ssid: 'TEST-NET',
  encryption: 'WPA2',
  rssi: -62,
  latitude: 13.7563,
  longitude: 100.5018,
  ...over,
});

const report = (aps: Record<string, unknown>[]) => ({
  id: 'WIFI-1',
  targetName: 'Test Survey',
  type: 'WIFI_WARDRIVE',
  timestamp: '2026-01-01T00:00:00Z',
  simulated: false,
  rawData: { accessPoints: aps, pathCoords: [[100.5, 13.75], [100.51, 13.76]] },
}) as any;

function mount(aps: Record<string, unknown>[], focusBssid: string | null = null) {
  render(<ReportMap report={report(aps)} focusBssid={focusBssid} />);
  const map = instances[0];
  // The component registers nothing until the style is ready, which in jsdom
  // only happens because the test says so.
  act(() => { map.emit('load'); });
  return map;
}

const apFeatures = (map: any) => map.record.data.get('aps-data')?.features ?? [];
const overlay = (map: any) => map.record.data.get('ap-uncertainty')?.features ?? [];
const mirrors = (map: any) => map.record.data.get('ap-mirror')?.features ?? [];
/** Open the POSITIONS chip, which is collapsed until the reader asks. */
const openPositions = () => act(() => { fireEvent.click(screen.getByRole('button', { name: /POSITIONS/ })); });

/*
  The installed offline archive, when a test wants one; null leaves the real
  module. Only *when* the style arrives matters here, as in basemapFallback.
*/
const archive = vi.hoisted(() => ({ style: null as unknown }));
vi.mock('../../src/lib/basemap', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/lib/basemap')>();
  return {
    ...real,
    resolveOfflineStyle: (async (...a: Parameters<typeof real.resolveOfflineStyle>) =>
      archive.style ?? real.resolveOfflineStyle(...a)) as typeof real.resolveOfflineStyle,
  };
});

beforeEach(() => {
  archive.style = null;
  resetMapStub();
  Object.defineProperty(window.navigator, 'onLine', { value: true, configurable: true });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('what reaches the map', () => {
  test('a mark carries the rule set\'s verdict, not the engine\'s boolean', () => {
    /*
      The report map was fixed for this first, under a comment reading "so a
      marker's colour and its row's severity cannot disagree". The assertion is
      here so that it stays true of this map too, not only of the live one.
    */
    const map = mount([AP({ encryption: 'WEP', is_vulnerable: false })]);
    expect(apFeatures(map)[0].properties.isHighRisk).toBe(true);
  });

  test('an access point with no reading is kept out of the heatmap', () => {
    // `interpolate` clamps outside its domain, so a null rssi would be weighted
    // at the *top* of the scale. This map carried that defect for six phases
    // after the live one was fixed.
    const map = mount([AP({ rssi: null })]);
    expect(apFeatures(map)[0].properties.hasReading).toBe(false);
  });

  test('a coordinate of exactly 0, 0 is an absent column, not the Atlantic', () => {
    const map = mount([AP({ latitude: 0, longitude: 0 })]);
    expect(apFeatures(map)).toHaveLength(0);
  });

  test('the equator is still a place', () => {
    const map = mount([AP({ latitude: 0, longitude: 100.5018 })]);
    expect(apFeatures(map)).toHaveLength(1);
  });
});

describe('the uncertainty overlay', () => {
  test('a stated radius becomes a ring', () => {
    const map = mount([AP({ location_error_m: 40 })]);
    const rings = overlay(map).filter((f: any) => f.properties.kind === 'ring');
    expect(rings).toHaveLength(1);
    expect(rings[0].geometry.type).toBe('Polygon');
  });

  test('this map draws every radius, however wide', () => {
    /*
      The one place the two maps legitimately differ, and the reason
      `uncertaintyFeatures` takes the limit as a parameter: the live map has every
      ring on screen at once and leaves the widest out, while this one has an
      OFF / HOVER / ALL control and can afford to draw them all.
    */
    const map = mount([AP({ location_error_m: 4000 })]);
    const rings = overlay(map).filter((f: any) => f.properties.kind === 'ring');
    expect(rings).toHaveLength(1);
  });

  test('an ambiguous access point gets a second candidate and a line, in their own source', () => {
    /*
      Separate from the rings so the ring control can filter one without the
      other. The line and the point are tagged by `kind`, which is what lets the
      circle layer avoid drawing a ring at every vertex of the line — a defect
      that existed while this map had its own inline builder with no such tag.
    */
    const map = mount([AP({
      location_error_m: 90,
      geometry_ambiguous: 1,
      location_mirror_lat: 13.7571,
      location_mirror_lon: 100.5018,
      location_mirror_distance_m: 89,
    })]);

    const kinds = mirrors(map).map((f: any) => f.properties.kind).sort();
    expect(kinds).toEqual(['link', 'mirror']);
    expect(overlay(map).every((f: any) => f.properties.kind === 'ring')).toBe(true);
  });

  test('a mirror flag with no stored coordinates draws no second candidate', () => {
    // The flag and the coordinates are independent columns; a flag on its own is
    // not a second position and must not become one.
    const map = mount([AP({ location_error_m: 90, geometry_ambiguous: 1 })]);
    expect(mirrors(map)).toHaveLength(0);
  });
});

describe('the track', () => {
  test('the route is drawn from the archive it belongs to', () => {
    const map = mount([AP()]);
    const path = map.record.data.get('gps-path');
    // One segment of two fixes: an archive with no times is drawn whole.
    expect(path.geometry.type).toBe('MultiLineString');
    expect(path.geometry.coordinates).toEqual([[[100.5, 13.75], [100.51, 13.76]]]);
    expect(map.record.data.get('gps-bridge').geometry.coordinates).toEqual([]);
  });

  /*
    A line said where the receiver was and nothing about the order: on a drive
    that came back along the street it left by, the start and the end could
    not be told apart.
  */
  test('the start and the end are marked, and arrows point the way it went', () => {
    const map = mount([AP()]);
    const ends = markers.filter(m => m.added && /track-/.test(m.element?.dataset.testid ?? ''));
    const at = (id: string) => ends.find(m => m.element?.dataset.testid === id)?.lngLat;
    expect(at('track-start')).toEqual([100.5, 13.75]);
    expect(at('track-end')).toEqual([100.51, 13.76]);

    const arrows = map.record.data.get('gps-path-arrows').features;
    expect(arrows.length).toBe(10);
    // The tip is the middle vertex; the route runs north-east, so each tip is
    // north-east of both its arms.
    for (const a of arrows) {
      const [arm1, tip, arm2] = a.geometry.coordinates;
      for (const arm of [arm1, arm2]) {
        expect(tip[0]).toBeGreaterThan(arm[0] - 1e-9);
        expect(tip[1]).toBeGreaterThan(arm[1] - 1e-9);
      }
    }
  });

  test('a route that ends where it began has one marker for both, and no arrows when it barely moved', () => {
    render(<ReportMap report={{ ...report([AP()]), rawData: { accessPoints: [AP()], pathCoords: [[100.5, 13.75], [100.50002, 13.75001]] } }} focusBssid={null} />);
    const map = instances[0];
    act(() => { map.emit('load'); });
    const ids = markers.filter(m => m.added).map(m => m.element?.dataset.testid);
    expect(ids).toContain('track-both');
    expect(ids).not.toContain('track-start');
    expect(map.record.data.get('gps-path-arrows').features).toHaveLength(0);
  });

  test('a survey framed on one spot is not zoomed down to a single street', () => {
    const map = mount([AP()]);
    expect(map.record.fitted.at(-1).options.maxZoom).toBeLessThanOrEqual(17);
  });
});

/*
  A survey that did not move cannot place anything: every estimate sits on the
  receiver. This map plotted them one by one, so a 75-radio stationary survey
  was one pile of overlapping red dots, read as 75 places. The live map had
  grouped them for a long time; both now use src/lib/map/unresolvedGroups.ts.
*/
describe('a survey that did not move', () => {
  const unlocated = (i: number, lat: number, extra: Record<string, unknown> = {}) =>
    AP({ bssid: `AA:BB:CC:DD:EE:1${i}`, location_resolved: false, latitude: lat, longitude: 100.5018, ...extra });

  test('unlocated access points become one counted circle per spot, not dots', () => {
    // Two stops about 330 m apart, and one access point that was placed.
    const map = mount([unlocated(1, 13.7563), unlocated(2, 13.75631, { encryption: 'OPEN' }), unlocated(3, 13.7593), AP()]);
    expect(apFeatures(map).map((f: any) => f.properties.bssid)).toEqual(['AA:BB:CC:DD:EE:01']);
    const groups = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(groups.map(g => g.element?.textContent).sort()).toEqual(['1', '2']);
    openPositions();
    const note = screen.getByTestId('unresolved-note').textContent;
    expect(note).toMatch(/3 of the 4 access points have no position/);
    // The fixture's route is about 1.5 km: these were missed at a stop, not by
    // a survey that never moved, and the note must not blame the route.
    expect(note).toMatch(/did not move far enough past them/);
    expect(note).not.toMatch(/too short/);
  });

  test('a survey that stood still says the route was too short', () => {
    const aps = [unlocated(1, 13.7563), unlocated(2, 13.75631)];
    render(<ReportMap report={{ ...report(aps), rawData: { accessPoints: aps, pathCoords: [[100.5018, 13.7563], [100.50182, 13.75631]] } }} focusBssid={null} />);
    act(() => { instances[0].emit('load'); });
    openPositions();
    expect(screen.getByTestId('unresolved-note').textContent)
      .toMatch(/None of the 2 access points has a position: the route is 2 m, too short to place any of them/);
  });

  test('the filter applies to the circles as it does to the dots', () => {
    mount([unlocated(1, 13.7563), unlocated(2, 13.75631, { encryption: 'OPEN' })]);
    openPositions();
    expect(screen.getByTestId('unresolved-note').textContent).toMatch(/None of the 2 access points has a position/);
    act(() => { screen.getByRole('button', { name: 'OPEN' }).click(); });
    const groups = markers.filter(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(groups.map(g => g.element?.textContent)).toEqual(['1']);
  });

  test('POSITIONS is a collapsed chip with its counts on it, and opens onto the whole note', () => {
    const ambiguousAp = AP({
      bssid: 'AA:BB:CC:DD:EE:31', geometry_ambiguous: 1,
      location_mirror_lat: 13.7571, location_mirror_lon: 100.5018, location_mirror_distance_m: 89,
    });
    mount([unlocated(1, 13.7563), unlocated(2, 13.7593), ambiguousAp, AP()]);
    const note = screen.getByTestId('position-note');
    const toggle = screen.getByRole('button', { name: /POSITIONS/ });
    // Collapsed: the counts, zero parts left out, and no paragraphs.
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(toggle.textContent).toBe('POSITIONS2 unplaced · 1 ambiguous');
    expect(note.textContent).not.toMatch(/roughly 95%/);
    expect(screen.queryByTestId('unresolved-note')).toBeNull();
    expect(screen.queryByTestId('mark-key')).toBeNull();
    // That they are estimates is in the tooltip while collapsed.
    expect(toggle.getAttribute('title')).toMatch(/^Estimates from signal measurements, not surveyed locations\./);
    expect(toggle.getAttribute('title')).toMatch(/2 of the 4 access points have no position/);
    // CRITERIA stays on the chip, open or not.
    expect(screen.getByTestId('criteria-open')).toBeTruthy();

    openPositions();
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(note.textContent).toMatch(/Estimates from signal measurements, not surveyed locations/);
    expect(note.textContent).toMatch(/roughly 95%/);
    expect(screen.getByTestId('unresolved-note').textContent).toMatch(/2 of the 4 access points have no position/);
    expect(note.textContent).toMatch(/1 access point has TWO equally good positions/);
    expect(screen.getByTestId('mark-key')).toBeTruthy();
    expect(screen.getByTestId('criteria-open')).toBeTruthy();

    openPositions();
    expect(screen.queryByTestId('mark-key')).toBeNull();
  });

  test('a hotspot moving with the rig is counted on its own, not as unplaced', () => {
    // It is drawn in the counted circles with the unlocated, but no route
    // places it, so "unplaced" is the number a better drive would reduce.
    mount([unlocated(1, 13.7563), unlocated(2, 13.75631, { location_moving: true }), AP()]);
    const toggle = screen.getByRole('button', { name: /POSITIONS/ });
    expect(toggle.textContent).toBe('POSITIONS1 unplaced · 1 moves with the rig');
    expect(toggle.getAttribute('title')).toMatch(/1 of the 3 access points have no position/);
    expect(toggle.getAttribute('title')).toMatch(/1 moves with the rig and has no position to find/);
    const group = markers.find(m => m.added && m.element?.dataset.testid === 'unresolved-group');
    expect(group?.element?.title).toMatch(/1 not located, 1 moving with the rig/);
    openPositions();
    expect(screen.getByTestId('moving-note').textContent).toMatch(/1 access point moves with the rig/);
  });

  test('with nothing unplaced or ambiguous the chip is a bare POSITIONS, still saying they are estimates', () => {
    mount([AP()]);
    const toggle = screen.getByRole('button', { name: /POSITIONS/ });
    expect(toggle.textContent).toBe('POSITIONS');
    expect(toggle.getAttribute('title')).toMatch(/not surveyed locations/);
  });
});

/*
  The basemap, on this map as on the dashboard's.

  This map had its own error handler, which switched to the flat grid for good
  on any error, one failed terrain tile included, and never looked for the
  installed archive. With an offline basemap and no network the dashboard and
  the PDF figure showed streets and this panel a black grid. Both maps now use
  src/lib/map/basemapFallback.ts.
*/
describe('when the basemap does not arrive', () => {
  const mountUnloaded = () => {
    render(<ReportMap report={report([AP()])} focusBssid={null} />);
    return instances[0];
  };
  const currentStyle = (map: any) => map.record.styles[map.record.styles.length - 1];

  test('one failed tile does not drop a basemap that then loads', () => {
    vi.useFakeTimers();
    const map = mountUnloaded();
    const before = map.record.styles.length;

    act(() => { map.emit('error', { sourceId: 'terrain-dem', error: new Error('tile 503') }); });
    act(() => { vi.advanceTimersByTime(1000); });
    act(() => { map.emit('load'); });
    act(() => { vi.advanceTimersByTime(2000); });

    expect(map.record.styles.length).toBe(before);
    expect(screen.queryByText(/BASEMAP OFFLINE/)).toBeNull();
  });

  test('a tile error once the layers are drawn leaves the basemap alone', () => {
    const map = mount([AP()]);
    const before = map.record.styles.length;
    act(() => { map.emit('error', { sourceId: 'carto', error: new Error('tile 503') }); });
    expect(map.record.styles.length).toBe(before);
    expect(screen.queryByText(/BASEMAP OFFLINE/)).toBeNull();
  });

  test('a style that cannot load falls back to the installed archive', async () => {
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };
    const map = mountUnloaded();
    act(() => { map.emit('error', { error: new Error('style 404') }); });
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    expect(currentStyle(map)).toBe(archive.style);
    expect(screen.getByText(/using the installed offline basemap/i)).toBeTruthy();
  });

  test('a start with no network uses the archive, not the grid', async () => {
    Object.defineProperty(window.navigator, 'onLine', { value: false, configurable: true });
    archive.style = { version: 8, name: 'installed archive', sources: {}, layers: [] };
    const map = mountUnloaded();
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(currentStyle(map)).toBe(archive.style);
  });

  test('with nothing installed, the grid is stated on the panel', () => {
    const map = mountUnloaded();
    act(() => { map.emit('error', { error: new Error('style 404') }); });
    expect(screen.getByText(/BASEMAP OFFLINE/)).toBeTruthy();
    expect(screen.getByText(/offline grid in use/)).toBeTruthy();
  });
});

/*
  The popups. Four copies of one popup lived in the two maps, and the Reports
  copies never said that an unresolved position is not a position; focusing a
  row and hovering its mark said different things. Both maps now build them in
  src/lib/map/popups.ts.
*/
describe('the popups', () => {
  const hover = (map: any) => {
    const feature = apFeatures(map)[0];
    act(() => {
      map.emit('mouseenter:aps-low-risk', { features: [feature], lngLat: { lng: 100.5, lat: 13.75 } });
      map.emit('mouseenter:aps-high-risk', { features: [feature], lngLat: { lng: 100.5, lat: 13.75 } });
    });
    return popups[popups.length - 1].html;
  };

  test('an unresolved position says it is not one', () => {
    // It has no dot to hover (see 'a survey that did not move'); its row in
    // the table focuses it, and that popup is the one that has to say so.
    const ap = AP({ location_resolved: false, geometry_ambiguous: 1 });
    mount([ap], ap.bssid as string);
    const html = popups[popups.length - 1].html;
    expect(html).toContain('POSITION UNRESOLVED');
    expect(html).not.toMatch(/1 of 2/);
  });

  test('hovering a mark and focusing its row say the same thing', () => {
    const ap = AP({ location_error_m: 42, location_method: 'bayesian_grid', vendor: 'Acme' });
    const map = mount([ap]);
    const hovered = hover(map);
    cleanup();
    resetMapStub();
    const focused = mount([ap], ap.bssid as string);
    expect(focused).toBeTruthy();
    expect(popups[popups.length - 1].html).toBe(hovered);
  });

  test('an SSID cannot close a tag', () => {
    const html = hover(mount([AP({ ssid: '</div><script>x</script>' })]));
    expect(html).not.toContain('<script>');
  });
});

/*
  UNCERTAINTY RING, now one component on both maps. This map draws every radius
  it is asked for, so ALL leaves nothing out for being too wide; what it can
  still not draw is a radius that was never stated.
*/
describe('UNCERTAINTY RING on the report map', () => {
  const fillFilter = (map: any) => [...map.record.filters].reverse().find((f: any) => f.id === 'ap-uncertainty-fill')?.filter;
  const fillVisibility = (map: any) => [...map.record.layout].reverse().find((l: any) => l.id === 'ap-uncertainty-fill' && l.prop === 'visibility')?.value;
  const survey = () => [
    AP({ location_error_m: 40 }),
    AP({ bssid: 'AA:BB:CC:DD:EE:02', latitude: 13.7573, location_error_m: 400 }),
    AP({ bssid: 'AA:BB:CC:DD:EE:03', latitude: 13.7583, location_error_m: null }),
  ];

  test('HOVER by default, ALL draws every ring, OFF hides them', () => {
    const map = mount(survey());
    expect(screen.getByTestId('ring-mode-HOVER').getAttribute('aria-pressed')).toBe('true');
    expect(fillFilter(map)).toEqual(['==', ['get', 'bssid'], '__none__']);
    fireEvent.click(screen.getByTestId('ring-mode-ALL'));
    expect(fillFilter(map)).toBeNull();
    expect(fillVisibility(map)).toBe('visible');
    fireEvent.click(screen.getByTestId('ring-mode-OFF'));
    expect(fillVisibility(map)).toBe('none');
  });

  test('a radius that was never stated is said in ALL under the control, and in the focus chip', () => {
    mount(survey(), 'AA:BB:CC:DD:EE:03');
    expect(screen.getByTestId('map-focus-ring').textContent).toBe('no stated radius');
    expect(screen.queryByTestId('ring-caveat')).toBeNull();
    fireEvent.click(screen.getByTestId('ring-mode-ALL'));
    // 400 m is drawn here: no limit, so nothing is "too wide".
    expect(screen.getByTestId('ring-caveat').textContent).toBe('Not drawn: 1 with no stated radius');
    expect(screen.getByTestId('ring-control').contains(screen.getByTestId('ring-caveat'))).toBe(true);
  });
});
