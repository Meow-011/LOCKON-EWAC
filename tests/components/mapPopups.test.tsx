/**
 * What a popup on either map tells the operator.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * There are six popup builders across the two maps and until now **none of them
 * had a single assertion**. The only mention of `setHTML` anywhere in `tests/`
 * was a sentence in a comment. They were untestable for one reason: the real
 * MapLibre needs WebGL, jsdom has none, so the pages holding a map could not be
 * rendered at all — which is why this is the first file to use the stub.
 *
 * A popup is where this application makes its most specific claims to an
 * operator: this radio is here, to within this radius, and there is or is not a
 * second position that fits equally well. Two defects were found in these
 * builders this session by reading them, which is not a method that scales.
 *
 * What the stub can and cannot say.
 *
 * It records the HTML each popup was given. So these tests assert what the
 * component *said*, which is the part that can be wrong in a way that matters.
 * Whether it then appears, where, and in a readable colour is not knowable in
 * jsdom and is not claimed here.
 */
import { describe, expect, test, beforeEach } from 'vitest';
import { act, render, screen, fireEvent } from '@testing-library/react';

import { MapView } from '../../src/components/dashboard/MapView';
import { useMissionStore } from '../../src/stores/missionStore';
import { instances, popups, markers, resetMapStub } from './stubs/maplibre-gl';
import { useUIStore } from '../../src/stores/uiStore';
import { whenInvoke } from './stubs/api-core';
import { apPopupFacts, positionQualifier } from '../../src/lib/map/popups';

const AP = (over: Record<string, unknown> = {}) => ({
  bssid: 'AA:BB:CC:DD:EE:01',
  ssid: 'TEST-NET',
  encryption: 'WPA2',
  vendor: 'Acme',
  rssi: -62,
  latitude: 13.7563,
  longitude: 100.5018,
  location_resolved: true,
  ...over,
});

/**
 * Render the live map with one access point in the store.
 *
 * `load` has to be fired by hand. The component draws nothing until the style is
 * ready -- deliberately, because MapLibre does not fire `load` when the style
 * request fails and the map is written around that -- so in jsdom, where no
 * network and no renderer exist, nothing is ever registered unless the test says
 * the style arrived. That is the stub earning its place rather than a limitation:
 * the same handle lets the fallback tests say the style *failed*.
 */
function mountWith(ap: Record<string, unknown>) {
  useMissionStore.setState({ accessPoints: new Map([[String(ap.bssid), ap as any]]) } as any);
  render(<MapView />);
  const map = instances[0];
  act(() => { map.emit('load'); });
  return map;
}

/**
 * Hover a plotted mark.
 *
 * The handler reads `e.features[0]`, which is what MapLibre hands it, so the
 * feature is taken from what the component actually pushed into the source
 * rather than invented here — a hand-written feature would test the test.
 */
function hoverFirstMark(map: any) {
  const data = map.record.data.get('aps-data');
  expect(data, 'nothing was pushed into aps-data').toBeTruthy();
  const feature = data.features[0];
  expect(feature, 'no access point reached the map').toBeTruthy();
  map.emit('mouseenter:aps-low-risk', { features: [feature], lngLat: { lng: 100.5, lat: 13.75 } });
  map.emit('mouseenter:aps-high-risk', { features: [feature], lngLat: { lng: 100.5, lat: 13.75 } });
  return popups[popups.length - 1];
}

beforeEach(() => {
  resetMapStub();
  whenInvoke('basemap_status', () => ({ installed: false, path: 'x', size_bytes: 0 }));
  useMissionStore.setState({ accessPoints: new Map(), pathCoords: [] } as any);
});

describe('the live map popup', () => {
  test('a reading that does not exist is n/r, never a number', async () => {
    /*
      `escapeHtml` maps null to the empty string, so an unguarded
      `${escapeHtml(props.rssi)} dBm` renders " dBm" — a blank where a
      measurement goes. The report's map had exactly that until this session.
    */
    const map = mountWith(AP({ rssi: null }));
    const popup = hoverFirstMark(map);
    expect(popup.html).toContain('n/r');
    expect(popup.html).not.toMatch(/>\s*dBm/);
  });

  test('a position with no stated radius says so rather than leaving a gap', () => {
    const map = mountWith(AP({ location_error_m: null }));
    const popup = hoverFirstMark(map);
    expect(popup.html).toContain('no stated radius');
  });

  test('a radius too wide for the live map to draw says so, on hover and on selection', () => {
    // Over RING_LIMIT_M (120 m): no ring under the cursor, so the popup has to
    // stop the bare dot reading as a precise one.
    const map = mountWith(AP({ location_error_m: 150 }));
    expect(hoverFirstMark(map).html).toMatch(/150 m, too wide to draw/);
    act(() => { useUIStore.getState().setSelectedBssid('AA:BB:CC:DD:EE:01'); });
    expect(popups[popups.length - 1].html).toMatch(/150 m, too wide to draw/);
    act(() => { useUIStore.getState().setSelectedBssid(null); });
  });

  test('a radius the live map draws carries no such note', () => {
    const map = mountWith(AP({ location_error_m: 90 }));
    expect(hoverFirstMark(map).html).not.toMatch(/too wide/);
  });

  test('a radius is printed with the estimator that produced it', () => {
    const map = mountWith(AP({ location_error_m: 42, location_method: 'bayesian_grid' }));
    const popup = hoverFirstMark(map);
    expect(popup.html).toMatch(/42 m/);
    expect(popup.html).toMatch(/Bayesian/i);
  });

  test('an ambiguous position says it is one of two, and how far apart', () => {
    /*
      The number that tells a reader what the ambiguity costs. Saying there are
      two candidates without saying they are ninety metres apart is the version
      the report's popup shipped with.
    */
    const map = mountWith(AP({
      location_error_m: 95,
      geometry_ambiguous: 1,
      location_mirror_lat: 13.7571,
      location_mirror_lon: 100.5018,
      location_mirror_distance_m: 89,
    }));
    const popup = hoverFirstMark(map);
    expect(popup.html).toMatch(/1 of 2/);
    expect(popup.html).toMatch(/89 m apart/);
  });

  test('one heard at two groups of places says it may be two radios, from the live map\'s own feature', () => {
    // v2.1.4: placed, but the readings point to a transmitter in each of two
    // groups of places. The popup reads the property MapView puts on the feature.
    const map = mountWith(AP({ location_error_m: 180, location_two_groups: true }));
    const html = hoverFirstMark(map).html;
    expect(html).toMatch(/heard at two groups of places: may be two radios with this address, or one that was carried/);
    expect(html).not.toMatch(/1 of 2/);
    // The flag is not trusted on a record with no position, and a plain one says nothing.
    expect(positionQualifier(apPopupFacts(AP({ location_resolved: false, location_two_groups: true }), false))).not.toMatch(/two groups/);
    expect(positionQualifier(apPopupFacts(AP({ location_error_m: 30 }), false))).not.toMatch(/two groups/);
    // The note alone, as an archive keeps it, is enough.
    const noted = AP({ location_error_m: 180, location_notes: JSON.stringify(['Heard at two groups of places 560 m apart, at -48 dBm and -51 dBm at best.']) });
    expect(positionQualifier(apPopupFacts(noted, false))).toMatch(/heard at two groups of places/);
  });

  test('an SSID cannot close a tag', () => {
    // MapLibre's `setHTML` assigns to `innerHTML`, and an SSID is chosen by
    // whoever owns the access point.
    const map = mountWith(AP({ ssid: '</div><script>x</script>' }));
    const popup = hoverFirstMark(map);
    expect(popup.html).not.toContain('<script>');
    expect(popup.html).toContain('&lt;script&gt;');
  });
});

describe('a popup for a radio with no position', () => {
  test('a hotspot that moved with the rig says so, not "drive past it"', () => {
    // Driving past a hotspot in your own car never places it: the unresolved
    // wording would send the operator round the block for nothing.
    const html = positionQualifier(apPopupFacts(AP({ location_resolved: false, location_moving: true }), false));
    expect(html).toContain('MOBILE DEVICE (moved with the survey vehicle)');
    expect(html).not.toContain('POSITION UNRESOLVED');
    expect(html).not.toMatch(/Drive or walk past/);
  });

  test('a parked survey still reads as unresolved', () => {
    const html = positionQualifier(apPopupFacts(AP({ location_resolved: false }), false));
    expect(html).toContain('POSITION UNRESOLVED');
    expect(html).not.toContain('MOBILE DEVICE');
  });

  test('one heard too far apart says so, not "moved with the survey vehicle"', () => {
    const html = positionQualifier(apPopupFacts(AP({ location_resolved: false, location_moving: true, location_apart: true }), false));
    expect(html).toContain('HEARD TOO FAR APART (does not fit one fixed transmitter)');
    expect(html).not.toContain('MOBILE DEVICE');
    expect(html).not.toContain('POSITION UNRESOLVED');
    expect(html).not.toMatch(/Drive or walk past/);
    // What would explain it, a loud fixed access point among them, not a verdict.
    expect(html).toMatch(/or a long-range or elevated access point\. Not placed;/);
    expect(html).not.toMatch(/more than one radio/);
  });

  test('one heard from only two places is marked at their middle, not where the receiver stood', () => {
    const two = AP({ location_resolved: false, location_notes: JSON.stringify(['Heard from only two places, 30.0 m apart: too few to locate this transmitter.']) });
    const html = positionQualifier(apPopupFacts(two, false));
    expect(html).toContain('POSITION UNRESOLVED');
    expect(html).toMatch(/Heard from only two places, too few for any estimator to run\. This mark is\s+the middle of the two/);
    expect(html).not.toMatch(/did not travel far enough/);
    // A parked receiver keeps its own words.
    expect(positionQualifier(apPopupFacts(AP({ location_resolved: false }), false))).toMatch(/did not travel far enough/);
  });
});

describe('what reaches the map at all', () => {
  test('an unresolved access point is not plotted as a position', () => {
    /*
      It is grouped into a counted marker instead, because every unresolved
      estimate lands on the receiver and drawing them individually stacks them
      into one pile that still reads as N separate places.
    */
    const map = mountWith(AP({ location_resolved: false }));
    const data = map.record.data.get('aps-data');
    expect(data.features).toHaveLength(0);
  });

  test('the dot carries the rule set\'s verdict, not the engine\'s boolean', () => {
    /*
      A WEP network is CRITICAL to the rule set whether or not `is_vulnerable` was
      set. This map asked the boolean until Phase 24, so the mark was green here
      and red in the document made from the same survey.
    */
    const map = mountWith(AP({ encryption: 'WEP', is_vulnerable: false }));
    const feature = map.record.data.get('aps-data').features[0];
    expect(feature.properties.isHighRisk).toBe(true);
  });

  test('an access point with no reading is kept out of the heatmap', () => {
    // `interpolate` clamps outside its domain, so a null rssi would be weighted
    // at the *top* of the scale — the brightest thing on a map of signal strength.
    const map = mountWith(AP({ rssi: null }));
    const feature = map.record.data.get('aps-data').features[0];
    expect(feature.properties.hasReading).toBe(false);
  });

  test('a coordinate of exactly 0, 0 is an absent column, not the Atlantic', () => {
    const map = mountWith(AP({ latitude: 0, longitude: 0 }));
    const uncertainty = map.record.data.get('ap-uncertainty');
    expect(uncertainty?.features ?? []).toHaveLength(0);
    /*
      The marker too, not only its ring. The marker loop checked `!= null` and
      `isNaN`, which 0, 0 passes, so the radio was drawn in the Gulf of Guinea
      with no ring around it -- the one place the overlay agreed it was absent.
    */
    expect(map.record.data.get('aps-data')?.features ?? []).toHaveLength(0);
  });

  test('a latitude out of range is not a marker either', () => {
    const map = mountWith(AP({ latitude: 95, longitude: 100.5 }));
    expect(map.record.data.get('aps-data')?.features ?? []).toHaveLength(0);
  });
});

describe('updating the live map', () => {
  test('a later batch sends a diff, and the map ends up holding every radio', () => {
    /*
      Every batch used to replace both sources whole. The second batch here
      moves one radio and adds another: it must reach the map as a diff, and
      what the map holds afterwards must be exactly what a full replacement
      would have left -- a diff that dropped or duplicated a radio would be a
      map that disagrees with the survey.
    */
    const first = AP({ bssid: 'AA:BB:CC:DD:EE:01', location_error_m: 40 });
    const others = Array.from({ length: 8 }, (_, i) =>
      AP({ bssid: `AA:BB:CC:DD:EE:1${i}`, longitude: 100.5018 + (i + 1) * 1e-3, location_error_m: 40 }));
    useMissionStore.setState({ accessPoints: new Map([first, ...others].map(a => [String(a.bssid), a as any])) } as any);
    render(<MapView />);
    const map = instances[0];
    act(() => { map.emit('load'); });
    const diffsBefore = map.record.diffs ?? 0;

    const moved = { ...first, latitude: 13.7570 };
    const added = AP({ bssid: 'AA:BB:CC:DD:EE:99', longitude: 100.52 });
    act(() => {
      useMissionStore.setState({
        accessPoints: new Map([moved, ...others, added].map(a => [String(a.bssid), a as any])),
      } as any);
    });

    expect((map.record.diffs ?? 0) - diffsBefore).toBeGreaterThan(0);
    const dots = map.record.data.get('aps-data').features;
    expect(dots.map((f: any) => f.id).sort()).toEqual([moved, ...others, added].map(a => a.bssid).sort());
    expect(dots.find((f: any) => f.id === first.bssid).geometry.coordinates[1]).toBe(13.7570);
    const rings = map.record.data.get('ap-uncertainty').features.filter((f: any) => f.properties.kind === 'ring');
    expect(new Set(rings.map((f: any) => f.id)).size).toBe(rings.length);
  });
});

describe('SPREAD', () => {
  /*
    Radios heard from a spot the receiver never moved far enough from are grouped
    into one counted marker, because their positions are all the receiver's own.
    SPREAD fans each group out so every radio can be clicked -- as dashed dots on
    a pixel ring, never at coordinates, since their positions are still unknown.
  */
  const unlocated = (i: number, over: Record<string, unknown> = {}) => AP({
    bssid: `AA:BB:CC:DD:EE:0${i}`, ssid: `NET-${i}`, location_resolved: false,
    latitude: 13.7563, longitude: 100.5018, ...over,
  });

  test('groups fan out into one clickable dot per radio, and fold back', () => {
    const aps = [1, 2, 3, 4, 5].map(i => unlocated(i, i === 2 ? { encryption: 'OPEN' } : {}));
    useMissionStore.setState({ accessPoints: new Map(aps.map(a => [String(a.bssid), a as any])) } as any);
    useUIStore.setState({ selectedBssid: null } as any);
    render(<MapView />);
    act(() => { instances[0].emit('load'); });

    const live = () => markers.filter(m => m.added && m.element);
    expect(live().map(m => m.element!.textContent)).toContain('5');

    fireEvent.click(screen.getByTestId('spread-toggle'));
    const spread = live().find(m => m.element!.dataset.testid === 'spread-group');
    expect(spread, 'the group was not spread').toBeTruthy();
    const dots = [...spread!.element!.querySelectorAll('[data-bssid]')] as HTMLElement[];
    expect(dots.map(d => d.dataset.bssid).sort()).toEqual(aps.map(a => a.bssid).sort());
    // Dashed: a dot here is a radio, not a position.
    expect(dots.every(d => d.className.includes('border-dashed'))).toBe(true);
    expect(dots.find(d => d.dataset.bssid === 'AA:BB:CC:DD:EE:02')!.className).toContain('border-risk-critical');

    act(() => { dots[0].click(); });
    expect(useUIStore.getState().selectedBssid).toBe(dots[0].dataset.bssid);

    fireEvent.click(screen.getByTestId('spread-toggle'));
    expect(live().some(m => m.element!.dataset.testid === 'spread-group')).toBe(false);
    expect(live().map(m => m.element!.textContent)).toContain('5');
  });

  test('with nothing unlocated there is nothing to spread, and no button', () => {
    useMissionStore.setState({ accessPoints: new Map([['AA:BB:CC:DD:EE:01', AP() as any]]) } as any);
    render(<MapView />);
    act(() => { instances[0].emit('load'); });
    expect(screen.queryByTestId('spread-toggle')).toBeNull();
  });
});

