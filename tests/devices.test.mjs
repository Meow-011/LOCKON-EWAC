/**
 * Tests for networks and the devices that broadcast them.
 *
 *     npm run test:devices
 *
 * Why this exists.
 *
 * A survey records BSSIDs, and the report counted and placed each as if it
 * were a separate transmitter. On the 510-network field drive they came from
 * about 250 devices; a router's 2.4 and 5 GHz networks were placed apart, or
 * one placed and its sibling not, from the same pass. These tests hold the
 * grouping rule (structure, then co-location, never motion), the pooled
 * position (better where it can be, never worse than a network's own), and
 * the wording a reader sees.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  macOctets,
  isLocallyAdministered,
  structuralKeys,
  footprintOf,
  coLocated,
  groupDevices,
  pooledHistory,
  bandOf,
  resolveDevices,
  deviceCount,
  networksFromDevices,
  deviceShareLabel,
  hiddenSiblingLabel,
  isPlacedWithDevice,
  isHiddenSsid,
  PLACED_WITH_DEVICE_LABEL,
  estimateLocation,
  expectedRssi,
  mPerDegLon,
  M_PER_DEG_LAT,
  DEVICE_GATE_FLOOR_M,
  DEVICE_LA_LAST_OCTET_WINDOW,
  DEVICE_PREFIX_OCTETS,
  LOCALIZATION_VERSION,
  describeLocalizationMethodology,
  estimateFields,
  historyFromReadings,
  positionCodes,
  apPopupFacts,
  apPopupHtml,
  routeAdvice,
  groupUnresolved,
  mergeNearbyGroups,
  unresolvedGroupTitle,
} from '../.test-build/devices.mjs';

const LAT = 13.7563;
const LON = 100.5018;
const M_LON = mPerDegLon(LAT);
/** A point `east`, `north` metres from the origin. */
const at = (east, north) => ({ lat: LAT + north / M_PER_DEG_LAT, lon: LON + east / M_LON });
const distM = (a, b) => Math.hypot((a.lon - b.lon) * M_LON, (a.lat - b.lat) * M_PER_DEG_LAT);

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function gauss(rng, sd) {
  const u = Math.max(1e-9, rng()), v = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v) * sd;
}

/** A reading at `place` of a transmitter at `ap`, from the radio model, with optional shadowing. */
function reading(place, ap, frequency = 2437, rng = null, sigma = 6) {
  const d = Math.max(1, distM(place, ap));
  const rssi = Math.round(expectedRssi(d, frequency) + (rng ? gauss(rng, sigma) : 0));
  return { ...place, rssi, frequency };
}

/** Readings along an east-west road `north` metres from the origin, every `step` m. */
function road(ap, { north = -20, from = -300, to = 300, step = 20, frequency = 2437, rng = null, phase = 0 } = {}) {
  const out = [];
  for (let e = from + phase; e <= to; e += step) {
    const r = reading(at(e, north), ap, frequency, rng);
    if (r.rssi >= -92) out.push(r);
  }
  return out;
}

// ── Structure ───────────────────────────────────────────────────────────────

test('networks whose addresses share the first five octets are candidates for one device', () => {
  assert.equal(DEVICE_PREFIX_OCTETS, 5);
  const keys = structuralKeys(['00:11:22:33:44:55', '00:11:22:33:44:56', '00:11:22:33:44:a0', '00:11:22:33:45:55']);
  assert.equal(keys.get('00:11:22:33:44:55'), keys.get('00:11:22:33:44:56'));
  assert.equal(keys.get('00:11:22:33:44:55'), keys.get('00:11:22:33:44:a0'), 'no last-octet window for global addresses');
  assert.notEqual(keys.get('00:11:22:33:44:55'), keys.get('00:11:22:33:45:55'));
  assert.deepEqual(macOctets('AA-bb-CC-dd-EE-ff'), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
  assert.equal(macOctets('not a mac'), null);
  assert.ok(structuralKeys(['nope']).get('nope'), 'a non-address still gets a key of its own');
});

test('a randomised address is not grouped by its prefix', () => {
  assert.ok(isLocallyAdministered(macOctets('02:11:22:33:44:55')));
  assert.ok(!isLocallyAdministered(macOctets('00:11:22:33:44:55')));
  const keys = structuralKeys([
    '00:11:22:33:44:55',
    // The device's own address with the local bit set: joins.
    '02:11:22:33:44:57',
    // Same middle octets, last octet too far off: does not.
    `02:11:22:33:44:${(0x55 + DEVICE_LA_LAST_OCTET_WINDOW + 1).toString(16)}`,
    // Random addresses, as a phone hotspot uses.
    'da:a1:19:5c:3e:01',
    'da:a1:19:5c:3e:02',
    '7e:04:00:9a:10:01',
  ]);
  assert.equal(keys.get('02:11:22:33:44:57'), keys.get('00:11:22:33:44:55'));
  assert.notEqual(keys.get(`02:11:22:33:44:${(0x55 + DEVICE_LA_LAST_OCTET_WINDOW + 1).toString(16)}`), keys.get('00:11:22:33:44:55'));
  // Forty shared bits are not chance: two local addresses with one prefix are one source.
  assert.equal(keys.get('da:a1:19:5c:3e:01'), keys.get('da:a1:19:5c:3e:02'));
  assert.notEqual(keys.get('7e:04:00:9a:10:01'), keys.get('da:a1:19:5c:3e:01'));
});

// ── Co-location ─────────────────────────────────────────────────────────────

test('siblings heard from the same stretch of road are one device', () => {
  const ap = at(0, 0);
  const g = groupDevices([
    { bssid: '00:11:22:33:44:55', history: road(ap), moving: false },
    { bssid: '00:11:22:33:44:56', history: road(ap, { frequency: 5180 }), moving: false },
  ]);
  assert.deepEqual(g.devices, [['00:11:22:33:44:55', '00:11:22:33:44:56']]);
  assert.equal(g.candidateGroups, 1);
  assert.equal(g.failedGate, 0);
});

test('siblings heard loudest far apart stay two devices', () => {
  // Consecutive addresses, as an office's access points have, 400 m apart.
  const g = groupDevices([
    { bssid: '00:11:22:33:44:10', history: road(at(-300, 0), { from: -600, to: 600 }), moving: false },
    { bssid: '00:11:22:33:44:20', history: road(at(100, 0), { from: -600, to: 600 }), moving: false },
  ]);
  assert.equal(g.devices.length, 2);
  assert.equal(g.failedGate, 1);
});

test('the gate allows a weak single reading the range it implies', () => {
  // Heard once each, at -80 dBm, from places 60 m apart: the readings put each
  // transmitter about 40 m from its spot, so one box between them fits both.
  const a = { ...at(-30, 0), rssi: -80, frequency: 2437 };
  const b = { ...at(30, 0), rssi: -80, frequency: 2437 };
  assert.ok(coLocated(footprintOf([a]), footprintOf([b])));
  // The same two places at -45 dBm: each transmitter within metres of its spot.
  assert.ok(!coLocated(footprintOf([{ ...a, rssi: -45 }]), footprintOf([{ ...b, rssi: -45 }])));
  // Within the floor, whatever the readings say.
  const near = { ...at(-30 + DEVICE_GATE_FLOOR_M - 1, 0), rssi: -45, frequency: 2437 };
  assert.ok(coLocated(footprintOf([{ ...a, rssi: -45 }]), footprintOf([near])));
});

test('grouping is complete linkage: a chain of neighbours is not one device', () => {
  // Strong single readings 35 m apart in a row: A-B and B-C pass, A-C does not.
  const one = (e) => [{ ...at(e, 0), rssi: -40, frequency: 2437 }];
  const g = groupDevices([
    { bssid: '00:11:22:33:44:01', history: one(0), moving: false },
    { bssid: '00:11:22:33:44:02', history: one(35), moving: false },
    { bssid: '00:11:22:33:44:03', history: one(70), moving: false },
  ]);
  assert.equal(g.devices.length, 2, JSON.stringify(g.devices));
  assert.equal(g.failedGate, 1);
});

test('a network with no positioned reading cannot be gated and stays on its own', () => {
  const g = groupDevices([
    { bssid: '00:11:22:33:44:55', history: road(at(0, 0)), moving: false },
    { bssid: '00:11:22:33:44:56', history: [], moving: false },
  ]);
  assert.equal(g.devices.length, 2);
});

test('the gate keeps a real dual-band device together and splits neighbours apart', () => {
  // Shadowing drawn independently per band, the worst case for keeping them
  // together; a reading every 20 m, as on a drive at road speed.
  let together = 0, split = 0;
  const runs = 100;
  for (let s = 1; s <= runs; s++) {
    const rng = mulberry32(400 + s);
    const phase = rng() * 20;
    const h24 = road(at(0, 0), { rng, phase });
    const h5 = road(at(0, 0), { rng, phase, frequency: 5180 });
    const other = road(at(150, 0), { rng, phase });
    if (coLocated(footprintOf(h24), footprintOf(h5))) together++;
    if (!coLocated(footprintOf(h24), footprintOf(other))) split++;
  }
  assert.ok(together >= 95, `one device together in ${together}/${runs}`);
  assert.ok(split >= 75, `devices 150 m apart split in ${split}/${runs}`);
});

// ── Pooled readings ─────────────────────────────────────────────────────────

test('pooling merges one band across networks and keeps the bands apart', () => {
  assert.equal(bandOf(2437), '2.4');
  assert.equal(bandOf(2437000), '2.4', 'kHz is normalised');
  assert.equal(bandOf(5180), '5');
  assert.equal(bandOf(5975), '6');
  assert.equal(bandOf(null), '?');
  const spot = at(0, 0);
  const pooled = pooledHistory([
    [{ ...spot, rssi: -60, frequency: 2412 }],
    [{ ...spot, rssi: -58, frequency: 2412, count: 3 }],
    [{ ...spot, rssi: -66, frequency: 5180 }],
  ]);
  assert.equal(pooled.length, 2, 'one cell per band at one spot');
  const b24 = pooled.find(o => bandOf(o.frequency) === '2.4');
  const b5 = pooled.find(o => bandOf(o.frequency) === '5');
  assert.equal(b24.rssi, -58, 'the strongest reading of the band');
  assert.equal(b24.count, 4, 'and the count of all of them');
  // The per-band offset is the band correction each reading still carries.
  assert.equal(b5.frequency, 5180);
});

// ── Devices, resolved ───────────────────────────────────────────────────────

/** A network heard only from around one spot: too little travel to place alone. */
function parkedAt(place, ap, frequency) {
  const out = [];
  for (let i = 0; i < 6; i++) out.push(reading(at(place[0] + (i % 3) * 3, place[1] + Math.floor(i / 3) * 3), ap, frequency));
  return out;
}

const input = (bssid, ssid, history) => ({
  bssid, ssid, history, estimate: history.length ? estimateLocation(history, 'bayesian_grid') : null,
});

test('two networks of one box, each heard from one spot, are placed together', async () => {
  // The 2.4 GHz network heard from a stop west of the box, the 5 GHz one from
  // a stop east of it. Neither alone has a baseline; together they have 60 m.
  const ap = at(0, 25);
  const a = input('00:11:22:33:44:55', 'Office', parkedAt([-30, 0], ap, 2437));
  const b = input('00:11:22:33:44:56', 'Office-5G', parkedAt([30, 0], ap, 5180));
  assert.equal(a.estimate.resolved, false);
  assert.equal(b.estimate.resolved, false);

  const { outcomes, summary } = await resolveDevices([a, b], 'bayesian_grid');
  for (const bssid of [a.bssid, b.bssid]) {
    const o = outcomes.get(bssid);
    assert.ok(o.estimate, `${bssid} was not placed with its device`);
    assert.notEqual(o.estimate.resolved, false);
    assert.equal(o.estimate.pooledWith, 2);
    assert.match(o.estimate.notes[0], /^Placed with its device/);
    assert.match(o.estimate.notes[0], /2\.4 and 5 GHz/);
    assert.equal(o.fields.device_networks, 2);
    assert.equal(o.fields.device_id, a.bssid);
    const fields = estimateFields(o.estimate);
    assert.equal(fields.location_pooled, true);
    assert.ok(isPlacedWithDevice({ ...fields }));
  }
  assert.equal(outcomes.get(a.bssid).fields.device_index, 1);
  assert.equal(outcomes.get(b.bssid).fields.device_index, 2);
  assert.equal(summary.devices, 1);
  assert.equal(summary.resolvedAlone, 0);
  assert.equal(summary.resolvedAfter, 2);
  assert.equal(summary.placedWithDevice, 2);
  assert.equal(summary.devicesPlacedBefore, 0);
  assert.equal(summary.devicesPlacedAfter, 1);
  // The box is between the stops, not on either.
  const e = outcomes.get(a.bssid).estimate;
  assert.ok(distM(e, ap) <= e.errorRadiusM, `${distM(e, ap).toFixed(1)} m off, radius ${e.errorRadiusM.toFixed(1)} m`);
});

test("a network's own estimate is applied with location_pooled false", () => {
  const own = estimateLocation(road(at(0, 0)), 'bayesian_grid');
  assert.equal(estimateFields(own).location_pooled, false);
  assert.equal(estimateFields(null).location_pooled, false);
  // v2.1.0: the flag that tells one heard too far apart from a hotspot.
  assert.equal(estimateFields(own).location_apart, false);
  assert.equal(estimateFields(null).location_apart, false);
  const apart = estimateFields({ ...own, resolved: false, moving: true, apart: true, errorRadiusM: null, confidence: null });
  assert.equal(apart.location_apart, true);
  assert.equal(apart.location_moving, true);
  assert.equal(apart.location_resolved, false);
});

test('a network placed alone keeps its own position unless the device does better', async () => {
  const ap = at(0, 25);
  // Well placed alone: an L-shaped drive past it.
  const good = [...road(ap, { north: 0 }), ...Array.from({ length: 20 }, (_, i) => reading(at(60, -100 + i * 10), ap))];
  const a = input('00:11:22:33:44:55', 'Office', good);
  // Its sibling heard from one stop only.
  const b = input('00:11:22:33:44:56', 'Office-5G', parkedAt([-30, 0], ap, 5180));
  const { outcomes } = await resolveDevices([a, b], 'bayesian_grid');
  const oa = outcomes.get(a.bssid);
  const ob = outcomes.get(b.bssid);
  // The sibling takes the device's position: it had none.
  assert.ok(ob.estimate);
  // The well-placed one keeps its own unless the pooled radius is smaller and agrees.
  if (oa.estimate) {
    assert.ok(oa.estimate.errorRadiusM < a.estimate.errorRadiusM);
    assert.ok(distM(oa.estimate, a.estimate) <= oa.estimate.errorRadiusM + a.estimate.errorRadiusM);
  }
});

test('a device estimate that disagrees with a network placed alone does not replace it', async () => {
  // A well-placed network, and a structural sibling that the gate admits but
  // whose pooled fit lands elsewhere: forced here by handing the network an
  // own estimate far from its readings.
  const ap = at(0, 25);
  const h = road(ap, { north: 0 });
  const own = { ...estimateLocation(h, 'bayesian_grid') };
  const far = { ...own, ...at(0, 600), errorRadiusM: 10, resolved: true };
  const { outcomes, summary } = await resolveDevices([
    { bssid: '00:11:22:33:44:55', ssid: 'A', history: h, estimate: far },
    { bssid: '00:11:22:33:44:56', ssid: 'B', history: road(ap, { north: 0, frequency: 5180 }), estimate: estimateLocation(road(ap, { north: 0, frequency: 5180 }), 'bayesian_grid') },
  ], 'bayesian_grid');
  assert.equal(outcomes.get('00:11:22:33:44:55').estimate, null);
  assert.ok(summary.keptOwnInconsistent >= 1);
});

test('a network that moves with the rig is never pooled into a fixed device', async () => {
  const ap = at(0, 25);
  const fixed = input('00:11:22:33:44:55', 'Office', parkedAt([-30, 0], ap, 2437));
  // Its sibling is a hotspot in the car: heard strongly across 1.4 km.
  const tether = [];
  for (let e = -700; e <= 700; e += 20) tether.push({ ...at(e, 0), rssi: -40, frequency: 2437 });
  const moving = input('00:11:22:33:44:56', 'Car', tether);
  assert.equal(moving.estimate.moving, true);
  const { outcomes, summary } = await resolveDevices([fixed, moving], 'bayesian_grid');
  assert.equal(summary.devices, 2, 'the moving sibling is a device of its own');
  assert.equal(outcomes.get(moving.bssid).estimate, null);
  assert.equal(outcomes.get(fixed.bssid).estimate, null, 'nothing to pool the fixed one with');
  assert.equal(outcomes.get(moving.bssid).fields.device_networks, 1);
});

/*
  Code G through the device pass (review of v2.1.4, finding 1). One BSSID of a
  router is cloned across the site, and the router broadcasts another network.
  The cloned one was marked heard at two groups of places, then took the
  position pooled from both, which seldom reads as two radios, and lost the
  mark: 224 of 287 simulated runs. Port Kestrel, free space with 3 dB of fading.
*/
const KESTREL = { lat: 19.8421, lon: -141.2367 };
const kestrelAt = (east, north) => ({ lat: KESTREL.lat + north / M_PER_DEG_LAT, lon: KESTREL.lon + east / mPerDegLon(KESTREL.lat) });
const kestrelM = (a, b) => Math.hypot((a.lon - b.lon) * mPerDegLon(KESTREL.lat), (a.lat - b.lat) * M_PER_DEG_LAT);

/** Heard on two 500 m roads, 30 m beyond a radio at 0 and one `apart` m east, a scan every 25 m. */
function twoRoads(rng, radios, apart, frequency, eirpDbm, heard = () => true) {
  const out = [];
  for (const east of [-30, apart + 30]) {
    for (let north = -250; north <= 250; north += 25) {
      const e = east + gauss(rng, 2), n = north + gauss(rng, 2);
      const rssi = Math.round(Math.max(...radios.map(r => eirpDbm - 20 * Math.log10(Math.max(1, Math.hypot(e - r, n)))
        - 20 * Math.log10(frequency) + 27.55 + gauss(rng, 3))));
      if (rssi >= -91 && heard(east, north)) out.push({ ...kestrelAt(e, n), rssi, frequency, hdop: 0.8 });
    }
  }
  return historyFromReadings(out);
}
const cloned = '00:00:5e:00:53:10';
const guest = '00:00:5e:00:53:11';
const fiveGhz = '00:00:5e:00:53:12';
const G_NOTE = /^Heard at two groups of places \d+ m apart/;

test('a network marked at two groups of places keeps the mark and its note on its device\'s position', async () => {
  let marked = 0, genuine = 0, ownGenuine = 0;
  for (const apart of [400, 500, 700]) {
    for (let seed = 1; seed <= 6; seed++) {
      const rng = mulberry32(seed * 7919 + apart);
      const inputs = [
        input(cloned, 'Office', twoRoads(rng, [0, apart], apart, 2437, 20)),
        input(guest, 'Guest', twoRoads(rng, [0], apart, 2437, 20)),
        input(fiveGhz, 'Office-5G', twoRoads(rng, [0], apart, 5180, 23)),
      ];
      const own = inputs[0].estimate;
      if (!own.twoGroups) continue;
      const { outcomes, summary } = await resolveDevices(inputs, 'bayesian_grid');
      const o = outcomes.get(cloned);
      if (o.fields.device_networks !== 3) continue;   // the gate split it: it keeps its own
      marked++;
      const what = `${apart} m, seed ${seed}`;
      assert.equal(o.estimate.twoGroups, true, `${what}: the device pass dropped the mark`);
      assert.equal(o.estimate.notes[0], own.notes[0], what);
      assert.equal(o.estimate.notes.filter(n => G_NOTE.test(n)).length, 1, what);
      assert.match(o.estimate.notes[1], /^Placed with its device: the position is that of the 2 other networks this device broadcasts, their readings pooled\. This network's own readings were left out, because part of them may be another radio's\./, what);
      assert.equal(summary.markedTookDevice, 1);

      // What an archive keeps, and what the report prints from it.
      const fields = estimateFields(o.estimate);
      assert.equal(fields.location_two_groups, true, what);
      assert.equal(fields.location_pooled, true, what);
      const codes = positionCodes({ latitude: o.estimate.lat, longitude: o.estimate.lon, ...fields });
      assert.ok(codes.includes('G') && codes.includes('D'), `${what}: ${codes}`);

      // The genuine radio's position, from the readings that are only its own.
      const alone = estimateLocation(pooledHistory([inputs[1].history, inputs[2].history]), 'bayesian_grid');
      assert.deepEqual([o.estimate.lat, o.estimate.lon, o.estimate.errorRadiusM], [alone.lat, alone.lon, alone.errorRadiusM], what);
      if (kestrelM(o.estimate, KESTREL) <= o.estimate.errorRadiusM) genuine++;
      if (kestrelM(own, KESTREL) <= own.errorRadiusM) ownGenuine++;

      // Its siblings are not marked, and nothing of the clone is in their position.
      for (const b of [guest, fiveGhz]) {
        const sibling = outcomes.get(b).estimate;
        if (!sibling) continue;
        assert.notEqual(sibling.twoGroups, true, what);
        assert.equal(sibling.pooledWith, 2, what);
        assert.match(sibling.notes[0], /^Placed with its device: the readings of 2 of the 3 networks this device broadcasts were pooled into one position; the other was heard at two groups of places, and left out/, what);
        assert.deepEqual([sibling.lat, sibling.lon], [alone.lat, alone.lon], what);
      }
    }
  }
  assert.ok(marked >= 10, `only ${marked} of 18 marked`);
  assert.ok(genuine >= 0.9 * marked, `the radius covers the genuine radio in ${genuine} of ${marked}`);
  assert.ok(ownGenuine < genuine, 'its own estimate would have done as well');
});

test('with one other network, a marked one takes that network\'s position and the other keeps its own', async () => {
  const rng = mulberry32(3);
  const inputs = [
    input(cloned, 'Office', twoRoads(rng, [0, 500], 500, 2437, 20)),
    input(guest, 'Guest', twoRoads(rng, [0], 500, 2437, 20)),
  ];
  assert.equal(inputs[0].estimate.twoGroups, true);
  const { outcomes } = await resolveDevices(inputs, 'bayesian_grid');
  const o = outcomes.get(cloned);
  assert.equal(o.estimate.lat, inputs[1].estimate.lat);
  assert.equal(o.estimate.twoGroups, true);
  assert.match(o.estimate.notes[1], /^Placed with its device: the position is that of the other network this device broadcasts\. This network's own readings were left out/);
  assert.equal(outcomes.get(guest).estimate, null);
  assert.equal(inputs[1].estimate.twoGroups, undefined, 'the network it took the position of is not marked');
});

test('a marked network places no sibling, and keeps its own position when no other could be placed', async () => {
  const rng = mulberry32(3);
  const inputs = [
    input(cloned, 'Office', twoRoads(rng, [0, 500], 500, 2437, 20)),
    // Heard from one spot by the genuine radio: no position of its own.
    input(guest, 'Guest', twoRoads(rng, [0], 500, 2437, 20, (east, north) => east < 0 && north === 0)),
  ];
  assert.equal(inputs[0].estimate.twoGroups, true);
  assert.equal(inputs[1].estimate.resolved, false);
  const { outcomes, summary } = await resolveDevices(inputs, 'bayesian_grid');
  assert.equal(outcomes.get(cloned).fields.device_networks, 2);
  assert.equal(outcomes.get(guest).estimate, null, 'a sibling was placed from readings that may be another radio\'s');
  assert.equal(outcomes.get(cloned).estimate, null);
  assert.equal(summary.placedWithDevice, 0);
  assert.equal(summary.resolvedAfter, 1);
});

test('moving siblings form one device with no position', async () => {
  const tether = (f) => {
    const out = [];
    for (let e = -700; e <= 700; e += 20) out.push({ ...at(e, 0), rssi: -42, frequency: f });
    return out;
  };
  const { outcomes } = await resolveDevices([
    input('da:a1:19:5c:3e:01', 'Phone', tether(2437)),
    input('da:a1:19:5c:3e:02', 'Phone-5G', tether(5180)),
  ], 'bayesian_grid');
  const o = outcomes.get('da:a1:19:5c:3e:01');
  assert.equal(o.fields.device_networks, 2);
  assert.equal(o.estimate, null);
});

test('a hidden network on a device with a named one is named by it', async () => {
  const ap = at(0, 0);
  const { outcomes, summary } = await resolveDevices([
    input('00:11:22:33:44:55', 'CafeWiFi', road(ap)),
    input('00:11:22:33:44:56', '', road(ap, { frequency: 5180 })),
    input('00:11:22:33:44:57', null, road(ap)),
    input('00:11:22:33:44:58', 'CafeWiFi', road(ap, { frequency: 5180 })),
    input('00:11:22:33:44:59', 'Cafe-Staff', road(ap)),
  ], 'bayesian_grid');
  assert.equal(outcomes.get('00:11:22:33:44:56').fields.device_named_ssid, 'CafeWiFi', 'the most common name');
  assert.equal(outcomes.get('00:11:22:33:44:57').fields.device_named_ssid, 'CafeWiFi');
  assert.equal(outcomes.get('00:11:22:33:44:55').fields.device_named_ssid, null, 'only hidden networks are named by a sibling');
  assert.equal(summary.hiddenAttributed, 2);
  const label = hiddenSiblingLabel({ ssid: '', ...outcomes.get('00:11:22:33:44:56').fields });
  assert.equal(label, 'hidden network on the same device as CafeWiFi');
  assert.equal(hiddenSiblingLabel({ ssid: 'Named', device_named_ssid: 'X' }), null);
  assert.equal(hiddenSiblingLabel({ ssid: '' }), null, 'an archive from before devices says nothing');
  assert.ok(isHiddenSsid('\u0000\u0000'));
  assert.ok(isHiddenSsid('   '));
  assert.ok(!isHiddenSsid('a'));
});

test('a pooled device covers its transmitter at the stated radius', async () => {
  // A dual-band device on an L-shaped drive, shadowing independent per band
  // and per place. The pooled radius has to cover as a network's own does.
  const ap = at(10, 30);
  let covered = 0, placed = 0;
  const runs = 60;
  for (let s = 1; s <= runs; s++) {
    const rng = mulberry32(900 + s);
    const leg = (f) => [
      ...road(ap, { north: 0, from: -150, to: 60, step: 10, frequency: f, rng }),
      ...Array.from({ length: 20 }, (_, i) => reading(at(60, -40 + i * 10), ap, f, rng)).filter(r => r.rssi >= -92),
    ];
    const { outcomes } = await resolveDevices([
      input('00:11:22:33:44:55', 'A', leg(2437)),
      input('00:11:22:33:44:56', 'A-5G', leg(5180)),
    ], 'bayesian_grid');
    const e = outcomes.get('00:11:22:33:44:55').estimate;
    if (!e) continue;
    placed++;
    if (distM(e, ap) <= e.errorRadiusM) covered++;
  }
  assert.ok(placed > 0, 'pooling never applied');
  assert.ok(covered / placed >= 0.9, `pooled radius covered ${covered}/${placed}`);
});

// ── What a reader sees ──────────────────────────────────────────────────────

test('the headline counts networks and the devices they came from', () => {
  assert.equal(networksFromDevices(510, 251), '510 networks (BSSIDs) from about 251 devices');
  assert.equal(networksFromDevices(1, 1), '1 network (BSSID) from about 1 device');
  assert.equal(networksFromDevices(7, null), '7 networks (BSSIDs)');
  const aps = [
    { bssid: 'aa:aa:aa:aa:aa:01', device_id: 'aa:aa:aa:aa:aa:01', device_networks: 2 },
    { bssid: 'aa:aa:aa:aa:aa:02', device_id: 'AA:AA:AA:AA:AA:01', device_networks: 2 },
    { bssid: 'bb:bb:bb:bb:bb:01', device_id: 'bb:bb:bb:bb:bb:01', device_networks: 1 },
  ];
  assert.deepEqual(deviceCount(aps), { networks: 3, devices: 2 });
  assert.equal(deviceCount([...aps, { bssid: 'cc:cc:cc:cc:cc:01' }]), null, 'an archive from before devices is not counted as one device per network');
  assert.equal(deviceCount([]), null);
});

test('a network says which share of its device it is', () => {
  assert.equal(deviceShareLabel({ device_networks: 3, device_index: 1 }), '1 of 3 networks on this device');
  assert.equal(deviceShareLabel({ device_networks: 1, device_index: 1 }), null);
  assert.equal(deviceShareLabel({}), null);
  assert.equal(isPlacedWithDevice({ location_pooled: true }), true);
  assert.equal(isPlacedWithDevice({ location_pooled: true, location_resolved: false }), false);
  assert.equal(PLACED_WITH_DEVICE_LABEL, 'placed with its device');
});

test('the map popup names the device and a pooled position', () => {
  const ap = {
    bssid: '00:11:22:33:44:56', ssid: '', rssi: -70, encryption: 'WPA2',
    location_method: 'bayesian_grid', location_error_m: 30, location_resolved: true,
    location_pooled: true, device_networks: 3, device_index: 2, device_named_ssid: 'Cafe <WiFi>',
  };
  const html = apPopupHtml(apPopupFacts(ap, false));
  assert.match(html, /hidden network on the same device as Cafe &lt;WiFi&gt; \(2 of 3 networks on this device\)/);
  assert.match(html, /placed with its device: pooled from its networks/);
  // Marked G, its own readings were left out of that position.
  const marked = apPopupHtml(apPopupFacts({ ...ap, location_two_groups: true }, false));
  assert.match(marked, /placed with its device: the position of the device's other networks/);
  assert.match(marked, /heard at two groups of places/);
  assert.doesNotMatch(marked, /pooled/);
  const plain = apPopupHtml(apPopupFacts({ bssid: 'x', ssid: 'Y', rssi: -60 }, false));
  assert.doesNotMatch(plain, /on this device|placed with its device/);
});

test('the published method states the device rule and its version', () => {
  // 3 since v2.1.0: the receiver's own error, the span of two sightings, and
  // networks heard at places too far apart. 4 since v2.1.1: "too far apart" is
  // decided by a physical bound, not the model's range. 5 since v2.1.3: the
  // bound makes room for a 9 dBi receiving antenna, and "moves with the rig"
  // is held to it too. 6 since v2.1.4: a placed network heard at two groups of
  // places is marked G. 7 since v2.1.5: such a network is not pooled, and keeps
  // its mark on its device's position.
  assert.equal(LOCALIZATION_VERSION, 7);
  const m = describeLocalizationMethodology();
  assert.equal(m.version, LOCALIZATION_VERSION);
  assert.match(m.device_rule, /first 5 octets/);
  assert.match(m.device_rule, new RegExp(`${DEVICE_GATE_FLOOR_M} m`));
  assert.match(m.device_rule, /never pooled/);
  assert.match(m.device_rule, /Nor are the readings of one marked heard at two groups of places \(G\).* takes the position of the device's other networks .* and keeps its mark\./);
  assert.match(m.device_rule, /Findings stay per network/);
  assert.ok(m.limitations.some(l => /A device is inferred/.test(l)));
});

// ── Legends count a hotspot in the car on its own ───────────────────────────

const pos = (extra) => ({ latitude: LAT, longitude: LON, geometry_ambiguous: 0, ...extra });
const straight = Array.from({ length: 30 }, (_, i) => [LON + (i * 10) / M_LON, LAT]);

test('route advice counts a network moving with the rig apart from the ambiguous', () => {
  const r = routeAdvice([
    pos({ geometry_ambiguous: 1 }),
    pos({ location_resolved: false }),
    pos({ location_resolved: false, location_moving: true }),
    pos(),
  ], straight);
  assert.equal(r.positioned, 4);
  assert.equal(r.ambiguous, 2, 'the hotspot is not on either side of the road');
  assert.equal(r.moving, 1);
  // Only a hotspot: nothing a route can do.
  const only = routeAdvice([pos({ location_resolved: false, location_moving: true }), pos()], straight);
  assert.equal(only.ambiguous, 0);
  assert.equal(only.advice, null);
});

test('the counted circles say how many of their members move with the rig', () => {
  const mark = () => ({ severity: 'INFO', shape: 'circle' });
  const groups = groupUnresolved([
    { bssid: 'a', latitude: LAT, longitude: LON, location_resolved: false },
    { bssid: 'b', latitude: LAT, longitude: LON, location_resolved: false, location_moving: true },
    { bssid: 'c', latitude: LAT, longitude: LON, location_resolved: true },
  ], mark);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].n, 2);
  assert.equal(groups[0].moving, 1);
  const title = unresolvedGroupTitle(groups[0]);
  assert.match(title, /1 not located, 1 moving with the rig/);
  assert.match(title, /Drive or walk past them/);
  assert.match(title, /No route places it/);
  const plain = unresolvedGroupTitle({ ...groups[0], n: 2, moving: 0 });
  assert.doesNotMatch(plain, /moving with the rig/);
});

test('one heard too far apart is counted on its own, not as moving with the rig', () => {
  // v2.1.0: it has no position for another reason than a hotspot in the car.
  const at = (extra) => ({ latitude: 19.8421, longitude: -141.2367, geometry_ambiguous: 0, ...extra });
  const road = Array.from({ length: 30 }, (_, i) => [-141.2367 + (i * 10) / mPerDegLon(19.8421), 19.8421]);
  const apart = { location_resolved: false, location_moving: true, location_apart: true };
  const tether = { location_resolved: false, location_moving: true };
  const r = routeAdvice([at(apart), at(tether), at({ location_resolved: false }), at()], road);
  assert.equal(r.moving, 1, 'the hotspot');
  assert.equal(r.apart, 1);
  assert.equal(r.ambiguous, 1, 'neither is on either side of the road');

  const mark = () => ({ severity: 'INFO', shape: 'circle' });
  const groups = groupUnresolved([
    { bssid: '00:00:5E:00:53:31', ...at({ location_resolved: false }) },
    { bssid: '00:00:5E:00:53:32', ...at(tether) },
    { bssid: '00:00:5E:00:53:33', ...at(apart) },
  ], mark);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].moving, 2, 'neither has a position a route could find');
  assert.equal(groups[0].apart, 1);
  const title = unresolvedGroupTitle(groups[0]);
  assert.match(title, /1 not located, 1 moving with the rig, 1 heard too far apart\./);
  assert.match(title, /Heard too far apart: heard from places too far apart for one fixed transmitter/);
  // What would explain it, a loud fixed access point among them, not a verdict.
  assert.match(title, /a radio carried between the places, two radios with one address, or a long-range or elevated access point\. Not placed\./);
  assert.doesNotMatch(title, /more than one radio/);
  // And the unlocated: a receiver that did not move, or only two places.
  assert.match(title, /The receiver did not move far enough, or heard them from only two places, for any estimator to run/);
  const alone = unresolvedGroupTitle({ ...groups[0], n: 1, moving: 1, apart: 1 });
  assert.match(alone, /0 not located, 1 heard too far apart\./);
  assert.doesNotMatch(alone, /moving with the rig|hotspot|Drive or walk past/);
  // Merged on the screen, the counts add up.
  const merged = mergeNearbyGroups([groups[0], { ...groups[0], lat: groups[0].lat + 1e-5 }], () => ({ x: 0, y: 0 }));
  assert.equal(merged.length, 1);
  assert.equal(merged[0].apart, 2);
  assert.equal(merged[0].moving, 4);
});
