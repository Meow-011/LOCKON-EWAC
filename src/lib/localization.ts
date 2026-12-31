/**
 * LOCKON EWAC — Access point localization
 *
 * Every estimator the app uses to turn a set of (position, RSSI) sightings into
 * an AP location, plus the honest reporting of how much that answer is worth.
 *
 * This was extracted from missionStore because a state container is the wrong
 * home for numerical code that needs to be tested against known ground truth —
 * and it needed testing. Measured against a simulated drive-by with the AP 40 m
 * off the road, the previous implementations gave:
 *
 *     peak RSSI (doing nothing) 40.7 m
 *     weighted centroid         40.6 m   never left the road
 *     trilateration             38.6 m   optimizer stopped at ~65% convergence
 *     bayesian grid             16.7 m   but picked the wrong side 2 runs in 5
 *     GPR "sub-metre"          225.4 m   outside the surveyed area entirely
 *
 * The fixes here are in `tests/localization.test.mjs`, which runs the same
 * ground-truth simulation so a regression shows up as a number.
 *
 * ── Things worth knowing before trusting any of this ────────────────────────
 *
 * 1. A weighted centroid is a convex combination of the sighting positions. If
 *    every sighting is on one straight road, the answer is *mathematically
 *    required* to be on that road. No amount of weighting fixes this; it is a
 *    property of the operation. It is kept as a fast baseline and labelled as
 *    a track position, not a localization.
 *
 * 2. With collinear sightings the likelihood is symmetric about the driving
 *    line: an AP 40 m north and an AP 40 m south fit the data equally well.
 *    Noise picks the winner. Measured on five seeds, a single straight pass got
 *    the side wrong twice; driving the same street twice got it wrong five
 *    times out of five, because a second pass only reinforces the symmetry.
 *    `assessGeometry` detects this and every estimate carries the verdict, so a
 *    report can say "this could be mirrored" instead of presenting a coin flip
 *    as a fact. One turn in the route removes the ambiguity entirely.
 *
 * 3. RSSI-to-distance is frequency dependent. The old model used one reference
 *    power for 2.4, 5 and 6 GHz, which placed 5 GHz APs 1.80x too far away and
 *    6 GHz APs 2.13x too far.
 */

export interface Observation {
  lat: number;
  lon: number;
  rssi: number;
  /** MHz. Enables the band correction below; omitted falls back to 2.4 GHz. */
  frequency?: number | null;
  /**
   * How many readings this point stands for. `mergeObservation` keeps only the
   * strongest reading per ~2 m cell, and the strongest of k is high by about
   * `peakBiasDb(k)`; without the count a receiver parked for 400 readings looked
   * like one reading, and its 95% radius stopped covering the transmitter at all.
   * Omitted means one.
   */
  count?: number;
  /**
   * HDOP of the fix the reading was placed from, where the reading names that
   * fix (`fix_at`). Sizes the receiver's own error in a parked radius and the
   * strongest reading's (`receiverError95M`); omitted, it is taken as 1.
   */
  hdop?: number | null;
}

/** Readings behind a history: the sum of its points' counts. */
export function readingCount(history: Observation[]): number {
  let n = 0;
  for (const o of history) n += typeof o.count === 'number' && o.count > 0 ? o.count : 1;
  return n;
}

const countOf = (o: Observation) => (typeof o.count === 'number' && o.count > 0 ? o.count : 1);

export type LocationMethod =
  | 'peak_rssi'
  | 'weighted_centroid'
  | 'trilateration'
  | 'bayesian_grid'
  | 'gpr';

export interface GeometryAssessment {
  /** Sightings used. */
  count: number;
  /** Spread along the dominant direction of travel, metres. */
  alongTrackM: number;
  /** Spread perpendicular to it. This is what breaks the mirror ambiguity. */
  crossTrackM: number;
  /** crossTrack / alongTrack. Below ~0.15 the route is effectively a line. */
  linearity: number;
  /** True when the route is too straight to tell which side the AP is on. */
  mirrorAmbiguous: boolean;
  /**
   * True when the sightings are too small a cloud to constrain anything —
   * a stationary receiver's scatter rather than a driven route. Distinct from
   * `mirrorAmbiguous`, which a real straight drive also raises: this one is not
   * fixed by turning a corner, only by moving at all.
   */
  insufficientBaseline: boolean;
  /** Bearing of the dominant axis, degrees from north. */
  axisBearing: number;
  /** Plain-language summary for the report. */
  note: string;
}

export interface LocationEstimate {
  lat: number;
  lon: number;
  method: LocationMethod;
  /**
   * Radius in metres containing roughly 95% of the posterior mass. This is the
   * number that belongs in a report — a coordinate without one is not evidence.
   * Null when the estimator cannot produce one (centroid, peak).
   */
  errorRadiusM: number | null;
  /**
   * 0-100, defined as a documented monotone function of errorRadiusM (see
   * `radiusToConfidence`). It is a readability aid, not a probability.
   */
  confidence: number | null;
  geometry: GeometryAssessment;
  /**
   * False when the survey could not constrain a position at all, and the
   * coordinate is a placeholder rather than an estimate.
   *
   * Absent or true means an estimator actually ran. This exists because the
   * alternative is worse than useless: given a receiver that never moved, the
   * solvers still return *an* answer, and it is a different answer every time
   * the signal flickers. On screen that reads as access points crawling around
   * the map, which looks like a rendering fault and is in fact the honest
   * output of an unanswerable question. See `estimateUnresolved`.
   */
  resolved?: boolean;
  /**
   * True when the transmitter travelled with the receiver -- a phone hotspot or
   * an in-car device -- and so has no position to estimate. Always comes with
   * `resolved: false`. See `detectMovingWithRig`.
   *
   * Also true, with `apart`, for one heard at places too far apart for one
   * fixed transmitter (`detectHeardApart`): it has no position either, and is
   * handled the same way everywhere but in what is said about it.
   */
  moving?: boolean;
  /** Heard at places too far apart for one fixed transmitter. Comes with `moving`. */
  apart?: boolean;
  /**
   * Placed, but heard strongly at two groups of places whose readings each
   * point to a transmitter of their own (`detectTwoGroups`): two radios with
   * one address, or one carried between the places, fit better than one fixed
   * access point. The position and radius are the estimator's, or its
   * device's (`resolveDevices`), and may be neither radio's. Never with
   * `moving`.
   */
  twoGroups?: boolean;
  /**
   * Set when this estimate pooled the readings of every network one device
   * broadcasts, not this network's alone: how many networks were pooled. See
   * `resolveDevices` in `devices.ts`.
   */
  pooledWith?: number;
  /** The mirrored solution, when the geometry cannot rule it out. */
  mirrorCandidate?: { lat: number; lon: number } | null;
  /**
   * Spread about the chosen mode alone, metres.
   *
   * Kept separate from errorRadiusM because when a mirror candidate exists the
   * posterior is bimodal: the fit is tight around each of two positions that
   * are far apart. Reporting only the tight number would claim a precision the
   * data does not support; reporting only the wide one would hide that each
   * mode is individually well determined. The report states both.
   */
  modeRadiusM?: number | null;
  /** Distance between the two candidate positions, metres. */
  mirrorDistanceM?: number | null;
  /** Anything a reader needs in order to weigh the number. */
  notes: string[];
}

// ── Geodesy ─────────────────────────────────────────────────────────────────

export const M_PER_DEG_LAT = 111320;

/**
 * Metres between two WGS-84 points, on the local flat approximation.
 *
 * Exact enough for the distances this project deals in (metres to a few
 * kilometres) and far cheaper than haversine, which matters because this runs
 * per GPS fix and per sighting merge.
 */
export function metresBetween(lon1: number, lat1: number, lon2: number, lat2: number): number {
  const dy = (lat2 - lat1) * M_PER_DEG_LAT;
  const dx = lonDeltaDeg(lon2, lon1) * mPerDegLon((lat1 + lat2) / 2);
  return Math.hypot(dx, dy);
}

/*
  The antimeridian.

  Longitude jumps from +180 to -180 there, so 179.9999 and -179.9999, about
  22 m apart, differed by 359.9998 degrees and were measured as most of the way
  round the world, and a mean of the two put the origin on the far side of it.
  Each of these leaves a longitude exactly as it was unless it is more than
  half a turn away, so nothing changes anywhere else.
*/

/** `lon` moved by a whole turn, if need be, to within 180 degrees of `ref`. */
export function unwrapLon(lon: number, ref: number): number {
  const d = lon - ref;
  return d > 180 ? lon - 360 : d < -180 ? lon + 360 : lon;
}

/** Degrees east from `from` to `to`, the short way round. */
export function lonDeltaDeg(to: number, from: number): number {
  return unwrapLon(to, from) - from;
}

/** A longitude back in -180..180 after arithmetic on an unwrapped one. */
export function normalizeLon(lon: number): number {
  return lon > 180 ? lon - 360 : lon < -180 ? lon + 360 : lon;
}

/** The mean longitude of some points, across the antimeridian if they straddle it. */
export function meanLon(points: readonly { lon: number }[]): number {
  const n = points.length;
  let min = Infinity, max = -Infinity;
  for (const p of points) { if (p.lon < min) min = p.lon; if (p.lon > max) max = p.lon; }
  if (max - min <= 180) return points.reduce((a, p) => a + p.lon, 0) / n;
  const ref = points[0].lon;
  return normalizeLon(points.reduce((a, p) => a + unwrapLon(p.lon, ref), 0) / n);
}

/**
 * How far the receiver must move before a fix counts as travel, in metres.
 *
 * A consumer GPS standing still scatters a few metres between fixes. Recording
 * that as route made a parked vehicle crawl across the map, and fed the
 * localizer a baseline made entirely of noise. Five metres sits above the
 * scatter and below any real step.
 */
/**
 * Below this, a mirrored candidate is the same point as the one it mirrors.
 *
 * Named and shared because both estimators need it and only one had it: the
 * grid guarded on a literal 1, the least-squares solver did not guard at all,
 * and zero-separation candidates reached the PDF, the CSV and the KML as a
 * second "equally good position".
 */
export const MIRROR_MIN_SEPARATION_M = 1;

/**
 * The smallest step that counts as movement on a fix of unstated quality.
 *
 * Also the floor of `gpsStepFloorM`, so a receiver that reports no HDOP behaves
 * exactly as it did before quality was taken into account.
 */
export const GPS_STEP_M = 5;

/**
 * Typical user-equivalent range error for a single-frequency consumer receiver,
 * in metres.
 *
 * The figure that turns HDOP into a distance: horizontal error is approximately
 * `HDOP x UERE` at one standard deviation. 5 m is the conventional value for
 * this class of receiver and it is written here as an assumption rather than
 * measured on this hardware, which is the honest status of it.
 */
export const GPS_UERE_M = 5;

/**
 * The receiver's own 95% horizontal error, in metres, at `hdop`: RADIUS_95_SIGMA
 * x GPS_UERE_M x HDOP, 12.2 m at HDOP 1. An HDOP that is not stated (or is not
 * a positive number) is taken as 1.
 *
 * Every position here is where the receiver said it was. Averaging many fixes
 * taken at one place removes their scatter, not their shared bias, so a parked
 * radius built from the readings alone claimed 1-5 m beside a close access
 * point and missed it two times in three.
 */
export function receiverError95M(hdop?: number | null): number {
  const h = typeof hdop === 'number' && Number.isFinite(hdop) && hdop > 0 ? hdop : 1;
  return RADIUS_95_SIGMA * GPS_UERE_M * h;
}

/**
 * The HDOP a sighting states for the fix that placed it (`fix_hdop`), only when
 * it names that fix (`fix_at`); null otherwise. The replay reads the same from
 * `scan_logs` (`hdop` where `fix_at` is set), so a live estimate and a replayed
 * one use the same figure.
 */
export function fixHdopOf(sighting: { fix_at?: unknown; fix_hdop?: unknown }): number | null {
  const at = sighting.fix_at;
  const hdop = sighting.fix_hdop;
  return typeof at === 'number' && Number.isFinite(at) && typeof hdop === 'number' && Number.isFinite(hdop)
    ? hdop : null;
}

/** The middle HDOP the points of a history state, or null when none states one. */
function medianHdop(history: Observation[]): number | null {
  const stated = history
    .map(o => o.hdop)
    .filter((h): h is number => typeof h === 'number' && Number.isFinite(h) && h > 0)
    .sort((a, b) => a - b);
  if (stated.length === 0) return null;
  const mid = stated.length >> 1;
  return stated.length % 2 ? stated[mid] : (stated[mid - 1] + stated[mid]) / 2;
}

/**
 * How far a fix has to be from the last accepted one before it is movement.
 *
 * Why this is not a constant.
 *
 * `GPS_STEP_M` was a flat 5 m, and the engine accepts any fix up to `HDOP 5.0`
 * (`_validate_gps` in `engine/ipc/handler.py`). Those two numbers do not fit
 * together: at HDOP 5 the horizontal error is around `5 x 5 = 25 m` at one sigma,
 * so a receiver standing still produces jumps several times the floor, every
 * one of which is accepted as travel. The marker crawls, auto-follow drags the
 * whole map after it, and -- the part that outlives the session -- the track
 * records that scatter as route, which is exactly what the localizer reads as
 * the baseline it multilaterates from.
 *
 * A fix good enough to be worth 5 m of precision is one with HDOP near 1, and
 * there the result is unchanged. A poor fix now has to travel as far as its own
 * stated error before the tool will call it movement.
 *
 * The cost is stated plainly rather than hidden: on a genuinely slow walk with a
 * poor fix, the marker holds still longer than it used to. That is the correct
 * direction for this tool to be wrong in -- a position the receiver cannot
 * support is not a position -- and the fix quality it is reacting to is on screen,
 * in the GPS tile, as "HDOP n.n".
 *
 * One sigma, not two. At two sigma a vehicle genuinely moving at walking pace
 * under a poor fix would never register at all, and the floor would be deciding
 * the survey rather than filtering it.
 */
export function gpsStepFloorM(hdop?: number | null): number {
  // Not reported, or reported as the "measured ideal zero" that `gps/reader.py`
  // documents as an absence: fall back to the constant. Refusing to gate at all
  // would be worse, and inventing a quality figure would be worse still.
  if (typeof hdop !== 'number' || !Number.isFinite(hdop) || hdop <= 0) return GPS_STEP_M;
  return Math.max(GPS_STEP_M, GPS_UERE_M * hdop);
}
export const mPerDegLon = (lat: number) => 111320 * Math.cos((lat * Math.PI) / 180);

/**
 * Local east-north-up projection around an origin.
 *
 * All the maths below works in metres rather than degrees. Degrees are not
 * isotropic — a degree of longitude is shorter than a degree of latitude by
 * cos(lat) — so a Euclidean distance in degrees is wrong everywhere except the
 * equator, and a "length scale" in degrees means different things on each axis.
 */
export function makeProjection(originLat: number, originLon: number) {
  const mLon = mPerDegLon(originLat);
  return {
    toMetres: (lat: number, lon: number) => ({
      x: lonDeltaDeg(lon, originLon) * mLon,
      y: (lat - originLat) * M_PER_DEG_LAT,
    }),
    toDegrees: (x: number, y: number) => ({
      lat: originLat + y / M_PER_DEG_LAT,
      lon: normalizeLon(originLon + x / mLon),
    }),
  };
}

// ── Radio model ─────────────────────────────────────────────────────────────

/**
 * Received power at 1 m, in dBm, for a given frequency.
 *
 * Free-space loss at 1 m is `20·log10(f_MHz) - 27.55` dB, so a 5 GHz AP reads
 * about 6.5 dB weaker than a 2.4 GHz one at the same distance and a 6 GHz AP
 * about 7.8 dB weaker. Feeding all three through one reference made the
 * distance model think the higher bands were much further away.
 *
 * REFERENCE_2G4 is kept at the value the tool has always used. It is a
 * rule-of-thumb, not a calibration: without measuring a known AP at a known
 * distance the absolute level cannot be pinned down, and pretending otherwise
 * would be false precision. The *relative* band correction is physics and is
 * an unambiguous improvement.
 */
export const REFERENCE_2G4_DBM = -40;
const REF_FREQ_MHZ = 2437;

export function referencePowerDbm(frequencyMhz?: number | null): number {
  if (!frequencyMhz || frequencyMhz <= 0) return REFERENCE_2G4_DBM;
  // Normalise kHz (some Windows drivers report 2412000).
  const mhz = frequencyMhz > 10000 ? frequencyMhz / 1000 : frequencyMhz;
  const extraLoss = 20 * Math.log10(mhz / REF_FREQ_MHZ);
  return REFERENCE_2G4_DBM - extraLoss;
}

/** Path loss exponent. 2.0 is free space; 2.5-3.5 is typical outdoor urban. */
export const PATH_LOSS_EXPONENT = 2.5;

/** Shadowing standard deviation in dB. Urban measurements land around 6-8 dB. */
export const SHADOWING_SIGMA_DB = 6.0;

/**
 * How much one receiver's readings of one transmitter vary from moment to
 * moment at a single spot, in dB. Not the shadowing above.
 *
 * Shadowing is how much the signal differs from the model *between places*: a
 * wall here, a truck there. Readings repeated in one ~2 m cell are taken at the
 * same place, so they share its shadowing, and all that differs between them is
 * fading and the adapter's own jitter. Measured on a real 64-minute drive, a
 * receiver parked with access points in range read them with a standard
 * deviation of about 2.2 dB, changing by 1-2 dB from one reading to the next.
 * The reported values are whole dBm, which adds about 0.3 dB in quadrature;
 * 2.5 dB leaves a little room over both for a parked spot where people and
 * traffic move.
 *
 * Used only for the best-of-k correction of repeated readings (`repeatBiasDb`):
 * inside a grid cell, and over a parked receiver's readings. The
 * best-of-k correction used the 6 dB shadowing figure, as though every repeat
 * were an independent place, and so took up to 10 dB too much off a cell
 * read a hundred times: a transmitter beside a spot where the car stopped was
 * pushed away from it.
 */
export const TEMPORAL_SIGMA_DB = 2.5;

/**
 * How much a distance derived from one RSSI reading can be out, at roughly 95%.
 *
 * Inverting the path-loss model turns a +/-2 sigma swing in dB into a
 * multiplicative error in metres: 10^(2*sigma / (10*n)). At 6 dB and an
 * exponent of 2.5 that is about 3.0x.
 *
 * Derived rather than written down so it tracks the model. It exists because
 * the peak estimator reported the modelled distance *itself* as its error
 * radius — a single reading at -60 dBm claimed the transmitter was within 14 m
 * while the measured error across five seeds was 42 m. A radius that
 * understates the true error by threefold is worse than no radius at all, because
 * the report quotes it as if it were a confidence bound.
 */
/**
 * Sigma multiplier for a 95% *radial* bound on a 2-D position.
 *
 * For a circular bivariate normal the radius r obeys the Rayleigh law
 * `P(r < k*sigma) = 1 - exp(-k^2/2)`, so k = sqrt(-2*ln(0.05)) = 2.448. Both
 * estimators used 2.0, which covers 86.5% — while the field they fill is
 * documented, and printed in the report, as "roughly 95% of the posterior".
 * Measured coverage before the change was 6-9 runs in 10; the number was
 * describing a tighter bound than the one it claimed.
 */
export const RADIUS_95_SIGMA = Math.sqrt(-2 * Math.log(0.05));

/**
 * How much the strongest of `n` readings overstates the signal, in dB.
 *
 * The maximum of n samples is not the mean — it is the luckiest one, and it is
 * high by about `sigma * sqrt(2 * ln n)`. Distance is inferred from power, so a
 * peak that is 16 dB optimistic places the transmitter about four and a half
 * times nearer than it is.
 *
 * `estimatePeak` records this and declines to correct for it, which is right
 * there: it is only ever reached with a handful of sightings, where the bias is
 * small, and its note says so. `estimateUnresolved` corrected with this until
 * v2.0.8; it now uses `repeatBiasDb`, because a parked receiver's readings are
 * all taken at one place and share its shadowing. This figure, and the two
 * below built on it, describe readings from independent places.
 */
export function peakBiasDb(n: number): number {
  if (n <= 1) return 0;
  return SHADOWING_SIGMA_DB * Math.sqrt(2 * Math.log(n));
}

/**
 * The 95% distance spread that belongs *around a corrected peak*, not around a
 * single reading.
 *
 * `SINGLE_READING_DISTANCE_FACTOR_95` is the spread of one sample, and applying
 * it after `peakDistanceCorrection` double-counts: the bias has already been
 * removed, and what remains is the uncertainty of the *maximum* of n samples,
 * which is tighter than one sample by roughly `sqrt(2 ln n)`. Using the
 * single-reading figure gave 100% coverage with a median radius 4.2 times the
 * error it was covering --- true, and close to useless, because "somewhere
 * within 1.4 km" is not a finding anyone can act on.
 *
 * Measured over 400 parked surveys: this gives 99.5% coverage at a median
 * radius 2.3 times the error. The field is documented as "roughly 95%", so
 * 99.5% is still on the conservative side of what it claims.
 */
export function peakSpreadFactor95(n: number): number {
  if (n <= 1) return SINGLE_READING_DISTANCE_FACTOR_95;
  const standardErrorOfMaxDb = SHADOWING_SIGMA_DB / Math.sqrt(2 * Math.log(n));
  return Math.pow(10, (RADIUS_95_SIGMA * standardErrorOfMaxDb) / (10 * PATH_LOSS_EXPONENT));
}

/**
 * How much the strongest of `n` readings *repeated in one cell* overstates that
 * cell's typical reading, in dB: `peakBiasDb` with `TEMPORAL_SIGMA_DB`, because
 * readings at one place share its shadowing and vary only by fading.
 */
export function repeatBiasDb(n: number): number {
  if (n <= 1) return 0;
  return TEMPORAL_SIGMA_DB * Math.sqrt(2 * Math.log(n));
}

/** Distance multiplier undoing that bias, for a peak taken over `n` readings. */
export function peakDistanceCorrection(n: number): number {
  return Math.pow(10, peakBiasDb(n) / (10 * PATH_LOSS_EXPONENT));
}

export const SINGLE_READING_DISTANCE_FACTOR_95 =
  Math.pow(10, (2 * SHADOWING_SIGMA_DB) / (10 * PATH_LOSS_EXPONENT));

/**
 * Sightings the grid search actually evaluates against.
 *
 * The cost of the search is grid nodes x sightings, and with a 100-point
 * history that measured at 40 ms per access point — 9 seconds to open a 200-AP
 * archive. Past a few dozen well-spread points the likelihood surface stops
 * moving, and because the subset comes from selectDiverse it keeps the geometry
 * and the full signal range rather than just the strongest readings.
 */
/**
 * Prior width, in dB, on a transmitter's power relative to the assumed
 * reference. Chosen by measurement — see the block in `estimateBayesian`.
 *
 * Median error on a route with one turn, 200 trials per cell, by how much the
 * real transmitter's power varied around the assumed reference:
 *
 *     prior:        0 dB    1 dB    2 dB    3 dB    6 dB    free
 *     power known   9.3     9.6    11.4    13.0    15.0     9.7
 *     sigma 3 dB   13.5    12.0    11.7    13.1    16.1     9.9
 *     sigma 6 dB   18.1    15.7    13.9    13.7    16.0    20.8
 *     sigma 10 dB  25.3    20.6    16.8    16.2    15.9    23.6
 *
 * 2 dB costs about two metres when the power happens to be the assumed one —
 * which it never exactly is — and saves four to eight once it is not.
 */
export const POWER_PRIOR_DB = 2;

/**
 * Assumed spread of real transmitter power around the reference, in dB.
 *
 * Not a tuning knob: it is what the *stated radius* has to account for. The
 * radius came only from the width of the likelihood surface, which is
 * conditioned on the assumed power being right. Measured coverage of that
 * radius, against a claim of 95%:
 *
 *     power known        98%
 *     sigma 3 dB         77%
 *     sigma 6 dB         52%
 *     sigma 10 dB        43%
 *
 * Consumer routers, enterprise APs and phone hotspots differ by well over
 * 10 dB of EIRP before antenna gain, so the middle of that table is the
 * normal case and the radius was describing a certainty nobody had.
 */
export const TX_POWER_SPREAD_DB = 6;

export const GRID_SEARCH_MAX_POINTS = 40;

export function expectedRssi(distanceM: number, frequencyMhz?: number | null): number {
  const d = Math.max(1, distanceM);
  return referencePowerDbm(frequencyMhz) - 10 * PATH_LOSS_EXPONENT * Math.log10(d);
}

export function rssiToDistanceM(rssi: number, frequencyMhz?: number | null): number {
  const ref = referencePowerDbm(frequencyMhz);
  return Math.pow(10, (ref - rssi) / (10 * PATH_LOSS_EXPONENT));
}

// ── History selection ───────────────────────────────────────────────────────

const CELL_MERGE_M = 2;

/**
 * Sightings kept per access point, live and in a replay alike.
 *
 * The live store kept 60 and a replay 100, so the same mission archived live
 * and archived again from its replay printed two different positions.
 */
export const HISTORY_CAP = 100;

/**
 * Merge a sighting into a history, keeping the strongest reading per ~2 m cell.
 *
 * Distances are computed in metres. The previous version compared raw degrees,
 * treating a degree of longitude as equal to a degree of latitude.
 */
export function mergeObservation(
  history: Observation[],
  next: Observation,
  cap = 100
): Observation[] {
  const out = history.slice();
  const mLon = mPerDegLon(next.lat);

  for (let i = 0; i < out.length; i++) {
    const dx = lonDeltaDeg(out[i].lon, next.lon) * mLon;
    const dy = (out[i].lat - next.lat) * M_PER_DEG_LAT;
    if (Math.hypot(dx, dy) < CELL_MERGE_M) {
      const count = countOf(out[i]) + countOf(next);
      out[i] = next.rssi > out[i].rssi ? { ...out[i], ...next, count } : { ...out[i], count };
      // The cell count changed, not the set of points: nothing to re-select.
      return out;
    }
  }

  out.push(next);
  return selectDiverse(out, cap);
}

/**
 * A history built from many readings at once: merged into ~2 m cells, then
 * thinned to `cap` a single time.
 *
 * Folding them in one at a time through `mergeObservation` re-ran
 * `selectDiverse` for every new cell once the cap was reached, which made
 * opening a mission that looped one area for half an hour freeze the window for
 * 16 seconds (200 access points, 500 positions each). Thinning once at the end
 * also keeps the better set: every cell is a candidate, not only the ones that
 * survived earlier rounds.
 *
 * A reading joins the first cell, in the order the cells were made, whose
 * position is within CELL_MERGE_M of it, as `mergeObservation` does. That was
 * found by comparing it with every cell so far: on a made-up mission of
 * 338,460 readings, about 2 s for the whole mission and half a second for its
 * busiest network, a phone hotspot heard in every scan, all without yielding.
 * Now only the cells filed in the nine grid squares around it are compared
 * (`CELL_GRID_M`), with the same test, and the earliest that passes wins, so
 * the cells are exactly the ones the full comparison made: 0.26 s and 18 ms.
 */
export function historyFromReadings(readings: Observation[], cap = HISTORY_CAP): Observation[] {
  return selectDiverse(mergeIntoCells(readings), cap);
}

/**
 * Side of a grid square for the cell merge, in metres: twice the merge
 * distance, so rounding can never put a cell within it more than one square
 * away.
 */
const CELL_GRID_M = 2 * CELL_MERGE_M;

/** Room for every grid column in a key: 360 degrees in 4 m columns is under 2^24. */
const GRID_KEY_COLUMNS = 16_777_216;

function mergeIntoCells(readings: Observation[]): Observation[] {
  const cells: Observation[] = [];
  /*
    Each cell is filed under the square its position is in, and moves square
    when a stronger reading moves it. Columns are equal slices of the whole
    circle of longitude, at least CELL_GRID_M wide at every reading's latitude
    (the narrowest one decides), so two readings within the merge distance are
    at most one column apart, across the antimeridian too. A coordinate that is
    not a position at all leaves the grid nothing to go by; such readings are
    merged by comparing with every cell, as before.
  */
  let mLonMin = Infinity;
  for (const r of readings) {
    if (!(Number.isFinite(r.lat) && Number.isFinite(r.lon) && Math.abs(r.lat) <= 90 && Math.abs(r.lon) <= 180)) {
      return mergeByScan(readings);
    }
    mLonMin = Math.min(mLonMin, mPerDegLon(r.lat));
  }
  const columns = Math.min(GRID_KEY_COLUMNS, Math.max(1, Math.floor((360 * mLonMin) / CELL_GRID_M)));
  const columnDeg = 360 / columns;
  const rowOf = (lat: number) => Math.floor((lat * M_PER_DEG_LAT) / CELL_GRID_M);
  const columnOf = (lon: number) => Math.min(columns - 1, Math.floor((lon + 180) / columnDeg));
  const keyOf = (row: number, column: number) => row * GRID_KEY_COLUMNS + column;
  const around = columns < 3 ? [...Array(columns).keys()] : null;

  const filed = new Map<number, number[]>();
  const keys: number[] = [];
  const file = (i: number, key: number) => {
    const list = filed.get(key);
    if (list) list.push(i); else filed.set(key, [i]);
    keys[i] = key;
  };

  for (const next of readings) {
    const mLon = mPerDegLon(next.lat);
    const row = rowOf(next.lat);
    const column = columnOf(next.lon);
    const near = around ?? [(column + columns - 1) % columns, column, (column + 1) % columns];
    let found = -1;
    for (let r = row - 1; r <= row + 1; r++) {
      for (const c of near) {
        const list = filed.get(keyOf(r, c));
        if (!list) continue;
        for (const i of list) {
          if (found !== -1 && i > found) continue;
          // The test `mergeObservation` makes, to the bit.
          const dx = lonDeltaDeg(cells[i].lon, next.lon) * mLon;
          const dy = (cells[i].lat - next.lat) * M_PER_DEG_LAT;
          if (Math.hypot(dx, dy) < CELL_MERGE_M) found = i;
        }
      }
    }
    if (found === -1) {
      cells.push(next);
      file(cells.length - 1, keyOf(row, column));
      continue;
    }
    const count = countOf(cells[found]) + countOf(next);
    if (next.rssi > cells[found].rssi) {
      cells[found] = { ...cells[found], ...next, count };
      const key = keyOf(row, column);
      if (key !== keys[found]) {
        const list = filed.get(keys[found])!;
        list.splice(list.indexOf(found), 1);
        file(found, key);
      }
    } else {
      cells[found] = { ...cells[found], count };
    }
  }
  return cells;
}

/** The comparison with every cell, for readings the grid cannot file. */
function mergeByScan(readings: Observation[]): Observation[] {
  const cells: Observation[] = [];
  for (const next of readings) {
    const mLon = mPerDegLon(next.lat);
    let merged = false;
    for (let i = 0; i < cells.length; i++) {
      const dx = lonDeltaDeg(cells[i].lon, next.lon) * mLon;
      const dy = (cells[i].lat - next.lat) * M_PER_DEG_LAT;
      if (Math.hypot(dx, dy) < CELL_MERGE_M) {
        const count = countOf(cells[i]) + countOf(next);
        cells[i] = next.rssi > cells[i].rssi ? { ...cells[i], ...next, count } : { ...cells[i], count };
        merged = true;
        break;
      }
    }
    if (!merged) cells.push(next);
  }
  return cells;
}

/**
 * Choose which sightings to keep when over the cap.
 *
 * The old rule was "sort by RSSI, keep the strongest N", which throws away the
 * weak distant readings *first* — and those are precisely what tell the model
 * the AP is far from there. Measured effect of that rule at the live-scan cap
 * of 20: the retained RSSI range collapsed from -95..-72 dBm to -81..-72 dBm
 * and the error nearly doubled (19.7 m against 10.6 m at a cap of 50).
 *
 * This keeps a few of the strongest (they anchor the peak) and fills the rest
 * by farthest-point sampling in position-and-signal space, so both the geometry
 * and the full dynamic range survive.
 */
export function selectDiverse(history: Observation[], cap = 100): Observation[] {
  if (cap <= 0 || history.length <= cap) return history;

  const byRssi = history.slice().sort((a, b) => b.rssi - a.rssi);
  const anchorCount = Math.max(1, Math.floor(cap * 0.25));
  const chosen = byRssi.slice(0, anchorCount);
  const remaining = byRssi.slice(anchorCount);
  if (remaining.length === 0) return chosen;

  const originLat = history[0].lat;
  const originLon = history[0].lon;
  const mLon = mPerDegLon(originLat);
  // RSSI is scaled into metres so one dB trades against a fixed distance; this
  // keeps a point that is spatially close but much weaker (a different part of
  // the curve) in contention.
  const RSSI_WEIGHT_M_PER_DB = 4;

  const coord = (o: Observation) => ({
    x: unwrapLon(o.lon, originLon) * mLon,
    y: o.lat * M_PER_DEG_LAT,
    z: o.rssi * RSSI_WEIGHT_M_PER_DB,
  });

  const chosenCoords = chosen.map(coord);
  const pool = remaining.map((o) => ({ obs: o, c: coord(o) }));
  const minDist = pool.map((p) =>
    Math.min(...chosenCoords.map((c) => Math.hypot(p.c.x - c.x, p.c.y - c.y, p.c.z - c.z)))
  );

  while (chosen.length < cap && pool.length > 0) {
    let best = 0;
    for (let i = 1; i < pool.length; i++) if (minDist[i] > minDist[best]) best = i;

    const picked = pool[best];
    chosen.push(picked.obs);
    pool.splice(best, 1);
    minDist.splice(best, 1);

    for (let i = 0; i < pool.length; i++) {
      const d = Math.hypot(
        pool[i].c.x - picked.c.x,
        pool[i].c.y - picked.c.y,
        pool[i].c.z - picked.c.z
      );
      if (d < minDist[i]) minDist[i] = d;
    }
  }

  return chosen;
}

// ── Geometry ────────────────────────────────────────────────────────────────

/** Below this cross/along ratio the route is treated as a straight line. */
export const LINEARITY_AMBIGUOUS_BELOW = 0.15;

/**
 * Minimum travel, in metres, before the sightings count as a route at all.
 *
 * The linearity ratio measures the *shape* of the sightings and says nothing
 * about their *size*. A receiver sitting still still reports a position, and
 * consumer GPS scatter is roughly circular — so a parked rig produced a blob
 * with cross/along near 1.0, sailed past the ratio test, and the survey panel
 * told the operator "2 m of deviation across 5 m of travel ... enough to
 * determine which side of the track the access point lies on".
 *
 * It is not. Five metres of jitter gives no baseline against an access point
 * tens of metres away, and the estimate that came out of it was reported
 * without the widened error radius an ambiguous geometry earns.
 */
export const MIN_ALONG_TRACK_M = 25;

/**
 * Minimum perpendicular displacement, in absolute metres, before the side of
 * the track can be called.
 *
 * Consumer GPS scatter while stationary is a few metres, so anything under this
 * is indistinguishable from noise no matter how favourable the ratio looks.
 */
export const MIN_CROSS_TRACK_M = 8;

/**
 * How much the route shape constrains the answer.
 *
 * Principal component analysis of the sighting positions: the dominant axis is
 * the direction of travel, the second is how far the operator deviated from it.
 * A small second component means the likelihood surface is nearly symmetric
 * about the line of travel and the side cannot be determined.
 */
export function assessGeometry(history: Observation[]): GeometryAssessment {
  const n = history.length;
  if (n === 0) {
    return {
      count: 0, alongTrackM: 0, crossTrackM: 0, linearity: 0,
      mirrorAmbiguous: true, insufficientBaseline: true, axisBearing: 0,
      note: 'No positioned sightings, so no position can be established.',
    };
  }
  if (n < 3) {
    // Too few to constrain anything, however far apart, but the span is real:
    // it was reported as 0 m, which made two sightings 30 m apart a parked
    // receiver with no spread to widen its radius, and "0.0 m of travel".
    const spanM = n === 2 ? metresBetween(history[0].lon, history[0].lat, history[1].lon, history[1].lat) : 0;
    return {
      count: n, alongTrackM: spanM, crossTrackM: 0, linearity: 0,
      mirrorAmbiguous: true, insufficientBaseline: true, axisBearing: 0,
      note: n === 2
        ? `Only 2 positioned sightings, ${spanM.toFixed(0)} m apart; far too few to constrain a position.`
        : 'Only 1 positioned sighting; far too few to constrain a position.',
    };
  }

  const lat0 = history.reduce((a, o) => a + o.lat, 0) / n;
  const lon0 = meanLon(history);
  const proj = makeProjection(lat0, lon0);
  const pts = history.map((o) => proj.toMetres(o.lat, o.lon));

  let sxx = 0, syy = 0, sxy = 0;
  for (const p of pts) { sxx += p.x * p.x; syy += p.y * p.y; sxy += p.x * p.y; }
  sxx /= n; syy /= n; sxy /= n;

  // Eigenvalues of the 2x2 covariance matrix.
  const tr = sxx + syy;
  const det = sxx * syy - sxy * sxy;
  const disc = Math.max(0, (tr * tr) / 4 - det);
  const l1 = tr / 2 + Math.sqrt(disc);
  const l2 = Math.max(0, tr / 2 - Math.sqrt(disc));

  const alongTrackM = 2 * Math.sqrt(Math.max(0, l1));
  const crossTrackM = 2 * Math.sqrt(l2);
  const linearity = alongTrackM > 0 ? crossTrackM / alongTrackM : 0;

  // Scale before shape. A stationary receiver scatters in a near-circular blob,
  // which scores a near-perfect linearity ratio while providing no baseline at
  // all, so the ratio alone declared a parked rig's geometry adequate.
  //
  // Only the along-track span decides this. A dead-straight 165 m drive has a
  // cross-track spread of zero and plenty of baseline — it is mirror-ambiguous,
  // not stationary, and telling the operator to "drive past the access point"
  // when they just did would be worse than saying nothing.
  const insufficientBaseline = alongTrackM < MIN_ALONG_TRACK_M;

  // The side of the track cannot be called from a deviation that is within GPS
  // scatter, however favourable the ratio looks: 6 m of cross-track across 30 m
  // of travel passes the ratio test and is still noise.
  const mirrorAmbiguous =
    insufficientBaseline
    || crossTrackM < MIN_CROSS_TRACK_M
    || linearity < LINEARITY_AMBIGUOUS_BELOW;

  // Bearing of the dominant axis, from north, clockwise.
  const angle = 0.5 * Math.atan2(2 * sxy, sxx - syy);
  let bearing = ((90 - (angle * 180) / Math.PI) % 360 + 360) % 360;
  if (bearing >= 180) bearing -= 180;

  // "You have not moved" and "you drove in a straight line" both make the answer
  // ambiguous, but the operator fixes them differently: one needs a drive, the
  // other needs a turn. Saying which is the whole value of the message.
  let note: string;
  if (insufficientBaseline) {
    note =
      `The sightings span only ${alongTrackM.toFixed(0)} m of travel and ` +
      `${crossTrackM.toFixed(0)} m of deviation, which is within the scatter of a stationary ` +
      `receiver. There is no baseline to triangulate from, so any position here is little more ` +
      `than the strongest reading. Drive past the access point to establish one.`;
  } else if (mirrorAmbiguous) {
    note =
      `The route was effectively a straight line (${crossTrackM.toFixed(0)} m of deviation across ` +
      `${alongTrackM.toFixed(0)} m of travel). Signal strength alone cannot tell which side of that ` +
      `line the access point is on, so the position may be mirrored. A route with one turn resolves this.`;
  } else {
    note =
      `The route deviated ${crossTrackM.toFixed(0)} m across ${alongTrackM.toFixed(0)} m of travel, ` +
      `which is enough to determine which side of the track the access point lies on.`;
  }

  return {
    count: n, alongTrackM, crossTrackM, linearity,
    mirrorAmbiguous, insufficientBaseline, axisBearing: bearing, note,
  };
}

/** Reflect a point across the dominant axis of the sightings. */
export function mirrorAcrossTrack(
  lat: number, lon: number, history: Observation[]
): { lat: number; lon: number } | null {
  const n = history.length;
  if (n < 3) return null;

  const lat0 = history.reduce((a, o) => a + o.lat, 0) / n;
  const lon0 = meanLon(history);
  const proj = makeProjection(lat0, lon0);
  const pts = history.map((o) => proj.toMetres(o.lat, o.lon));

  let sxx = 0, syy = 0, sxy = 0;
  for (const p of pts) { sxx += p.x * p.x; syy += p.y * p.y; sxy += p.x * p.y; }
  const angle = 0.5 * Math.atan2(2 * sxy, sxx - syy);
  const ux = Math.cos(angle), uy = Math.sin(angle);

  const q = proj.toMetres(lat, lon);
  // Reflection of q about the line through the origin with direction u.
  const dot = q.x * ux + q.y * uy;
  const rx = 2 * dot * ux - q.x;
  const ry = 2 * dot * uy - q.y;
  return proj.toDegrees(rx, ry);
}

// ── Estimators ──────────────────────────────────────────────────────────────

function peak(history: Observation[]): Observation {
  return history.reduce((a, b) => (b.rssi > a.rssi ? b : a));
}

/**
 * Strongest single sighting. The honest baseline every other method has to beat,
 * and the correct answer to fall back on when there is not enough data to fit
 * anything.
 */
export function estimatePeak(history: Observation[]): LocationEstimate {
  const geometry = assessGeometry(history);
  if (history.length === 0) {
    return { lat: 0, lon: 0, method: 'peak_rssi', errorRadiusM: null, confidence: null, geometry, notes: ['No sightings.'] };
  }
  const p = peak(history);
  // The transmitter is somewhere within the distance implied by the strongest
  // reading — but that distance is itself derived from one sample through a
  // model with 6 dB of shadowing, so the radius has to carry that spread too.
  // Reporting the modelled distance alone understated the measured error by
  // about threefold.
  //
  // This is only sound for the handful of sightings it is actually used with.
  // Reachable paths are the `< 3 sightings` fallbacks inside the grid and the
  // multilateration solvers, and `estimateLocation`'s default branch — nothing
  // in the UI selects it. Given many sightings it would be biased, because the
  // *strongest* of N noisy readings is the luckiest one: its implied distance
  // is systematically short, by roughly sqrt(2*ln N) sigma. Measured against 60
  // sightings the radius covered the true error in only 5 runs in 10. If this
  // is ever promoted to a selectable method, that correction has to come with
  // it.
  //
  // The receiver's own error at that reading is added in quadrature: the
  // distance is from where the receiver said it was. Without it a -30 dBm
  // reading claimed 1.2 m.
  const radius = Math.hypot(
    rssiToDistanceM(p.rssi, p.frequency) * SINGLE_READING_DISTANCE_FACTOR_95,
    receiverError95M(p.hdop),
  );
  return {
    lat: p.lat, lon: p.lon, method: 'peak_rssi',
    errorRadiusM: radius,
    confidence: radiusToConfidence(radius),
    geometry,
    notes: ['Position of the strongest sighting, not an estimate of the transmitter location.'],
  };
}

/**
 * Signal-weighted position along the surveyed track.
 *
 * Renamed from "weighted centroid" because calling it a localization method
 * oversold it: the result is a convex combination of the sighting positions and
 * therefore cannot leave the path that was driven. Measured off-track
 * displacement on a straight pass was 0.0 m in every trial.
 *
 * The weighting is also gentler than before. Power weighting (10^(rssi/10))
 * puts a 10,000:1 ratio between a -40 and a -80 dBm reading, so the strongest
 * sample swamped everything and the result was peak RSSI wearing a different
 * name. Weighting by inverse modelled distance keeps the other samples in play.
 */
export function estimateTrackPosition(history: Observation[]): LocationEstimate {
  const geometry = assessGeometry(history);
  if (history.length === 0) {
    return { lat: 0, lon: 0, method: 'weighted_centroid', errorRadiusM: null, confidence: null, geometry, notes: ['No sightings.'] };
  }

  let wSum = 0, latSum = 0, lonSum = 0;
  for (const o of history) {
    const w = 1 / Math.max(1, rssiToDistanceM(o.rssi, o.frequency));
    wSum += w; latSum += w * o.lat; lonSum += w * o.lon;
  }

  return {
    lat: latSum / wSum, lon: lonSum / wSum, method: 'weighted_centroid',
    errorRadiusM: null, confidence: null, geometry,
    notes: [
      'Signal-weighted position along the surveyed track. This is a convex combination of the ' +
      'sighting positions, so it cannot lie off the path that was driven and must not be read as ' +
      'the transmitter location.',
    ],
  };
}

/**
 * Least-squares multilateration on modelled ranges.
 *
 * Gauss-Newton with a Levenberg-Marquardt damping term, in local metres, run to
 * convergence. The previous version ran exactly ten gradient-descent steps at a
 * learning rate of 0.1 and stopped wherever that left it — roughly 65% of the
 * way — which is why its answer barely moved from its starting point and why it
 * did not improve when given better data.
 *
 * It also no longer seeds from a hash of the BSSID. That "deterministic jitter"
 * displaced the start by up to ~2.8 m and, because the solver never converged,
 * part of that displacement survived into the reported coordinate: a fraction
 * of the published position was derived from the MAC address. Degenerate
 * geometry is now reported rather than papered over.
 */
export function estimateTrilateration(history: Observation[], maxIterations = 100): LocationEstimate {
  const geometry = assessGeometry(history);
  const notes: string[] = [];

  if (history.length < 3) {
    const fallback = estimatePeak(history);
    return { ...fallback, method: 'trilateration', geometry,
      notes: [`Only ${history.length} sighting(s); multilateration needs at least three. Reported the strongest sighting instead.`] };
  }

  const lat0 = history.reduce((a, o) => a + o.lat, 0) / history.length;
  const lon0 = meanLon(history);
  const proj = makeProjection(lat0, lon0);

  const pts = history.map((o) => {
    const m = proj.toMetres(o.lat, o.lon);
    return { x: m.x, y: m.y, r: rssiToDistanceM(o.rssi, o.frequency), w: Math.pow(10, o.rssi / 20) };
  });

  // Start from the strongest sighting: it is the closest thing to the AP we know.
  const strongest = peak(history);
  const start = proj.toMetres(strongest.lat, strongest.lon);
  let x = start.x, y = start.y;
  let lambda = 1e-3;
  let prevCost = Infinity;
  let iterations = 0;
  let converged = false;

  const cost = (cx: number, cy: number) => {
    let c = 0;
    for (const p of pts) {
      const d = Math.hypot(cx - p.x, cy - p.y);
      const e = d - p.r;
      c += p.w * e * e;
    }
    return c;
  };

  for (let iter = 0; iter < maxIterations; iter++) {
    iterations = iter + 1;
    let jtj00 = 0, jtj01 = 0, jtj11 = 0, jtr0 = 0, jtr1 = 0;

    for (const p of pts) {
      const dx = x - p.x, dy = y - p.y;
      const d = Math.hypot(dx, dy);
      if (d < 1e-6) continue;
      const j0 = dx / d, j1 = dy / d;
      const residual = d - p.r;
      jtj00 += p.w * j0 * j0;
      jtj01 += p.w * j0 * j1;
      jtj11 += p.w * j1 * j1;
      jtr0 += p.w * j0 * residual;
      jtr1 += p.w * j1 * residual;
    }

    const a = jtj00 * (1 + lambda);
    const b = jtj01;
    const c = jtj11 * (1 + lambda);
    const det = a * c - b * b;
    if (Math.abs(det) < 1e-12) {
      notes.push('The sighting geometry was too degenerate to solve; reported the best position reached.');
      break;
    }

    const stepX = -(c * jtr0 - b * jtr1) / det;
    const stepY = -(a * jtr1 - b * jtr0) / det;

    const candidateCost = cost(x + stepX, y + stepY);
    const currentCost = cost(x, y);

    if (candidateCost < currentCost) {
      x += stepX; y += stepY;
      lambda = Math.max(1e-9, lambda / 3);
      if (Math.hypot(stepX, stepY) < 0.05 || Math.abs(prevCost - candidateCost) < 1e-6) {
        converged = true;
        prevCost = candidateCost;
        break;
      }
      prevCost = candidateCost;
    } else {
      // Step made things worse: damp harder and retry from the same point.
      lambda *= 5;
      if (lambda > 1e9) { converged = true; break; }
    }
  }

  if (!converged) notes.push(`Solver stopped after ${iterations} iterations without meeting the convergence tolerance; treat the position as approximate.`);

  const result = proj.toDegrees(x, y);

  // Positional uncertainty from the solution's own sensitivity to the data.
  //
  // This used to be `median range residual * 1.5`, which measures how well the
  // modelled ranges agree with each other — a property of the shadowing on the
  // RSSI readings, not of how tightly the geometry pins the position. The two
  // are not merely different, they move in opposite directions, and the
  // measured result was a radius anti-correlated with the method's own
  // accuracy: 4.1x the true error on a loop (where the fix is good and the
  // residuals are still noisy) and 1.0x on a straight pass, where it covered
  // the error in only 4 runs out of 10 while claiming to be a 95% bound.
  //
  // The right quantity is the covariance of the least-squares solution:
  //
  //     Cov = sigma_r^2 * (J^T J)^-1
  //
  // where each row of J is the unit vector from a sighting to the solution.
  // Collinear sightings make J^T J nearly singular along the cross-track
  // direction, so the ill-conditioning that *causes* the mirror ambiguity is
  // exactly what inflates the radius — which is the behaviour a reader of the
  // report is entitled to assume the number already had.
  const residualValues = pts.map((p) => Math.hypot(x - p.x, y - p.y) - p.r);
  let errorRadiusM: number | null = null;

  if (residualValues.length >= 3) {
    // Residual spread about its own mean: the scale of the range noise.
    const meanResidual = residualValues.reduce((a, r) => a + r, 0) / residualValues.length;
    const residualVar = residualValues.reduce((a, r) => a + (r - meanResidual) ** 2, 0)
      / Math.max(1, residualValues.length - 2);   // two fitted parameters

    // Normal matrix of the unit bearings.
    let jxx = 0, jxy = 0, jyy = 0;
    for (const p of pts) {
      const d = Math.max(1e-6, Math.hypot(x - p.x, y - p.y));
      const ux = (x - p.x) / d;
      const uy = (y - p.y) / d;
      jxx += ux * ux; jxy += ux * uy; jyy += uy * uy;
    }
    const det = jxx * jyy - jxy * jxy;

    if (det > 1e-9 && residualVar > 0) {
      // Inverse of the 2x2 normal matrix, scaled by the residual variance.
      const cxx = (residualVar * jyy) / det;
      const cyy = (residualVar * jxx) / det;
      const cxy = (-residualVar * jxy) / det;
      // Larger principal standard deviation of that covariance.
      const tr = cxx + cyy;
      const disc = Math.max(0, (tr * tr) / 4 - (cxx * cyy - cxy * cxy));
      const major = Math.sqrt(Math.max(0, tr / 2 + Math.sqrt(disc)));
      // Along the worst-constrained axis, at the radial factor the field's own
      // documentation claims.
      errorRadiusM = Math.max(5, RADIUS_95_SIGMA * major);
    } else {
      // Degenerate geometry: the solution is not constrained in one direction
      // at all, so say so with the spread of the sightings rather than a number
      // derived from a matrix that could not be inverted.
      const spread = Math.max(geometry.alongTrackM, geometry.crossTrackM);
      notes.push('The sighting geometry was too degenerate to derive a covariance; the radius falls back to the spread of the survey itself.');
      errorRadiusM = Math.max(5, spread);
    }
  }

  if (geometry.mirrorAmbiguous) notes.push(geometry.note);

  /*
    The per-mode spread, kept separate from the radius that covers both.

    The grid has published this since it was written; this estimator never set
    it, so the report's "Per-mode" column read `n/r` for every multilaterated
    access point while the column header told the reader what it meant.
  */
  const modeRadiusM = errorRadiusM;

  let mirrorCandidate: { lat: number; lon: number } | null = null;
  let mirrorDistanceM: number | null = null;

  const mirrored = geometry.mirrorAmbiguous
    ? mirrorAcrossTrack(result.lat, result.lon, history)
    : null;

  if (mirrored) {
    const separation = Math.hypot(
      lonDeltaDeg(mirrored.lon, result.lon) * mPerDegLon(result.lat),
      (mirrored.lat - result.lat) * M_PER_DEG_LAT,
    );

    /*
      A candidate that is the same point is not a second candidate.

      On a straight pass this solver takes no step — `J^T J` is singular, the
      first iteration breaks, and the answer is still the strongest sighting,
      which sits on the track. Reflecting a point that is already *on* the axis
      returns the point itself, so the separation came out at about 1e-10 m and
      every consumer downstream treated it as a real second position: the PDF
      flagged the access point AMBIGUOUS with "two candidates, 0 m apart", the
      position-quality table listed candidate B at the same coordinates, and the
      KML wrote a duplicate placemark joined by a zero-length line described as
      "the two equally good positions ... about 0 m apart".

      The grid has the same guard, at the same one metre and for the same reason:
      below it the two answers are the same answer and saying otherwise costs a
      reader real attention. (It did not until v2.0.7, despite this comment: it
      recorded the candidate before checking the separation.)
    */
    if (separation > MIRROR_MIN_SEPARATION_M) {
      mirrorCandidate = mirrored;
      mirrorDistanceM = separation;

      /*
        And the radius has to cover both modes, which it did not.

        The comment above the covariance called the ill-conditioning that causes
        the ambiguity "exactly what inflates the radius — which is the behaviour
        a reader of the report is entitled to assume the number already had". It
        was not: the covariance is a per-mode spread, and a radius drawn from it
        covers the mode it was computed at and not the other one. The grid solves
        this in one line and this estimator did not.

        Same arithmetic as the grid: the transmitter is within modeRadius of one
        of two modes that are mirrorDistance apart, so from the mode we reported
        the bound is the sum.
      */
      errorRadiusM = Math.max(errorRadiusM ?? 0, mirrorDistanceM + (modeRadiusM ?? 0));
    }
  }

  return {
    lat: result.lat, lon: result.lon, method: 'trilateration',
    errorRadiusM,
    confidence: errorRadiusM == null ? null : radiusToConfidence(errorRadiusM),
    geometry,
    mirrorCandidate,
    // Without this the popup and the KML said the two candidates were
    // "n/r apart" — the separation was never computed for this estimator, only
    // for the likelihood grid, so the one number telling a reader how much the
    // ambiguity actually costs was missing.
    mirrorDistanceM,
    modeRadiusM,
    notes: notes.length ? notes : ['Least-squares fit of modelled ranges; converged.'],
  };
}

export interface BayesianOptions {
  /** Shadowing standard deviation in dB. */
  sigmaDb?: number;
  /** Half-width of the coarse search, metres. Expanded if the peak hits the edge. */
  coarseHalfWidthM?: number;
  coarseSteps?: number;
  fineSteps?: number;
  /**
   * Prior width, in dB, on how far this transmitter's power may sit from the
   * assumed reference. 0 pins it (the original behaviour); Infinity fits it
   * freely. Here so the value can be chosen by measurement rather than taste.
   */
  powerPriorDb?: number;
}

/**
 * Maximum-likelihood grid search over a log-distance path loss model.
 *
 * Presented in the UI as "Bayesian probability"; strictly this is maximum
 * likelihood, because there is no prior. The distinction matters less than what
 * the previous version did with the surface it computed: it evaluated a full
 * likelihood grid and then returned only the argmax, discarding exactly the
 * information needed to say how good the answer was. The posterior spread is
 * now turned into an error radius, and the mirrored solution is checked
 * explicitly and reported when the two are comparable.
 *
 * Other changes: the search expands when the peak lands on the boundary (the
 * old fixed +/-110 m box silently refined a wrong answer when the AP was
 * outside it), sigma defaults to a realistic 6 dB rather than 3.16 dB, and
 * per-sighting projection is hoisted out of the inner loop.
 */
export function estimateBayesian(history: Observation[], options: BayesianOptions = {}): LocationEstimate {
  const geometry = assessGeometry(history);
  const notes: string[] = [];

  if (history.length < 3) {
    const fallback = estimatePeak(history);
    return { ...fallback, method: 'bayesian_grid', geometry,
      notes: [`Only ${history.length} sighting(s); a likelihood fit needs at least three. Reported the strongest sighting instead.`] };
  }

  // Sigma scales the whole log-likelihood by a constant, so it does not move
  // the peak at all — verified across 4/6/8 dB of simulated shadowing, where the
  // position was identical to 0.1 m. What it does change is the width of the
  // posterior, and therefore the error radius. 6 dB is the realistic urban
  // figure; the previous 3.16 dB made the reported uncertainty too tight.
  const sigma = options.sigmaDb ?? SHADOWING_SIGMA_DB;
  const coarseSteps = options.coarseSteps ?? 12;
  // 16 steps over a 1.5x window gives ~1.2 m final resolution, matching what the
  // old fixed two-pass grid achieved.
  const fineSteps = options.fineSteps ?? 16;
  let halfWidth = options.coarseHalfWidthM ?? 150;

  const lat0 = history.reduce((a, o) => a + o.lat, 0) / history.length;
  const lon0 = meanLon(history);
  const proj = makeProjection(lat0, lon0);

  // The grid search is the expensive part of the whole app: it evaluates the
  // likelihood at every grid node against every sighting. Measured at 40 ms per
  // access point with a 100-sighting history, which is 9 seconds of blocked main
  // thread to open a 200-AP mission archive.
  //
  // Three things make it affordable, none of which cost accuracy:
  //
  //  1. Cap the sightings used for the search. Beyond a few dozen well-spread
  //     points the likelihood surface barely moves, and selectDiverse keeps the
  //     spread rather than the strongest, so the subset is representative.
  //  2. Work in squared distance. log10(d) = log10(d^2)/2, which removes a
  //     square root from the innermost loop.
  //  3. Hoist everything per-sighting out of the loop — the previous version
  //     recomputed a projection and a cosine per grid node per sighting.
  const searchSet = selectDiverse(history, GRID_SEARCH_MAX_POINTS);

  // Flat typed arrays rather than an array of objects: this loop runs millions
  // of times and the layout matters.
  const n = searchSet.length;
  const ox = new Float64Array(n);
  const oy = new Float64Array(n);
  // k = rssi - referencePower, so the residual is k + 5*exponent*log10(d^2).
  const ok = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const o = searchSet[i];
    const m = proj.toMetres(o.lat, o.lon);
    ox[i] = m.x; oy[i] = m.y;
    // A merged cell holds the strongest of its readings, which overstates the
    // signal by about repeatBiasDb(count); taken back out so a cell the receiver
    // sat in counts as the typical reading it stands for, not its luckiest one.
    // The temporal spread, not the shadowing: the repeats share the cell's
    // shadowing, which `sigma` already allows for once, as for any reading.
    ok[i] = o.rssi - repeatBiasDb(countOf(o)) - referencePowerDbm(o.frequency);
  }

  const halfSlope = 5 * PATH_LOSS_EXPONENT;   // 10*exponent*log10(d) == halfSlope*log10(d^2)
  const invTwoSigmaSq = 1 / (2 * sigma * sigma);
  const LOG10 = Math.LOG10E;

  /*
    The transmitter's power is fitted, not assumed.

    `REFERENCE_2G4_DBM` is a single constant for every access point in the
    world: -40 dBm at one metre. Real equipment is nowhere near that uniform —
    a ceiling-mounted enterprise AP at full EIRP against a phone hotspot is
    well over 20 dB apart — and nothing in a passive survey reveals which one
    is being looked at.

    Assuming it wrong does not just widen the answer, it *moves* it, because
    every modelled distance scales by the same factor and the fit slides the
    transmitter toward or away from the road to compensate. Measured against
    ground truth on a single straight pass, median error by how far the real
    transmitter was from the assumed power:

        -10 dB   107 m          +3 dB    25 m
         -6 dB    98 m          +6 dB    54 m
         -3 dB    81 m         +10 dB    33 m, and the stated 95% radius
          0 dB    22 m                   covered the truth only 57% of the time

    The fix costs nothing and needs no new information. For any candidate
    position the power that best explains the readings is just the mean of
    `rssi + 10n*log10(d)`, so it can be eliminated analytically: subtract that
    mean and what is left is the *variance* of the residuals. That quantity is
    invariant to the transmitter's power by construction, and it is computable
    in the same single pass — sum and sum-of-squares, then
    `SS = sumsq - sum^2/n`.

    What remains identifiable is the *shape* of the signal along the route,
    which is what actually carries the perpendicular distance: a transmitter
    close to the road produces a sharp peak, a distant one a broad rise. That
    was always the trustworthy part of the measurement. The absolute level,
    which is what the old objective leaned on, was never knowable.
  */
  const priorDb = options.powerPriorDb ?? POWER_PRIOR_DB;
  // How much of the mean residual the power offset is allowed to absorb.
  // tau = 0 pins the power (shrink 0); tau -> infinity fits it freely
  // (shrink 1). Derived, not tuned by feel: minimising
  // `sum((e_i - D)^2)/sigma^2 + D^2/tau^2` over D gives
  // `D* = mean(e) * n*tau^2 / (n*tau^2 + sigma^2)`.
  const shrink = priorDb <= 0
    ? 0
    : !Number.isFinite(priorDb)
      // An unbounded prior means the power is fitted outright. Written as the
      // limit rather than left to the arithmetic: `Inf/Inf` is NaN, every
      // likelihood comparison against NaN is false, and the search then keeps
      // its starting point and silently returns the centre of the route — a
      // plausible-looking coordinate produced by a failed search.
      ? 1
      : (n * priorDb * priorDb) / (n * priorDb * priorDb + sigma * sigma);

  const logLikelihood = (cx: number, cy: number) => {
    let sum = 0, sumsq = 0;
    for (let i = 0; i < n; i++) {
      const dx = cx - ox[i];
      const dy = cy - oy[i];
      let dsq = dx * dx + dy * dy;
      if (dsq < 1) dsq = 1;                       // clamp at 1 m, as before
      const err = ok[i] + halfSlope * Math.log(dsq) * LOG10;
      sum += err;
      sumsq += err * err;
    }
    if (shrink === 0) return -sumsq * invTwoSigmaSq;
    // sum((e_i - D)^2) = sumsq - 2*D*sum + n*D^2, plus the prior's own term.
    const offset = (sum / n) * shrink;
    const residual = sumsq - 2 * offset * sum + n * offset * offset;
    const penalty = priorDb > 0 && Number.isFinite(priorDb)
      ? (offset * offset) * (sigma * sigma) / (priorDb * priorDb)
      : 0;
    return -(residual + penalty) * invTwoSigmaSq;
  };

  /**
   * Evaluate a grid. `collect` returns every node's likelihood so the posterior
   * spread can reuse the fine pass instead of computing it a third time.
   */
  const searchGrid = (cx: number, cy: number, half: number, steps: number, collect = false) => {
    const step = half / steps;
    const side = 2 * steps + 1;
    const values = collect ? new Float64Array(side * side) : null;
    let bestLL = -Infinity, bx = cx, by = cy;
    let onBoundary = false;
    for (let i = -steps; i <= steps; i++) {
      const tx = cx + i * step;
      for (let j = -steps; j <= steps; j++) {
        const ty = cy + j * step;
        const ll = logLikelihood(tx, ty);
        if (values) values[(i + steps) * side + (j + steps)] = ll;
        if (ll > bestLL) {
          bestLL = ll; bx = tx; by = ty;
          onBoundary = Math.abs(i) === steps || Math.abs(j) === steps;
        }
      }
    }
    return { x: bx, y: by, ll: bestLL, step, onBoundary, values, side };
  };

  // Coarse pass, expanding while the best point sits on the edge of the box.
  let coarse = searchGrid(0, 0, halfWidth, coarseSteps);
  let expansions = 0;
  while (coarse.onBoundary && expansions < 3) {
    halfWidth *= 2.5;
    coarse = searchGrid(0, 0, halfWidth, coarseSteps);
    expansions++;
  }
  if (expansions > 0) {
    notes.push(`The likelihood peak lay outside the initial search area, which was expanded ${expansions} time(s) to ${Math.round(halfWidth)} m.`);
  }
  if (coarse.onBoundary) {
    notes.push('The likelihood peak still sits on the edge of the search area; the transmitter is probably well outside the surveyed region and this position is a lower bound on its distance.');
  }

  const fine = searchGrid(coarse.x, coarse.y, coarse.step * 1.5, fineSteps, true);
  const result = proj.toDegrees(fine.x, fine.y);

  // Posterior spread, reusing the likelihoods the fine pass already computed
  // rather than evaluating the same grid a third time.
  const step = fine.step;
  const gridOriginX = coarse.x, gridOriginY = coarse.y;
  let mass = 0, mx = 0, my = 0, mxx = 0, myy = 0;
  if (fine.values) {
    for (let i = -fineSteps; i <= fineSteps; i++) {
      const tx = gridOriginX + i * step;
      for (let j = -fineSteps; j <= fineSteps; j++) {
        const ty = gridOriginY + j * step;
        const w = Math.exp(fine.values[(i + fineSteps) * fine.side + (j + fineSteps)] - fine.ll);
        mass += w; mx += w * tx; my += w * ty;
        mxx += w * tx * tx; myy += w * ty * ty;
      }
    }
  }
  let errorRadiusM: number | null = null;
  if (mass > 0) {
    const meanX = mx / mass, meanY = my / mass;
    const varX = Math.max(0, mxx / mass - meanX * meanX);
    const varY = Math.max(0, myy / mass - meanY * meanY);
    // 2 sigma on the larger axis, floored: the model itself is not accurate to
    // better than a few metres, so a smaller number would be false precision.
    errorRadiusM = Math.max(5, RADIUS_95_SIGMA * Math.sqrt(Math.max(varX, varY)));

    /*
      Widen for the transmitter\'s unknown power.

      The variance above is the width of the likelihood surface *given* the
      assumed power. It says nothing about the assumption itself, and the
      assumption is a single constant for every access point in the world.
      Measured coverage of the radius against its stated 95%: 98% when the
      power happened to be right, 77% at 3 dB of spread, 52% at 6 dB, 43% at
      10 dB. The number was describing a certainty nobody had.

      A power error of D dB scales every modelled distance by
      `10^(D / (10*n))` — at n = 2.5 and 6 dB that is 1.74x — and the fit
      absorbs it by sliding the transmitter toward or away from the route. So
      the induced positional error is proportional to how far the estimate
      already is from the measurements: right beside the road it is negligible,
      a hundred metres off it dominates. Added in quadrature because the two
      are independent sources.

      `r` is measured to the nearest sighting rather than to the route's
      centre: what matters is the closest approach, which is what the distance
      model is anchored on.
    */
    let nearestM = Infinity;
    for (let i = 0; i < n; i++) {
      const d = Math.hypot(fine.x - ox[i], fine.y - oy[i]);
      if (d < nearestM) nearestM = d;
    }
    if (Number.isFinite(nearestM)) {
      const scale = Math.pow(10, TX_POWER_SPREAD_DB / (10 * PATH_LOSS_EXPONENT));
      const fromPower = nearestM * (scale - 1);
      errorRadiusM = Math.hypot(errorRadiusM, fromPower);
    }
  }

  // Is the mirrored solution just as good? If so, the posterior is bimodal and
  // the uncertainty has to cover both modes, not just the one we happened to
  // land on. Without this the estimator reports a tight radius while having a
  // near coin-flip chance of being on the wrong side of the road — measured at
  // 6 wrong out of 10 straight passes, with a stated radius of ~15 m against a
  // true displacement of ~80 m.
  const modeRadiusM = errorRadiusM;
  let mirrorCandidate: { lat: number; lon: number } | null = null;
  let mirrorDistanceM: number | null = null;

  const mirrored = mirrorAcrossTrack(result.lat, result.lon, history);
  if (mirrored) {
    const m = proj.toMetres(mirrored.lat, mirrored.lon);
    const mirrorLL = logLikelihood(m.x, m.y);
    // Within ~2 log-likelihood units is not a meaningful preference.
    const separation = Math.hypot(fine.x - m.x, fine.y - m.y);
    // A point on the axis reflects onto itself: the same point is not a second
    // candidate. It was recorded anyway, about 1e-10 m away, and every report
    // then printed "two candidates, 0 m apart" (91 of them in one real archive).
    if (fine.ll - mirrorLL < 2 && separation > MIRROR_MIN_SEPARATION_M) {
      mirrorCandidate = mirrored;
      mirrorDistanceM = separation;
      // The true position lies within modeRadius of one of the two modes, and
      // the modes are mirrorDistance apart, so from the mode we picked the
      // bound is the sum. Taking the separation alone under-covers, because
      // the point estimate is itself pulled in toward the track.
      errorRadiusM = Math.max(errorRadiusM ?? 0, mirrorDistanceM + (modeRadiusM ?? 0));
      notes.push(
        `A position mirrored across the line of travel fits the measurements equally well. ` +
        `The transmitter is close to one of two candidates about ${mirrorDistanceM.toFixed(0)} m apart ` +
        `(each individually determined to about ${(modeRadiusM ?? 0).toFixed(0)} m); this route cannot ` +
        `tell which. Driving any leg that turns off this line resolves it.`
      );
    }
  }

  if (geometry.mirrorAmbiguous && !mirrorCandidate) notes.push(geometry.note);

  return {
    lat: result.lat, lon: result.lon, method: 'bayesian_grid',
    errorRadiusM,
    confidence: errorRadiusM == null ? null : radiusToConfidence(errorRadiusM),
    geometry, mirrorCandidate, modeRadiusM, mirrorDistanceM,
    notes: notes.length ? notes : ['Maximum-likelihood fit over a log-distance path loss model.'],
  };
}

// ── Reporting helpers ───────────────────────────────────────────────────────

/**
 * Map a 95% error radius to a 0-100 display figure.
 *
 * Defined here, and printed in the report's method appendix, so the number can
 * always be read back as a distance instead of mistaken for a probability:
 *
 *     radius   5 m -> 95      50 m -> 42
 *             10 m -> 79     100 m -> 26
 *             25 m -> 58     250 m ->  5
 */
export function radiusToConfidence(radiusM: number): number {
  if (!Number.isFinite(radiusM) || radiusM <= 0) return 0;
  const c = 100 - 53 * Math.log10(Math.max(1, radiusM) / 4);
  return Math.max(1, Math.min(99, Math.round(c)));
}

export function describeLocalizationMethodology() {
  // The weakest reading, at both of two places `apartM` apart at 2.4 GHz, that
  // rules out one access point between them (`maximumReachM`, HDOP 1).
  const atBothDbm = (apartM: number) => Math.round(APART_EIRP_CEILING_DBM + APART_ALLOWANCE_DB
    - freeSpaceLoss1mDb(REF_FREQ_MHZ) - 20 * Math.log10(apartM / 2 - receiverError95M(1)));
  // How far apart two readings of `rssi` at 2.4 GHz must be before they prove travel, in km.
  const travelKm = (rssi: number) => (2 * (Math.pow(10, (APART_EIRP_CEILING_DBM + APART_ALLOWANCE_DB - rssi
    - freeSpaceLoss1mDb(REF_FREQ_MHZ)) / 20) + receiverError95M(1)) / 1000).toFixed(1);
  return {
    reference_power_2g4_dbm: REFERENCE_2G4_DBM,
    path_loss_exponent: PATH_LOSS_EXPONENT,
    shadowing_sigma_db: SHADOWING_SIGMA_DB,
    temporal_sigma_db: TEMPORAL_SIGMA_DB,
    version: LOCALIZATION_VERSION,
    repeat_correction: `Readings repeated within about ${CELL_MERGE_M} m are kept as the strongest of them, which overstates that spot by about ${TEMPORAL_SIGMA_DB} * sqrt(2 ln k) dB for k readings; the likelihood grid takes that back out, and so does the radius of a parked receiver, whose readings are all taken at one spot. ${TEMPORAL_SIGMA_DB} dB is the reading-to-reading spread at one spot (measured at about 2.2 dB with the receiver parked), not the ${SHADOWING_SIGMA_DB} dB shadowing between places, because repeats at one spot share its shadowing. That shadowing is not reduced by repeating the reading, so a parked radius keeps a single reading's ${SHADOWING_SIGMA_DB} dB spread.`,
    device_rule: `Networks (BSSIDs) whose MAC addresses share the first ${DEVICE_PREFIX_OCTETS} octets are taken as one device when their strongest readings are no farther apart than the two networks' spreads together, and never less than ${DEVICE_GATE_FLOOR_M} m. A network's spread is the larger of the farthest place it read within ${SHADOWING_SIGMA_DB} dB of its strongest and the range that strongest reading implies. A locally administered (randomised) address joins a device only as a sibling's address with the local bit set (octets two to five equal, the last within ${DEVICE_LA_LAST_OCTET_WINDOW - 1}). The readings of a device's networks are pooled into one position, each reading modelled at its own band; a network that could not be placed alone takes that position, flagged as placed with its device, and one that could keeps its own unless the device's is tighter and agrees with it. A network that moves with the rig is never pooled into a fixed device. Nor are the readings of one marked heard at two groups of places (G), because part of them may be another radio's: it takes the position of the device's other networks where those can be placed, whether or not its own agrees, and keeps its mark. Findings stay per network.`,
    moving_rule: `An access point heard at ${MOVING_STRONG_DBM} dBm or stronger from places more than ${MOVING_SEPARATION_M} m apart, and out of each other's reach by the bound in the next rule, is reported as moving with the receiver and is given no position: no fixed access point of up to 1 W could be heard that strongly at both. Two of its strong readings must each have two strong readings that far from them, so one stray position does not count.`,
    apart_rule: `An access point heard from two groups of places that no fixed transmitter could reach from both is reported as heard at places too far apart and is given no position. The places are grouped by the model: each reading's plausible range is the distance it implies at 95% (x${SINGLE_READING_DISTANCE_FACTOR_95.toFixed(2)}) for a transmitter ${TX_POWER_SPREAD_DB} dB above the reference power, less the repeat correction for a reading that stands for several, with the receiver's own 95% error in quadrature. Two places are compatible when they are no farther apart than their two ranges together; places joined by compatible pairs are one group, so an access point heard all along a road is one group however long the road. A group needs at least ${APART_MIN_READINGS} readings and two places. Two groups count only when physics rules out one fixed transmitter: two places of each are farther from both places of the other than the two readings could reach from an access point radiating ${APART_EIRP_CEILING_DBM} dBm (1 W) with ${APART_ALLOWANCE_DB} dB to spare (a receiving antenna of up to ${RECEIVE_ANTENNA_MAX_DBI} dBi and a ground reflection of up to ${GROUND_REFLECTION_MAX_DB} dB), in free space (loss 20*log10(d) + 20*log10(f_MHz) - 27.55 dB), each reach from the reading less the repeat correction, plus the receiver's own 95% error. Such readings fit a radio carried between the places, two radios with one address, or a long-range or elevated access point radiating more than that.`,
    two_groups_rule: `A placed access point heard at ${MOVING_STRONG_DBM} dBm or stronger in two groups of places, each of ${TWO_GROUPS_MIN_PLACES} places or more (grouped as in the previous rule, and places ${TWO_GROUPS_JOIN_M} m apart or less always one group, so a road driven past it is one), is checked for two transmitters. Each group's readings are fitted alone, with a position, a power and a path loss exponent (${TWO_GROUPS_EXPONENT_MIN} to ${TWO_GROUPS_EXPONENT_MAX}) of their own, and then both from one position, each group keeping its own power and exponent. When one position fits so much worse that one transmitter would leave such a misfit less than once in ${Math.round(1 / TWO_GROUPS_P_MAX).toLocaleString('en-US')} (an F test on 2 and n - 8 degrees of freedom, with the spread the groups' own fits leave and never under ${TEMPORAL_SIGMA_DB} dB, times the pairs of groups compared), the access point keeps its position and radius (or takes its device's, by the device rule) and is marked heard at two groups of places: two radios with one address, or one carried between the places, fit the readings better than one fixed transmitter, though one could still have been heard at both.`,
    receiver_error: `A parked receiver's radius and the strongest single reading's include the receiver's own 95% error in quadrature: ${RADIUS_95_SIGMA.toFixed(3)} x ${GPS_UERE_M} m (an assumed range error for a consumer receiver) x the HDOP of the fixes (for a parked receiver, the middle HDOP its fixes state), with HDOP 1 when none is stated. Averaging fixes taken at one place removes their scatter, not their shared bias. A parked radius is measured from the strongest reading, so the distance from that reading to the mark is added to it.`,
    band_correction: 'Reference power is adjusted by 20*log10(f/2437 MHz), so 5 GHz reads about 6.5 dB and 6 GHz about 7.8 dB weaker at the same range.',
    linearity_ambiguous_below: LINEARITY_AMBIGUOUS_BELOW,
    radius_95_sigma_multiplier: RADIUS_95_SIGMA,
    radius_derivation: 'Positional uncertainty is the larger principal standard deviation of the estimate covariance, multiplied by sqrt(-2*ln(0.05)) = 2.448 — the Rayleigh factor for a 95% radial bound in two dimensions. Multilateration derives that covariance from the least-squares normal matrix, so collinear sightings inflate it along the unconstrained axis. For the likelihood grid, the uncertainty induced by the transmitter\'s unknown power is added to that in quadrature.',
    min_along_track_m: MIN_ALONG_TRACK_M,
    min_cross_track_m: MIN_CROSS_TRACK_M,
    single_reading_distance_factor_95: SINGLE_READING_DISTANCE_FACTOR_95,
    tx_power_prior_db: POWER_PRIOR_DB,
    tx_power_spread_db: TX_POWER_SPREAD_DB,
    tx_power_handling:
      'The transmitter\'s power is not known and is not assumed to be exactly the reference. '
      + `The fit may move it by about ${POWER_PRIOR_DB} dB, chosen by measurement against ground truth, `
      + `and the error radius is widened by the positional error that ${TX_POWER_SPREAD_DB} dB of `
      + 'unmodelled power difference would induce — proportional to the estimate\'s distance from the '
      + 'nearest sighting, since a power error scales every modelled distance by the same factor.',
    baseline_meaning: 'Sightings spanning less than min_along_track_m of travel, or less than min_cross_track_m of perpendicular deviation, are treated as a stationary receiver scatter rather than a route. No side of the track is claimed from them and the error radius is widened accordingly.',
    error_radius_meaning: 'Radius in metres containing roughly 95% of the posterior mass. Null where the estimator cannot produce one.',
    // Derived from radiusToConfidence rather than restated, so the two can
    // never drift apart. They already did once: this string kept an earlier
    // formula after the function changed, and a reader following it would have
    // converted the report's own figures back to the wrong distances.
    confidence_formula: 'confidence = 100 - 53 * log10(max(1, radius_m) / 4), clamped to 1-99',
    confidence_meaning: 'A display figure derived from the error radius alone. It is not a probability.',
    confidence_scale: [2, 5, 10, 25, 50, 100, 250].map((radiusM) => ({
      radius_m: radiusM,
      confidence: radiusToConfidence(radiusM),
    })),
    limitations: [
      'The absolute reference power is a rule of thumb, not a calibration against measured hardware. Distances scale with it, so systematic error is possible; the relative correction between bands is physics and is reliable. The likelihood grid allows for this rather than ignoring it: measured against ground truth on a route with one turn, the stated radius covered the true position 52% of the time at 6 dB of unmodelled power difference before this was accounted for, and 94% after.',
      'A straight route leaves the position mirror-ambiguous about the line of travel. Estimates carry a mirrorCandidate when this applies.',
      'The signal-weighted track position cannot lie off the surveyed path and is not a transmitter location.',
      'Walls, vehicles and terrain are not modelled; a single path loss exponent is assumed throughout.',
      'Positions are estimates from radio measurements and should not be treated as a survey-grade fix.',
      `An access point that moved but was never heard at ${MOVING_STRONG_DBM} dBm or stronger from places out of each other's reach, nor from places too far apart for one fixed transmitter, is not recognised as moving and is placed like a fixed one: one that kept pace with the receiver at moderate strength is heard all along the route, which is what a fixed one heard from far off looks like. At 2.4 GHz a radio read at -45 to -55 dBm is recognised as moving only once it has been read that strongly at places about ${travelKm(-45)} to ${travelKm(-55)} km apart. So is one carried between two places, or two radios with one address, unless it was read very strongly at both: at 2.4 GHz, two places are both within reach of one ${APART_EIRP_CEILING_DBM} dBm access point between them unless it was read at about ${atBothDbm(500)} dBm or stronger at both 500 m apart, ${atBothDbm(700)} dBm 700 m apart, ${atBothDbm(1000)} dBm 1 km apart and ${atBothDbm(2000)} dBm 2 km apart. Two radios with one address, each passed 30 m away, read about -50 dBm at 2.4 GHz through a 0 dBi antenna, so through a 0 to 5 dBi antenna they are given no position only from about 0.3 to 1.5 km apart, by band and antenna. Nearer, they are placed, and marked heard at two groups of places (G) when the readings of each point to a transmitter of their own; one left unmarked is placed between the two as if it were one, with a radius that may cover neither.`,
      `Code G compares how the readings of two groups of places fall off, so it needs enough places in each. Simulated in free space with 3 dB of fading and a scan every 25 m, two radios with one address 300 m to 1.5 km apart, where the bound left them placed, were marked in 76% of runs with 500 m driven past each, 30 m away, but in 42% with 400 m, 3% with 300 m and none with 200 m (15 m away: 99%, 84%, 31% and none; 60 m away: 21% with 500 m and none with 300 m). After passes of 300 m or less, a network without G may still be two radios. Closer scans find more: with one every 8 m, 30 m away, 41% with 200 m and 99% with 300 m.`,
      `Buildings can earn one fixed access point code G. In free space none was marked. Where buildings shade a road alike for 50 to 100 m (6 to 8 dB), one heard strongly from two roads, each driven once, was marked in 40 of 2,251 simulated runs that compared the two, and two radios in that shade in only 101 of 1,575. Walked or repeated routes mark a fixed one more often, because places close together share one shadow: with shadowing alike for 10 to 50 m (4 to 6 dB), in none of 2,577 runs driven once and 1% driven three times, but in 4% walked once with a scan every 4 m and 7% walked three times, up to 52 of 243 in one setting.`,
      `The position and radius of a network marked G may be neither radio's. Those of its device's other networks, where it takes them, are usually the genuine radio's, not a copy's. A survey placed before position method version 6 was not checked for G, and version 6 pooled a marked network with the rest of its device, which could drop the mark.`,
      `Codes R and F assume a receiving antenna of up to ${RECEIVE_ANTENNA_MAX_DBI} dBi and a ground reflection of up to ${GROUND_REFLECTION_MAX_DB} dB. A fixed access point radiating about ${APART_EIRP_CEILING_DBM} dBm (1 W) or more towards the receiver, as a directional or sector antenna on a mast can, or heard through a receiving antenna of more gain than that, a directional one above all, may read as moving with the rig or heard too far apart, and is then given no position though it is fixed. Through an antenna of less gain, a radio carried between two places reads weaker, and is placed between them more often.`,
      `The receiver's own error is an assumed ${GPS_UERE_M} m range error times the HDOP the receiver reports, not a measured one; a receiver whose fixes are worse than their HDOP says makes a parked radius too small.`,
      'A device is inferred from MAC addresses and where the networks were heard, not read from the air. Office access points with consecutive addresses that were heard from the same stretch of road can be taken as one device, and a device whose networks were heard only from places far apart is left as several. Its 2.4 and 5 GHz readings are pooled as if their shadowing were independent, which it is only in part, so a pooled radius may be slightly tight.',
    ],
  };
}

// ── Transmitters that travel with the receiver ──────────────────────────────

/**
 * A reading at least this strong, in dBm, puts the receiver close to the
 * transmitter. See `detectMovingWithRig` for why -60.
 */
export const MOVING_STRONG_DBM = -60;

/**
 * Two strong readings count as far apart only beyond this, in metres, however
 * strong: a floor under `maximumReachM`, which for the strongest readings is
 * shorter, so a GPS jump of a hundred metres beside a parked receiver is not
 * travel. See `detectMovingWithRig`.
 */
export const MOVING_SEPARATION_M = 300;

/** What `detectMovingWithRig` found, for the note. */
export interface MovingWithRig {
  /** The farthest apart of the strong readings that are out of each other's reach, in metres. */
  spanM: number;
  /** Readings at `MOVING_STRONG_DBM` or stronger. */
  strong: number;
  /** The two readings `spanM` apart, in dBm, as recorded. */
  rssiDbm: [number, number];
  /** How far a fixed access point could be from each of those two (`maximumReachM`), in metres. */
  reachM: [number, number];
}

/**
 * Whether this access point travelled with the receiver, and how the record
 * shows it. Null when it did not.
 *
 * A phone hotspot or an in-car device is heard at full strength wherever the
 * receiver goes. The estimators assume a fixed transmitter, so they place it
 * somewhere among the places it was heard from, with a confident radius: one
 * such hotspot on a real drive was heard 540 times at a median -40 dBm,
 * strongly at places 1.39 km apart, and was stored as resolved within 70 m.
 *
 * The test is physical, not statistical. Two readings of `MOVING_STRONG_DBM`
 * (-60 dBm) or stronger count as far apart when no fixed access point could be
 * heard that strongly at both: they are farther apart than their two
 * `maximumReachM` together, the bound `detectHeardApart` decides by (free space
 * from 1 W, with room for the receiving antenna and a ground reflection), and
 * more than `MOVING_SEPARATION_M` (300 m). At 2.4 GHz and HDOP 1 two -40 dBm
 * readings are that far apart beyond 373 m, and two -55 dBm readings beyond
 * 2.0 km.
 *
 * Until v2.1.3 two strong readings counted beyond 300 m whatever their
 * strength, on the model's argument: one of the two places is 150 m or more
 * from any fixed transmitter, where free space from a transmitter 6 dB above
 * the reference power gives about -78 dBm. That transmitter radiates about
 * 6 dBm. A fixed access point of 20 dBm heard through a 5 to 9 dBi antenna
 * across open ground is read at -60 dBm or stronger up to 170 to 280 m from it
 * at 2.4 GHz, so from places up to 560 m apart: simulated in free space from a
 * road 30 m from it and another 700 m away, it moved with the rig in 189 runs
 * of 200 with a 5 dBi antenna, and in all 200 with 9 dBi; with the bound, in
 * none.
 *
 * An ordinary drive-by is nowhere near this: a fixed AP heard across 500 m is
 * heard at -80 dBm or so at the far ends, and a parked receiver never spans
 * 300 m at all. On the eight field surveys the threshold was chosen on (6,758
 * access-point sightings), the 300 m rule flagged four, all with median
 * readings of -32 to -42 dBm; at -65 dBm it flagged seven and at -70 dBm
 * eight, the extra ones heard 13 to 49 times at medians of -60 to -73 dBm -- a
 * strong roadside AP or a passing vehicle, which the record cannot tell apart,
 * so they are left to the estimators.
 *
 * One stray position does not make a transmitter move: a GPS jump can put a
 * single strong reading far away. So at least two strong points must each have
 * at least two strong points far apart from them -- a strong reading at both
 * ends, twice over.
 */
export function detectMovingWithRig(history: Observation[]): MovingWithRig | null {
  const strong = history.filter(o => o.rssi >= MOVING_STRONG_DBM);
  if (strong.length < 4) return null;
  const reach = strong.map(maximumReachM);
  let spanM = 0;
  let pair: [number, number] = [0, 0];
  let anchored = 0;
  for (let i = 0; i < strong.length; i++) {
    let far = 0;
    for (let j = 0; j < strong.length; j++) {
      if (i === j) continue;
      const d = metresBetween(strong[i].lon, strong[i].lat, strong[j].lon, strong[j].lat);
      if (d <= MOVING_SEPARATION_M || d <= reach[i] + reach[j]) continue;
      far++;
      if (d > spanM) { spanM = d; pair = [i, j]; }
    }
    if (far >= 2) anchored++;
  }
  return anchored >= 2
    ? {
      spanM,
      strong: strong.length,
      rssiDbm: [strong[pair[0]].rssi, strong[pair[1]].rssi],
      reachM: [reach[pair[0]], reach[pair[1]]],
    }
    : null;
}

/**
 * The estimate for a transmitter that moved with the receiver: no position.
 *
 * The coordinate is the strongest reading's, because the map has to draw the
 * mark somewhere and that is where it was heard best -- the receiver, at that
 * moment. Nothing treats it as a position: it is `resolved: false`, it carries
 * no radius, and the map, the tables and the exports say "moves with the rig".
 */
export function estimateMoving(
  history: Observation[],
  method: LocationMethod,
  geometry: GeometryAssessment,
  found: MovingWithRig,
): LocationEstimate {
  const p = peak(history);
  return {
    lat: p.lat, lon: p.lon, method,
    errorRadiusM: null,
    confidence: null,
    geometry,
    resolved: false,
    moving: true,
    mirrorCandidate: null,
    notes: [
      `Moves with the rig: heard at ${MOVING_STRONG_DBM} dBm or stronger from places `
      + `${Math.round(found.spanM)} m apart (${found.strong} strong points), at ${found.rssiDbm[0]} dBm `
      + `and ${found.rssiDbm[1]} dBm. An access point radiating ${APART_EIRP_CEILING_DBM} dBm (1 W), `
      + `with ${APART_ALLOWANCE_DB} dB to spare, is heard that strongly in free space from no more than `
      + `${Math.round(found.reachM[0])} m and ${Math.round(found.reachM[1])} m away, so a fixed `
      + `transmitter cannot be heard that strongly at both: this one travelled with `
      + `the receiver - a phone hotspot or an in-vehicle device - and has no position. `
      + `Its security findings stand.`,
    ],
  };
}

// ── Transmitters heard at places too far apart ──────────────────────────────

/**
 * The farthest, in metres, a fixed transmitter can plausibly be from where this
 * reading was taken, by the model.
 *
 * The distance the reading implies at 95% (`SINGLE_READING_DISTANCE_FACTOR_95`)
 * for a transmitter `TX_POWER_SPREAD_DB` stronger than the reference power, from
 * the reading less its repeat bias (`repeatBiasDb`) when it stands for several,
 * with the receiver's own 95% error (`receiverError95M`) in quadrature. Every
 * allowance makes it longer.
 *
 * It describes an ordinary access point among walls and trees, not the most a
 * fixed one can do, so it only sorts places into groups (`detectHeardApart`);
 * whether two groups can be one transmitter is `maximumReachM`'s question.
 */
export function plausibleRangeM(o: Observation): number {
  const radio = rssiToDistanceM(o.rssi - repeatBiasDb(countOf(o)) - TX_POWER_SPREAD_DB, o.frequency)
    * SINGLE_READING_DISTANCE_FACTOR_95;
  return Math.hypot(radio, receiverError95M(o.hdop));
}

/** Fewest readings a group of places needs before its distance from another counts. */
export const APART_MIN_READINGS = 3;

/**
 * The most a fixed access point is taken to radiate, in dBm EIRP, when deciding
 * whether one could have been heard at two places: 1 W. See `maximumReachM`.
 */
export const APART_EIRP_CEILING_DBM = 30;

/**
 * The most gain, in dBi, the receiving antenna is taken to have when deciding
 * whether one fixed access point could have been heard at two places: the 5 to
 * 9 dBi omnidirectional antennas `docs/INSTALL.md` recommends for a survey. An
 * antenna of more gain, a directional one above all, hears a fixed access point
 * louder than `maximumReachM` allows for, and both rules that use it can then
 * give that access point no position.
 */
export const RECEIVE_ANTENNA_MAX_DBI = 9;

/** The most, in dB, a reflection off the ground adding in phase with the direct path raises a reading. */
export const GROUND_REFLECTION_MAX_DB = 6;

/**
 * Added to the ceiling, in dB, for what free space leaves out on the receiving
 * side: the adapter's own antenna gain, up to `RECEIVE_ANTENNA_MAX_DBI`, and a
 * reflection off the ground, up to `GROUND_REFLECTION_MAX_DB`. 15 dB.
 *
 * It was 6 dB until v2.1.3, meant to cover both and enough only for a 0 dBi
 * antenna. Through the recommended antennas a fixed access point read louder
 * than the bound allowed: simulated in free space from roads either side of it
 * (100 m and 480 m, or 30 m and 700 m), at 20 dBm on 2.4 and 5 GHz and 27 dBm
 * on 5.8 GHz, it was heard too far apart in up to 101 runs of 200 with a 9 dBi
 * antenna, and moved with the rig (`detectMovingWithRig`, then on a fixed
 * 300 m) in up to 200. With 15 dB neither rule fires on those runs. With a
 * ground reflection added to every reading as well, they still fire at 27 dBm,
 * in 5 and 47 runs of 200: 27 dBm through 9 dBi with a 6 dB reflection is 3 dB
 * under the bound, and the simulation's 3 dB of fading is on top.
 */
export const APART_ALLOWANCE_DB = RECEIVE_ANTENNA_MAX_DBI + GROUND_REFLECTION_MAX_DB;

/** Free-space path loss at 1 m, in dB: `20·log10(f_MHz) - 27.55`, 40.2 dB at 2437 MHz. */
function freeSpaceLoss1mDb(frequencyMhz?: number | null): number {
  if (!frequencyMhz || frequencyMhz <= 0) return 20 * Math.log10(REF_FREQ_MHZ) - 27.55;
  // Normalise kHz, as `referencePowerDbm` does.
  const mhz = frequencyMhz > 10000 ? frequencyMhz / 1000 : frequencyMhz;
  return 20 * Math.log10(mhz) - 27.55;
}

/**
 * The farthest, in metres, any fixed access point could be from where this
 * reading was taken and still be heard that strongly. A bound, not an estimate.
 *
 * Free space is the least loss any path has, so a transmitter radiating
 * `APART_EIRP_CEILING_DBM` plus `APART_ALLOWANCE_DB` reaches this reading's
 * strength, less its repeat bias (`repeatBiasDb`) when it stands for several,
 * at no more than this distance in free space; the receiver's own 95% error
 * (`receiverError95M`) is added, not in quadrature, because a bound adds its
 * worst cases. Frequency counts: 5 GHz loses 6.5 dB more than 2.4 GHz, so the
 * same reading reaches half as far.
 *
 * At 2.4 GHz and HDOP 1, a -40 dBm reading reaches 186 m, -60 dBm 1.75 km and
 * -70 dBm 5.5 km, against 13, 35 and 84 m for `plausibleRangeM`. (74 m, 630 m
 * and 2.0 km with v2.1.1's 6 dB allowance.)
 */
export function maximumReachM(o: Observation): number {
  const reading = o.rssi - repeatBiasDb(countOf(o));
  const radio = Math.pow(10, (APART_EIRP_CEILING_DBM + APART_ALLOWANCE_DB - reading - freeSpaceLoss1mDb(o.frequency)) / 20);
  return radio + receiverError95M(o.hdop);
}

/** What `detectHeardApart` found, for the note. */
export interface HeardApart {
  /** Groups of places the model's ranges left apart: two or more. */
  groups: number;
  /** The nearest two of the four places that decided it, one from each group, in metres. */
  gapM: number;
  /** Those two places' readings, in dBm, as recorded. */
  rssiDbm: [number, number];
  /** How far a fixed access point could be from each of those two (`maximumReachM`), in metres. */
  reachM: [number, number];
}

/**
 * The places of a history in groups, by the model's ranges: the indexes of
 * each group's places. Two places are compatible when they are no farther
 * apart than their two `plausibleRangeM` together, and places joined by a
 * chain of compatible pairs are one group. Only groups of two places or more
 * and at least `APART_MIN_READINGS` readings are returned, so a GPS jump that
 * puts a reading or two somewhere else is not a group. Fewer than four places
 * make no groups worth comparing.
 *
 * With `joinM`, places no farther apart than that are compatible as well,
 * whatever their ranges (`detectTwoGroups`).
 */
export function modelGroups(history: Observation[], joinM = 0): number[][] {
  const n = history.length;
  if (n < 4) return [];
  const range = history.map(plausibleRangeM);
  const group = history.map((_, i) => i);
  const root = (i: number): number => (group[i] === i ? i : (group[i] = root(group[i])));
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const a = root(i), b = root(j);
      if (a === b) continue;
      const d = metresBetween(history[i].lon, history[i].lat, history[j].lon, history[j].lat);
      if (d <= Math.max(range[i] + range[j], joinM)) group[Math.max(a, b)] = Math.min(a, b);
    }
  }
  const members = new Map<number, number[]>();
  for (let i = 0; i < n; i++) {
    const r = root(i);
    const list = members.get(r);
    if (list) list.push(i); else members.set(r, [i]);
  }
  return [...members.values()].filter(m => m.length >= 2
    && m.reduce((sum, i) => sum + countOf(history[i]), 0) >= APART_MIN_READINGS);
}

/**
 * Two places of group `a` and two of group `b`, every one of the four pairs
 * between them farther apart than the two readings' `maximumReachM` together,
 * or null. Returned as `[a1, a2, b1, b2]`.
 */
function outOfReach(history: Observation[], reach: number[], a: number[], b: number[]): number[] | null {
  const beyond = a.map(i => b.filter(j =>
    metresBetween(history[i].lon, history[i].lat, history[j].lon, history[j].lat) > reach[i] + reach[j]));
  for (let x = 0; x < a.length; x++) {
    if (beyond[x].length < 2) continue;
    for (let y = x + 1; y < a.length; y++) {
      if (beyond[y].length < 2) continue;
      const both = beyond[x].filter(j => beyond[y].includes(j));
      if (both.length >= 2) return [a[x], a[y], both[0], both[1]];
    }
  }
  return null;
}

/**
 * Whether this access point was heard at places too far apart for one fixed
 * transmitter, and how the record shows it. Null when it was not.
 *
 * `detectMovingWithRig` needs strong readings at both places. A network heard
 * at ordinary strength at two places 2 km apart -- a travel router, a phone
 * carried by someone else, two radios given one address -- was placed by every
 * estimator about 1 km from both, on ground where it was never heard, as
 * resolved, with a 300-620 m radius that covered neither place.
 *
 * First the places are grouped by the model. Two places are compatible when one
 * fixed transmitter could be within plausible range of both: their distance is
 * no more than the two readings' `plausibleRangeM` together. Places joined by a
 * chain of compatible pairs are one group, so a strong access point heard all
 * along a road is one group however long the road. A group needs at least
 * `APART_MIN_READINGS` readings and two places: a GPS jump puts one or two
 * readings somewhere else, not a group.
 *
 * Then physics decides. v2.1.0 stopped at the groups, and the model's range is
 * an ordinary access point's among walls, not the most a fixed one can do: a
 * loud one heard across open ground with a clear line of sight (an airfield has
 * a lot of it) left two groups, and was called a carried radio and given no
 * position. Simulated, a fixed 5 GHz access point heard from roads 100 m and
 * 480 m either side of it in free space was flagged in 199 to 200 runs of 200
 * at 14 to 30 dBm EIRP, and a 20 dBm router beside a road in 2,718 of 5,626
 * runs over 32 settings of setback, scan spacing, passes and HDOP.
 * Two groups now count only when two places of each are out of `maximumReachM`
 * of both places of the other: no fixed access point radiating up to 1 W could
 * be heard at those strengths at all four, through a 9 dBi antenna with a
 * ground reflection. The same runs flag none at 14 to 33 dBm, and none of the
 * routers (v2.1.1, which allowed 6 dB for antenna and reflection together: 2 of
 * 200 at 30 dBm).
 *
 * The price of room for the antenna is paid by the case above. Heard through a
 * 0 dBi antenna, one address on two drive-bys 2 km apart gets no position in
 * 0, 1 and 8 runs of 30 when its strongest reading is about -56, -53 and
 * -50 dBm (v2.1.1: 19, 29 and 30), every one as moving with the rig: at
 * 2.4 GHz places 2 km apart are out of each other's reach only at about
 * -55 dBm or stronger at both (v2.1.1: -64), and readings that strong at both
 * places trip `detectMovingWithRig` first. Through the 9 dBi antenna the bound
 * makes room for, the same radio reads 9 dB stronger and gets no position in
 * 23, 29 and 30. Farther apart it is heard too far apart again: on drive-bys
 * 6 km apart at about -53 dBm, in 20 runs of 30 (10 more move with the rig).
 * Heard at about -66 dBm at best, it fits one fixed transmitter between the
 * places, so it is placed, as any access point heard from far off is. A clone
 * heard strongly from roads 300 m to 1.5 km apart is placed too, and since
 * v2.1.4 marked when its readings point to two transmitters (`detectTwoGroups`).
 */
export function detectHeardApart(history: Observation[]): HeardApart | null {
  const groups = modelGroups(history);
  if (groups.length < 2) return null;
  const reach = history.map(maximumReachM);
  for (let g = 0; g < groups.length; g++) {
    for (let h = g + 1; h < groups.length; h++) {
      const four = outOfReach(history, reach, groups[g], groups[h]);
      if (!four) continue;
      // What the note states: the nearest of the four pairs, which is out of
      // reach like the other three.
      let best: [number, number] = [four[0], four[2]];
      let gapM = Infinity;
      for (const i of four.slice(0, 2)) {
        for (const j of four.slice(2)) {
          const d = metresBetween(history[i].lon, history[i].lat, history[j].lon, history[j].lat);
          if (d < gapM) { gapM = d; best = [i, j]; }
        }
      }
      return {
        groups: groups.length,
        gapM,
        rssiDbm: [history[best[0]].rssi, history[best[1]].rssi],
        reachM: [reach[best[0]], reach[best[1]]],
      };
    }
  }
  return null;
}

/**
 * The estimate for an access point heard at places too far apart: no position,
 * handled as one that moves with the rig (`moving`), said differently (`apart`).
 *
 * No position, because there is none to give. One address heard on two
 * drive-bys 4 to 8 km apart and flagged here would have been placed by the
 * grid a median 1.5 to 2.7 km from the nearer of its two radios, with a radius
 * that covered neither, in all 106 simulated runs (v2.1.1 measured the same on
 * drive-bys 2 km apart: 570 to 900 m, in all 46). The price is paid by a fixed
 * access point whose readings come within a few dB of the bound: radiating
 * about 30 dBm towards a 9 dBi antenna, or 27 dBm with a ground reflection on
 * top. Simulated at 5.8 GHz from roads either side of it (100 m and 480 m, or
 * 30 m and 700 m), those were flagged, heard too far apart or moving with the
 * rig, in 7 and 39 runs of 200, and in 5 and 47. Through a 0 dBi antenna, on
 * the first pair of roads, short or 1.8 km long, nothing was flagged at 14 to
 * 33 dBm on 2.4 or 5 GHz, where v2.1.1 flagged up to 129 runs of 200 and
 * moving with the rig took up to all 200.
 */
export function estimateHeardApart(
  history: Observation[],
  method: LocationMethod,
  geometry: GeometryAssessment,
  found: HeardApart,
): LocationEstimate {
  const p = peak(history);
  return {
    lat: p.lat, lon: p.lon, method,
    errorRadiusM: null,
    confidence: null,
    geometry,
    resolved: false,
    moving: true,
    apart: true,
    mirrorCandidate: null,
    notes: [
      `Heard at places too far apart for one fixed transmitter: at ${found.rssiDbm[0]} dBm and `
      + `${found.rssiDbm[1]} dBm from places ${Math.round(found.gapM)} m apart (the nearest of four such `
      + `pairs, two places at each end). An access point radiating ${APART_EIRP_CEILING_DBM} dBm (1 W), `
      + `with ${APART_ALLOWANCE_DB} dB to spare, is heard that strongly in free space from no more than `
      + `${Math.round(found.reachM[0])} m and ${Math.round(found.reachM[1])} m away, so no one spot is `
      + `within that distance of both. The readings do not fit one fixed transmitter: a radio carried between `
      + `the places, two radios with this address, or a long-range or elevated access point radiating `
      + `more than that would explain them. It has no position; its security findings stand.`,
    ],
  };
}

// ── Transmitters heard at two groups of places ──────────────────────────────

/** Fewest places each of two groups needs before their readings are compared (`detectTwoGroups`). */
export const TWO_GROUPS_MIN_PLACES = 5;

/**
 * Places no farther apart than this, in metres, are in one group for
 * `detectTwoGroups`, whatever their readings. The model's ranges alone split a
 * road heard strongly into pieces: a -40 dBm reading's range is about 11 m,
 * and readings are taken 18 to 27 m apart (the median on three field drives;
 * `DEVICE_GATE_FLOOR_M`). Pieces of one road share a transmitter, so comparing
 * them would test nothing and dilute the test that matters. 100 m joins a road
 * with a scan or two missed, and keeps apart two drive-bys with no road
 * between them.
 */
export const TWO_GROUPS_JOIN_M = 100;

/**
 * The path-loss exponents a group's own fit may take (`detectTwoGroups`): free
 * space (2) to a street lined with buildings (4). The model's 2.5 is an
 * ordinary access point's among walls; the radio past a clear road may fall off
 * slower, and one heard round a corner faster. Each group takes its own, so a
 * fixed access point heard across open ground from one road and through
 * buildings from another still fits one position.
 */
export const TWO_GROUPS_EXPONENT_MIN = 2;
export const TWO_GROUPS_EXPONENT_MAX = 4;

/**
 * How small the chance must be, at most, that one transmitter left two groups
 * of readings fitting one position this badly, before they are said to point
 * at two: 1 in 100,000, with the pairs of groups compared counted
 * (`detectTwoGroups`). Buildings whose shadow stays alike for 50 to 100 m
 * along a road can make one fixed access point fit one position that badly: in
 * 60 simulated runs in each of 72 such settings, this marked one heard strongly
 * from two roads in 40 of the 2,251 runs that compared two groups, up to 3 of
 * 26 in one setting. In a 30-run screen when the rule was written, 1 in 10,000 marked it about four times as often (38 of 1,382
 * runs against 10 at this threshold, 30 runs a setting) and caught nine clones
 * in ten instead of three in four (30 m from each road, 300 m to 1.5 km apart).
 */
export const TWO_GROUPS_P_MAX = 1e-5;

/** What `detectTwoGroups` found, for the note. */
export interface TwoGroups {
  /** Groups of places that each have `TWO_GROUPS_MIN_PLACES` places and a reading of `MOVING_STRONG_DBM` or stronger. */
  groups: number;
  /** The nearest two places of the two groups compared, one from each, in metres. */
  gapM: number;
  /** How far apart the two groups' own best positions are, in metres. */
  fitsApartM: number;
  /** The strongest reading of each group, in dBm, as recorded. */
  rssiDbm: [number, number];
  /** Places in each group. */
  places: [number, number];
  /** The chance one transmitter fits the two groups this badly, with the pairs compared counted. */
  p: number;
}

/**
 * A group's places in metres, and each reading less the repeat correction and
 * the band's reference power. Typed arrays, because the fits below read them a
 * few hundred thousand times.
 */
interface ShapePoints { x: Float64Array; y: Float64Array; k: Float64Array }

/**
 * How badly one position fits the way a group's readings fall off: the sum of
 * squared residuals, in dB², of `k = P - n·10·log10(d)` with the power `P`
 * free and the exponent `n` free within `TWO_GROUPS_EXPONENT_MIN` to
 * `TWO_GROUPS_EXPONENT_MAX`. Closed form: for a fixed position both are a
 * least-squares line through the points, the exponent clamped to its range.
 */
function shapeMisfit(points: ShapePoints, x: number, y: number): number {
  let sL = 0, sLL = 0, sK = 0, sKK = 0, sKL = 0;
  const { x: px, y: py, k: pk } = points;
  const m = px.length;
  for (let i = 0; i < m; i++) {
    const dx = x - px[i], dy = y - py[i];
    const dsq = Math.max(1, dx * dx + dy * dy);
    const logD = 5 * Math.log10(dsq); // 10·log10(d)
    const k = pk[i];
    sL += logD; sLL += logD * logD; sK += k; sKK += k * k; sKL += k * logD;
  }
  const varL = sLL - (sL * sL) / m;
  const covKL = sKL - (sK * sL) / m;
  const varK = sKK - (sK * sK) / m;
  const n = Math.min(TWO_GROUPS_EXPONENT_MAX, Math.max(TWO_GROUPS_EXPONENT_MIN, varL > 1e-9 ? -covKL / varL : TWO_GROUPS_EXPONENT_MIN));
  return Math.max(0, varK + 2 * n * covKL + n * n * varL);
}

/** The middle of the places of some groups and the diagonal of the box round them, in metres. */
function boxOf(...groups: ShapePoints[]): { x: number; y: number; span: number } {
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const { x: px, y: py } of groups) {
    for (let i = 0; i < px.length; i++) {
      if (px[i] < minX) minX = px[i];
      if (px[i] > maxX) maxX = px[i];
      if (py[i] < minY) minY = py[i];
      if (py[i] > maxY) maxY = py[i];
    }
  }
  return { x: (minX + maxX) / 2, y: (minY + maxY) / 2, span: Math.hypot(maxX - minX, maxY - minY) };
}

/**
 * The lowest value of `f` found over a square grid of half-width `half` about
 * (x0, y0), `steps` cells each way, then refined about its `keep` best points
 * and any `seeds`: each round a grid of `reach` cells each way over one and a
 * half cells of the last, five times narrower each round.
 *
 * With `stopAt`, it returns the first point found at or under that value,
 * seeds first: a caller that needs only to know whether the minimum is above
 * it learns as much there, at a fraction of the cost. Otherwise the search,
 * and what it returns, are as without it.
 */
function gridMinimum(
  f: (x: number, y: number) => number,
  x0: number, y0: number, half: number, steps: number, keep: number, rounds: number,
  seeds: readonly { x: number; y: number }[] = [],
  stopAt = -Infinity,
  reach = 10,
): { x: number; y: number; v: number } {
  const seeded = seeds.map(s => ({ x: s.x, y: s.y, v: f(s.x, s.y) }));
  for (const s of seeded) if (s.v <= stopAt) return s;
  const step = half / steps;
  const tried: { x: number; y: number; v: number }[] = [];
  for (let i = -steps; i <= steps; i++) {
    for (let j = -steps; j <= steps; j++) {
      const x = x0 + i * step, y = y0 + j * step;
      const v = f(x, y);
      if (v <= stopAt) return { x, y, v };
      tried.push({ x, y, v });
    }
  }
  tried.push(...seeded);
  tried.sort((a, b) => a.v - b.v);
  let best = tried[0];
  let around = tried.slice(0, keep + seeds.length);
  let h = step * 1.5;
  for (let r = 0; r < rounds; r++) {
    const next: { x: number; y: number; v: number }[] = [];
    const fine = h / reach;
    for (const s of around) {
      for (let i = -reach; i <= reach; i++) {
        for (let j = -reach; j <= reach; j++) {
          const x = s.x + i * fine, y = s.y + j * fine;
          const v = f(x, y);
          if (v <= stopAt) return { x, y, v };
          next.push({ x, y, v });
          if (v < best.v) best = { x, y, v };
        }
      }
    }
    next.sort((a, b) => a.v - b.v);
    around = next.slice(0, Math.max(2, keep >> 1));
    h /= 5;
  }
  return best;
}

/**
 * Whether this access point was heard strongly at two groups of places whose
 * readings each point to a transmitter of their own, and how the record shows
 * it. Null when it was not.
 *
 * `detectHeardApart` gives no position only when physics rules out one fixed
 * transmitter. A clone of an access point across a site, each radio passed
 * 30 m away, reads about -50 dBm at both places, and through a 0 to 5 dBi
 * antenna the bound rules out one transmitter between them only from about
 * 0.3 to 1.5 km apart. Nearer than that the estimators placed it between the
 * two, as resolved: 500 m apart, at 2.4 GHz through 0 dBi, in 60 runs of 60,
 * with a radius that covered neither radio in 53 (the v2.1.3 review).
 *
 * The shapes of the two groups say what the bound cannot. Within each group,
 * how the readings fall off along the road points to where its transmitter
 * is. So each group is fitted alone, with its own power and its own exponent
 * (`shapeMisfit`), and then both from one position, each group still with its
 * own power and exponent, so a radio heard through a wall from one road and
 * across open ground from the other is not penalised for that. One position
 * costs two degrees of freedom; how much worse it fits is an F statistic on
 * 2 and n - 8 of them, and its chance under one transmitter is
 * `(1 + 2F/(n - 8))^(-(n - 8)/2)`, times the pairs of groups compared. Below
 * `TWO_GROUPS_P_MAX` the groups point to two transmitters. The spread of the
 * readings is each group's own, from its fit, and never taken under
 * `TEMPORAL_SIGMA_DB`.
 *
 * The places are grouped as `detectHeardApart` groups them, except that places
 * `TWO_GROUPS_JOIN_M` (100 m) apart or less are always in one group, so a road
 * driven past a radio is one group however strongly it was heard. Only groups
 * heard strongly are compared: `TWO_GROUPS_MIN_PLACES` places or more and a
 * reading of `MOVING_STRONG_DBM` (-60 dBm) or stronger in each. Weak readings
 * carry little of the shape and much of the walls.
 *
 * Simulated in free space with 3 dB of fading, one fixed access point heard
 * from roads either side of it was marked in none of 60 runs in any of the 36
 * settings the v2.1.3 review tried (2.4, 5 and 5.8 GHz, through 0, 5 or
 * 9 dBi, with or without a ground reflection), nor in any of 8,220 runs on two
 * roads within 300 m of it (6,062 of them heard strongly from both). Two
 * radios 300 m to 1.5 km apart that the bound left placed were marked in 1,647
 * of 3,250 runs: 98% with each radio 15 m from its road, 76% at 30 m, and 18%
 * at 60 m, where the readings fall off too gently along a road to show where
 * they point. Where buildings shade each road alike, see `TWO_GROUPS_P_MAX`.
 *
 * Those are 500 m drive-bys with a scan every 25 m. A group of fewer places
 * leaves the test little freedom: at 30 m from the road 3% of clones are marked
 * after 300 m passes and none after 200 m. And places closer together than a
 * shadow is long are not independent readings of it, so walked and repeated
 * routes mark one fixed access point more often (review of v2.1.4; both
 * measured in AP_LOCATION_METHODS.md §4e and stated in the appendix's limits).
 *
 * It does not take the position away: one fixed access point could still have
 * been heard at both places, and an access point is not two radios because two
 * fit better. The estimate is kept and said to be in doubt, as a mirror
 * candidate is (`twoGroups`, code G). The device pass keeps the mark
 * (`resolveDevices`).
 */
export function detectTwoGroups(history: Observation[]): TwoGroups | null {
  const strong = modelGroups(history, TWO_GROUPS_JOIN_M)
    .filter(g => g.length >= TWO_GROUPS_MIN_PLACES && g.some(i => history[i].rssi >= MOVING_STRONG_DBM));
  if (strong.length < 2) return null;
  const lat0 = history.reduce((a, o) => a + o.lat, 0) / history.length;
  const proj = makeProjection(lat0, meanLon(history));
  const shapes = strong.map((g): ShapePoints => {
    const x = new Float64Array(g.length), y = new Float64Array(g.length), k = new Float64Array(g.length);
    g.forEach((i, at) => {
      const o = history[i];
      const m = proj.toMetres(o.lat, o.lon);
      x[at] = m.x;
      y[at] = m.y;
      k[at] = o.rssi - repeatBiasDb(countOf(o)) - referencePowerDbm(o.frequency);
    });
    return { x, y, k };
  });
  // Each group's own best position. Searched wider than the group, because a
  // group heard along a road is fitted best by a transmitter off it. More
  // coarsely than one position for both: a group's own fit found a little
  // worse than it is can only make the two groups look more alike.
  const own = shapes.map(points => {
    const box = boxOf(points);
    return gridMinimum((x, y) => shapeMisfit(points, x, y), box.x, box.y, Math.max(150, box.span), 15, 4, 3, [], -Infinity, 5);
  });
  const pairs = (strong.length * (strong.length - 1)) / 2;
  let best: TwoGroups | null = null;
  for (let a = 0; a < strong.length; a++) {
    for (let b = a + 1; b < strong.length; b++) {
      const A = shapes[a], B = shapes[b];
      const freedom = A.x.length + B.x.length - 8;
      if (freedom < 1) continue;
      const apart = own[a].v + own[b].v;
      const variance = Math.max(TEMPORAL_SIGMA_DB * TEMPORAL_SIGMA_DB, apart / freedom);
      // The misfit one position must leave for the chance to fall under
      // TWO_GROUPS_P_MAX: p < P_MAX exactly when F > (n - 8)/2 · ((pairs /
      // P_MAX)^(2/(n - 8)) - 1). A position that fits better settles that this
      // pair is not marked, so the search stops at the first one (a hair under,
      // so a rounding never decides it). One fixed access point usually fits
      // there at once, from a group's own best position or the middle of the two.
      const critical = (freedom / 2) * (Math.pow(pairs / TWO_GROUPS_P_MAX, 2 / freedom) - 1);
      const stopAt = (apart + 2 * variance * critical) * (1 - 1e-9);
      // One position for both. Overstating its misfit would overstate the
      // case for two, so the search is wide and starts from each group's own
      // best position and the middle of the two as well as from its grid.
      const box = boxOf(A, B);
      const middle = { x: (own[a].x + own[b].x) / 2, y: (own[a].y + own[b].y) / 2 };
      const one = gridMinimum((x, y) => shapeMisfit(A, x, y) + shapeMisfit(B, x, y),
        box.x, box.y, Math.max(300, box.span), 50, 8, 3, [own[a], own[b], middle], stopAt);
      const F = Math.max(0, one.v - apart) / (2 * variance);
      const p = Math.min(1, pairs * Math.pow(1 + (2 * F) / freedom, -freedom / 2));
      if (p >= TWO_GROUPS_P_MAX || (best && p >= best.p)) continue;
      let gapM = Infinity;
      for (const i of strong[a]) {
        for (const j of strong[b]) {
          gapM = Math.min(gapM, metresBetween(history[i].lon, history[i].lat, history[j].lon, history[j].lat));
        }
      }
      best = {
        groups: strong.length,
        gapM,
        fitsApartM: Math.hypot(own[a].x - own[b].x, own[a].y - own[b].y),
        rssiDbm: [Math.max(...strong[a].map(i => history[i].rssi)), Math.max(...strong[b].map(i => history[i].rssi))],
        places: [strong[a].length, strong[b].length],
        p,
      };
    }
  }
  return best;
}

/** The note `withTwoGroups` puts first; `TWO_GROUPS_NOTE` in position.ts reads its opening words. */
export function twoGroupsNote(found: TwoGroups): string {
  return `Heard at two groups of places ${Math.round(found.gapM)} m apart, at ${found.rssiDbm[0]} dBm and `
    + `${found.rssiDbm[1]} dBm at best, and the readings of each fall off towards a transmitter of its own, `
    + `the two about ${Math.round(found.fitsApartM)} m apart: one position fits both groups far worse than one each. `
    + `One fixed access point of up to 1 W could still be heard at both, so it is placed, but the position and `
    + `its radius may be neither radio's: two radios with this address, or one carried between the places, `
    + `would explain the readings.`;
}

/**
 * A placed estimate, said to be in doubt: `twoGroups`, and the note first.
 * The position and the radius are the estimator's, unchanged.
 */
export function withTwoGroups(estimate: LocationEstimate, found: TwoGroups): LocationEstimate {
  return { ...estimate, twoGroups: true, notes: [twoGroupsNote(found), ...estimate.notes] };
}

// ── Networks and the devices that broadcast them ────────────────────────────
//
// The rule itself is in `devices.ts`; its constants are here so the published
// methodology (`describeLocalizationMethodology`) can state them without an
// import cycle.

/**
 * Version of the position method as a whole, printed in the report's method
 * appendix beside the risk rule set's.
 *
 * 1 is every build before this one, which placed each network (BSSID) from its
 * own readings alone. 2 pools the readings of the networks one device
 * broadcasts (`resolveDevices`) and sizes the parked radius with the temporal
 * spread (`estimateUnresolved`). 3 (v2.1.0) adds the receiver's own 95% error
 * to a parked radius and the strongest reading's (`receiverError95M`), measures
 * the span of fewer than three sightings, and gives no position to a network
 * heard at places too far apart for one fixed transmitter (`detectHeardApart`).
 * 4 (v2.1.1) decides "too far apart" by a physical bound (`maximumReachM`)
 * instead of the model's range, so a loud fixed access point heard across open
 * ground is placed again. 5 (v2.1.3) makes room in that bound for a receiving
 * antenna of up to 9 dBi as well as a ground reflection (`APART_ALLOWANCE_DB`,
 * 15 dB, was 6), and holds "moves with the rig" to it too
 * (`detectMovingWithRig`), so a fixed access point heard through the
 * recommended antennas keeps its position. 6 (v2.1.4) marks a placed access
 * point heard strongly at two groups of places whose readings each point to a
 * transmitter of their own (`detectTwoGroups`, code G); positions, radii and
 * every other code are as version 5 gives them. 7 (v2.1.5) leaves the readings
 * of a network so marked out of its device's position, and gives it the
 * position of the device's other networks with its mark kept, where version 6
 * pooled it with them and could drop the mark (`resolveDevices`).
 */
export const LOCALIZATION_VERSION = 7;

/**
 * Octets of the MAC address two networks must share to be considered for one
 * device.
 *
 * A router or access point broadcasts each of its networks (a guest SSID, a
 * second band, a hidden backhaul) from its own BSSID, and vendors derive those
 * from one base address by changing the last octet. On the 510-network field
 * survey, BSSIDs sharing the first five octets were 365 of 510, in 88 groups;
 * 73 of those groups spanned 2.4 and 5 GHz.
 */
export const DEVICE_PREFIX_OCTETS = 5;

/**
 * How far apart, in metres, two networks' strongest readings may be and still be
 * one device, whatever their spread.
 *
 * A network is heard once per scan, and on three field drives a network's
 * neighbouring readings were a median 18 to 27 m apart (p75 36 to 58 m). Two
 * networks of one radio, heard in the same scans, can have their strongest
 * reading one scan apart, so a floor below a scan's travel would split real
 * devices. Same-band pairs with addresses under 8 apart -- one radio's virtual
 * networks -- had their strongest readings 26 m apart at p90 on the 510-network
 * drive and 48 m on the 2,479-network one. With this floor and the spreads
 * (`footprintOf` in devices.ts), 600 of those 604 pairs on the 510-network drive
 * stay together, while 72 of the 99 pairs whose last octets were 32 or more
 * apart, never heard from the same place on that drive, are split.
 */
export const DEVICE_GATE_FLOOR_M = 40;

/**
 * Locally administered (randomised) addresses are not grouped by prefix: their
 * leading octets are not a vendor's. One joins a device only when it is the
 * device's own address with the local bit set -- octets two to five equal to a
 * globally administered sibling's, and the last within this many of it. On the
 * three field drives, every such match had its last octet equal or within 7.
 */
export const DEVICE_LA_LAST_OCTET_WINDOW = 8;

/**
 * What to report when the survey cannot locate anything.
 *
 * Trilateration needs the receiver to have moved: the position is fixed by
 * where the ranges from different places intersect, and from a single place
 * they do not intersect, they merely agree. `assessGeometry` already detects
 * this (`insufficientBaseline`, below `MIN_ALONG_TRACK_M`) and before this
 * existed the flag was used only to write a note and tint a label --- the
 * solver ran anyway and its answer was published.
 *
 * That answer is not merely imprecise, it is unstable. Solving for a
 * transmitter a hundred metres away from a cluster of sightings ten metres
 * across is ill-conditioned: a few dB of fading moves the solution by tens of
 * metres, so every re-estimate puts the access point somewhere new. A reader
 * watching that sees dots wandering; a reader of the report sees a coordinate
 * with no sign that it was never determined.
 *
 * So nothing is solved. The position reported is the middle of where the
 * receiver actually stood --- which is stable, because it is a mean over the
 * scatter rather than a pick from it --- and the radius is the distance the
 * strongest reading implies, widened for the model's own spread. The claim is
 * then one the data supports exactly: *the transmitter is somewhere within this
 * circle of where you were standing*, and the circle is honestly large.
 */
export function estimateUnresolved(
  history: Observation[],
  method: LocationMethod,
  geometry: GeometryAssessment,
): LocationEstimate {
  if (history.length === 0) {
    return {
      lat: 0, lon: 0, method, errorRadiusM: null, confidence: null, geometry,
      resolved: false, notes: ['No positioned sightings, so no position can be established.'],
    };
  }

  // The mean of where the receiver stood, not the strongest single sighting.
  // Both are the same place to within GPS scatter, but the mean does not hop
  // between scatter points as the signal flickers, and a position that twitches
  // is read as information when it is noise.
  const lat = history.reduce((a, o) => a + o.lat, 0) / history.length;
  const lon = meanLon(history);

  const p = peak(history);
  /*
    Corrected for the order statistic before the spread is applied: over a
    parked survey the peak is the best of many, not a typical reading. Many is
    the readings, not the points: a parked receiver's readings collapse into a
    handful of 2 m cells, and counting cells corrected for almost nothing.

    The temporal spread, as in a repeated grid cell (`repeatBiasDb`). This gate
    is reached only when the receiver spanned less than `MIN_ALONG_TRACK_M`, so
    every reading was taken at one place and shares that place's shadowing: the
    luckiest of k is high by the reading-to-reading spread (`TEMPORAL_SIGMA_DB`),
    not by the 6 dB between places. With the 6 dB figure a receiver parked for
    100 readings took 18.2 dB off a peak that was 7.6 dB high, and then shrank
    the spread by sqrt(2 ln k) as though the readings had sampled a hundred
    independent places. What is left after the correction is one place's
    shadowing against the model, which more readings at that place do not
    reduce, so the spread is a single reading's (`SINGLE_READING_DISTANCE_FACTOR_95`).
  */
  const readings = readingCount(history);
  /*
    From the strongest reading, which is not where the mark is: the transmitter
    is within the implied distance of that reading, and the reading is this far
    from the mean. A parked receiver's scatter makes that a metre or two; two
    sightings 30 m apart make it 15 m, which the radius left out.
  */
  const implied = rssiToDistanceM(p.rssi - repeatBiasDb(readings), p.frequency)
    * SINGLE_READING_DISTANCE_FACTOR_95
    + metresBetween(lon, lat, p.lon, p.lat);
  // The receiver's own scatter is a floor on the radius: the transmitter cannot
  // be pinned tighter than the spread of the places it was measured from.
  const spread = Math.max(geometry.alongTrackM, geometry.crossTrackM) / 2;
  // And its own error in quadrature (`receiverError95M`): the mean of fixes
  // taken at one place keeps their shared bias.
  const radius = Math.hypot(Math.max(implied, spread), receiverError95M(medianHdop(history)));

  // Two places far enough apart are not "too little travel": they are too few
  // places. Said so, with how far apart they were; "0.0 m of travel" was false.
  const twoPlacesApart = history.length === 2 && geometry.alongTrackM >= MIN_ALONG_TRACK_M;
  return {
    lat, lon, method,
    errorRadiusM: radius,
    confidence: radiusToConfidence(radius),
    geometry,
    resolved: false,
    mirrorCandidate: null,
    notes: [
      (twoPlacesApart
        ? `Heard from only two places, ${geometry.alongTrackM.toFixed(1)} m apart: too few to locate `
          + 'this transmitter. Trilateration fixes a position where ranges taken from at least three '
          + 'places intersect. This marks the middle of where it was heard, and the radius is the '
          + 'distance the strongest reading implies, with the receiver\'s own error - not an estimate '
          + 'of where the transmitter is. Pass it again to resolve this.'
        : `The receiver did not move far enough to locate this transmitter: `
          + `${geometry.alongTrackM.toFixed(1)} m of travel against the `
          + `${MIN_ALONG_TRACK_M} m needed. Trilateration fixes a position where `
          + `ranges taken from different places intersect, and from one place they `
          + `cannot. This marks where the receiver stood, and the radius is the `
          + `distance the strongest reading implies, with the receiver's own error - not an `
          + `estimate of where the transmitter is. Drive or walk past it to resolve this.`),
    ],
  };
}

export function estimateLocation(
  history: Observation[],
  method: LocationMethod,
  options: BayesianOptions = {}
): LocationEstimate {
  /*
    One gate, before any estimator runs, because this is not a property of the
    method chosen. No estimator can recover a position the geometry does not
    contain, and each of them failing in its own way produced three different
    wrong answers rather than one honest refusal.
  */
  const geometry = assessGeometry(history);
  /*
    Before the baseline gate: a hotspot in the car is heard strongly the whole
    way, which is a long baseline, and every estimator would place it.
  */
  const moving = detectMovingWithRig(history);
  if (moving) {
    return estimateMoving(history, method, geometry, moving);
  }
  // Likewise: two places far apart are a long baseline, and the estimators
  // placed such a network between them, where it was never heard.
  const apart = detectHeardApart(history);
  if (apart) {
    return estimateHeardApart(history, method, geometry, apart);
  }
  if (geometry.insufficientBaseline) {
    return estimateUnresolved(history, method, geometry);
  }

  let estimate: LocationEstimate;
  switch (method) {
    case 'bayesian_grid': estimate = estimateBayesian(history, options); break;
    case 'trilateration': estimate = estimateTrilateration(history); break;
    case 'weighted_centroid': estimate = estimateTrackPosition(history); break;
    default: estimate = estimatePeak(history);
  }
  // Placed, so one fixed transmitter could reach every place it was heard;
  // but two groups whose readings each point to a transmitter of their own
  // make the position doubtful, and it is said so.
  if (estimate.resolved !== false) {
    const two = detectTwoGroups(history);
    if (two) return withTwoGroups(estimate, two);
  }
  return estimate;
}
