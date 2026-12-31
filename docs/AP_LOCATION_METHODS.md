# The Encyclopedia of Access Point Geolocation

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md) · [GPS & survey](GPS_AND_SURVEY.md)


Wardriving and passive Signal Intelligence (SIGINT) inherently suffer from one major physical limitation: **You never know exactly where the Access Point (AP) is.** You only know where *you* were, and how strong the signal was at that exact moment.

Estimating the physical location of an AP from a moving vehicle is a complex mathematical problem involving Free Space Path Loss (FSPL), urban signal reflection, and GPS inaccuracy.

This document serves as an encyclopedia of the various geolocation algorithms developed and tested during the creation of **LOCKON EWAC**, detailing their mathematical theories, strengths, and weaknesses.

> **Every accuracy figure in this document comes from simulation.** Errors in
> metres, how often a stated radius covered the truth, wrong-side counts: all of
> them were measured against a transmitter at a known position in a simulated
> drive, with RSSI drawn from the same log-distance model the estimators invert,
> plus Gaussian shadowing (`tests/localization.test.mjs`). None has been checked against real access
> points at surveyed positions. Walls, vehicles, antenna patterns and real
> transmit powers are not in the model, so field accuracy will differ from these
> figures, by an amount nobody has measured. Read them as a comparison between
> methods, not as the accuracy of a real survey.
>
> A field check now exists: `scripts/field-accuracy.mjs` measures the error on a
> real drive, against access points whose positions you know
> ([§4g](#4g-measuring-accuracy-on-a-real-drive)). No field figures have been
> recorded with it yet.

---

## 1. The "Highest RSSI" Method (The Naive Approach)
**Status:** Kept in the code, not used for any position the app reports. Nothing in Settings selects it. Fewer than three sightings always falls below the baseline gate, so `estimateLocation` reports those as unresolved (§4d) before any estimator runs. The grid's and multilateration's own peak fallbacks are reached only when those estimators are called directly. It stays as the baseline every other method has to beat (§4b)

The simplest method used by many early wardriving tools (like older versions of WiGLE/Kismet clients). 
It simply records every signal ping, and whatever GPS coordinate had the strongest RSSI (e.g., `-45 dBm`), it assumes the AP is standing exactly at that GPS coordinate.

### How it works:
```python
if current_rssi > highest_recorded_rssi:
    ap_location = current_gps_location
```

### The Flaw:
- **The "Drive-By" Error:** APs are almost never in the middle of the street. If you drive past a house, the strongest signal is on the road directly in front of the house. This method will ALWAYS place the AP in the middle of the road, never inside the building where it actually belongs.
- **It used to understate its own error threefold.** It reported the modelled distance to the AP *as* its error radius: 14 m of claimed uncertainty against 42 m of measured error, printed in the report as if it were a confidence bound. A distance derived from one reading carries the shadowing spread of that reading, so the radius is now multiplied by `SINGLE_READING_DISTANCE_FACTOR_95 = 10^(2*sigma / (10*n))` — about 3.0x at 6 dB and an exponent of 2.5. Derived from the model rather than written down, so it follows if either changes. Agreement after the fix, measured in simulation: 42/44, 64/69 and 39/36 m. Since v2.1.0 the receiver's own 95% error is added in quadrature as well, 12.2 m at HDOP 1 (§4d).

---

## 2. Weighted Centroid (Center of Mass)
**Status:** Active, offered as "Track Position" — a sanity baseline, not the default

Instead of picking a single point, this method averages all the GPS coordinates where the AP was seen, pulling the "center" closer to the points with the strongest signals.

### How it works:
It uses a weighted average of Latitude and Longitude:

$$ Lat_{center} = \frac{\sum (Lat_i \times W_i)}{\sum W_i} $$
$$ Lon_{center} = \frac{\sum (Lon_i \times W_i)}{\sum W_i} $$

The weight is **inverse modelled distance** — `W = 1 / max(1, rssiToDistanceM(rssi, frequency))`
(`estimateTrackPosition` in `src/lib/localization.ts`).

> **This section previously gave the weight as $W = 10^{RSSI/10}$**, which is
> what the code used to do and no longer does. That formula is still worth
> understanding, because it is the reason the method was renamed: see the second
> weakness below.

> **Renamed to "Track Position" in the app**, because calling it a localization
> method oversold it. See the measurement below.

### Strengths & Weaknesses:
- ✅ **Ultra-Fast:** Extremely lightweight (~0.02 ms per AP). Perfect for real-time MapGL rendering.
- ✅ **Stable:** Doesn't jump around erratically.
- ❌ **It cannot leave the path you drove. This is not a flaw to be tuned out — it is what the operation is.** A weighted average is a *convex combination* of the sighting positions, so the result is always inside their hull. If every sighting is on one road, the answer is on that road. Off-track displacement with the AP 40 m from the road, measured in simulation: **0.0 m in every trial**.
- ❌ **The original weighting made it worse.** `W = 10^(RSSI/10)` puts a 10,000:1 ratio between a −40 and a −80 dBm reading, so the single strongest sample swamped everything and the result was peak RSSI under another name. The app now weights by inverse modelled distance, which keeps the other samples in play.
- 🚧 **None of this runs without a baseline.** Below `MIN_ALONG_TRACK_M` the gate in `estimateLocation` returns an unresolved position before any estimator is reached — see §4d. This is not a limitation of this method; it applies to all three equally, because no search can recover a position the geometry does not contain.
- 🎯 **Use it as** a fast sanity baseline, and read the Likelihood Grid when you need a position off the surveyed track.

---

## 3. Multilateration (least squares over modelled ranges)
**Status:** Active, offered as "Multilateration" — competitive once the route has real shape, no better than the naive baseline without it

The idea is the one behind GPS: if you know your distance from several known
points, the position consistent with all of them is the answer.

### How it works (`estimateTrilateration` in `src/lib/localization.ts`):
1. Convert each sighting's RSSI to a modelled range with the **same
   frequency-corrected log-distance model** the rest of the app uses — see §4:
   `rssiToDistanceM = 10^((ref − rssi) / (10·n))`, `PATH_LOSS_EXPONENT = 2.5`,
   reference −40 dBm at 1 m with a `20·log10(f/2437)` band correction.
2. Solve for the position by **Gauss–Newton with Levenberg–Marquardt damping,
   over every sighting, run to convergence** (up to 100 iterations) — not three
   circles intersected geometrically.
3. Derive the error radius from the **covariance of the least-squares solution**,
   `Cov = σ_r² (JᵀJ)⁻¹`, taking the larger principal standard deviation and
   scaling it by `RADIUS_95_SIGMA`.

> **This section previously described two things the code does not do:** an FSPL
> formula (`10^((27.55 − 20·log10(f) + |RSSI|)/20)`), which no estimator uses
> (since v2.1.1 free space appears only as a bound: the farthest a 1 W access
> point could be heard from, in §4e), and taking "the 3 strongest observations" and intersecting
> circles. Using only the strongest readings is specifically the mistake §2
> documents — the distant weak readings are what tell the model how far away the
> transmitter is. The §4 description and `README.md` have always described the
> real model; this section had drifted.

### Strengths & Weaknesses:
- ✅ **Pushes off the road:** unlike Track Position, this can place the transmitter away from the surveyed path.
- ✅ **The radius now reflects the geometry, not the noise.** It used to be `median range residual × 1.5`, which measures how well the modelled ranges agree with each other — a property of the shadowing, not of how tightly the geometry pins the position. Measured, that radius was *anti-correlated* with the method's own accuracy: 4.1× the true error on a loop, and 1.0× on a straight pass where it covered the error in only 4 runs out of 10 while claiming to be a 95% bound. With the covariance form, collinear sightings make `JᵀJ` nearly singular across-track, so the ill-conditioning that causes the mirror ambiguity is what inflates the radius. That inflation is a *per-mode* spread and was not enough on its own — it covered the transmitter in 52% of runs on a straight pass — so the radius is also widened to reach the second candidate, and the per-mode figure is reported separately. See §4.
- ❌ **The "Urban Canyon" flaw:** RF bounces off buildings, trees and vehicles. A weak signal may mean an obstruction rather than distance, and the path-loss model cannot tell the difference. This is why the shadowing term exists and why the radius is wide in built-up areas.
- ❌ **Needs route shape.** On a straight pass the cross-track direction is unconstrained and the result is mirror-ambiguous; the app reports both candidates and the distance between them rather than picking one. A second candidate is only offered when it is more than `MIRROR_MIN_SEPARATION_M` (1 m) from the first: on a mathematically straight pass the reflection *is* the first point, and "two equally good positions, 0 m apart" was printed in the PDF, the CSV and the KML, with a duplicate placemark joined by a zero-length line.
- 🚧 **None of this runs without a baseline.** Below `MIN_ALONG_TRACK_M` the gate in `estimateLocation` returns an unresolved position before any estimator is reached — see §4d. This is not a limitation of this method; it applies to all three equally, because no search can recover a position the geometry does not contain.

---

## 4. Bayesian Probability Grid
**Status:** **Active — the default, and the method the app marks RECOMMENDED**

A statistical approach that divides the map into a grid and calculates, for each cell, how well a transmitter there would explain every observed signal. The search is coarse-to-fine rather than a single fixed resolution: it starts wide and refines around the winner to roughly 1.2 m.

### How it works (`src/lib/localization.ts`, `estimateBayesian`):
1. Take a search box around the observations.
2. For every candidate position in the grid, calculate the *expected* RSSI there from the frequency-corrected path-loss model.
3. Compare expected against observed and assign a Gaussian likelihood using `SHADOWING_SIGMA_DB`. A cell read k times keeps only its strongest reading, which is first lowered by `repeatBiasDb(k)` = `TEMPORAL_SIGMA_DB` (2.5 dB) × sqrt(2 ln k). Repeats at one spot share that spot's shadowing, so the strongest of them is high only by the reading-to-reading spread (measured at 2.2 dB with the receiver parked), not by the 6 dB that separates places. Until December 2026 the 6 dB figure was used here too: a cell read 100 times was lowered 18.2 dB instead of 7.6 dB, so a spot the car stopped at read about 10 dB weaker than it was and the fit pushed the transmitter away from it. The 6 dB figure still sizes the parked radius in §4d, where the readings do come from different places.
4. Sum the log-likelihoods across observations; the best cell is the estimate.
5. **Expand and repeat.** If the peak lands on the edge of the box the search widens and runs again, and the estimate records how many times it had to. Without that, a transmitter outside the initial box was silently pinned to the boundary.
6. Refine around the winner for sub-cell resolution, then derive the error radius from the shape of the likelihood surface.

### Strengths & Weaknesses:
- ✅ **Best overall of the three in simulation** (see the comparison below): best on a straight pass, the same street twice and a loop, and within 3 m of the best where the route has a turn or a parallel street. The only one that still produces a useful answer from a single straight pass.
- ✅ **Can place a transmitter off the surveyed path** — it searches positions, it does not average the ones you drove through.
- ✅ **Reports its own uncertainty:** an error radius in metres, plus a mirrored candidate when the route geometry cannot rule one out.
- ❌ **The most expensive of the three.** Cost is grid cells x sightings, so the sighting set is capped at `GRID_SEARCH_MAX_POINTS = 40` chosen by `selectDiverse` — which keeps the geometry and the full signal range rather than just the strongest readings. Live scanning is bounded by a per-second budget; archive post-processing runs uncapped and yields to the event loop.
- ⚠️ **Implemented in TypeScript.** The grid runs in the frontend, live and on archive load; the engine does no position estimation.
- 🚧 **None of this runs without a baseline.** Below `MIN_ALONG_TRACK_M` the gate in `estimateLocation` returns an unresolved position before any estimator is reached — see §4d. This is not a limitation of this method; it applies to all three equally, because no search can recover a position the geometry does not contain.

---

## 4b. What the three selectable methods actually score

Measured in simulation, not in the field. A simulated transmitter 40 m off the
road, 6 dB log-normal shadowing, 40 noise seeds per route, median absolute
error in metres. Reproduce with the harness in `tests/localization.test.mjs`.

| Route driven | Likelihood Grid | Multilateration | Track Position | Peak RSSI |
|---|---|---|---|---|
| Straight, 300 m | **13 m** \* | 42 m \* | 40 m | 42 m |
| Same street twice | **12 m** \* | 43 m \* | 40 m | 43 m |
| Two parallel streets | 9 m \* | **8 m** | 7 m | 44 m |
| One turn (L-shape) | 11 m | **8 m** | 15 m | 42 m |
| Loop around the block | **14 m** | 15 m | 19 m | 50 m |

\* On a mirror-ambiguous route this is the error to the **nearer of the two
candidates the estimator offers**, not to the one it happens to report. The
distinction is not a technicality: the two candidates sit about 80 m apart, so
the error to the reported one is a coin flip whose median swings between roughly
20 m and roughly 80 m on noise alone and measures nothing about the estimator.
How often it reports the wrong one is a separate fact, and it is the one that
matters:

| Route driven | runs where two candidates were offered | wrong one reported |
|---|---|---|
| Straight, 300 m | 40/40 | **23/40** |
| Same street twice | 40/40 | **19/40** |
| Two parallel streets | 22/40 | 3/40 |
| One turn (L-shape) | 17/40 | 5/40 |
| Loop around the block | 13/40 | 2/40 |

A straight pass is a coin flip and the tool says so on every single run. That is
the honest outcome, not a defect — see §4c.

Reading it:

- **The grid is best on three of the five routes and within 3 m of the best on
  the other two.** It is the only method that still works from a single
  straight pass. That is why it is the default.
- **Multilateration beats it where the route has real shape**: by about 3 m
  with one turn and 1 m on two parallel streets, where Track Position is 2 m
  better than the grid too. Multilateration needs more sightings than the
  others and a geometry that constrains the ranges, and without that it is no
  better than peak RSSI.
- **Track Position is a convex combination of the sighting positions**, so it
  cannot leave the path. On a straight pass its error is essentially the
  distance from the road to the transmitter — it is measuring the road, not the
  radio. Use it to sanity-check that the track itself looks right.
- A naive "wrong side of the road" count run against Track Position will look
  terrible on a straight route. That is an artifact: the estimate sits *on* the
  road, so a side test taken at the road's own latitude is a coin flip.

---

## 4b-ii. Is the stated radius worth anything?

An error radius is only useful if it discriminates a good fix from a poor one.
Measured in simulation over ten seeds per route — median ratio of stated radius to true error,
and how often the radius actually covered the error:

| route | Likelihood Grid | Multilateration |
|---|---|---|
| straight 300 m | 1.6x, **10/10** | 3.5x, **10/10** |
| same street twice | 2.4x, 10/10 | 3.9x, 10/10 |
| two parallel streets | 4.9x, 10/10 | 2.2x, 10/10 |
| one turn (L) | 6.8x, 10/10 | 2.2x, 10/10 |
| loop the block | 3.4x, 10/10 | 1.2x, **5/10** |

Multilateration's radius on a loop covers the error only half the time. It
derives its covariance from the least-squares normal matrix, which describes how
well the *ranges* pin the solution and knows nothing about the ranges all being
wrong together — which is exactly what an unknown transmit power does to them.
The grid's radius accounts for that (§4b-iii); multilateration's does not, and
it is not the default.

Two defects were found getting here, both of which put a misleading number in
the report:

**Multilateration reported the wrong quantity entirely.** Its radius was
`median range residual x 1.5` — how well the modelled ranges agree with each
other, which is a property of the shadowing on the RSSI readings and not of how
tightly the geometry constrains the position. The two do not merely differ, they
move in opposite directions: the measured radius was **4.1x** the true error on
a loop (a good fix with noisy ranges) and **1.0x** on a straight pass, where it
covered the error in only **4 runs out of 10** while claiming to be a 95% bound.
It is now the covariance of the least-squares solution,
`Cov = sigma_r^2 (J^T J)^-1`, where each row of `J` is the unit bearing from a
sighting to the solution. Collinear sightings make `J^T J` nearly singular along
the cross-track direction, so the ill-conditioning that *causes* the mirror
ambiguity also inflates the radius.

> **That inflation was not enough on its own, and this paragraph used to claim it
> was** — "the ill-conditioning that causes the mirror ambiguity is what inflates
> the radius, which is what a reader was entitled to assume it already did". A
> covariance is a *per-mode* spread: it describes how far the transmitter may be
> from the mode that was solved for, and says nothing about the other mode. On a
> realistic straight pass the solver picked the wrong side of the road in **48% of
> 200 runs**, and the per-mode radius contained the transmitter in **52%** of them
> while the report printed it under a heading saying 95%. A bound that holds half
> the time is not a bound, and this is the shape of wrong that reads as careful
> work: a plausible number, correctly computed, labelled as something it is not.
>
> The radius is now widened the way the likelihood grid has always widened its
> own — `max(radius, mirrorDistance + modeRadius)`, since the transmitter is
> within `modeRadius` of one of two modes `mirrorDistance` apart — and that covers
> it in 200 runs out of 200. The per-mode figure is published separately as
> `location_mode_error_m`, which is what the report's "Per-mode" column prints.
>
> Two things made this invisible for as long as it was. The widening and the
> separation were both computed only by the grid, so there was nothing to compare;
> and the test fixture for a straight pass put all sixty sightings at one exact
> latitude, which makes `J^T J` *exactly* singular — the solver takes no step, the
> answer stays on the track, reflecting a point across an axis it already lies on
> returns the point itself, and so multilateration produced no second candidate on
> that fixture at all. Every mirror assertion written against it passed without
> running. A metre and a half of lateral wobble, less than any real receiver's
> scatter, makes all forty seeds exercise the branch.

**Both estimators used 2 sigma for a "95%" bound.** For a circular bivariate
normal the radius follows the Rayleigh law, `P(r < k sigma) = 1 - exp(-k^2/2)`,
so 2 sigma covers **86.5%**, not 95%. `RADIUS_95_SIGMA = sqrt(-2 ln 0.05)` =
2.448 is now derived rather than written down, and both estimators use it.

**What is deliberately not "fixed":** the peak-RSSI fallback covers only about
5 runs in 10 when measured against sixty sightings. That measurement exercises a
path the app never takes: `estimateLocation` does not reach the peak estimator
at all, because fewer than three sightings is reported unresolved (§4d), and the
unresolved estimate carries its own correction. The bias is real, though:
the *strongest* of N noisy readings is the luckiest one, so its implied distance
is short by roughly `sqrt(2 ln N)` sigma. Inflating the constant to satisfy a
benchmark of a path that does not run would make the real path wildly
over-conservative. If peak is ever promoted to a selectable method, that
correction has to come with it.

---

## 4b-iii. The transmitter's power is unknown, and that had to be paid for

Every measurement above simulates a transmitter whose power is exactly the
constant the estimator assumes: `REFERENCE_2G4_DBM = -40 dBm at 1 m`. That makes
them a test of the *search*, not of the *model*. Real equipment is nowhere near
that uniform — a ceiling-mounted enterprise access point at full EIRP against a
phone hotspot is well over 10 dB apart before antenna gain — and a passive
survey has no way to tell which one it is looking at.

The consequence is not a wider answer, it is a **moved** one. Every modelled
distance scales by `10^(D / 10n)` for a power error of `D` dB, so at `n = 2.5`
a 6 dB error scales every range by 1.74x, and the fit slides the transmitter
toward or away from the road to absorb it. Measured in simulation on the
L-shaped route, 200 trials per row:

| real power vs assumed | median error | stated radius covered the truth |
|---|---|---|
| exactly as assumed | 9.3 m | 98% |
| 3 dB of spread | 13.5 m | 77% |
| **6 dB** | **18.1 m** | **52%** |
| 10 dB | 25.3 m | 43% |

The report prints that radius as "roughly 95% of the posterior". At the ordinary
case of a few dB it was covering the truth about half the time.

### The obvious fix is worse, and that is why it did not ship

The textbook answer is to profile the power out. For any candidate position the
best-fit power is just the mean of `rssi + 10n·log10(d)`, so it can be
eliminated analytically — subtract that mean and the objective becomes the
*variance* of the residuals, which is invariant to transmit power by
construction. What remains identifiable is the **shape** of the signal along the
route, which is the part that genuinely carries the perpendicular distance: a
transmitter close to the road makes a sharp peak, a distant one a broad rise.

Measured, it is a clear loss. With the power exactly as assumed, the L-shaped
route went from 9.3 m to 22.2 m, coverage from 98% to 53%, and the 90th
percentile error to 202 m. Removing the absolute level flattens the likelihood
surface enough that the estimate runs away; 6 dB of shadowing over a few dozen
sightings does not leave enough shape to replace it.

> A caution from doing this measurement. The free-fit column initially read
> 40.3 m on a straight pass and looked like the best option in the table. It was
> not an estimator at all: `shrink = n·tau² / (n·tau² + sigma²)` is `Inf/Inf`
> when written literally, every `ll > best` comparison against NaN is false, and
> the grid search therefore kept its starting point and returned the centre of
> the route — which on that route is 40 m from the transmitter because that is
> the perpendicular offset. A plausible coordinate produced by a search that
> never ran. `tests/localization.test.mjs` now pins the limit explicitly.

### What shipped: a prior, chosen by sweep

The power is allowed to move, but not freely. Minimising
`sum((e_i - D)²)/sigma² + D²/tau²` over the offset `D` gives
`D* = mean(e) · n·tau² / (n·tau² + sigma²)`, so `tau` interpolates between
pinning the power (`tau = 0`, the original behaviour) and fitting it outright.
Median error on the L-shaped route, 200 trials per cell:

| prior `tau` | 0 dB | 1 dB | **2 dB** | 3 dB | 6 dB | free |
|---|---|---|---|---|---|---|
| power known | 9.3 | 9.6 | **11.4** | 13.0 | 15.0 | 22.2 |
| sigma 3 dB | 13.5 | 12.0 | **11.7** | 13.1 | 16.1 | — |
| sigma 6 dB | 18.1 | 15.7 | **13.9** | 13.7 | 16.0 | 20.8 |
| sigma 10 dB | 25.3 | 20.6 | **16.8** | 16.2 | 15.9 | 23.6 |

`POWER_PRIOR_DB = 2` costs about two metres when the assumption happens to hold
— which it never exactly does — and returns four to eight once it does not.

Separately, the **stated radius** is widened by the positional error that
`TX_POWER_SPREAD_DB = 6` dB of unmodelled power difference would induce. That
error is proportional to the estimate's distance from the nearest sighting,
because a power error scales every modelled range by the same factor: beside the
road it is negligible, a hundred metres off it dominates. A flat margin would be
wrong in both directions. It is added in quadrature with the posterior width.

| real power vs assumed | median before | median after | coverage before | coverage after |
|---|---|---|---|---|
| exactly as assumed | 9.3 m | 11.4 m | 98% | **100%** |
| 3 dB | 13.5 m | **11.7 m** | 77% | **96%** |
| 6 dB | 18.1 m | **13.9 m** | 52% | **94%** |
| 10 dB | 25.3 m | **16.8 m** | 43% | **89%** |

Both constants are published in the report's method appendix through
`describeLocalizationMethodology()`, so a reader can see what was assumed about
a transmitter nobody measured.

The method described there is this build's. Positions are frozen when a survey
is archived, so from v2.1.1 the archive records the position method version
that placed them (`savedBy` in `src/lib/report/savedBy.ts`), and the
appendix's Position method row prints what each survey recorded, or "not
recorded (saved before v2.1.1)", and says when that is not the version
described. Up to v2.1.0 it printed this build's version for every survey.

## 4c. Survey geometry: shape, and also scale

Two different things stop a position being trustworthy, and they need opposite
fixes from the operator.

**Shape.** With every sighting on one straight line the likelihood surface is
symmetric about that line: a transmitter 40 m left and one 40 m right explain
the measurements equally well, and no algorithm can choose between them.
Driving the same street again makes it *worse*, because a second pass only
reinforces the symmetry. One turn resolves it. Detected as
`crossTrack / alongTrack < LINEARITY_AMBIGUOUS_BELOW` (0.15), and the estimate
then carries a mirrored candidate and a widened radius rather than presenting a
coin flip as a fact.

**Scale.** Consumer GPS scatter is roughly circular, which scores a
near-perfect linearity ratio. The ratio measures the shape of the cloud and
never asked how big it was, so a parked rig was told *"2 m of deviation across
5 m of travel. Enough shape to determine which side of the track an AP lies
on."* Five metres of jitter is no baseline at all. Now gated on absolute
distance as well:

| Constant | Value | What it rejects |
|---|---|---|
| `MIN_ALONG_TRACK_M` | 25 m | Sightings that never travelled — a stationary receiver's scatter |
| `MIN_CROSS_TRACK_M` | 8 m | Perpendicular deviation within GPS noise, however good the ratio looks |
| `LINEARITY_AMBIGUOUS_BELOW` | 0.15 | A route that is straight relative to its own length |
| `POWER_PRIOR_DB` | 2 dB | The assumption that every transmitter runs at the reference power (§4b-iii) |
| `TX_POWER_SPREAD_DB` | 6 dB | A radius that describes only the fit, and not the assumption the fit rests on |

The two conditions are deliberately **not** merged. `insufficientBaseline` is
the along-track test alone: a dead-straight 165 m drive has zero cross-track
spread and plenty of baseline. It is mirror-ambiguous, not stationary, and
telling that operator to "drive past the access point" when they just did would
be worse than saying nothing. The survey map therefore tells them apart while a
survey runs, from the last minute or so of track (`src/lib/routeAdvice.ts`): it
shows a chip under the map's title reading **STATIONARY** when that stretch has
no baseline, and **n/m EITHER SIDE** when positions are mirror-ambiguous, with
the advice (a turn or a parallel street) in its tooltip and a click away. It
shows nothing when there is nothing to do.

Both spans are spreads, not distances driven: twice the standard deviation of
the sighting positions along and across the dominant axis. Sightings spread
evenly along a straight stretch reach the 25 m along-track span at about 43 m of
travel.

---

## 4d. When the answer is that there is no answer

For a long time `insufficientBaseline` was *detected* and then ignored. It set
the mirror-ambiguous flag, wrote a note and tinted a label in Settings — and the
estimator ran anyway, and its answer was published like any other.

That is worse than it sounds, because the answer is not merely imprecise, it is
**unstable**. Solving for a transmitter a hundred metres away from a cluster of
sightings ten metres across is ill-conditioned: a few dB of fading moves the
solution by tens of metres, so every re-estimate puts the access point somewhere
new. Reported from the field as *"the access points never settle"*, and it is
also why choosing Multilateration appeared to scatter the points rather than
tighten them — the most geometry-hungry method is the one that degrades worst
when there is no geometry.

**`estimateLocation` now gates before dispatch.** Not inside each estimator:
this is not a property of the method chosen. No estimator can recover a position
the geometry does not contain, and three of them failing in three different ways
produced three wrong answers instead of one honest refusal.

Below `MIN_ALONG_TRACK_M`, `estimateUnresolved` reports:

| Field | Value | Why |
|---|---|---|
| position | the **mean** of where the receiver stood | A mean, not the strongest sighting: it does not hop between scatter points as the signal flickers, and a position that twitches is read as information when it is noise |
| `resolved` | `false` | Carried into the archive and the report, so a figure cannot redraw it as an ordinary coordinate |
| `errorRadiusM` | the distance the strongest reading implies, corrected and widened, plus that reading's distance from the mark, with the receiver's own error | See below |
| notes | how far the receiver travelled against what was needed, or that two places are too few however far apart, and that moving resolves it | A refusal has to say what would fix it |

The claim being made is then exactly one the data supports: *the transmitter is
somewhere within this circle of where you were standing.*

### The radius needed two corrections, in opposite directions

**It was three times too small.** `estimatePeak` carries a warning that the
strongest of *n* readings is the luckiest one — high by about
`sigma * sqrt(2 ln n)`, so the distance it implies is short by the same factor —
and that *"if this is ever promoted to a selectable method, that correction has
to come with it."* Running over a forty-sighting parked survey is exactly that
case. Measured without the correction, the stated radius covered the true
position in **4 runs in 10**. `peakDistanceCorrection` removes the bias.

**Then it was four times too large.** The first correction applied
`SINGLE_READING_DISTANCE_FACTOR_95` on top, which double-counts: once the bias
is removed, what remains is the uncertainty of the *maximum* of n samples, and
that is tighter than one sample by roughly `sqrt(2 ln n)`. The result covered
100% of the time at a median radius **4.2x** the error it was covering — a
circle 1.4 km across for a transmitter 279 m away. True, and not a finding
anyone can act on. `peakSpreadFactor95` uses the max-of-n spread: measured over
400 simulated parked surveys, **99.5% coverage at 2.3x**, against a field documented as
"roughly 95%".

Both sides are asserted in `tests/localization.test.mjs`, because they pull
against each other and any radius covers if it is made large enough.

**Then the sigma was the wrong one (v2.0.8).** Both corrections above used the
6 dB shadowing, which is how much the signal differs *between places*. This
gate is reached only when the receiver spanned less than `MIN_ALONG_TRACK_M`,
so every reading was taken at one place and shares its shadowing; repeats there
differ by the reading-to-reading spread, measured at about 2.2 dB parked
(`TEMPORAL_SIGMA_DB`, 2.5 dB). The 400-survey figure above came from a simulator
that drew 6 dB afresh for every reading, as though each were somewhere else.
`estimateUnresolved` now takes `repeatBiasDb(k)` off the peak, as the grid does
for a repeated cell, and keeps a single reading's spread
(`SINGLE_READING_DISTANCE_FACTOR_95`), because one place's shadowing against
the model is not reduced by reading it again. With the parked simulator drawing
one shadowing value per survey plus 2.2 dB per reading:

| Readings | 6 dB form: coverage, median radius / error | Temporal form |
|---|---|---|
| 10 | 100%, 4.4x | 98%, 3.5x |
| 40 | 100%, 5.3x | 100%, 4.1x |
| 400 | 100%, 5.5x | 98%, 3.7x |

Under the old independent-draw simulator the temporal form still covers 93-98%.
On the 510-network field survey, 386 networks are unresolved; their median
radius goes from 116 m to 103 m (p90 266 m to 210 m), and half are unchanged
because they were read once.

**Then it left out the receiver (v2.1.0).** Every figure above is the
distance from the strongest reading to the transmitter. The mark is the mean of
the fixes, and a consumer receiver's fixes share a bias that averaging them
does not remove. Near an access point the radius claimed 1 to 5 m, at a
confidence of 99, while the receiver itself was several metres off. In 3,000
simulated parked cases, with an ordinary bias of 3 m per axis and the access
point 1 to 15 m away, a stated radius under 5 m covered the truth 33% of the
time and one of 5 to 10 m 64%. The radius now adds the receiver's own 95% error
in quadrature (`receiverError95M`): `RADIUS_95_SIGMA` x `GPS_UERE_M` (5 m) x
HDOP, 12.2 m at HDOP 1. The HDOP is the middle one of the fixes that placed the
readings: a reading's `fix_hdop` where it names its fix with `fix_at`, live and
in a replay alike, and 1 when none is stated. The radius is also measured from
the mark: the strongest reading's distance from the mean is added to the
distance it implies. The strongest single reading's radius (`estimatePeak`)
takes the same receiver term. Over the same 3,000 cases every stated radius is
now 10 m or more and covers the truth 99% of the time, at a median of 28 m
against a median error of 9 m.

**Two places are not a route.** Fewer than three sightings counted as 0 m of
travel. Two sightings 30 m apart were averaged to the midpoint with a 1.6 to
10 m radius, though the strongest of them was 15 m from it, and the note said
"0.0 m of travel". The span is now measured. Two places 25 m or more apart are
too few ("Heard from only two places, 30.0 m apart: too few to locate this
transmitter"), coded S like too little travel. Two places closer than that,
and one place, are too little travel, and the travel stated is the real one.
Until v2.1.1 the caveat put in front of such a position still said the
receiver had not moved far enough and the coordinate was where the sightings
were taken; it now says it was heard from only two places and the coordinate
is the middle of them (`TWO_PLACES_CAVEAT`), in the CSV, the GeoJSON and the
popup. On the development database 972 of 5,950 unresolved networks were such
pairs, a median 45 m apart and up to 1.2 km.

### What this looks like on the map

Every unresolved estimate lands on the receiver, so they collapse together —
measured at **1.6 m apart** across twelve transmitters 30 to 300 m away. Drawing
them individually stacks them into one unreadable pile that still implies twelve
distinct positions; dropping them leaves an empty map, which reads as "nothing
was there".

The tactical map groups them instead: **one marker per place the operator
stood**, carrying the number of access points heard from it. Grouped on a ~30 m
grid rather than averaged to a centroid, because an operator who stops twice has
two stationary clusters and a single averaged marker would sit between them,
where nothing was ever measured.

---

## 4e. A transmitter that travels with the receiver

A phone hotspot or a car's own Wi-Fi is heard at -30 to -45 dBm wherever the
car is. Every estimator then fits a position somewhere along the route, and the
grid gives it a confident radius: one such hotspot was stored as resolved within
70 m after 540 readings spread over 1.39 km.

`detectMovingWithRig` runs before the baseline gate and before any estimator.
It flags an access point heard at **-60 dBm or stronger (`MOVING_STRONG_DBM`)
from places out of each other's reach by the bound of the next section
(`maximumReachM`), and more than 300 m apart (`MOVING_SEPARATION_M`)**: no
fixed access point radiating up to 1 W could be heard that strongly at both,
through a receiving antenna of up to 9 dBi with a ground reflection. At 2.4 GHz
two -40 dBm readings are out of each other's reach beyond 373 m, and two
-55 dBm readings beyond 2.0 km; the 300 m floor decides only for readings
stronger than about -38 dBm, and stops a GPS jump beside a parked receiver
from counting. One stray GPS position is not enough: at least four strong
points are needed, and at least two of them must each have two strong points
that far away.

Until v2.1.3 300 m was the whole rule. Of two places 300 m apart, one is at
least 150 m from any fixed transmitter, where the model puts 2.4 GHz at about
-94 dBm and free space from a transmitter 6 dB above the reference power at
about -78 dBm. That transmitter radiates about 6 dBm. An ordinary access point
radiates 20 dBm, and through the 5 to 9 dBi antennas INSTALL recommends it is
read at -60 dBm or stronger up to 170 to 280 m away at 2.4 GHz, from places up
to 560 m apart. On an airfield's roads, 30 m and 700 m from it, the rule took
it for a radio in the car in 189 runs of 200 through 5 dBi and in all 200
through 9 dBi (the v2.1.2 review); held to the bound, in none.

A flagged access point gets `moving: true`, `resolved: false`, no radius and no
confidence. Its stored coordinate is where it was heard strongest, which is the
receiver's own position. It is placed in no export and counted in no position
figure. The map popup, the archive table, END MISSION and the report call it
**moves with the rig**, apart from unresolved, because driving on will never
place it. Its security findings are kept.

On the eight field missions in the development database (6,684 access-point
histories) the 300 m rule flagged four, with median readings of -32 to
-42 dBm, each heard strongly across 1.4 to 3.5 km. Lowering the threshold to
-65 dBm added three more and -70 dBm four, with 13 to 49 readings at medians
of -60 to -73 dBm. Those are ambiguous, so the threshold was not lowered.

### Heard at places too far apart (v2.1.0, a physical bound since v2.1.1)

The rule above takes only readings of -60 dBm or stronger. An address heard at
ordinary strength on two drive-bys 2 km apart (a travel router, a phone
carried by someone else, or two radios with one address) was placed by every
estimator about 1 km from both places, as resolved, with a 300 to 620 m radius
that covered neither: 12 simulated runs in 12 in the v2.0.18 review.

`detectHeardApart` runs after `detectMovingWithRig` and before the baseline
gate, in two steps.

**Groups, by the model.** Each sighting gets a plausible range
(`plausibleRangeM`): the distance its reading implies at 95%
(`SINGLE_READING_DISTANCE_FACTOR_95`) for a transmitter `TX_POWER_SPREAD_DB`
(6 dB) above the reference power, less `repeatBiasDb(k)` for a cell read k
times, with the receiver's own 95% error in quadrature. Two sightings are
compatible when they are no farther apart than their two ranges together, and
sightings joined by compatible pairs are one group, so an access point heard
all along a road is one group however long the road. A group needs at least
two places and three readings (`APART_MIN_READINGS`), so a GPS jump that puts
a reading or two far off is not a second group.

**Out of reach, by physics.** v2.1.0 stopped at the groups. The model's range
is an ordinary access point's among walls (-40 dBm at 1 m, exponent 2.5), not
the most a fixed one can do, so a loud access point heard across open ground
with a clear line of sight left two groups and was called a carried radio. The
v2.1.0 review simulated a fixed 5 GHz access point heard in free space from
roads 100 m north and 480 m south of it: flagged in 199 to 200 runs of 200 at
14 to 30 dBm EIRP, where v2.0.18 had placed it with a radius that covered it.
A 20 dBm router beside a road was flagged in 2,718 of 5,626 runs over 32
settings of setback, scan spacing, passes and HDOP.

Since v2.1.1 (position method version 4) two groups count only when two places
of each are out of reach of both places of the other. A sighting's reach
(`maximumReachM`) is the farthest any fixed access point could be and still be
heard that strongly: free space, the least loss any path has
(`20·log10(d) + 20·log10(f_MHz) - 27.55` dB), from a transmitter radiating
`APART_EIRP_CEILING_DBM` (30 dBm, 1 W) with `APART_ALLOWANCE_DB` to spare,
from the reading less `repeatBiasDb(k)`, with the receiver's own 95% error
added in full. The allowance was 6 dB in v2.1.1 and v2.1.2, for the receiving
antenna and a ground reflection adding in phase together. Since v2.1.3
(position method version 5) it is 15 dB: a receiving antenna of up to 9 dBi
(`RECEIVE_ANTENNA_MAX_DBI`) and a ground reflection of up to 6 dB
(`GROUND_REFLECTION_MAX_DB`). At 2.4 GHz and HDOP 1 a -40 dBm reading reaches
186 m, -60 dBm 1.75 km and -70 dBm 5.5 km (74 m, 630 m and 2.0 km with 6 dB),
against 13, 35 and 84 m by the model; 5 GHz reaches about half as far. Two
places are out of reach of each other when they are farther apart than their
two reaches together.

| Simulated case | v2.1.0 | v2.1.1 | v2.1.3 |
|---|---|---|---|
| Fixed 5 GHz access point, roads 100 m and 480 m from it, 14 / 20 / 26 / 30 dBm | 199 / 200 / 200 / 200 of 200 | 0 / 0 / 0 / 2 of 200 | 0 / 0 / 0 / 0 of 200 |
| Fixed 20 dBm router beside a road, 32 settings | 2,718 of 5,626 | 0 of 5,626 | not rerun |
| Fixed access point 10 m up over open ground, two-ray, 20 dBm, 2.4 / 5 GHz | 169 of 192 / 147 of 200 | 0 / 0 | not rerun |
| One address on two drive-bys 2 km apart, strongest reading about -74 / -66 dBm | 30 / 30 of 30 | 0 / 0 | 0 / 0 |
| The same, about -56 / -53 / -50 dBm | 29 / 20 / 9 of 30 | 18 / 19 / 9 of 30 | 0 / 0 / 0 of 30 |

In the last two rows the rest are moves with the rig (the readings were -60 dBm
or stronger at both places) or placed. An address heard only weakly at two
places 2 km apart fits one access point between them and is placed, as v2.0
placed it: at 2.4 GHz places 2 km apart are out of each other's reach only at
about -55 dBm or stronger (-64 dBm with 6 dB). With 15 dB, of the 90 runs of
the last row 9 move with the rig (0, 1 and 8) and the rest are placed; v2.1.1
gave 78 no position. The rows not rerun are readings of a 20 dBm transmitter
through a 0 dBi antenna, at most 6 dB louder by the two-ray reflection: 19 dB
under the v2.1.3 bound, where both rules need two or more readings over it.

Through the antennas INSTALL recommends, 5 to 9 dBi, 6 dB was not enough. The
v2.1.2 review simulated a fixed access point in free space, heard from roads
either side of it, 200 runs each, with "moves with the rig" still on its fixed
300 m. Heard too far apart (F) and moving with the rig (R):

| Fixed access point, free space | Antenna | v2.1.2, F / R | v2.1.3, F / R |
|---|---|---|---|
| Roads 100 m and 480 m from it: 2.4 GHz 20 dBm, 5 GHz 20 dBm, 5.8 GHz 27 dBm | 0 dBi | 0 / 0, 0 / 0, 0 / 0 | 0 / 0 in each |
| | 5 dBi | 0 / 7, 0 / 0, 70 / 2 | 0 / 0 in each |
| | 9 dBi | 0 / 134, 1 / 0, 101 / 99 | 0 / 0 in each |
| | 9 dBi and a ground reflection | 0 / 188, 43 / 3, 28 / 172 | 0 / 0, 0 / 0, 0 / 5 |
| Roads 30 m and 700 m from it, as above | 0 dBi | 0 / 1, 0 / 0, 0 / 1 | 0 / 0 in each |
| | 5 dBi | 0 / 189, 0 / 0, 20 / 178 | 0 / 0 in each |
| | 9 dBi | 0 / 200, 6 / 59, 0 / 200 | 0 / 0 in each |
| | 9 dBi and a ground reflection | 0 / 200, 39 / 144, 0 / 200 | 0 / 0, 0 / 0, 2 / 45 |

The reflection is drawn for each reading, in phase up to +6 dB half the time
and out of phase down to -10 dB the other half, on top of 3 dB of fading. The
cells left are 27 dBm through 9 dBi with an in-phase reflection, 3 dB under the
bound, where the fading takes some readings over it; `tests/localization.test.mjs`
holds them at those counts. Through 0 dBi, on the first pair of roads, short or
1.8 km long, nothing is flagged at 14 to 33 dBm on 2.4 or 5 GHz, where v2.1.2
flagged up to all 200 runs from 26 dBm.

On the 15 missions in the development database (8,805 network histories)
v2.1.0 flagged 7 networks. v2.1.1 kept 4 and added none. All 4 have locally
administered (randomised) addresses and were read at -23 to -44 dBm at places
94 to 214 m apart, where a 1 W access point could have been no more than 27 to
52 m from each with 6 dB to spare. One of the 3 it dropped is the 5 GHz network
with a vendor address that the review took for a fixed long-range access point;
the other two have randomised addresses and were heard more weakly. v2.1.3
keeps 2 of the 4 and adds none, and keeps all 6 networks that move with the
rig. The 2 it places, read at -29 to -46 dBm, get a 28 and a 29 m radius from
the grid, with readings up to 151 and 91 m from its point: through a 9 dBi
antenna one 1 W access point could have been heard that strongly at every
place.

Such an access point gets `moving: true` and `apart: true`, `resolved: false`,
no radius and no confidence, and its mark is where it was heard strongest. It
is kept out of every position figure and export the way a hotspot in the car
is, but named differently: **heard too far apart** in the popup, the archive
table, END MISSION, the maps' counts and the report, where its code is F. Its
note gives the two readings that decided it, how far apart their places were
and how far each could reach, and says the readings do not fit one fixed
transmitter: a radio carried between the places, two radios with this
address, or a long-range or elevated access point radiating more than 1 W
would explain them. Its security findings are kept.

It gets no position because the position the estimators would give it is
wrong in the cases the rule fires on. One address on two drive-bys 2 km apart,
with 6 dB to spare: in all 46 runs flagged, the grid would have put it a median
570 to 900 m from the nearer place, with a radius that covered neither. With
15 dB the rule fires on such drive-bys farther apart (at 2.4 GHz, in 20 runs of
30 at 6 km at about -53 dBm, and in 28 at 8 km at about -56 dBm; at 5 GHz from
4 km), and in all 106 runs flagged at 4 to 8 km the grid would have put it a
median 1.5 to 2.7 km from the nearer place, covering neither. The 4 real
networks of v2.1.1: the grid's radius, 16 to 29 m, covered at most one of the
two places that decided it.

The price is paid by a fixed access point whose readings come within a few dB
of the bound: one radiating 30 dBm (1 W) or more towards the receiver, such as
a sector antenna on a mast, heard through a 9 dBi antenna, or one heard
through an antenna of more gain than 9 dBi, a directional one above all. On
the review's roads at 5.8 GHz, 30 dBm through 9 dBi was flagged in 7 and 39
runs of 200 (1 of them heard too far apart), and with a ground reflection on
top in 109 and 198. With 6 dB to spare the rule had fired on 30 dBm through a
0 dBi antenna (2 and 17 runs of 200 on the roads of the first row and on two
roads 1.8 km long at the same distances, and 132 and 14 at 33 dBm), and
"moves with the rig", then on its fixed 300 m, took most louder ones, at
2.4 GHz from 26 dBm (22 and 174 runs of 200). Since v2.1.3 neither fires on
those through 0 dBi up to 33 dBm.

The price on the other side is not only at 2 km. At 2.4 GHz, HDOP 1, two places
are out of reach of each other only when the reading at both was about
-43 dBm or stronger 500 m apart, -46 dBm 700 m apart, -49 dBm 1 km apart and
-55 dBm 2 km apart. The v2.1.3 review simulated two radios with one address, a
clone of an access point on two sites, each passed 30 m away on a 500 m road:
about -50 dBm at both places at 2.4 GHz through 0 dBi. Through 0 to 5 dBi the
bound gives them no position only from about 0.3 to 1.5 km apart, by band and
antenna. At 500 m apart, 2.4 GHz, 0 dBi, all 60 runs of 60 were placed between
the two, as resolved, a median 210 m from the nearer radio with a median
radius of 186 m that covered either radio in 7. The same reach holds for
"moves with the rig": strong readings prove travel only at places out of reach
of each other, so a radio read at -45 to -55 dBm is recognised as moving only
over about 0.6 to 2.0 km of route. A hotspot read at -45 dBm round a 250 m
loop, or along 500 m of road, was marked R in 1 and 3 runs of 60.

### Heard at two groups of places (code G, since v2.1.4)

The bound asks whether one fixed transmitter could have been heard at both
places. It cannot ask where one would have to be. Along a road driven past a
radio the readings rise towards the point nearest it and fall away, and how
fast they fall says how far off the road it is. Two groups of places heard
strongly each have such a shape; one transmitter must explain both from one
position, and a clone or a carried radio explains each from its own.

`detectTwoGroups` runs on every estimate the estimators resolve, after them,
and only adds a mark: `twoGroups: true` and a note put first. The groups are
`detectHeardApart`'s, with one change: places `TWO_GROUPS_JOIN_M` (100 m) apart
or less are always one group (`modelGroups(history, joinM)`). The model's ranges
alone split a road heard strongly into pieces, because a -40 dBm reading's
range is about 11 m and scans are 18 to 27 m apart; pieces of one road share a
transmitter, so comparing them would test nothing. Only groups of
`TWO_GROUPS_MIN_PLACES` (5) places or more with a reading of -60 dBm or
stronger are compared: weak readings carry little of the shape and much of the
walls.

Each group is fitted alone over a grid of positions (`shapeMisfit`): at each
position the reading less the band's reference power and the repeat
correction is a straight line in `10·log10(d)`, with its power free and its
exponent free between `TWO_GROUPS_EXPONENT_MIN` and `_MAX` (2 to 4), solved in
closed form. Then both groups are fitted from one position, each group
keeping its own power and exponent, so a radio heard through a wall from one
road and across open ground from the other is not taken for two; that search
is wider and also starts from each group's own best position and from the
middle of the two, because overstating one position's misfit would overstate
the case for two. One position costs two degrees of freedom, so how much worse
it fits is an F statistic on 2 and n - 8 of them, with the spread the groups'
own fits leave (never taken under `TEMPORAL_SIGMA_DB`, 2.5 dB). Its chance
under one transmitter is `(1 + 2F/(n - 8))^(-(n - 8)/2)`, times the pairs of
groups compared. Below `TWO_GROUPS_P_MAX` (1 in 100,000) the access point is
marked. Its note gives the nearest distance between the two groups, the
strongest reading of each and how far apart the two groups' own fits are.

It keeps the estimator's position and radius, or takes those of its device's
other networks (§4f), and the mark with either. One fixed access point could
still have been heard at both groups, so the rule cannot say there are two;
the position is said to be in doubt, the way a mirror candidate is: code G in
the report's POSITIONS table and on each network's row, "Placed, heard at two
groups of places" in the CSV's POSITION column, a TWO GROUPS pill and a count
in the KMZ, `two_groups` in the GeoJSON, a line in the map popups, the archive
table and the drawer, and none of the "well constrained" figures.

60 runs a setting, 3 dB of fading, `TWO_GROUPS_P_MAX` 1 in 100,000, each road
driven once for 500 m with a scan every 25 m:

| Simulated case | v2.1.3 | v2.1.4 |
|---|---|---|
| One fixed access point, the review's roads either side of it, 2.4 / 5 / 5.8 GHz, 0 / 5 / 9 dBi, with and without a ground reflection, 36 settings | not checked | marked in 0 runs in every setting |
| One fixed access point, two roads within 300 m of it (parallel, offset, L-shaped, one through it; free space, and among walls), 2.4 to 5.8 GHz, 20 to 30 dBm, 0 to 9 dBi, 137 settings | not checked | marked in 0 of 8,220 runs (6,062 heard strongly from both roads) |
| Two radios 300 m to 1.5 km apart, each 15 m from its road, placed by the bound | 0 marked | 575 of 580 (99%) |
| The same, 30 m from each road | 0 marked | 785 of 1,027 (76%) |
| The same, 60 m from each road | 0 marked | 339 of 1,646 (21%) |
| One fixed access point under shadowing alike for 50 to 100 m along each road (6 to 8 dB), heard strongly from two roads, 72 settings | not checked | marked in 40 of 2,251 runs that compared the two groups, up to 3 of 26 in one setting |
| Two radios in that shade, 30 m from each road, placed by the bound | 0 marked | 101 of 1,575 (6%) |

The first two rows are v2.1.4's; the rest were measured again for v2.1.5 with
the shipped code and seeds of their own (v2.1.4 gave 98%, 76% and 18%, 17 of
1,237 and 101 of 790). The two-radio rows in free space are 2.4 GHz at 20 dBm, 5 GHz at 23 dBm and 5.8 GHz at
27 dBm, each through 0, 5 and 9 dBi, at 300, 400, 500, 700, 1,000 and 1,500 m
apart, counting the runs the bound left placed; the rest already had no
position. At 60 m from each road the readings fall off too gently along it
to show where they point. Shadowing that stays alike for 50 to 100 m bends a
road's readings the way a transmitter elsewhere would; a fixed access point
marked G there keeps its position and costs the reader a look at both places.
In a 30-run screen of thresholds, 1 in 10,000 marked such an access point in
38 of 1,382 runs where 1 in 100,000 marked 10, and caught nine clones in ten
at 30 m instead of three in four.

**How long a pass it needs (v2.1.5).** With few places in a group the test has
little freedom left, and no misfit reaches the threshold. The review of v2.1.4
found this stated nowhere. The same two radios, by the length driven past each
(runs marked of those the bound left placed):

| Each road, and how often a scan reads | 200 m | 300 m | 400 m | 500 m | 800 m |
|---|---|---|---|---|---|
| 15 m away, every 25 m | 0 of 611 | 189 of 605 (31%) | 499 of 595 (84%) | 575 of 580 (99%) | 608 of 608 |
| 30 m away, every 25 m | 0 of 1,019 | 29 of 1,029 (3%) | 432 of 1,024 (42%) | 785 of 1,027 (76%) | 972 of 1,034 (94%) |
| 60 m away, every 25 m | 0 of 1,642 | 0 of 1,646 | 42 of 1,648 (3%) | 339 of 1,646 (21%) | 1,023 of 1,648 (62%) |
| 30 m away, every 8 m | 256 of 618 (41%) | 590 of 595 (99%) | 589 of 589 | 596 of 596 | 612 of 612 |

It is the number of places that counts, not the metres: a slower pass finds in
200 to 300 m what one at 25 m a scan needs 400 to 800 m for. After passes of
300 m or less, a network without G may still be two radios.

**Walked and repeated routes (v2.1.5).** The test takes each place for an
independent reading. Where buildings shade a stretch alike, places a few metres
apart read one shadow, and a route walked, or driven again, adds places without
adding evidence. One loud fixed access point (29 or 36 dBm), two roads 150 to
250 m apart, 120 and 300 m long, shadowing of 4 or 6 dB alike for 10 to 50 m,
40 runs a setting, of the runs that compared two groups:

| Route | Marked, no shadowing | Marked, with shadowing | The worst shadowing and length |
|---|---|---|---|
| Driven once, a scan every 25 m | 0 of 505 | 0 of 2,577 | none |
| Driven three times | 0 of 674 | 30 of 3,118 (1%) | 19 of 279 (7%) |
| A scan every 8 m, once | 0 of 668 | 28 of 3,132 (0.9%) | 22 of 269 (8%) |
| The same, three times | 0 of 705 | 124 of 2,884 (4%) | 34 of 230 (15%) |
| Walked once, a scan every 4 m | 0 of 697 | 116 of 2,912 (4%) | 52 of 243 (21%) |
| Walked three times | 0 of 718 | 204 of 2,764 (7%) | 62 of 314 (20%) |

The mark says two places fit two radios better, not that there are two, so a
false one costs a look at both places; on a walked route among buildings
expect some.

On the development database (13 missions, 446,663 readings, 8,805 network
histories) version 6 marks no network G and changes no code, position or
radius against version 5, before and after the device pass: no placed network
there was heard at -60 dBm or stronger in two groups of places. All 6 networks
that move with the rig and both heard too far apart are as they were.

**Not shipped: a steadiness test for "moves with the rig".** A hotspot in the
car reads about the same all along the route; a fixed access point's readings
rise and fall with range. The test took an address read at -60 dBm or
stronger at places more than 300 m apart, and asked how much worse its
readings fit the best fixed transmitter the bound allows (free space, at most
1 W with 15 dB to spare, at any position) than one steady level, in units of
their spread. At its most sensitive setting that marked no fixed access point in
any of 52 simulated settings (the review's roads through 9 dBi, with and
without a reflection, an access point inside a walked loop and one 300 to
700 m off a long road, 60 runs each), it marked a hotspot carried round a
250 m loop in 23 runs of 60 (v2.1.3: 1) and round a 400 m loop in 17 (2), and
no more than v2.1.3 on straight drives of 500 m, 1 km and 1.5 km (3, 39 and
28). A looser setting marked one fixed access point inside a walked loop.
That is not "most runs", so R still rests on the bound alone, and its reach is
the one stated above.

## 4f. Networks and the devices that broadcast them

A BSSID is one network, not one device. A home router broadcasting 2.4 and
5 GHz networks, each with a guest SSID, is four BSSIDs; an enterprise access
point can be twenty. Every estimator above places one BSSID from its own
readings, so a router's networks were placed apart, or one placed and its
sibling not, from the same drive past the same box. On the 510-network field
survey, 365 BSSIDs shared their first five octets with another, in 88 groups,
and 73 of those groups spanned both bands.

`resolveDevices` in `src/lib/devices.ts` groups them and places each device
once. Position method version 2 (`LOCALIZATION_VERSION`). Version 3 (v2.1.0)
adds the receiver's own error to the parked and single-reading radii (§4d) and
the heard-too-far-apart rule (§4e). Version 4 (v2.1.1) decides that rule by a
physical bound instead of the model's range (§4e). Version 5 (v2.1.3) makes
room in that bound for a receiving antenna of up to 9 dBi, and holds the
moves-with-the-rig rule to it too (§4e). Version 6 (v2.1.4) marks a placed
network heard at two groups of places (§4e); no position or other code
changes. Version 7 (v2.1.5) keeps that mark through this pass, and leaves the
marked network's readings out of its device's position (below).

**Structure.** Networks whose addresses share the first five octets
(`DEVICE_PREFIX_OCTETS`) are candidates. A locally administered address (bit
0x02 of the first octet) is not grouped by its prefix, which is not a vendor's:
it joins only as a sibling's own address with the local bit set, octets two to
five equal and the last within 7 (`DEVICE_LA_LAST_OCTET_WINDOW`), or with
another local address sharing all five leading octets. No last-octet window
applies to global addresses: on the 510-network drive pairs 32 or more apart
were never heard from the same place, but on the two larger drives half of such
pairs were, because vendors space radios differently.

**Co-location.** Consecutive addresses can be an office's row of access points.
Candidates are one device only when their strongest readings are no farther
apart than their two spreads together, and never less than 40 m
(`DEVICE_GATE_FLOOR_M`). A network's spread (`footprintOf`) is the larger of
the farthest place it read within 6 dB of its strongest -- with 6 dB of
shadowing any of those could have been nearest the transmitter -- and the range
its strongest reading implies, which is all a network heard once or twice has.
The floor is a scan's travel: a network's neighbouring readings were a median
18 to 27 m apart on three drives, p75 36 to 58 m. Grouping is complete linkage
(each member co-located with every other), so a chain of neighbours does not
become one device. On the 510-network drive, same-band pairs under 8 apart (one
radio's virtual networks) stay together in 600 of 604 cases; pairs 32 or more
apart split in 72 of 99. Simulated, a dual-band device 20 m off the road with
independent shadowing per band stays together in 95 runs of 100 or more, and
two devices 150 m apart split in 75 or more. A group that fails stays split.

**Motion.** A network that moves with the rig is never pooled into a fixed
device. Moving siblings form a device of their own, with no position.

**Heard at two groups of places (G).** One BSSID of a router can be copied
across the site, and then part of its readings are another radio's. Such a
network stays in its device, but its readings place none of the others, and it
takes the position of the other networks wherever those resolve, whether or not
its own agrees: its own position is the one in doubt. Its mark and note stay,
with a note that its own readings were left out. When no other network of the
device can be placed, it keeps its own position, and lends it to none.

Up to v2.1.4 it was pooled like any other. The pooled readings seldom read as
two radios, so the network took the device's position and lost the mark (224 of
287 runs in the review of v2.1.4). Measured for v2.1.5 on a copy 300 to 700 m
from a router whose other networks are only its own (one or three siblings,
2.4 and 5 GHz; 720 runs, 590 of them marked G alone):

| The marked network | Its own estimate | v2.1.4 | v2.1.5 |
|---|---|---|---|
| Mark kept | 590 | 120 | 590 |
| Median distance from the genuine radio | 227 m | 41 m | 9 m |
| Median radius | 176 m | 81 m | 46 m |
| Radius covers the genuine radio | 80 | 471 | 578 |
| Radius covers either radio | 151 | 498 | 580 |

Keeping its own estimate would have kept the mark on a position between the two
radios. Its siblings' radius covered the genuine radio in all 980 cases, before
and after, and its median went from 48 to 42 m. Where the siblings were barely
heard (480 runs), v2.1.4 placed 447 of them with the marked network's readings,
58 marked G for it, and 125 of the 447 within their radius; v2.1.5 places 312,
105 of them within it, and leaves the rest without a position. No position
changed on a device with no network marked G.

**Pooled readings.** `pooledHistory` merges each band's readings across the
device into ~2 m cells, so one radio's virtual networks are not counted as
independent measurements of one spot, and keeps bands apart. Each reading keeps
its own frequency, so the band correction is the per-band offset between a
device's 2.4 and 5 GHz networks. The estimate runs as for any network. A pooled
fit that `detectMovingWithRig` flags is not pooled at all.

**Which estimate a network keeps.** One with no position alone takes the
device's, flagged **placed with its device** (`location_pooled`). One placed
alone keeps its own unless the device's radius is smaller and the two agree
(within the sum of their radii): a network's own measured position is not
replaced by a worse one or a suspect one. One marked G takes the others'
regardless (above). If the device does not resolve,
every network keeps its own.

**What it changes on the 510-network field survey** (counts only):

| | Before | After |
|---|---|---|
| Devices | not counted (510 BSSIDs) | about 251 |
| Candidate groups failing the co-location gate | - | 20 of 89 |
| Multi-network devices with a position | 41 of 87 | 58 of 87 |
| BSSIDs with a position | 123 | 242 |
| Of those, placed with their device | - | 119 |
| Placed alone, kept their own | - | 52 (12 because the device's disagreed) |
| Placed alone, took the device's tighter one | - | 41 |
| Hidden BSSIDs named by a sibling | - | 108 of 131 |

The report counts "N networks (BSSIDs) from about M devices" in the executive
summary and the coverage section; findings stay per network, because each
network's security is its own. The archive table and the map popup say "1 of 3
networks on this device", and a hidden network "hidden network on the same
device as" its sibling. An archive from before this is counted in networks only.

Limits. A device is inferred, not read from the air: office access points with
consecutive addresses heard from one stretch of road can be taken as one, and
a device heard only from places far apart is left as several. A pooled fit
treats a device's 2.4 and 5 GHz shadowing as independent, which it is only in
part, so a pooled radius may be slightly tight; simulated with that worst case,
it covered the transmitter in every placed run of 60. The position a network
marked G takes is that of the radio its siblings are on: usually the genuine
one, but a copy that broadcasts the siblings too would be placed as the device.

---

## 4g. Measuring accuracy on a real drive

Every figure above comes from the simulator. `scripts/field-accuracy.mjs`
measures the real thing: how far from the truth the app places access points
whose positions you know. Nothing changes in the app or in the survey. The
script reads the app's database, replays the mission the way the app does when
you open it from Past Surveys, and prints the error in metres.

It reads the database because no export holds the readings. An archive, and its
JSON export, keep each access point's final position but not the signal
readings behind it.

1. Pick three to five access points of your own, or ones you are allowed to
   survey. More gives a better figure; one gives an anecdote.
2. Note where each one really is. Indoors, a phone or GPS receiver is often 10
   to 50 m off, which is as large as the errors being measured, and any error in
   the truth goes straight into the result. Take the position outdoors, at the
   wall nearest the access point, or from a map or building plan you trust to a
   few metres.
3. Drive past each one at normal speed, on at least two sides. A pass along one
   side cannot tell which side of the road it is on (§4c).
4. End the mission.
5. Write a truth file, one line per access point: `bssid,lat,lon,note`. Give one
   BSSID for each access point, even one that broadcasts several networks. Use
   decimal degrees with a decimal point, latitude first, with south and west
   negative. The note is optional; it names the row in the output. A header
   line, lines of commas only, and lines that start with `#` are skipped, and a
   field may be in quotes, as Excel saves it. UTF-8 and UTF-16 both work, so a
   file written by Windows PowerShell's `>` is fine. One bad line stops the run,
   and the message names the line.
6. From a checkout of the repository (after `npm ci`), run:

   ```bash
   node scripts/field-accuracy.mjs --truth truth.csv
   ```

It scores the mission that heard the most of your access points, the newest of
those on a tie. `--list` shows the missions and how many of them each heard, and
`--mission <id>` picks another. The method is the app's default, LIKELIHOOD GRID
in Settings (`bayesian_grid`). `--method trilateration` is MULTILATERATION,
`--method weighted_centroid` is TRACK POSITION, and `--method all` scores all
three; the output gives both names. `--db <file>` reads a copy of the database
instead of the one under `%APPDATA%`. The app can stay open.

A position the file cannot mean stops the run too: a coordinate in whole
degrees, which is what a decimal comma leaves, and a position more than 10 km
from every place the mission heard that access point, which is what a swapped
latitude and longitude gives.

For each access point it prints the method, how many readings with a position
it had, the error in metres, the stated radius, and whether the radius covered
the truth. An access point the app does not place is listed with the reason: not
heard, no reading with a GPS position, too little travel (§4d), or moves with
the rig (§4e). The summary gives, for each method, the median and the 90th
percentile of the error, and how many radii covered the truth. Both use placed
access points only.

The app places all the networks of one device together (§4f). Rows it took for
one device are counted once, as one access point, and the output says which
rows those are. If the truth file puts them more than 10 m apart, it says that
as well: they may be separate access points the app took for one.

The output names each access point by its note and the last two octets of its
BSSID, and prints no coordinates. `--reveal` adds full BSSIDs and coordinates.
`--json <file>` also saves the results to that file. The script writes nothing
else, and never writes to the database. The header, and the JSON, name the app
version and commit that made the figures: the estimator changes between
releases, so quote them together. An unexpected error prints its message and
where in the code it happened, and no path that names you.

Do not commit the truth file, a copy of the database, or any output that holds
coordinates. The repository is public, and a BSSID next to a position is an
address.

---

## 5. Gaussian Process Regression (GPR): removed in v2.0.6

GPR fitted a smooth surface through the RSSI values that were measured and returned the highest point of that surface. It was a signal-field smoother, not a transmitter localizer: every measurement comes from wherever the operator drove, so the surface only existed over the driven path and its peak could only sit on or near it. An access point 40 m off the road was placed on the road.

It was measured at 225 m error while reporting 69% confidence, fixed to 40–44 m (a prior mean of 0 dBm and a grid padded past the data were the causes), and then stopped being saved over the estimate, because its peak could never leave the path. After that it only reported a note that changed nothing. It was removed with scikit-learn, numpy and scipy, which it alone used and which were about 78% of the engine's size.

Archives saved by earlier versions can still hold a position labelled GPR. It is recomputed from the sightings when the mission is opened.

---

## 6. Advanced Theoretical & Hardware-Assisted Methods (External Concepts)
While LOCKON EWAC pushes the boundary of localized Wardriving using standard Wi-Fi adapters, the broader Signal Intelligence (SIGINT) and enterprise Wi-Fi fields utilize even more advanced methods requiring specialized hardware or controlled environments.

### A. Angle of Arrival (AoA) / Pseudo-Doppler Direction Finding
Instead of guessing distance based on signal strength (which is highly unreliable due to walls), this method determines the actual **Angle** the signal is coming from.
- **Hardware Requirement:** Requires an array of multiple antennas (Phased Array) or a rotating directional antenna (Yagi).
- **How it works:** By measuring the micro-second phase differences of the radio wave hitting different antennas in the array, the system can draw a straight line toward the target. Taking two readings from different GPS locations allows for perfect "Cross-Bearing Triangulation."
- **Use Case:** Fox-hunting, drone-based rogue AP hunting, and military SIGINT.

### B. Time of Flight (ToF) / 802.11mc Fine Timing Measurement (FTM)
RSSI is a terrible metric for distance. Modern Wi-Fi standards (IEEE 802.11mc) introduced FTM to fix this.
- **How it works:** The scanner and the AP exchange precisely timestamped packets. By measuring the Round Trip Time (RTT) of the packet at the nanosecond level, the exact distance is calculated using the speed of light ($c$).
- **Accuracy:** Often within 1 to 2 meters, completely immune to the "Urban Canyon" attenuation problems that plague FSPL.
- **Limitation:** The target AP *must* explicitly support and enable 802.11mc FTM protocols, making it useless against access points that do not. It is also an exchange of frames with the access point, not something a passive survey can overhear.

### C. Dynamic Path Loss Exponent (PLE) Estimation
LOCKON's model is log-distance rather than free-space, and it assumes one constant Path Loss Exponent for every access point: $n = 2.5$ (`PATH_LOSS_EXPONENT`; $n = 2.0$ is free space, and 2.5 to 3.5 is typical outdoors in a city).
- **The Concept:** Instead of using a hardcoded environment variable, a mathematical model dynamically estimates the specific PLE of the current street by analyzing how fast the signal decays as the vehicle drives away. 
- **Why it matters:** Driving past a wooden house has a different signal decay curve than driving past a concrete bank. Dynamically adjusting the PLE per-AP would theoretically improve Trilateration accuracy significantly.

### D. RF Fingerprinting / K-Nearest Neighbors (KNN)
Used almost exclusively for **Indoor Positioning Systems (IPS)** where GPS doesn't work.
- **How it works:** A surveyor walks through a building, recording the unique "Fingerprint" (the exact combination of signal strengths from all visible APs) at every 2-meter grid point, building an offline database.
- **Execution:** When a device wants to know its location, it takes a live reading, compares it against the database using a K-Nearest Neighbors (KNN) machine learning algorithm, and finds the closest matching fingerprint.
- **Limitation:** Highly brittle. Moving a couch or opening a door can change the RF fingerprint enough to break the tracking.

### E. Kalman & Particle Filters (Sequential Monte Carlo)
Used heavily in robotics, self-driving cars, and drone navigation. 
- **Kalman Filtering:** Attempts to track the AP as if it were a moving target, constantly updating a "belief" state with every new GPS ping. Best for tracking **moving APs** (like a mobile hotspot in another car).
- **Particle Filters:** Drops thousands of virtual "particles" (guesses) onto the map. As the wardriver moves and collects RSSI data, the algorithm "kills off" the particles that mathematically contradict the new readings. The surviving particles swarm around the true AP location. Highly effective for non-linear, unpredictable urban environments.

### F. 3D Ray-Tracing (RF Propagation Simulation)
The absolute pinnacle of RF geolocation, used by the military and telecommunication giants (for 5G tower placement).
- **The Concept:** Uses real-world 3D architectural data (like OpenStreetMap 3D building geometry).
- **How it works:** Instead of a simple math formula, the system uses a physics engine (similar to lighting Ray-Tracing in modern video games) to simulate exactly how radio waves bounce, refract, and penetrate through concrete, glass, and wood based on the city's 3D layout. 
- **Execution:** It runs thousands of simulations to find the only possible building layout that matches the bizarre echo patterns of the RSSI readings. Requires immense GPU compute power.

### G. Multi-Agent Synchronization
Used by crowd-sourced databases like WiGLE. 
- **How it works:** Instead of relying on a single drive-by, it takes data from thousands of different users driving down different streets over months.
- **Advantage:** Law of large numbers. Averages out the hardware differences of thousands of different smartphone antennas, effectively neutralizing the "Corner Flaw" of the Centroid method. LOCKON is designed for *solo tactical deployment*, so we rely on math rather than crowdsourcing.

### H. Time Difference of Arrival (TDOA)
The gold standard for wide-area military SIGINT and cellular (LTE/5G) tracking.
- **How it works:** Instead of a single wardriver, you deploy 3 or more static listening posts around a city. When a target AP transmits a packet, all listening posts record the exact microsecond they heard it.
- **Execution:** Because radio waves travel at the speed of light, the slight difference in arrival times (Time Difference) between the posts allows a central server to draw hyperbolic curves. Where the curves intersect is the AP.
- **Hardware Requirement:** Requires extreme hardware clock synchronization across all listening posts, typically achieved using GPS PPS (Pulse Per Second) signals.

### I. Channel State Information (CSI) / Wi-Fi Sensing
The bleeding-edge of Wi-Fi research. RSSI is just a single, crude number summarizing signal strength. CSI looks at the entire waveform.
- **The Concept:** Modern Wi-Fi uses OFDM (Orthogonal Frequency-Division Multiplexing), splitting the signal across 50+ subcarriers. CSI records the amplitude and phase shift of *every single subcarrier*.
- **Use Case:** By analyzing how specific subcarriers are distorted, systems can "see through walls," detect human breathing, recognize hand gestures, or map the exact shape of a room using nothing but standard Wi-Fi signals bouncing around.

### J. Wi-Fi SLAM (Simultaneous Localization and Mapping)
SLAM is traditionally used by robots and self-driving cars with Lidar or Cameras to map unknown environments. Wi-Fi SLAM does this using only radio waves and human footsteps.
- **How it works:** A person walks through an unmapped building holding a smartphone. The phone's IMU (Accelerometer & Gyroscope) counts their footsteps and turns (Dead Reckoning), while simultaneously recording Wi-Fi RSSI/CSI signatures.
- **Execution:** The algorithm mathematically "solves the maze," correcting the drift of the pedometer by recognizing when the user walks past the same Wi-Fi signal signature again (Loop Closure). It builds a complete indoor radio-map without GPS.

### K. Ultra-Wideband (UWB) Precision Ranging
While not strictly Wi-Fi, UWB is the ultimate successor to local RF positioning (used in Apple AirTags and military radars).
- **The Concept:** Instead of broadcasting a continuous wave of data like Wi-Fi or Bluetooth, UWB fires extremely short, high-bandwidth "pulses" (billions of pulses per second) across a massive spectrum.
- **Accuracy:** Because the pulses are so short, the Time-of-Flight (ToF) can be calculated with devastating precision, granting **centimeter-level accuracy** and total immunity to multi-path reflection (echoes) that ruin Wi-Fi FSPL.

### L. Frequency Difference of Arrival (FDOA) / Doppler Shift
Used in conjunction with TDOA.
- **How it works:** As a wardriving vehicle (or aircraft) moves toward a target AP, the radio waves are slightly compressed (higher frequency). As it drives away, they stretch out (lower frequency) — this is the Doppler Effect.
- **Execution:** By measuring these microscopic shifts in frequency across multiple observation points, highly advanced receivers can calculate the relative velocity and precise location of the transmitter without ever relying on signal strength.

---

## 7. The Final Frontier (Space & Airborne SIGINT)
When ground-based Wardriving is insufficient due to hostile terrain or physical barriers, the intelligence community escalates to the Z-axis.

### Drone Swarm Localization (3D Spatial Triangulation)
- **The Concept:** Deploying a swarm of autonomous UAVs (drones) equipped with Wi-Fi interceptors to fly in formation over a target area.
- **Execution:** Because the drones are in the air, they completely bypass the "Urban Canyon" effect (reflections from buildings/cars). By sharing RSSI and AoA data with each other in real-time, the swarm can triangulate the exact 3D location of a target AP (including which floor of a skyscraper it is on).

### Space-Based SIGINT (LEO Satellite Triangulation)
- **The Concept:** Companies like HawkEye 360 and military defense agencies use clusters of Low Earth Orbit (LEO) satellites to map RF emissions globally.
- **Execution:** 3 satellites fly in a tight triangular formation in space. When a strong Wi-Fi router, maritime radar, or cellular tower transmits a signal on Earth, the satellites capture it. By combining **TDOA** (Time Difference) and **FDOA** (Frequency/Doppler Shift) from the satellite cluster traveling at 7.8 km/s, they can pinpoint the location of a standard Wi-Fi router from outer space.
