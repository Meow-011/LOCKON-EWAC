# GPS and survey technique

> **[← Back to the README](../README.md)** ·
> [Features](FEATURES.md) · [Install](INSTALL.md) · [Architecture](ARCHITECTURE.md) · [Testing](TESTING.md) · [Troubleshooting](TROUBLESHOOTING.md) ·
> [Engineering log](ENGINEERING_LOG.md) · [Playbook](PLAYBOOK.md) · [AP location methods](AP_LOCATION_METHODS.md)

This is the one part of the tool where **what you do decides whether the output
is usable**, and no setting can compensate for getting it wrong. Everything else
in these documents describes what the software does; this describes what it
needs from you.

The short version: **buy a puck and put it on the roof, and turn a corner.**

---

## Why this matters more than any setting

An access point's position is fixed by where range estimates taken **from
different places** intersect. From one place they do not intersect — they merely
agree, which is not the same thing and cannot be solved.

That means two failures are entirely yours to prevent:

* **No usable fix** → access points are recorded with no coordinates at all.
  They exist in the scan, and they cannot be mapped, ever, afterwards.
* **No movement** → coordinates exist, but no estimator can run. The tool
  reports the positions as unresolved rather than inventing them.

Neither is recoverable after the drive. Both are cheap to avoid.

---

## The receiver

A hardware GPS module that outputs **NMEA 0183** over a USB serial (COM) port.
There is no software fallback and no network-location mode.

**Recommended modules**

| Module | Baud as shipped | Why |
|---|---|---|
| **GlobalSat BU-353-S4** | `4800` (SiRF Star IV) | USB puck, weatherproof, magnetic mount. Built for exactly this and the easiest way to get the antenna onto the roof |
| **u-blox NEO-6M / NEO-M8N** | `9600` | Cheap, reliable, very well supported. Usually a bare board — you supply the mounting |

Set the COM port and baud in **Settings**; the default is `9600`. The standard
rate of NMEA 0183 is `4800`, and receivers ship at 4800 or 9600: the table gives
each module's. At the wrong rate the port opens and nothing on it reads as GPS
data, and the app says the port has sent none and that the receiver may not be
at the baud rate in Settings. The search below reads every port at that rate,
so it cannot find a receiver at another one: set the rate the receiver sends
at. A wrong port is not fatal: when the port in Settings is missing, or opens
and sends no GPS data for 10 seconds, the engine looks for the receiver on the
other serial ports itself (see
[If the receiver stops sending](#if-the-receiver-stops-sending)).

### Antenna placement beats module choice

HDOP — the satellite geometry figure — is set almost entirely by how much sky
the antenna can see, and HDOP is what the engine gates on.

| Placement | Typical HDOP | Result |
|---|---|---|
| Roof, magnetic puck | 1 – 2 | Everything works |
| On the windscreen | 1 – 3 | Fine |
| Dashboard under a raked screen | 3 – 8 | Intermittent; readings start being dropped |
| In a bag, on a seat, in a glovebox | > 5 | **Every reading rejected. No positions recorded at all** |

A magnetic puck on the roof is the single cheapest improvement available to a
survey, and it outranks spending more on the module.

### Refresh rate

1 Hz is adequate for urban surveying: at 40 km/h you cover about 11 m per
second, above the movement threshold (5 m, or 5 m × HDOP when that is larger;
see the gates below). A 5 Hz or 10 Hz module helps at highway speed, where 1 Hz
leaves roughly 25 m between consecutive points.

### Wait for the fix before scanning

A cold start takes 30–60 seconds, and longer from a cold boot in an unfamiliar
city. Access points seen before the first valid fix carry no position. The
status readout shows the live satellite count and HDOP — start when it is
reporting a fix, not when the app has finished loading.

Each survey starts with no fix. The engine drops the last survey's fix when a
survey starts, so no position from that survey is used for this one.

Once there is a fix, the route still waits for it to settle: nothing is added to
the track until five fixes in a row have HDOP 2.0 or better and agree with each
other (standing still, within the movement threshold of each other; moving, in
step with the way the receiver was moving). The GPS chip in the top bar says
**GPS SETTLING** meanwhile, and the vehicle marker already follows the fix. With
a warm receiver this takes about five seconds; it never takes more than 30, so a
poor sky still gets a route. It happens again after a PAUSE and after a gap of
more than 30 seconds with no fix. Access points heard while it settles keep the
position the engine gave them.

### If the receiver stops sending

* **A fix older than 8 seconds is not used.** Access points heard after that
  are recorded with no position rather than with the last known one. The app
  says so once ("No GPS fix for … s") and again when the fix comes back.
* **An unplugged receiver is closed and looked for again, on any port.** After
  3 failed reads in a row the engine closes the port, says the receiver stopped
  answering, and looks for it straight away, then after 1, 2 and 4 seconds and
  every 5 seconds after that. It is found by its USB identity (VID/PID and
  serial number) whatever COM number Windows gives it in another USB socket,
  then on the port it was on, and, for a receiver with no serial number, on a
  port that sends valid NMEA within 3 seconds: one connected since, as it
  appears, and each port that was already listed when the receiver was lost,
  once. Only a port of the same USB model is tried, and one that sends no NMEA
  is not taken. A port that was already plugged in is opened with DTR and RTS
  held low (raising DTR resets many boards, an Arduino among them), and nothing
  is ever written to any port. The track resumes with no need to restart the
  survey, the app says which port the receiver is on now, and the jump check
  starts from the first fix after it. If the port opens and fails again within
  10 seconds, the engine waits before the next try: 2 seconds, then doubling up
  to 30 seconds.
* **Ports are read likely receivers first:** u-blox receivers and the Prolific,
  FTDI and Silicon Labs USB-serial chips most receivers are built on, then other
  USB devices, then the computer's own serial ports, and Bluetooth links last,
  each group by COM number. Every candidate is still read, so the order does not
  make a search shorter: about 3 seconds for each port that sends nothing, and
  up to several seconds more for a Bluetooth link whose device is away.
* **A receiver found this way starts from what it sends next.** It is kept open,
  unread, while the other ports are read; what it sent meanwhile is thrown away
  when it is taken. In v2.1.0 that backlog was read as current: after a
  23-second search at 50 km/h, the first fixes were up to 292 m behind the rig,
  and the live fixes after them were refused as jumps.
* **When two or more ports send NMEA, none is taken,** since there is no
  telling which is the receiver (a USB receiver beside a laptop's own GNSS, for
  instance). The app names them and says to choose the receiver's port in
  Settings, then PAUSE and RESUME, or to unplug the other one. They are read
  again at each search, so once only one of them still sends NMEA, it is taken.
  In v2.1.0 this was said in the engine log only, and neither port was read
  again while both stayed listed.
* **STOP or PAUSE ends a search** at the port it is reading; no other port is
  opened after it. One sent at the moment a search takes the receiver waits for
  the take and closes that port: in v2.1.2 the port taken could stay open after
  STOP, and RESUME then said another program held it.
* **A port that could not be opened at the start is retried the same way.** The
  survey carries on without positions, says why and where it is looking, and
  starts recording positions as soon as the receiver answers. When the COM port
  in Settings is not listed at all, the ports that are listed are tried too, each
  once, the same way: a receiver Windows had moved from COM4 to COM7 before Start
  was never opened before v2.1.0. When the port is listed but would not open
  (another program holds it), only that port and ports connected later are
  tried.
* **A port that opens and sends no GPS data is looked past.** COM3, the default
  in Settings, is often a laptop's own serial-over-LAN (Intel AMT) or modem
  port: it opens and sends nothing. When the open port has sent no checksummed
  NMEA for 10 seconds, the app says so, and the engine looks for the receiver
  the same quiet way: each other listed port once, any port connected later as
  it appears, taken only when exactly one sends NMEA. The receiver found becomes
  the GPS port in Settings and the silent port is closed. With none found, the
  silent port stays open and is still read, since the receiver may be on it
  after all (slow to start, or at another baud rate), and the engine looks
  again after 1, 2 and 4 seconds and every 5 seconds after that, for ports
  connected since. If the port starts sending, the app says so and the search
  ends. That holds while a search runs too: before a port found is taken, what
  the silent port received meanwhile is read, and if it holds NMEA the port in
  Settings is kept and the one found is closed. In v2.1.2 a receiver that
  started sending 12 seconds after its port opened lost to another port sending
  NMEA (a laptop's WWAN modem with GNSS, say), and Settings was moved to that
  port.
* **The port the receiver is found on becomes the GPS port in Settings,** so the
  next survey opens it straight away, and the feed says so. Settings shows a
  saved port that is not connected as "COM4 — NOT CONNECTED" rather than as
  the first port listed.
* **A fix the receiver sent a while ago is not used as where you are now.** The
  serial driver keeps what the receiver sent while nothing was reading it, most
  of all while the laptop slept. Every GGA and RMC sentence carries the UTC time
  of its fix; the engine learns how far the computer's clock is from the
  receiver's, and drops a fix more than 5 seconds behind that. A computer clock
  minutes out does not matter, and when Windows steps the clock (often on wake)
  the new offset is learned once the fixes have agreed for 5 seconds. A read
  that resumes after more than 5 seconds also throws away what the driver held.
  Only the time of day is compared, never the date, so a receiver with the GPS
  week-rollover fault is judged correctly. A receiver whose sentences carry no
  time is treated as before.

### If the computer sleeps

Closing the lid on battery puts most laptops to sleep, and nothing is recorded
while it sleeps: not the GPS, not the Wi-Fi scan. On wake the engine notices
that its clock jumped (more than 15 seconds between ticks a second apart) and:

* the app says *"This computer slept for 22 min during the survey; nothing was
  recorded. Closing the lid puts it to sleep."*;
* the mission records when it went to sleep and when it woke (`SUSPENDED` and
  `WOKE` in `mission_events`), the route is broken there as at a PAUSE, and the
  report's coverage notes say *"The computer was asleep from 18:51 to 19:14
  (22 min); nothing was recorded."*;
* the plausibility check starts from the first fix after waking, so the true
  position is not refused for being far from the last one before the sleep;
* the survey timer counts the time that passed, sleep included, as the mission's
  duration does.

At START, on a laptop whose lid is set to sleep, hibernate or shut down on
battery, the app warns: *"Closing the lid will put this laptop to sleep and stop
recording. To keep scanning with the lid closed, set 'When I close the lid' (on
battery) to 'Do nothing'."* That is in Control Panel → Power Options → Choose
what closing the lid does. The app only reads the setting and never changes it,
and if it cannot be read it says nothing.

A mission recorded before this has no sleep events. Where its report finds two
minutes or more with neither a fix nor a reading and no pause or fault logged,
it says the stretch looks *"as when the computer is asleep or the app is not
running"*; it does not claim either.

---

## What the engine does with your readings

Five gates, in order. Each exists because it was once missing and something
wrong was drawn on the map — see
[the pipeline diagram](ARCHITECTURE.md#gps-quality-pipeline).

| Gate | Threshold | What a failure looks like to you |
|---|---|---|
| **Fix validity** | GGA `gps_qual` > 0, RMC `status` = `A` | No position recorded. A receiver with no lock still emits sentences carrying a stale latitude, and those are refused rather than plotted |
| **Satellite geometry** | HDOP ≤ 5.0 | Access points recorded with **no coordinates**. They are in the scan and cannot be mapped. A receiver that sends only RMC reports no HDOP, and its fixes are accepted |
| **Plausibility** | Implied speed ≤ 200 km/h between fixes | A multipath jump is dropped rather than drawn as travel. After 20 rejected fixes in a row the reference position is taken to be the wrong one and is rebuilt from the current fix. Two fixes read within 0.1 s of each other (one second's GGA and RMC, or a burst the serial driver held) are judged as 1 s apart, and the one accepted becomes the reference; before v2.1.1 they were accepted unchecked and the reference stayed behind, so the live fixes after a burst were refused. The app checks again before it records: a fix implying over 200 km/h from the last one it used (within 30 s) moves neither the marker nor the route, and 3 refused fixes that agree with each other are believed instead |
| **Movement** | ≥ `GPS_STEP_M` (5 m), or 5 m × HDOP when that is larger, since the last recorded point | Nothing is added to the track while you are stationary. On a poor fix the marker holds still longer |
| **Settling** | 5 agreeing fixes at HDOP ≤ 2.0, at most 30 s, at the start and after a pause or a 30 s gap | The first few seconds of a survey add nothing to the track, and the top bar says GPS SETTLING |

A receiver that cannot hold HDOP ≤ 5 does not give you *worse* positions. It
gives you **none**, quietly, and you discover it when the report says the access
points could not be placed.

Each placed reading is stored with when it was heard (`heard_at`) and with the
fix it was placed from: that fix's time (`fix_at`), HDOP, satellites and speed.
Until December 2026 a reading took the HDOP and satellites of whatever fix the
app had most recently received, and its only time was when the row was written.
Speed is stored in km/h in `speed_kmh`. A receiver reports knots, and the older
`speed` column held knots from hardware and km/h from the simulator with nothing
saying which, so it is kept as written and not used for new rows.

Each point of the route itself is stored with its fix's HDOP and satellite count
too (`gps_logs.hdop`, `gps_logs.satellites`, from December 2026), so the report
can say how much of the route was recorded on a fix with HDOP over 2.

### How the route is drawn

The line on both maps is drawn only where the receiver recorded. Where two
consecutive points are more than 30 seconds apart (a dropout: a tunnel, a lost
receiver) or a PAUSE lies between them, the two ends are joined by a **thin
dashed grey line**: no position was recorded there. It has no direction arrows
and is not counted in the route's length or in the report's distance surveyed.
An archive made before December 2026 carries no times; on the computer that
recorded it the map reads them from the mission's own GPS rows, and elsewhere it
is drawn as one line, as before.

A sleep breaks the line the same way. A single point whose legs both imply over
200 km/h while its neighbours agree with each other (or, at either end of a
stretch, one whose only leg does) is left out of the line and out of the
distance; the report's notes say how many. Its row is kept as recorded. A survey
recorded before the checks above can hold one: a fix the receiver buffered
through a sleep, drawn hundreds of metres off.

Below about 15 km/h the drawn line is steadied, so the fix wandering in a car
park or on a walk is not drawn as a zig-zag; above it, and at every corner taken
at driving speed, the line is exactly the recorded track. Only the drawing
changes: the recorded track, the positions of the access points and the distance
in the report all use the raw points.

---

## How to drive so positions can be resolved

### 1. Drive at least 45 m within range of each access point

Below `MIN_ALONG_TRACK_M` (25 m) no estimator runs at all. That 25 m is a
spread, not a distance driven: twice the standard deviation of the sighting
positions along the route. Sightings spread evenly along a straight stretch
reach it at about 43 m of travel, so plan on 45 m or more while the access point
is in range.

Below it, `estimateLocation` refuses before dispatching to any method and
reports the position as unresolved, marking where you stood instead of inventing
a transmitter location — because solving
for a transmitter a hundred metres away from a cluster of sightings ten metres
across is ill-conditioned, and a few dB of fading moves the answer by tens of
metres.

A survey taken from a parked vehicle locates nothing. The map groups those into
one counted marker per place you stopped rather than pretending otherwise.

### 2. Turn a corner — do not drive the same street twice

With every sighting on one straight line the likelihood is symmetric about that
line, so **which side the transmitter is on cannot be determined**. Measured in
simulation, not in the field: five noise seeds per route, a transmitter 40 m off
the road, and RSSI drawn from the same path-loss model the estimator inverts.
Real streets add walls and vehicles the model does not have, so field errors
will differ from these, by an amount nobody has measured:

| route | median error | wrong side |
|---|---|---|
| single straight pass | 31 m | 2 of 5 |
| **same street driven twice** | 25 m | **5 of 5** |
| two parallel streets | 13 m | 0 of 5 |
| **route with one turn** | **5 m** | **0 of 5** |
| loop around the block | 14 m | 0 of 5 |

**A second pass down the same street is the one thing that reliably makes it
worse** — it reinforces the symmetry rather than breaking it. In that
simulation one turn took the median error from 31 m to 5 m and removed the
ambiguity entirely.

If you can only do one thing differently, do this one.

### 3. Keep moving, at a steady moderate speed

The scan interval defaults to 3 s. Settings → RF Tuning sets it from 1 to
10 s, and recommends 2–3 s. It is the gap between scan requests. Each cycle
asks the adapter to scan, reads the GPS and the results as soon as Windows says
the scan is done, and asks for the next scan once the interval has passed — at
once, if the scan itself took longer. A scan took 2.2–3.3 s on the laptop
adapter this was measured on, so at the default a cycle takes about 3 s, roughly
35 m at 40 km/h (it used to take about 4 s). An adapter whose driver does
not say when a scan is done is read on the interval instead. Much faster and
each radio gets a handful of sightings spread too thinly. Stopped, you get many
sightings from one place, which is the case that cannot be solved at all.

A second USB Wi-Fi adapter, plugged in, scans on its own schedule alongside the
first, so each access point gets several times the readings at the same speed
(37 a minute with one adapter, 199 with two, on the bench).

A reading is placed where it was heard, not where the car was when the cycle
ended. Windows' WLAN API stamps each reading with when it received the beacon,
and the engine places it on the track at that moment: between the two fixes
either side when they are at most 3 s apart, or at a single fix within 1.5 s of
it. A reading with no fix that close gets no position. A reading the adapter
has not heard again since the last cycle is skipped rather than published a
second time at the new position. When there is no receive time (the WLAN API
did not answer and `netsh` was used, or neither did), the cycle's own fix is
used.

### 4. Watch HDOP, not the satellite count

Twelve satellites in a bad arrangement are worse than six in a good one.
Readings above HDOP 5.0 are rejected outright, so a poor sky view does not
degrade your positions — it removes them. The coverage notes say what share of
the route was recorded on a fix with HDOP over 2.

---

## What the report tells you afterwards

The position quality section states the recorded track's extent in metres, how
many positions were mirror-ambiguous, and how many could not be resolved at all.
The survey map draws unresolved positions hollow and groups them.

If it says the receiver never moved far enough, or that an access point was
heard from only two places, that is a statement about the drive and not about
the tool. The fix is to go back and drive past them. An access point listed as
**moves with the rig** is different: it was heard strongly at places farther
apart than any fixed access point of up to 1 W could be heard that strongly
from, so it is travelling with you (a phone hotspot, the car's Wi-Fi). Driving
more will not place it. One listed as **heard too far apart** was heard at two
groups of places farther apart than any fixed access point of up to 1 W could
be heard from at the strengths read there. The readings do not fit one fixed
transmitter: a radio carried from one place to the other, two radios with one
address, or a long-range or elevated access point (a directional antenna on a
mast) would explain them. It has no position either, and its findings stand.
Both rules allow for a receiving antenna of up to 9 dBi ([INSTALL](INSTALL.md)
recommends 5 to 9 dBi omnis); survey through one of more gain and a fixed
access point can be listed as either.

One marked **heard at two groups of places** (code G, since v2.1.4) does have
a position, but it was heard strongly at two groups of places and the readings
of each fall off towards a transmitter of their own. One fixed access point
could still have been heard at both, so it is placed; but two radios with one
address, such as a copy of your access point, or one carried between the
places, explain the readings better, and then the position and its radius may
be neither radio's. If the device's other networks could be placed, the
position is theirs, usually your own access point's and not the copy's. Its
note says how far apart the two groups were. Look at both places. Drive at
least 500 m past each place, or go slowly: after passes of 300 m or less at
normal speed this is seldom marked even when there are two radios. A route
walked or driven several times among buildings marks a fixed access point more
often. A survey saved before v2.1.4 was not checked for this, and one saved by
v2.1.4 may lack the mark on a network placed with its device.

The coverage section states how much of the mission recorded something. Time
before the first fix and after the last counts as a dropout by the same rule as
a gap in the middle, and any stretch longer than that with no fix and no reading
is listed as unrecorded. Where the app knows why (a PAUSE, a scan fault, a lost
adapter, an aborted scan), the report says so and says whether recording
resumed. Those events are written to `mission_events` as they happen.

Since v2.1.5 it also states the time and the route driven while the GPS worked
and the Wi-Fi did not: the adapter pulled out, the radio off, or its driver
returning nothing. That route was driven but not surveyed. It is left out of
the distance and the area surveyed, and each outage is listed as **Wi-Fi
outage** with its times, its reason and its length, in SURVEY COVERAGE and in
WHAT THIS REPORT CANNOT TELL YOU. The map still draws the route there like the
rest. An outage is counted only from a fault the engine reported to the end of
it, and only where nothing was heard for more than 30 seconds: a quiet road is
not an outage, a second adapter that goes on completing scans has surveyed that
time whether or not it heard anything, and another adapter used in place of the
one in Settings is not a fault. A second adapter counts from its first readings
that were recorded, not while they are held back to be put on the first one's
scale. With the first one unplugged or disabled nothing is recorded from either,
so that is an outage. A radio that stops without an error is noticed after at
least five bad scans, and the outage is dated from the first of them. A survey
from before v2.1.5 did not log a stopped radio, so its report does not say it
was recorded throughout; it says that is not known.

Some Wi-Fi drivers never say when a scan has finished. With one of those, a road
with no networks and a radio that died without an error look the same: nothing
is heard. After five such scans over at least 15 seconds the top bar shows **NO
WI-FI HEARD**, and the report lists the stretch as **Wi-Fi scanning: not known**,
with its length and its route. It is not counted as surveyed, and it is not
counted as an outage either. With such a driver a long quiet road is listed this
way every time. If Windows refuses the scans, that is known, and is an outage.

If the computer's clock is set back during a survey, the app writes down by how
much, and the report says so. The length of the mission and of an outage then
include that time. The clock times printed beside them are as the computer
showed them, so they can repeat, and the route and distance close to the change
are approximate. A change made while the computer slept may not be noticed, and
one made while the app was closed is not. In a survey from before v2.1.5, an
outage whose end is stamped before its start is listed in the notes, with its
length not known.

### If the engine stops during a survey

The app starts the engine again within seconds. Since v2.1.5 a survey that was
scanning then resumes by itself: the same mission, in the same mode, with the
same adapter and GPS settings and the scan interval now set, and a message says
for how long nothing was recorded. The coverage notes give the times. The route
is broken there as at a PAUSE, and the GPS settles again. An adapter, GPS port
or speed chosen in Settings during the survey is used from the next START or
RESUME you press. It does not resume a survey you had paused or ended, and it
does so at most three times in ten minutes; after that, or if the engine does
not start the scan within 30 seconds, the message says the survey is PAUSED and
to press **RESUME**.

For the mathematics behind all of this — why a straight route is ambiguous, what
the error radius means, and what each estimator can and cannot do — see
[AP location methods](AP_LOCATION_METHODS.md).
