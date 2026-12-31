"""
A second Wi-Fi adapter's signal readings, put on the first adapter's scale.

Why a second adapter at all: Windows scans one adapter about every three
seconds and no faster, so at driving speed each access point is heard only a
few times. A second adapter scans on its own schedule. On the 2026-12-16 bench
(stationary, BE200 + TP-Link MU-MIMO USB, the survey loop itself, 90 s each)
one adapter gave 37 readings a minute of 8 access points, and both together
199 a minute of 22.

Why its readings cannot be published as they come: two adapters do not report
the same signal for the same beacon. On that bench, pairing readings by when
they were read, the USB adapter read up to 17 dB stronger on 5 GHz; paired by
the OS's own receive times, the survey loop measured +2 dB on 5 GHz and -4 dB
on 2.4 GHz. The gap differs by band and by set-up, which is why it is measured
on every survey rather than written down here. The localizer turns signal into
distance and pins an access point where its signal peaks, so readings from two
scales mixed together would put it nearer whichever adapter reads hotter, and
call a peak wherever the hotter adapter happened to hear it.

So the offset is measured, not assumed, and per band: each time both adapters
hear the same access point within `PAIR_WINDOW_S` of each other, the difference
is one sample, and the offset is the median of the latest samples. The first
adapter (the one chosen in Settings) is the reference, so a survey keeps the
scale it would have had with that adapter alone. Until a band has
`MIN_PAIRS` samples the second adapter's readings on it are held back. After
`CALIBRATION_WAIT_S` short of them (the first adapter hears little on that band
at the same moments) they are published adjusted by the median of the samples
there are, and as they are only when there is none; each sample that comes
later refines the offset, and `uncalibrated` says the band went in short. The
few samples were thrown away: a band with seven showing the second adapter 17
dB hotter went in 17 dB hot, and moved onto the first adapter's scale at once
when the eighth came. The wait starts at the second adapter's first reading on
the band, not when the survey started, so an adapter plugged in mid-drive is
held back like one there from the start. It starts again (`restart_wait`) for
every band not yet calibrated when the adapter is plugged back in, or carries
on after the first adapter was missing: nothing could be paired in the
meantime. A reading on no known band (a frequency outside 2.4, 5 and 6 GHz) is
never published, since no offset can be measured for it.

One calibrator serves a survey run, whichever extra adapter reads through it.
With three adapters the two extra ones share it, so their offsets mix (and one
starting makes the other's uncalibrated bands wait again); an adapter swapped
mid-survey for a different model starts from the offset measured for the first.
Both are rare, and left as they are.

Nothing here touches hardware, so it is testable anywhere.
"""
import statistics
import threading
import time
from collections import deque

#: Two readings of one access point count as the same moment within this.
PAIR_WINDOW_S = 2.0
#: Samples a band needs before its offset is used while its wait runs.
MIN_PAIRS = 8
#: The latest samples per band the median is taken over.
KEEP_PAIRS = 150
#: How long a band's readings are held back while it has fewer than `MIN_PAIRS`
#: samples. After it, they go in on the samples there are.
CALIBRATION_WAIT_S = 30.0


class RssiCalibrator:
    """Pairs the two adapters' readings and adjusts the second's, per band."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        #: When the second adapter's first reading on each band came (since the
        #: last `restart_wait`), which is where that band's wait starts. The
        #: calibrator is made when the survey starts, and a wait counted from
        #: then let an adapter plugged in a minute or more later publish on its
        #: own scale at once.
        self._waiting_since = {}
        self._lock = threading.Lock()
        #: The latest unpaired reading per BSSID from each side: (heard_at, rssi, band).
        self._reference = {}
        self._other = {}
        self._diffs = {}
        #: Bands whose wait ended short of `MIN_PAIRS` samples (since the last
        #: `restart_wait`), published on the samples there are or, with none,
        #: on the second adapter's own scale. For the log and the notice.
        self.uncalibrated = set()
        #: Of those, the ones already said (`newly_uncalibrated`).
        self._said = set()

    def _pair(self, bssid, heard_at, rssi, band, theirs, mine, reference_side):
        """Record a sample when the other side heard `bssid` at about the same time."""
        if heard_at is None or not isinstance(rssi, (int, float)) or not band:
            return
        other = theirs.pop(bssid, None)
        if other is not None and other[2] == band and abs(other[0] - heard_at) <= PAIR_WINDOW_S:
            ref_rssi, sec_rssi = (rssi, other[1]) if reference_side else (other[1], rssi)
            self._diffs.setdefault(band, deque(maxlen=KEEP_PAIRS)).append(ref_rssi - sec_rssi)
            return
        mine[bssid] = (heard_at, rssi, band)

    def note_reference(self, readings):
        """The first adapter's readings of one cycle, as published."""
        with self._lock:
            for r in readings or ():
                self._pair(r.get("bssid"), r.get("heard_at"), r.get("rssi"), r.get("band"),
                           self._other, self._reference, True)

    def offset(self, band):
        """dB to add to the second adapter's reading on `band`, or None when not known yet."""
        with self._lock:
            return self._offset(band)

    def _offset(self, band, least=MIN_PAIRS):
        diffs = self._diffs.get(band)
        if not diffs or len(diffs) < least:
            return None
        return statistics.median(diffs)

    def _offset_in_use(self, band):
        """The offset `adjust` applies on `band`: from `MIN_PAIRS` samples, or
        from any once the band's wait has ended short of them."""
        return self._offset(band, 1 if band in self.uncalibrated else MIN_PAIRS)

    def pairs(self, band):
        """How many samples `band` has, for saying how its readings went in."""
        with self._lock:
            return len(self._diffs.get(band) or ())

    def adjust(self, bssid, band, rssi, heard_at):
        """
        The second adapter's reading on the first's scale, or None to hold it back.

        The reading itself is also a pairing sample, taken before the offset is
        applied so the samples stay raw.

        A reading with no band (a frequency outside 2.4, 5 and 6 GHz) is held
        back for good: no offset can be measured for it, and it is not put in
        on the second adapter's own scale unsaid. It went in as a band of None
        after the wait, beside which the bands to report could not be sorted.

        Once the band's wait is over short of `MIN_PAIRS`, the reading goes in
        on the median of the samples there are, refined by each later one, and
        as it is only when there is none.
        """
        with self._lock:
            self._pair(bssid, heard_at, rssi, band, self._reference, self._other, False)
            if not band:
                return None
            off = self._offset(band)
            if off is not None:
                self.uncalibrated.discard(band)
                return int(round(rssi + off))
            now = self._clock()
            if now - self._waiting_since.setdefault(band, now) < CALIBRATION_WAIT_S:
                return None
            self.uncalibrated.add(band)
            off = self._offset(band, least=1)
            return rssi if off is None else int(round(rssi + off))

    def restart_wait(self):
        """
        Start the wait again for every band with no offset yet.

        Called when a second adapter starts scanning and when it carries on
        after the first adapter was missing. The wait is time both adapters
        scan side by side; an adapter pulled out and plugged back in, or paused
        while the first was gone, paired nothing in the meantime, and counted
        from its first reading it came back to a wait already over. A band
        published uncalibrated before is held back again until its new wait
        ends, as a band that has never been heard is, and then goes in on the
        samples it has by then.
        """
        with self._lock:
            for band in [b for b in self._waiting_since if self._offset(b) is None]:
                del self._waiting_since[band]
                self.uncalibrated.discard(band)

    def holding(self):
        """Whether a reading on some band heard so far would be held back now."""
        with self._lock:
            now = self._clock()
            return any(self._offset(band) is None and now - since < CALIBRATION_WAIT_S
                       for band, since in self._waiting_since.items())

    def uncalibrated_bands(self):
        """The bands published short of `MIN_PAIRS` samples: on the few there
        are, or on the second adapter's own scale when there is none."""
        with self._lock:
            return set(self.uncalibrated)

    def newly_uncalibrated(self):
        """
        The bands published short of `MIN_PAIRS` samples and not said yet.

        Each band once for the calibrator, which is made for each survey run:
        an adapter plugged back in, or another extra one, does not say it again.
        `pairs` says how many samples the band went in on.
        """
        with self._lock:
            new = sorted(self.uncalibrated - self._said)
            self._said.update(new)
            return new

    def describe(self):
        """{band: (offset dB, samples)} for the bands whose readings are adjusted
        so far: those with `MIN_PAIRS` samples, and those that went in short of
        them on one or more."""
        with self._lock:
            out = {}
            for band, d in self._diffs.items():
                off = self._offset_in_use(band)
                if off is not None:
                    out[band] = (off, len(d))
            return out
