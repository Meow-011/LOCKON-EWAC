"""
A fix the receiver does not stand behind is not a position.

    python -m pytest engine/tests/test_gps_fix_quality.py

Why these exist.

`update()` accepted any NMEA sentence whose latitude was not exactly 0.0. Both
sentence types carry their own verdict on whether the position in them is
usable, and neither was read:

  * GGA has `gps_qual`, which is 0 when the receiver has no fix. A receiver in
    that state still emits GGA and still fills in a latitude -- the last one it
    believed, or a partial solution. So a cold start was plotted as a real
    position, and the operator watched the vehicle sit somewhere it had never
    been until the first true fix arrived.
  * RMC has `status`, 'A' for active and 'V' for void. A void sentence was read
    as position, speed and heading like any other, which is also where a heading
    comes from on a vehicle that has not moved.

These drive `update()` with planted serial lines, so they need no GPS hardware.
The sentences are real ones with correct checksums; pynmea2 parses them exactly
as it would off the wire.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from gps.reader import GPSReader  # noqa: E402


class _FakeSerial:
    """A serial port that reads back one planted line."""

    is_open = True

    def __init__(self, line):
        self._line = line.encode('ascii')

    def readline(self):
        return self._line


def _reader(line):
    r = GPSReader.__new__(GPSReader)
    r.last_fix = None
    r.satellites = 0
    r.running = True
    r.serial = _FakeSerial(line)
    return r


# Same position in both, differing only in the quality field.
GGA_FIX = '$GPGGA,123519,1345.3780,N,10030.1080,E,1,09,0.9,10.0,M,46.9,M,,*71'
GGA_NO_FIX = '$GPGGA,123519,1345.3780,N,10030.1080,E,0,00,99.9,10.0,M,46.9,M,,*49'
RMC_ACTIVE = '$GPRMC,123519,A,1345.3780,N,10030.1080,E,0.0,084.4,230394,003.1,W*68'
RMC_VOID = '$GPRMC,123519,V,1345.3780,N,10030.1080,E,0.0,084.4,230394,003.1,W*7F'


def _talker(sentence, talker):
    """The same sentence from another talker, with its checksum recomputed."""
    body = talker + sentence[3:sentence.index('*')]
    check = 0
    for ch in body:
        check ^= ord(ch)
    return f"${body}*{check:02X}"


# ── GGA ────────────────────────────────────────────────────────────────────

def test_a_fix_from_any_constellation_talker_is_read():
    """Only $GP and $GN were read. A receiver that labels its solution by
    constellation sent fix after fix and looked as if it had none."""
    for talker in ("GB", "BD", "GL", "GA", "GI", "GQ"):
        for sentence in (GGA_FIX, RMC_ACTIVE):
            r = _reader(_talker(sentence, talker))
            assert r.update() is True, (talker, sentence[3:6])
            assert round(r.last_fix['latitude'], 3) == 13.756


def test_an_unknown_talker_is_not_read_as_a_fix():
    r = _reader(_talker(GGA_FIX, "XX"))
    assert r.update() is False


def test_a_dead_reckoning_estimate_is_not_a_position():
    # Quality 6 is the receiver estimating with no satellites; 7 is a position
    # typed in by hand, 8 its simulator. None is where the rig was.
    for quality in ("6", "7", "8"):
        sentence = GGA_FIX[:GGA_FIX.index(',E,') + 3] + quality + GGA_FIX[GGA_FIX.index(',E,') + 4:]
        r = _reader(_talker(sentence, "GP"))
        assert r.update() is False, quality
        assert r.last_fix is None

def test_a_gga_with_a_fix_is_accepted():
    r = _reader(GGA_FIX)
    assert r.update() is True
    assert r.last_fix is not None
    assert round(r.last_fix['latitude'], 3) == 13.756


def test_a_gga_reporting_no_fix_is_refused():
    """quality 0 means the receiver has no position, whatever latitude it sent."""
    r = _reader(GGA_NO_FIX)
    assert r.update() is False
    assert r.last_fix is None


def test_the_quality_flag_is_carried_through():
    """So a consumer can tell a DGPS fix from a plain one rather than guess."""
    r = _reader(GGA_FIX)
    r.update()
    assert r.last_fix['fix_quality'] == 1


def test_a_no_fix_gga_cannot_overwrite_a_good_one():
    """
    The failure this really prevents.

    A receiver that loses its fix mid-survey keeps emitting GGA with quality 0.
    Before the gate, each of those replaced the last good position, so the track
    wandered off while the vehicle was standing still.
    """
    r = _reader(GGA_FIX)
    r.update()
    good = dict(r.last_fix)

    r.serial = _FakeSerial(GGA_NO_FIX)
    assert r.update() is False
    assert r.last_fix['latitude'] == good['latitude']
    assert r.last_fix['longitude'] == good['longitude']


# ── RMC ────────────────────────────────────────────────────────────────────

def test_an_active_rmc_is_accepted():
    r = _reader(RMC_ACTIVE)
    assert r.update() is True
    assert r.last_fix is not None


def test_a_void_rmc_is_refused():
    r = _reader(RMC_VOID)
    assert r.update() is False
    assert r.last_fix is None


def test_a_void_rmc_cannot_overwrite_speed_and_heading():
    """
    A void sentence still carries a course field, and it used to be believed.

    That is one of the ways a parked vehicle acquired a heading: not from
    movement, but from a sentence that said in its second field that none of it
    was to be trusted.
    """
    r = _reader(RMC_ACTIVE)
    r.update()
    before = dict(r.last_fix)

    r.serial = _FakeSerial(RMC_VOID)
    assert r.update() is False
    assert r.last_fix['heading'] == before['heading']
    assert r.last_fix['speed'] == before['speed']


# -- Nothing to read is not the same as a sentence without a fix ---------------

GSV = '$GPGSV,3,1,12,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75'


def test_an_empty_read_is_told_apart_from_a_sentence_without_a_fix():
    """
    The GPS loop pauses on the first and must not pause on the second.

    A multi-constellation receiver sends a dozen GSV/GSA/VTG lines a second
    beside its one GGA. When `update()` said False for those and for an empty
    port alike, the loop slept 0.1 s after each, fell seconds behind the port,
    and placed every reading where the vehicle had been.
    """
    assert _reader('').update() is None
    assert _reader(GSV).update() is False
    assert _reader(GGA_NO_FIX).update() is False
    assert _reader(GGA_FIX).update() is True


# -- A quality that was never measured must not read as an ideal one ---------

"""
`hdop`, `fix_quality` and `satellites` are written only by the GGA branch, and both
branches `update()` the same dict. So a receiver emitting RMC but no parseable GGA
never set `hdop` at all, and `handler.py` read it as `fix.get('hdop', 0)` -- where 0
means "not reported, accept". The `hdop > 5.0` quality gate could therefore never
fire for such a receiver: a gate reading "ideal" for a quality nothing had measured.

The mirror of it is worse. With both sentence types arriving, an HDOP measured by a
GGA seconds ago travelled alongside a position from a later RMC as though the two
had been measured together.
"""


def test_an_rmc_only_receiver_reports_hdop_as_unknown_not_as_zero():
    # The defect. None is "this receiver does not state it"; 0 is "measured, and
    # ideal". The caller now distinguishes them.
    r = _reader(RMC_ACTIVE)
    assert r.update() is True
    assert r.last_fix['hdop'] is None, r.last_fix


def test_an_rmc_only_receiver_reports_no_fix_quality_or_satellite_count():
    r = _reader(RMC_ACTIVE)
    r.update()
    assert r.last_fix['fix_quality'] is None
    assert r.last_fix['satellites'] is None


def test_a_gga_measured_hdop_is_not_erased_by_a_later_rmc():
    # The common mixed case: GGA carries the quality, RMC carries speed and
    # heading. The measurement has to survive, or the gate stops working for
    # receivers that do report it.
    r = _reader(GGA_FIX)
    r.update()
    assert r.last_fix['hdop'] == 0.9

    r.serial = _FakeSerial(RMC_ACTIVE)
    r.update()
    assert r.last_fix['hdop'] == 0.9


def test_the_quality_carries_the_time_it_was_measured():
    # So a consumer can tell whether the HDOP sitting next to a position was
    # measured with it or seconds earlier by a different sentence.
    r = _reader(GGA_FIX)
    r.update()
    assert isinstance(r.last_fix.get('quality_at'), float)


def test_each_sentence_records_which_one_set_the_position():
    r = _reader(GGA_FIX)
    r.update()
    assert r.last_fix['position_from'] == 'GGA'

    r.serial = _FakeSerial(RMC_ACTIVE)
    r.update()
    assert r.last_fix['position_from'] == 'RMC'


def _checksummed(body):
    check = 0
    for ch in body:
        check ^= ord(ch)
    return f"${body}*{check:02X}"


def _rmc_mode(mode, time='123519'):
    """An active RMC with an NMEA 2.3 mode indicator, at the given UTC time."""
    return _checksummed(f"GNRMC,{time},A,1345.3780,N,10030.1080,E,0.0,084.4,230394,,,{mode}")


def test_an_rmc_marked_as_dead_reckoning_is_not_a_position():
    """
    u-blox reports dead reckoning as RMC status A with mode E. GGA's quality 6
    for the same estimate was refused, the RMC was taken as a fix. M (typed in),
    S (simulator) and N (no fix) are no more a measurement.
    """
    for mode in ("E", "M", "S", "N"):
        r = _reader(_rmc_mode(mode))
        assert r.update() is False, mode
        assert r.last_fix is None, mode


def test_an_rmc_with_a_measured_mode_is_accepted():
    # A autonomous, D differential, and the precise and RTK modes GGA accepts too.
    for mode in ("A", "D", "P", "R", "F"):
        r = _reader(_rmc_mode(mode))
        assert r.update() is True, mode


def test_an_rmc_long_after_the_last_gga_does_not_carry_its_quality():
    """
    GGA gone to no fix or dead reckoning while RMC carries on: the last good
    GGA's HDOP stayed beside every later RMC position, and the HDOP gate and the
    stored reading took it as that position's.
    """
    r = _reader(GGA_FIX)                        # 12:35:19
    r.update()
    assert r.last_fix['hdop'] == 0.9

    r.serial = _FakeSerial(_rmc_mode('A', time='123525'))   # six seconds on
    assert r.update() is True
    assert r.last_fix['hdop'] is None
    assert r.last_fix['fix_quality'] is None
    assert r.last_fix['satellites'] is None


def test_an_rmc_one_epoch_after_its_gga_keeps_the_quality():
    # u-blox sends RMC before GGA, so each RMC follows the previous second's GGA.
    r = _reader(GGA_FIX)                        # 12:35:19
    r.update()
    r.serial = _FakeSerial(_rmc_mode('A', time='123520'))
    assert r.update() is True
    assert r.last_fix['hdop'] == 0.9


def test_a_gga_every_few_epochs_keeps_the_quality_between_them():
    """
    A receiver that sends GGA less often than RMC, or a link that drops some,
    left every RMC more than one epoch from its GGA with no HDOP -- and no HDOP
    turns the HDOP gate off. Up to five seconds apart it stays.
    """
    r = _reader(GGA_FIX)                        # 12:35:19
    r.update()
    for time in ('123520', '123522', '123524'):
        r.serial = _FakeSerial(_rmc_mode('A', time=time))
        assert r.update() is True
        assert r.last_fix['hdop'] == 0.9, time
        assert r.last_fix['fix_quality'] == 1, time


# -- A line cut short is not a sentence ---------------------------------------

def test_a_truncated_rmc_is_not_a_fix_on_the_prime_meridian():
    """
    readline() hands back what arrived before its timeout, and pynmea2 takes the
    checksum as optional: this line, cut before its ',E', parsed as latitude 48.1
    and longitude 0.0, and only the latitude was checked for zero.
    """
    r = _reader('$GPRMC,123519,A,4807.038,N,01131.000')
    assert r.update() is False
    assert r.last_fix is None


def test_a_sentence_without_a_checksum_is_refused():
    r = _reader(GGA_FIX[:GGA_FIX.index('*')])
    assert r.update() is False
    assert r.last_fix is None


def test_a_fix_without_a_hemisphere_is_refused():
    # Checksummed, so only the hemisphere check stands between it and the map:
    # pynmea2 reads a missing E/W as east.
    for body in ("GPRMC,123519,A,1345.3780,N,10030.1080,,0.0,084.4,230394,003.1,W",
                 "GPGGA,123519,1345.3780,,10030.1080,E,1,09,0.9,10.0,M,46.9,M,,"):
        r = _reader(_checksummed(body))
        assert r.update() is False, body
        assert r.last_fix is None, body


def test_get_position_hands_back_a_copy():
    """
    Read from the Wi-Fi scan thread while the GPS thread calls `update()`.

    The caller reads several keys in sequence, so handing back the live dict let a
    latitude from before an update pair with a longitude from after it -- a
    coordinate measured nowhere, and one the outlier filter cannot catch because it
    is a plausible point between two real ones.
    """
    import time as _t
    r = _reader(GGA_FIX)
    r.update()
    r.fix_age_seconds = lambda: 0.0

    snapshot = r.get_position()
    assert snapshot is not None
    assert snapshot is not r.last_fix, 'the live dict was handed out'

    before = snapshot['latitude']
    r.last_fix['latitude'] = 99.0
    assert snapshot['latitude'] == before, 'the snapshot changed under the caller'
    del _t


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name)
            print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name)
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
