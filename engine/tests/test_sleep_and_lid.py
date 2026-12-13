"""Tests that a survey knows when the computer slept, and warns about the lid.

    python engine/tests/test_sleep_and_lid.py
    python -m pytest engine/tests/test_sleep_and_lid.py

Why this exists.

The app's power request stops the idle timer and not the lid. On one survey
the lid was closed on battery, the laptop slept for 22 minutes in the middle of
the drive, and the mission came back COMPLETED with a hole in it that nothing
explained: no readings, no fixes, no event saying why. Two things now:

  * at START, once per mission, the survey says what closing the lid will do
    when the power plan says it will sleep (`power.lid_message`);
  * a thread that waits a second at a time notices when far more than a second
    passed (`power.SleepWatch`), and the survey says `computer_slept` with when
    it went and when it came back.

The Windows calls themselves are not exercised here beyond "never raises"; the
decisions made from what they return are.
"""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import power  # noqa: E402
from power import (  # noqa: E402
    LID_DO_NOTHING, LID_HIBERNATE, LID_SHUT_DOWN, LID_SLEEP, SLEEP_GAP_SECONDS, SleepWatch,
    lid_message,
)
from ipc.handler import IPCHandler  # noqa: E402


# ── What the START warning says, and when it says nothing ──────────────────

def test_a_lid_that_sleeps_on_battery_is_warned_about():
    text = lid_message(True, LID_SLEEP)
    assert text == ("Closing the lid will put this laptop to sleep and stop recording. To keep "
                    "scanning with the lid closed, set 'When I close the lid' (on battery) to "
                    "'Do nothing'.")


def test_hibernate_and_shut_down_are_named_as_what_they_are():
    assert "hibernate this laptop" in lid_message(True, LID_HIBERNATE)
    assert "shut this laptop down" in lid_message(True, LID_SHUT_DOWN)


def test_a_lid_that_does_nothing_says_nothing():
    assert lid_message(True, LID_DO_NOTHING) is None


def test_no_lid_says_nothing():
    # A desktop's power plan still has the setting, set to Sleep.
    assert lid_message(False, LID_SLEEP) is None


def test_what_cannot_be_read_says_nothing():
    assert lid_message(None, LID_SLEEP) is None
    assert lid_message(True, None) is None
    assert lid_message(None, None) is None
    assert lid_message(True, 7) is None, "an action this does not know is not guessed at"


def test_reading_windows_never_raises():
    present, action = power.read_lid()
    assert present in (True, False, None)
    assert action is None or isinstance(action, int)
    text = power.lid_warning()
    assert text is None or text.startswith("Closing the lid will ")


# ── Noticing a stretch nothing ran ─────────────────────────────────────────

def test_ticks_a_second_apart_are_not_sleep():
    w = SleepWatch()
    for t in range(100):
        assert w.tick(1000.0 + t * 1.05) is None


def test_a_gap_past_the_threshold_is_reported_with_its_edges():
    w = SleepWatch()
    w.tick(1000.0)
    w.tick(1001.0)
    assert w.tick(1001.0 + 1333.0) == (1001.0, 2334.0)
    assert w.tick(2335.0) is None, "one gap is said once"


def test_a_gap_at_the_threshold_is_not_sleep():
    w = SleepWatch()
    w.tick(0.0)
    assert w.tick(SLEEP_GAP_SECONDS) is None
    assert w.tick(SLEEP_GAP_SECONDS + SLEEP_GAP_SECONDS + 0.5) is not None


def test_a_clock_that_went_back_is_not_a_gap():
    w = SleepWatch()
    w.tick(5000.0)
    assert w.tick(4000.0) is None
    assert w.tick(4001.0) is None


def test_the_threshold_is_past_a_stall_and_short_of_a_lid_closed_for_a_minute():
    assert 5.0 <= SLEEP_GAP_SECONDS <= 30.0


# ── The survey says it, and starts the jump check again ────────────────────

def _handler():
    h = object.__new__(IPCHandler)
    h.emitted = []
    h.emit = lambda event, data=None: h.emitted.append((event, data or {}))
    h._gps_state_lock = threading.Lock()
    h._last_valid_lat, h._last_valid_lon, h._last_valid_time = 13.7, 100.5, 5.0
    h._gps_rejects = 3
    h._gps_reject_reported = True
    h._survey_mission_id = "m-sleep"
    return h


def test_a_sleep_is_said_once_with_when_it_went_and_came_back():
    h = _handler()
    h._say_slept(1797162714.0, 1797164044.0)
    said = [d for e, d in h.emitted if e == "computer_slept"]
    assert said == [{"from": 1797162714.0, "to": 1797164044.0, "seconds": 1330}]
    assert h._last_valid_lat is None, "the jump check kept a reference from before the sleep"
    assert h._gps_rejects == 0


def test_the_watch_loop_reports_a_gap_and_ends_with_its_run():
    h = _handler()
    h.scanning = True
    h._scan_run = 1
    clock = iter([1000.0, 1001.0, 2400.0, 2401.0])
    saved = power.SleepWatch.tick
    seen = []

    def tick(self, now, _real=saved):
        out = _real(self, next(clock))
        seen.append(out)
        if len(seen) == 4:
            h.scanning = False
        return out

    power.SleepWatch.tick = tick
    try:
        h._sleep_watch_loop(1, threading.Event())
    finally:
        power.SleepWatch.tick = saved
    assert [d["seconds"] for e, d in h.emitted if e == "computer_slept"] == [1399]


# ── START warns once per mission, in a field survey ────────────────────────

class _Stub:
    def __getattr__(self, name):
        return lambda *a, **k: None


def _starter(lid_text):
    h = _handler()
    h.scanning = False
    h.simulating = False
    h.simulator = None
    h.sim_tracker = None
    h._ap_cache = {}
    h._fixes = None
    h.wifi = _Stub()
    h.gps = _Stub()
    h.gps.start = lambda **k: (True, "ok")
    h._handle_get_net_context = lambda data: None
    h._lid_warning = lambda: lid_text
    return h


def _start(h, mission, simulate=False):
    saved = threading.Thread.start
    threading.Thread.start = lambda self: None   # no loops for this test
    try:
        h._handle_start_scan({"mission_id": mission, "simulate": simulate})
    finally:
        threading.Thread.start = saved
        h.scanning = False


def test_start_warns_about_the_lid_once_per_mission():
    h = _starter("Closing the lid will put this laptop to sleep and stop recording.")
    _start(h, "m1")
    _start(h, "m1")                  # Resume
    _start(h, "m2")
    warned = [d for e, d in h.emitted if e == "power_warning"]
    assert len(warned) == 2, warned
    assert warned[0]["message"].startswith("Closing the lid")


def test_start_says_nothing_when_the_lid_is_fine():
    h = _starter(None)
    _start(h, "m1")
    assert not [e for e, _ in h.emitted if e == "power_warning"]


def test_a_rehearsal_is_not_warned_about_the_lid():
    h = _starter("Closing the lid will put this laptop to sleep and stop recording.")
    _start(h, "m1", simulate=True)
    assert not [e for e, _ in h.emitted if e == "power_warning"]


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
