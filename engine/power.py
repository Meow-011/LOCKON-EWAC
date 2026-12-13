"""What Windows will do to a survey: close the lid, or sleep.

The app holds a power request while it collects (src-tauri/src/keep_awake.rs),
which stops the idle timer and nothing else. Closing the lid does what the power
plan says for "When I close the lid", and on one survey that was Sleep: the
laptop slept for 22 minutes in the middle of a drive, nothing was recorded, and
nothing said so. Two things here:

  * `lid_warning()` reads the plan's lid action on battery, so the survey can
    say once at its start that closing the lid will stop it. Read through the
    power API, not `powercfg /q`, whose output is in the display language.
  * `SleepWatch` notices afterwards that it happened: a thread that wakes every
    second and finds that far more than a second has passed was not running.
"""
import ctypes
import logging
import os
import sys

logger = logging.getLogger("ewac.power")

#: GUID_SYSTEM_BUTTON_SUBGROUP and GUID_LIDSWITCH_ACTION (winnt.h).
BUTTON_SUBGROUP = "4f971e89-eebd-4455-a8de-9e59040e7347"
LIDSWITCH_ACTION = "5ca83367-6e45-459f-a27b-476b1d01c936"

#: The values "When I close the lid" takes.
LID_DO_NOTHING = 0
LID_SLEEP = 1
LID_HIBERNATE = 2
LID_SHUT_DOWN = 3

_WHAT_THE_LID_DOES = {
    LID_SLEEP: "put this laptop to sleep",
    LID_HIBERNATE: "hibernate this laptop",
    LID_SHUT_DOWN: "shut this laptop down",
}

#: A thread that waits one second and finds more than this has passed was not
#: running in between. Fifteen seconds is well past any stall of a busy machine
#: (a Python thread waiting on an event is woken within milliseconds) and short
#: enough that a lid closed for a minute is caught. The wall clock is used
#: because the monotonic clock need not count time asleep; its one false alarm
#: is Windows stepping the clock forward by more than this while running, which
#: it does rarely and mostly on wake, when the computer did sleep.
SLEEP_GAP_SECONDS = 15.0


def lid_message(lid_present, dc_action):
    """The START warning for a lid and its action on battery, or None.

    Nothing is said when either is unknown, when there is no lid (a desktop's
    plan still has the setting, set to Sleep), or when the lid does nothing.
    """
    if lid_present is not True or dc_action is None:
        return None
    what = _WHAT_THE_LID_DOES.get(dc_action)
    if what is None:
        return None
    return (f"Closing the lid will {what} and stop recording. To keep scanning with the lid "
            "closed, set 'When I close the lid' (on battery) to 'Do nothing'.")


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text):
        import uuid
        u = uuid.UUID(text)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.fields[0], u.fields[1], u.fields[2]
        for i, b in enumerate(u.bytes[8:]):
            g.Data4[i] = b
        return g


def _powrprof():
    """powrprof.dll from System32, by full path: never one planted beside the engine."""
    from winsys import _system_directory
    return ctypes.WinDLL(os.path.join(_system_directory(), "powrprof.dll"))


def read_lid():
    """`(lid_present, dc_action)` from Windows; either is None when unreadable."""
    if sys.platform != "win32":
        return None, None
    try:
        dll = _powrprof()
    except Exception as e:
        logger.debug("powrprof.dll could not be loaded: %s", e)
        return None, None

    lid_present = None
    try:
        # SYSTEM_POWER_CAPABILITIES opens with three BOOLEANs: power button,
        # sleep button, lid. A generous buffer, since only that byte is read.
        caps = (ctypes.c_ubyte * 512)()
        if dll.GetPwrCapabilities(ctypes.byref(caps)):
            lid_present = bool(caps[2])
    except Exception as e:
        logger.debug("GetPwrCapabilities failed: %s", e)

    dc_action = None
    scheme = ctypes.POINTER(_GUID)()
    try:
        if dll.PowerGetActiveScheme(None, ctypes.byref(scheme)) == 0 and scheme:
            value = ctypes.c_uint32()
            rc = dll.PowerReadDCValueIndex(
                None, scheme, ctypes.byref(_GUID.parse(BUTTON_SUBGROUP)),
                ctypes.byref(_GUID.parse(LIDSWITCH_ACTION)), ctypes.byref(value))
            if rc == 0:
                dc_action = int(value.value)
    except Exception as e:
        logger.debug("The lid action could not be read: %s", e)
    finally:
        if scheme:
            try:
                ctypes.windll.kernel32.LocalFree(scheme)
            except Exception:
                pass
    return lid_present, dc_action


def lid_warning():
    """The START warning for this computer, or None. Never raises."""
    try:
        return lid_message(*read_lid())
    except Exception as e:
        logger.debug("lid check failed: %s", e)
        return None


class SleepWatch:
    """Finds the stretches a thread ticking about once a second did not run.

    `tick(now)` with the wall-clock time, Unix seconds, returns `(went, came)`
    when more than SLEEP_GAP_SECONDS passed since the last tick, else None. A
    clock that went backwards is taken as the new reference, not as a gap.
    """

    def __init__(self, gap_seconds=SLEEP_GAP_SECONDS):
        self.gap_seconds = gap_seconds
        self.last = None

    def tick(self, now):
        last, self.last = self.last, now
        if last is None or now - last <= self.gap_seconds:
            return None
        return last, now
