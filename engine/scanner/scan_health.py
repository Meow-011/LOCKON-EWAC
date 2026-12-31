"""LOCKON EWAC — telling a radio that stopped scanning from an empty street.

Why this exists.

A survey publishes what each scan newly heard, and a cycle that heard nothing
publishes nothing. That is right for a street with no access points, and it is
exactly what a radio that has stopped scanning looks like too: airplane mode
switched on mid-drive, an adapter that did not come back properly after the lid
was opened, a driver that refuses every scan request while it is busy. On a
64-minute drive any of those reads as a quiet stretch of road, and the report
then says "no networks here" about a place nobody listened to.

The three things that can tell them apart were each thrown away:

  * `WlanScan`'s return code. PyWiFi's `scan()` calls it and discards the
    result (`_wifiutil_win.py`), so a request Windows refused -- radio off,
    adapter in the wrong state, busy -- looked like one it accepted.
  * The scan-complete notice not arriving. The loop waited for it, gave up at
    the timeout, read the cache and carried on, counting nothing.
  * Readings that are only the OS's cached copy. The scanner already skips a
    reading the OS has not re-heard (`WiFiScanner.stale_skipped`); nothing read
    that count, so a cache that had stopped refreshing looked like a scan.

`ScanHealth` is fed one `CycleOutcome` per scan cycle and decides whether the
radio has stalled. It does not stop the survey: losing the adapter outright is
`scan_error`'s job and stops recording there; a stall is a warning, because the
radio may come back on its own (most do, a few seconds after resume) and
whatever it hears then is worth keeping.

A stall is evidence the scan did not happen, never "nothing new was heard":

  * fresh readings, whatever else the cycle showed          -> good cycle
  * WlanScan refused the request (non-zero return)          -> bad cycle
  * the adapter said the scan failed (`scan_fail` notice)  -> bad cycle
  * no scan-complete notice in time, on an adapter that
    has been seen to send them                             -> bad cycle
  * the scan completed and nothing new was heard            -> good cycle
    (a genuinely empty area: the radio is working)
  * completion unknown (no notices from this driver) and
    nothing newly heard, whether the OS still lists access
    points from before or none at all                       -> unsure cycle

An unsure cycle is what leaving town looks like on such a driver, and what a
radio that died without an error looks like too. Leaving town used to be called
a stall, which nothing ended until the next network was heard, so an empty road
went into the report as driven with the Wi-Fi off; an empty list was called
nothing at all, so a dead radio went in as surveyed. A run of unsure cycles, by
the same threshold, is now said as what it is: not known. It neither grows nor
resets a run of bad cycles shorter than the threshold; past it, whatever the
bad cycles showed is over.

Threshold: `STALL_CYCLES` consecutive bad cycles spanning at least
`STALL_SECONDS`. Both, because each alone is wrong at one end of the interval
slider. At the default 3 s interval a cycle takes 3-4 s (a scan takes 2.2-3.3 s
on the BE200 and Windows gives a driver 4 s), so the warning comes 15-20 s, five
or six cycles, after the radio stopped -- a refused request is not waited on, so
those cycles run at the 3 s interval and the sixth reaches 15 s. One or two refused
requests while the driver is busy roaming or running its own background scan
are routine and must not cry wolf. At the 0.5 s minimum interval five cycles
are 2.5 s, which is still noise, so the 15 s floor applies too. 15 s at 35 km/h
is about 150 m of road -- long enough to be a real gap in the record, short
enough that the operator can still turn back for it.
"""
import time
from dataclasses import dataclass
from typing import Optional

#: Consecutive bad cycles before a stall is declared. See the module docstring.
STALL_CYCLES = 5
#: ...and the least time, in seconds, those cycles must span.
STALL_SECONDS = 15.0

#: WlanScan return codes worth naming. Anything else is printed as its number.
_SCAN_ERRORS = {
    5: "access denied",
    6: "the WLAN handle is no longer valid (stop and start the survey)",
    50: "not supported by this adapter",
    87: "invalid parameter",
    170: "the adapter is busy",
    1168: "the adapter was not found",
    5023: "the adapter is not in a state to scan (radio off, or resetting)",
    0x80342000: "the adapter is controlled by another configuration service",
    0x80342001: "the adapter is in use",
    0x80342002: "the radio is off (airplane mode or the hardware switch)",
}


def describe_scan_error(rc: int) -> str:
    """`WlanScan`'s return code as words, with the code itself kept."""
    code = rc & 0xFFFFFFFF
    text = _SCAN_ERRORS.get(code)
    shown = f"0x{code:08X}" if code > 0xFFFF else str(code)
    return f"{text} (WlanScan error {shown})" if text else f"WlanScan error {shown}"


@dataclass
class CycleOutcome:
    """What one scan cycle showed about the radio, not about the networks.

    `request_rc`: WlanScan's return code; None when it could not be read.
    `completed`: True on a scan-complete notice, False when one was expected and
    did not come, None when this driver does not send them.
    `failed`: the adapter sent `scan_fail` for this cycle.
    `fresh`: readings newly heard this cycle. `stale`: readings the OS listed
    but had not re-heard since the last cycle.
    """
    request_rc: Optional[int] = None
    completed: Optional[bool] = None
    failed: bool = False
    fresh: int = 0
    stale: int = 0

    def verdict(self):
        """('bad', reason) / ('good', None) / ('unsure', reason). See the module docstring.

        Fresh readings come first: the radio is hearing, whatever became of
        this cycle's own request. Windows runs scans of its own, and a request
        refused for a stale handle after resume still leaves those arriving.
        """
        if self.fresh > 0:
            return "good", None
        if self.request_rc not in (None, 0):
            return "bad", "scan_request_refused"
        if self.failed:
            return "bad", "scan_failed"
        if self.completed is True:
            return "good", None          # completed; nothing new is a result
        if self.completed is False:
            return "bad", "scan_not_completed"
        return "unsure", "no_fresh_readings" if self.stale > 0 else "nothing_listed"


_REASON_TEXT = {
    "scan_request_refused": "Windows refused the scan request",
    "scan_failed": "the adapter reported each scan as failed",
    "scan_not_completed": "the adapter stopped reporting finished scans",
}
#: Said of an unsure run, whichever of its two reasons it has.
_UNSURE_WHY = "nothing has been heard, and this adapter's driver does not say when a scan has finished"


class ScanHealth:
    """Counts bad cycles and says when the radio has stalled and when it is back.

    `record()` returns ("stalled", payload), ("resumed", payload) or None, once
    per transition, so a radio that stays off is reported once rather than
    every cycle. `state` is None, "stalled", or "unsure" when it cannot be told
    whether the radio is scanning; the payload's `certain` says which of the
    two a "stalled" is, and one can follow the other.
    """

    def __init__(self, cycles=STALL_CYCLES, seconds=STALL_SECONDS, clock=time.monotonic):
        self.cycles_needed = cycles
        self.seconds_needed = seconds
        self._clock = clock
        self.reset()

    def reset(self):
        self.state = None
        self.since = None
        self._clear_streak()
        self.unsure_streak = 0
        self.unsure_started = None

    @property
    def stalled(self):
        return self.state == "stalled"

    def _clear_streak(self):
        self.streak = 0
        self.streak_started = None
        self.last_reason = None
        self.last_rc = None
        # Within the current streak of bad cycles; reported with the warning.
        self.refused_requests = 0
        self.notice_timeouts = 0
        self.failed_scans = 0

    def record(self, outcome: CycleOutcome):
        now = self._clock()
        verdict, reason = outcome.verdict()
        if verdict == "good":
            was, cycles, since = self.state, self.streak or self.unsure_streak, self.since
            self.reset()
            if was:
                return "resumed", {
                    "message": ("The Wi-Fi adapter is scanning again and readings are being "
                                "recorded. The stretch while it was not scanning has no Wi-Fi "
                                "readings; an absence of networks there is not a result."
                                if was == "stalled" else
                                "The Wi-Fi adapter is hearing networks again."),
                    "stalled_cycles": cycles,
                    "stalled_seconds": round(now - since, 1),
                    "fresh": outcome.fresh,
                }
            return None
        if verdict == "unsure":
            if self.unsure_streak == 0:
                self.unsure_started = now
            self.unsure_streak += 1
            span = now - self.unsure_started
            if (self.state != "unsure" and self.unsure_streak >= self.cycles_needed
                    and span >= self.seconds_needed):
                self._clear_streak()
                self.state = "unsure"
                self.since = self.unsure_started if self.since is None else self.since
                return "stalled", self.unsure_payload(span, reason)
            return None

        # A bad cycle.
        self.unsure_streak = 0
        if self.streak == 0:
            self.streak_started = now
        self.streak += 1
        self.last_reason = reason
        if outcome.request_rc not in (None, 0):
            self.refused_requests += 1
            self.last_rc = outcome.request_rc
        if outcome.completed is False:
            self.notice_timeouts += 1
        if outcome.failed:
            self.failed_scans += 1
        span = now - self.streak_started
        if (not self.stalled and self.streak >= self.cycles_needed
                and span >= self.seconds_needed):
            self.state = "stalled"
            self.since = self.streak_started if self.since is None else self.since
            return "stalled", self.payload(span)
        return None

    def unsure_payload(self, span, reason):
        return {
            "reason": reason,
            "certain": False,
            "why": _UNSURE_WHY,
            "message": (
                f"It is not known whether the Wi-Fi adapter is scanning: for {round(span)} s "
                f"{_UNSURE_WHY}. A road with no networks looks the same. If there should be "
                "networks here, check airplane mode and that the adapter is switched on."
            ),
            "error_code": None,
            "cycles": self.unsure_streak,
            "seconds": round(span, 1),
            "refused_requests": 0,
            "notice_timeouts": 0,
            "failed_scans": 0,
            "recoverable": True,
        }

    def payload(self, span):
        why = _REASON_TEXT.get(self.last_reason, "the adapter is not scanning")
        if self.last_reason == "scan_request_refused" and self.last_rc is not None:
            why += f": {describe_scan_error(self.last_rc)}"
        return {
            "reason": self.last_reason,
            "certain": True,
            # The reason alone, for the mission's record and the report.
            "why": why,
            "message": (
                f"The Wi-Fi adapter has not been scanning for {round(span)} s "
                f"({self.streak} cycles): {why}. Recording continues, but nothing is "
                "being heard, so this stretch is not evidence that no networks are "
                "here. Check airplane mode and that the adapter is switched on."
            ),
            "error_code": (f"0x{self.last_rc & 0xFFFFFFFF:08X}"
                           if self.last_rc is not None else None),
            "cycles": self.streak,
            "seconds": round(span, 1),
            "refused_requests": self.refused_requests,
            "notice_timeouts": self.notice_timeouts,
            "failed_scans": self.failed_scans,
            "recoverable": True,
        }
