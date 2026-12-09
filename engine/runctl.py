"""
Which run of a background job is the current one, and how to stop it.

The engine's background jobs (passive capture, the WPS sniff, the LAN sweep's
discovery listeners) each stopped on one shared boolean. Stop cleared it, and a
Start that came before the old loop next looked set it again, so the old loop
never saw the stop and two ran at once. When either ended, its `finally` cleared
the flag under the new run as well, and reported completion with the new run's
results.

So each run gets its own `RunToken`. A loop watches only its own token, Stop
stops only the current one, and a Start stops the previous run before handing
out a new token. When a run ends, `RunControl.finish` says whether it is still
the run the caller knows about -- and so whether its completion is worth
reporting -- without touching any newer run.
"""
import threading


class RunToken:
    """One run's stop signal."""

    __slots__ = ("_stopped",)

    def __init__(self):
        self._stopped = threading.Event()

    def stop(self):
        self._stopped.set()

    @property
    def stopped(self):
        return self._stopped.is_set()

    @property
    def live(self):
        return not self._stopped.is_set()

    def wait(self, seconds):
        """Sleep up to `seconds`, waking at once on stop. True if stopped."""
        return self._stopped.wait(seconds)


class RunControl:
    """The current run of one job: `start()`, `stop()`, `is_current(token)`."""

    def __init__(self):
        self._lock = threading.Lock()
        self._current = None

    def start(self):
        """Stop whatever run is current and return a token for a new one."""
        token = RunToken()
        with self._lock:
            if self._current is not None:
                self._current.stop()
            self._current = token
        return token

    def stop(self):
        """Stop the current run, if any. It stays current until it finishes."""
        with self._lock:
            if self._current is not None:
                self._current.stop()

    def is_current(self, token):
        """Whether `token` is the current run and has not been stopped."""
        with self._lock:
            return token is self._current and token.live

    @property
    def active(self):
        """Whether a run is under way: current, and not stopped or finished."""
        with self._lock:
            return self._current is not None and self._current.live

    def finish(self, token):
        """
        Mark `token`'s run as over. True if it was still the current run (it
        ended on its own or was stopped, and no newer run has started), so its
        completion is the one the caller is waiting for; False if a newer run
        has replaced it, in which case it should end without a word.
        """
        token.stop()
        with self._lock:
            return token is self._current
