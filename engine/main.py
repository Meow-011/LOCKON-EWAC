"""LOCKON EWAC Engine — Sidecar Entry Point"""
import sys
import json
import re
import signal
import logging

# File logging first, before anything can fail. Until now the engine logged to
# stderr only, which Tauri swallows, so a failure in the field left no artifact
# behind and "it stopped working" was unanswerable. Third-party log levels are
# tuned inside logging_setup; stdout is never touched because it is the IPC
# channel and a stray line there is a protocol violation.
import logging_setup

# Before anything reads or writes the IPC pipes. Tauri sends UTF-8; Python would
# otherwise decode stdin with the Windows ANSI codepage and mangle every
# non-ASCII engagement name, operator and SSID on its way into the audit trail.
_stdio_failed = logging_setup.force_utf8_stdio()

_log_info = logging_setup.configure()
logger = logging.getLogger("ewac.main")

# Before any child process is started. See winsys.py.
import winsys  # noqa: E402
winsys.harden_child_process_search()

from ipc.handler import IPCHandler, parse_command

# Again, after the imports. pywifi resets its own logger to NOTSET when its
# package __init__ runs, which makes it inherit the root level and flood the log
# with a beacon dump per scan cycle.
logging_setup.silence_noisy_loggers()


# A JSON string value after a secret-looking key, including one cut off before
# its closing quote (a truncated line is how input ends up here at all).
_SECRET_FIELD = re.compile(r'("(?:passphrase|password|key|secret)"\s*:\s*)"(?:[^"\\]|\\.)*"?', re.I)


def _redact(text):
    """Withhold secret-looking values from a raw input line before it is shown."""
    return _SECRET_FIELD.sub(r'\1"<withheld>"', text)


def main():
    handler = IPCHandler()
    logging_setup.install_excepthook(handler.emit)

    # The file shows the path as `%LOCALAPPDATA%\LOCKON-EWAC\logs\…`, and the
    # build's `bundle_dir` below the same way (logging_setup.shown_paths): the
    # bug template asks for these lines in a public issue. `ready` still sends
    # the real path, and so does the tail the Engine Log card shows.
    logger.info("Engine starting (log: %s)", _log_info.get("path"))
    if _stdio_failed:
        # Say so rather than let non-ASCII quietly corrupt later.
        logger.warning("Could not force UTF-8 on: %s. Non-ASCII text on "
                       "the IPC channel may be mangled.", ", ".join(_stdio_failed))

    # Graceful shutdown
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    # Send ready signal. The log path travels with it so the UI can point the
    # operator at the file without having to know the platform's conventions.
    # The build stamp travels with `ready`.
    #
    # `version` was a hardcoded "0.1.0" and nothing else, so a sidecar compiled
    # days earlier was indistinguishable from a fresh one — which is how a
    # decoding bug already fixed in the source went on being reported from the
    # field. `build` answers "is this the code I think it is?".
    import build_stamp
    stamp = build_stamp.describe()
    logger.info("Engine build: %s", stamp)
    handler.emit("ready", {
        "version": stamp["version"],
        "platform": sys.platform,
        "build": stamp,
        "log_path": _log_info.get("path"),
        "log_error": _log_info.get("error"),
    })

    # Before the first command, so no join of this engine's is running: a join
    # cut off by a kill left its profile, passphrase and all, in %TEMP%.
    try:
        from scanner import wlan_join
        removed = wlan_join.remove_leftover_workdirs()
        if removed:
            logger.info("Removed %d profile folder(s) an interrupted join left in %%TEMP%%", removed)
    except Exception:  # noqa: BLE001 -- never a reason not to start
        logger.warning("Could not check %s for an interrupted join's profile", "%TEMP%", exc_info=True)

    # Main loop — read JSON commands from stdin
    for line in sys.stdin:
        try:
            message = parse_command(line)
            # The host asks for a clean stop before restarting or closing the
            # engine, so long-running work is stopped rather than killed.
            if isinstance(message, dict) and message.get("cmd") == "shutdown":
                break
            handler.handle(message)
        except json.JSONDecodeError:
            # The raw line is echoed to the UI and the log, so anything that looks
            # like a secret is withheld first: `join_network` carries a passphrase,
            # and a line truncated in transit is exactly what lands here.
            shown = _redact(line.strip())
            logger.warning("Invalid JSON on stdin: %s", shown[:200])
            handler.emit("error", {"message": f"Invalid JSON: {shown[:500]}"})
        except Exception as e:
            logger.exception("Command dispatch failed")
            handler.emit("error", {"message": str(e)})

    # The host asked to stop, or closed the pipe: the app is closing or restarting
    # the engine. Stop what would otherwise outlive this process (a tracert
    # child, a sniff).
    handler.shutdown()
    logger.info("stdin closed; engine exiting")


if __name__ == "__main__":
    main()
