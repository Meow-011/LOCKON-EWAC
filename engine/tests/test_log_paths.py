"""Tests that the engine's log names no Windows user.

    python engine/tests/test_log_paths.py
    python -m pytest engine/tests/test_log_paths.py

Why this exists.

The bug template asks reporters to paste the last 30 lines of `ewac-engine.log`
into a public issue, and to redact SSIDs, BSSIDs and host names. Every engine
start wrote two more things: `Engine starting (log: <full path>)`, and the
build's `bundle_dir`, both under the user's profile folder, which Windows names
after the user. A review of v2.1.3 counted them in a real log: 186 of 357 lines
held the account's name, all from those two lines.

So a folder of the profile is written as the variable that names it, in every
line and traceback (`logging_setup.shown_paths`), and the UI is still sent the
real path. The tests use a made-up profile and write only to a temp folder.
"""
import io
import logging
import os
import shutil
import sys
import tempfile

ENGINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ENGINE)

import logging_setup  # noqa: E402

PROFILE = r"C:\Users\Field Operator"
ENV = {
    "USERPROFILE": PROFILE,
    "LOCALAPPDATA": PROFILE + r"\AppData\Local",
    "APPDATA": PROFILE + r"\AppData\Roaming",
    "TEMP": PROFILE + r"\AppData\Local\Temp",
    "OneDriveCommercial": PROFILE + r"\OneDrive - Kestrel Air Wing",
}


def shown(text):
    return logging_setup.shown_paths(text, ENV)


def test_the_log_path_is_written_by_its_variable():
    line = "Engine starting (log: " + PROFILE + r"\AppData\Local\LOCKON-EWAC\logs\ewac-engine.log)"
    assert shown(line) == r"Engine starting (log: %LOCALAPPDATA%\LOCKON-EWAC\logs\ewac-engine.log)"


def test_the_longest_folder_wins():
    # %TEMP% is inside %LOCALAPPDATA%, which is inside %USERPROFILE%.
    assert shown(PROFILE + r"\AppData\Local\Temp\_MEI41202") == r"%TEMP%\_MEI41202"
    assert shown(PROFILE + r"\Documents\x.db") == r"%USERPROFILE%\Documents\x.db"
    assert shown(PROFILE + r"\OneDrive - Kestrel Air Wing\Downloads") == r"%OneDriveCommercial%\Downloads"


def test_the_build_line_shows_bundle_dir_by_its_variable():
    # `Engine build: {…}` writes the stamp as a dict, whose repr doubles each
    # backslash.
    stamp = {"version": "2.1.4", "bundle_dir": PROFILE + r"\AppData\Local\LOCKON EWAC\binaries\_internal"}
    line = "Engine build: %s" % stamp
    assert "Field Operator" in line
    out = shown(line)
    assert "Field Operator" not in out, out
    assert "'bundle_dir': '%LOCALAPPDATA%\\\\LOCKON EWAC\\\\binaries\\\\_internal'" in out, out


def test_an_os_error_quoting_a_temp_folder_names_no_user():
    # The interrupted-join cleanup logs with exc_info, and an OSError quotes the
    # folder it could not remove: a CONNECT & AUDIT profile's, in %TEMP%.
    error = PermissionError(13, "Access is denied", PROFILE + r"\AppData\Local\Temp\ewac-join-x1y2")
    out = shown(str(error))
    assert "Field Operator" not in out, out
    assert "%TEMP%" in out, out


def test_any_case_and_forward_slashes():
    assert shown("c:/users/field operator/appdata/local/x") == "%LOCALAPPDATA%/x"
    assert shown(r"C:\USERS\FIELD OPERATOR\APPDATA\ROAMING\x") == r"%APPDATA%\x"


def test_another_profile_and_other_folders_are_left_alone():
    # `C:\Users\Field Operators` is not this profile, and Program Files is in
    # no profile at all.
    for text in (r"C:\Users\Field Operators\x", r"C:\Program Files\LOCKON EWAC\x", "192.0.2.17", ""):
        assert shown(text) == text, text


def test_a_root_is_never_a_profile_folder():
    # A variable set to a drive alone would turn every path on it into itself.
    assert logging_setup.shown_paths(r"C:\Program Files\x", {"TEMP": "C:\\"}) == r"C:\Program Files\x"
    assert logging_setup.shown_paths(r"C:\x", {"USERPROFILE": "", "TEMP": "/"}) == r"C:\x"


def test_the_file_names_no_user_and_the_ui_gets_the_real_path():
    """End to end, through configure(), with %LOCALAPPDATA% in a temp folder:
    the real log is never written."""
    folder = tempfile.mkdtemp(prefix="ewac-log-paths-")
    saved_env = {k: os.environ.get(k) for k in ("LOCALAPPDATA", "USERPROFILE")}
    saved_state = (logging_setup._configured, logging_setup._log_path)
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    saved_hooks = (sys.excepthook, getattr(__import__("threading"), "excepthook", None))
    saved_stderr = sys.stderr
    try:
        os.environ["LOCALAPPDATA"] = folder
        os.environ["USERPROFILE"] = folder
        logging_setup._configured = False
        logging_setup._log_path = None
        sys.stderr = io.StringIO()   # the stderr handler, kept off the console
        info = logging_setup.configure()
        assert info["configured"], info
        path = info["path"]
        assert path.startswith(folder), path

        emitted = []
        logging_setup.install_excepthook(lambda event, payload: emitted.append((event, payload)))
        log = logging.getLogger("ewac.main")
        log.info("Engine starting (log: %s)", path)
        try:
            raise PermissionError(13, "Access is denied", os.path.join(folder, "ewac-join-x1y2"))
        except PermissionError:
            log.warning("Could not check %s for an interrupted join's profile", "%TEMP%", exc_info=True)
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            sys.excepthook(*sys.exc_info())
        for handler in root.handlers:
            handler.flush()

        with open(path, encoding="utf-8") as f:
            text = f.read()
        assert folder not in text and folder.replace("\\", "\\\\") not in text, text
        assert r"Engine starting (log: %LOCALAPPDATA%\LOCKON-EWAC\logs\ewac-engine.log)" in text, text
        assert "%LOCALAPPDATA%" in text.split("Access is denied", 1)[1], text
        # The UI opens the file: the event carries the real path.
        assert emitted and emitted[0][1]["log_path"] == path, emitted
        assert logging_setup.tail(5)["path"] == path
    finally:
        for handler in list(root.handlers):
            if handler not in saved_handlers:
                root.removeHandler(handler)
                handler.close()
        root.setLevel(saved_level)
        sys.excepthook = saved_hooks[0]
        if saved_hooks[1] is not None:
            __import__("threading").excepthook = saved_hooks[1]
        sys.stderr = saved_stderr
        logging_setup._configured, logging_setup._log_path = saved_state
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(folder, ignore_errors=True)


def test_main_still_sends_the_real_path_to_the_ui():
    with io.open(os.path.join(ENGINE, "main.py"), encoding="utf-8") as f:
        source = f.read()
    assert '"log_path": _log_info.get("path")' in source, "the ready event no longer carries the log's path"
    assert 'logger.info("Engine starting (log: %s)", _log_info.get("path"))' in source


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
