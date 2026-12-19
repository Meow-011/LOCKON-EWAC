"""Tests for scripts/readme-shots/build_engine.py: the engine built for the README
screenshots keeps its files out of the real engine's.

    python engine/tests/test_readme_shots_build.py
    python -m pytest engine/tests/test_readme_shots_build.py

Needs no third-party packages.

The README screenshots are taken in a copy of the app whose engine is built from
a copy of engine/, with a definition appended to two modules: its log goes to
.readme-shots/engine-logs/, and the CVE data UPDATE NOW downloads goes to
.readme-shots/engine-data/. The real engine keeps both under
%LOCALAPPDATA%\\LOCKON-EWAC. Until the second override existed, a preview engine
read the real CVE snapshot, and UPDATE NOW in it replaced that snapshot.

An appended definition works only while the module looks the name up when it
runs. If the name is changed, the override replaces nothing, and the preview
engine writes into the real folder again without an error anywhere. Each test
appends the override to a copy of the module, as the build does, and imports
the copy.
"""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[1]
REPO = ENGINE.parent
sys.path.insert(0, str(ENGINE))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_engine = _load(REPO / "scripts" / "readme-shots" / "build_engine.py", "readme_shots_build_engine")


def _as_built(module_file, override):
    """engine/<module_file> with `override` appended, imported as the town engine has it."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / module_file
        copy.write_text((ENGINE / module_file).read_text(encoding="utf-8") + override, encoding="utf-8")
        return _load(copy, f"preview_{copy.stem}")


def _inside(path, folder):
    path, folder = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(folder))
    return path == folder or path.startswith(folder + os.sep)


def test_the_preview_engine_keeps_cve_data_under_readme_shots():
    cve_feed = _as_built("cve_feed.py", build_engine.CVE_OVERRIDE)
    assert _inside(cve_feed.snapshot_path(), build_engine.WORK / "engine-data"), cve_feed.snapshot_path()


def test_the_preview_engine_keeps_its_log_under_readme_shots():
    logging_setup = _as_built("logging_setup.py", build_engine.LOG_OVERRIDE)
    assert _inside(logging_setup.log_dir(), build_engine.WORK / "engine-logs"), logging_setup.log_dir()


def test_without_the_overrides_both_would_go_to_the_real_folders():
    """The premise: the modules' own definitions point outside .readme-shots, so
    the overrides are what keeps a preview run's files apart."""
    import cve_feed
    import logging_setup
    assert not _inside(cve_feed.snapshot_path(), build_engine.WORK), cve_feed.snapshot_path()
    assert not _inside(logging_setup.log_dir(), build_engine.WORK), logging_setup.log_dir()


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn(); print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name); print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name); print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
