"""Build the engine with Port Kestrel's survey in its simulator, or put the normal one back.

    engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py            # town engine
    engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py --restore  # normal engine

engine/ is not changed. The scenario town.py wrote is added to a copy of
engine/ in .readme-shots/engine-build/, and the copy is built into
src-tauri/binaries/ (and copied over src-tauri/target/debug/ewac-engine.exe),
which is where `npm run tauri dev` runs its sidecar from.

That is also where every other `tauri dev` on this machine runs it from, so the
sidecar that is there is first saved to .readme-shots/sidecar-backup/.
--restore puts that copy back as it was, or, with no copy, rebuilds the normal
engine from engine/. Run it when the screenshots are done, or the next dev
session simulates Port Kestrel instead of the default scenario. PyInstaller
empties src-tauri/binaries/ewac-engine before it writes, so if a build stops
half way there is no sidecar there: run --restore.

The town engine writes its log to .readme-shots/engine-logs/, so a preview run
neither adds to the real engine log nor shows it under Settings > Engine Log.
It keeps CVE data downloaded by UPDATE NOW in .readme-shots/engine-data/, so it
neither reads nor replaces the real engine's. engine/tests/test_readme_shots_build.py
fails if either module stops reading the name its override replaces.
"""
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORK = REPO / ".readme-shots"
SPEC = "ewac-engine-x86_64-pc-windows-msvc.spec"
PYINSTALLER = REPO / "engine" / ".venv" / "Scripts" / "pyinstaller.exe"
BINARIES = REPO / "src-tauri" / "binaries"
SIDECAR = BINARIES / "ewac-engine"
BUILT_EXE = SIDECAR / "ewac-engine-x86_64-pc-windows-msvc.exe"
DEV_EXE = REPO / "src-tauri" / "target" / "debug" / "ewac-engine.exe"
BACKUP = WORK / "sidecar-backup"

# Appended to the copy's simulator.py. The module reads these names when a
# survey starts, so replacing them at the end of the module is enough.
SIMULATOR_OVERRIDE = """

# --- README screenshots only (scripts/readme-shots): the made-up town of Port Kestrel.
from scanner.preview_scenario import ORIGIN as DEFAULT_ORIGIN, ROUTE as DEFAULT_ROUTE_M, APS as _PREVIEW_APS
DEFAULT_APS = [SimAp(*ap) for ap in _PREVIEW_APS]
"""

# Appended to the copy's logging_setup.py. configure() and tail() look log_dir
# up when they run, so this definition replaces the real one.
LOG_OVERRIDE = f"""

# --- README screenshots only (scripts/readme-shots): keep this engine's log out of the real one.
def log_dir() -> str:
    return {str(WORK / "engine-logs")!r}
"""

# Appended to the copy's cve_feed.py. snapshot_path() and save_snapshot() look
# _data_dir up when they run, so this definition replaces the real one.
CVE_OVERRIDE = f"""

# --- README screenshots only (scripts/readme-shots): keep this engine's CVE data out of the real one.
def _data_dir() -> str:
    return {str(WORK / "engine-data")!r}
"""


def build(engine_dir: Path, workpath: Path) -> None:
    # The spec writes _build_info.py into the working directory and reads
    # ../package.json from its own, so it runs from the engine directory.
    subprocess.run([str(PYINSTALLER), SPEC, "--distpath", str(BINARIES),
                    "--workpath", str(workpath), "--noconfirm"], cwd=engine_dir, check=True)
    if DEV_EXE.parent.exists():
        shutil.copy2(BUILT_EXE, DEV_EXE)


def save_sidecar() -> None:
    """Save the sidecar that is there now, once.

    A copy already saved is kept: it is the one from before the first town
    build, and the sidecar there now is the town engine, or what a failed
    build left. The copy is made under another name and renamed when complete,
    so a copy that exists is a whole one.
    """
    if BACKUP.exists() or not SIDECAR.exists():
        return
    partial = WORK / "sidecar-backup.partial"
    if partial.exists():
        shutil.rmtree(partial)
    shutil.copytree(SIDECAR, partial / "ewac-engine")
    if DEV_EXE.exists():
        shutil.copy2(DEV_EXE, partial / "ewac-engine.exe")
    partial.rename(BACKUP)


def restore() -> None:
    if not (BACKUP / "ewac-engine").exists():
        build(REPO / "engine", REPO / "engine" / "build")
        print("No saved sidecar, so the normal engine was rebuilt from engine/ into src-tauri/binaries.")
        return
    if SIDECAR.exists():
        shutil.rmtree(SIDECAR)
    shutil.copytree(BACKUP / "ewac-engine", SIDECAR)
    if (BACKUP / "ewac-engine.exe").exists() and DEV_EXE.parent.exists():
        shutil.copy2(BACKUP / "ewac-engine.exe", DEV_EXE)
    shutil.rmtree(BACKUP)
    print("The sidecar saved before the town build is back in src-tauri/binaries.")


def main() -> None:
    if "--restore" in sys.argv:
        restore()
        return

    scenario = WORK / "preview_scenario.py"
    if not scenario.exists():
        sys.exit("No .readme-shots/preview_scenario.py. Run scripts/readme-shots/town.py first.")
    save_sidecar()
    copy = WORK / "engine-build"
    if copy.exists():
        shutil.rmtree(copy)
    shutil.copytree(REPO / "engine", copy / "engine",
                    ignore=shutil.ignore_patterns(".venv", "build", "dist", "__pycache__"))
    shutil.copy2(REPO / "package.json", copy / "package.json")
    shutil.copy2(scenario, copy / "engine" / "scanner" / "preview_scenario.py")
    with open(copy / "engine" / "scanner" / "simulator.py", "a", encoding="utf-8") as f:
        f.write(SIMULATOR_OVERRIDE)
    with open(copy / "engine" / "logging_setup.py", "a", encoding="utf-8") as f:
        f.write(LOG_OVERRIDE)
    with open(copy / "engine" / "cve_feed.py", "a", encoding="utf-8") as f:
        f.write(CVE_OVERRIDE)
    build(copy / "engine", copy / "work")
    print("The Port Kestrel engine is in src-tauri/binaries. Run with --restore when done.")


if __name__ == "__main__":
    main()
