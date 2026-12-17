"""Build the engine with Port Kestrel's survey in its simulator, or put the normal one back.

    engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py            # town engine
    engine/.venv/Scripts/python.exe scripts/readme-shots/build_engine.py --restore  # normal engine

engine/ is not changed. The scenario town.py wrote is added to a copy of
engine/ in .readme-shots/engine-build/, and the copy is built into
src-tauri/binaries/ (and copied over src-tauri/target/debug/ewac-engine.exe),
which is where `npm run tauri dev` runs its sidecar from.

That is also where every other `tauri dev` on this machine runs it from: run
--restore when the screenshots are done, or the next dev session simulates
Port Kestrel instead of the default scenario.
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
BUILT_EXE = BINARIES / "ewac-engine" / "ewac-engine-x86_64-pc-windows-msvc.exe"
DEV_EXE = REPO / "src-tauri" / "target" / "debug" / "ewac-engine.exe"

# Appended to the copy's simulator.py. The module reads these names when a
# survey starts, so replacing them at the end of the module is enough.
OVERRIDE = """

# --- README screenshots only (scripts/readme-shots): the made-up town of Port Kestrel.
from scanner.preview_scenario import ORIGIN as DEFAULT_ORIGIN, ROUTE as DEFAULT_ROUTE_M, APS as _PREVIEW_APS
DEFAULT_APS = [SimAp(*ap) for ap in _PREVIEW_APS]
"""


def build(engine_dir: Path, workpath: Path) -> None:
    # The spec writes _build_info.py into the working directory and reads
    # ../package.json from its own, so it runs from the engine directory.
    subprocess.run([str(PYINSTALLER), SPEC, "--distpath", str(BINARIES),
                    "--workpath", str(workpath), "--noconfirm"], cwd=engine_dir, check=True)
    if DEV_EXE.parent.exists():
        shutil.copy2(BUILT_EXE, DEV_EXE)


def main() -> None:
    if "--restore" in sys.argv:
        build(REPO / "engine", REPO / "engine" / "build")
        print("The normal engine is back in src-tauri/binaries.")
        return

    scenario = WORK / "preview_scenario.py"
    if not scenario.exists():
        sys.exit("No .readme-shots/preview_scenario.py. Run scripts/readme-shots/town.py first.")
    copy = WORK / "engine-build"
    if copy.exists():
        shutil.rmtree(copy)
    shutil.copytree(REPO / "engine", copy / "engine",
                    ignore=shutil.ignore_patterns(".venv", "build", "dist", "__pycache__"))
    shutil.copy2(REPO / "package.json", copy / "package.json")
    shutil.copy2(scenario, copy / "engine" / "scanner" / "preview_scenario.py")
    with open(copy / "engine" / "scanner" / "simulator.py", "a", encoding="utf-8") as f:
        f.write(OVERRIDE)
    build(copy / "engine", copy / "work")
    print("The Port Kestrel engine is in src-tauri/binaries. Run with --restore when done.")


if __name__ == "__main__":
    main()
